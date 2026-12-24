import AVFoundation
import CoreMedia
import CoreVideo
import Foundation
import LumaCore

private struct SizeKey: Hashable {
    let width: Int32
    let height: Int32
}

private let kMinDynamicDim: Int32 = 240
private let kMaxDynamicDim: Int32 = 4096
private let kLiveReferenceSteps: [Int32] = [15, 20, 24, 30, 60]
private let kRecordReferenceSteps: [Int32] = [30, 60, 120, 240]

private extension MediaProfile {
    var priorityKey: ProfilePriorityKey {
        ProfilePriorityKey(
            isFullFrame: isFullFrame,
            width: width,
            height: height,
            framesPerSecond: framesPerSecond,
            constrainedHighSpeed: constrainedHighSpeed,
            bitrateBps: bitrateBps
        )
    }
}

extension CaptureEngine {
    // MARK: - Open Gate Priority Policy, Format Scoring & Capability Discovery

    static func liveProfileHigherPriority(_ lhs: MediaProfile, _ rhs: MediaProfile) -> Bool {
        ProfilePriorityKey.isHigherLivePriority(lhs.priorityKey, rhs.priorityKey)
    }

    static func recordProfileHigherPriority(_ lhs: MediaProfile, _ rhs: MediaProfile) -> Bool {
        ProfilePriorityKey.isHigherRecordPriority(lhs.priorityKey, rhs.priorityKey)
    }

    static func safeDurationNs(_ time: CMTime, fallback: Int64) -> Int64 {
        guard time.isValid, !time.isIndefinite else { return fallback }
        let sec = CMTimeGetSeconds(time)
        guard sec.isFinite, sec > 0 else { return fallback }
        let ns = sec * 1_000_000_000.0
        if ns >= Double(Int64.max / 2) { return Int64.max / 2 }
        return max(1, Int64(ns.rounded()))
    }

    static func safeRoundedInt32(
        _ value: Double,
        fallback: Int32,
        min lo: Int32 = Int32.min,
        max hi: Int32 = Int32.max
    ) -> Int32 {
        guard value.isFinite else { return fallback }
        let clamped = Swift.min(Double(hi), Swift.max(Double(lo), value.rounded()))
        return Int32(clamped)
    }

    private static func isValidDynamicFormat(_ format: AVCaptureDevice.Format) -> CMVideoDimensions? {
        let subType = CMFormatDescriptionGetMediaSubType(format.formatDescription)
        guard subType == kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
            || subType == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
        else {
            return nil
        }
        let dims = CMVideoFormatDescriptionGetDimensions(format.formatDescription)
        let shortSide = min(dims.width, dims.height)
        let longSide = max(dims.width, dims.height)
        guard shortSide >= kMinDynamicDim,
              longSide <= kMaxDynamicDim,
              dims.width % 2 == 0,
              dims.height % 2 == 0
        else {
            return nil
        }
        return dims
    }

    private static func maxFullSensorFieldOfView(for device: AVCaptureDevice) -> Float {
        var maxFov: Float = 0
        for fmt in device.formats where isValidDynamicFormat(fmt) != nil {
            if fmt.videoFieldOfView > maxFov {
                maxFov = fmt.videoFieldOfView
            }
        }
        return maxFov
    }

    static func isFullSensorFieldOfView(_ format: AVCaptureDevice.Format, maxFullFov: Float) -> Bool {
        Luma.isFullSensorFieldOfView(fieldOfView: format.videoFieldOfView, maxFullFov: maxFullFov)
    }

    static func selectBestFormat(
        device: AVCaptureDevice,
        width: Int32,
        height: Int32,
        fps: Int32
    ) -> (AVCaptureDevice.Format, CMTime)? {
        let targetFps = Double(fps)
        let requestedDuration = CMTime(value: 1, timescale: CMTimeScale(max(1, fps)))
        let maxFullFov = maxFullSensorFieldOfView(for: device)
        var bestMatch: (AVCaptureDevice.Format, CMTime)?
        var bestScore = -Double.infinity

        for format in device.formats {
            guard let dims = isValidDynamicFormat(format),
                  dims.width == width && dims.height == height
            else {
                continue
            }
            guard let matchedRange = format.videoSupportedFrameRateRanges.first(where: { range in
                range.minFrameRate <= targetFps + 0.01 && range.maxFrameRate >= targetFps - 0.01
            }) else {
                continue
            }

            let formatMaxFps = format.videoSupportedFrameRateRanges.map(\.maxFrameRate).max() ?? targetFps
            let subType = CMFormatDescriptionGetMediaSubType(format.formatDescription)
            let score = scoreCaptureFormat(
                fieldOfView: format.videoFieldOfView,
                maxFullFov: maxFullFov,
                isVideoRangeYuv: subType == kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                isBinned: format.isVideoBinned,
                isHdrSupported: format.isVideoHDRSupported,
                formatMaxFps: formatMaxFps,
                targetFps: fps
            )

            if score > bestScore {
                bestScore = score
                let clampedDuration = CMTimeClampToRange(
                    requestedDuration,
                    range: CMTimeRangeFromTimeToTime(
                        start: matchedRange.minFrameDuration,
                        end: matchedRange.maxFrameDuration
                    )
                )
                bestMatch = (format, clampedDuration)
            }
        }
        return bestMatch
    }

    static func discoverCapabilities(bluetoothAudio: Bool) -> DeviceCapabilities {
        let discovery = AVCaptureDevice.DiscoverySession(
            deviceTypes: [.builtInWideAngleCamera, .builtInUltraWideCamera, .builtInTelephotoCamera],
            mediaType: .video,
            position: .back
        )

        var lenses: [LensCapability] = []
        var liveProfiles: [MediaProfile] = []
        var recordProfiles: [MediaProfile] = []

        for device in discovery.devices {
            let label: String
            switch device.deviceType {
            case .builtInWideAngleCamera: label = "后置广角"
            case .builtInUltraWideCamera:
                label = isMacroCapableUltraWide(minimumFocusDistanceMm: device.minimumFocusDistance)
                    ? "后置超广角 (微距)"
                    : "后置超广角"
            case .builtInTelephotoCamera: label = "后置长焦"
            default: label = device.localizedName
            }

            var minExpNs = Self.safeDurationNs(device.activeFormat.minExposureDuration, fallback: 100_000)
            var maxExpNs = Self.safeDurationNs(device.activeFormat.maxExposureDuration, fallback: 33_333_333)
            var minIso = Self.safeRoundedInt32(Double(device.activeFormat.minISO), fallback: 50, min: 10, max: 100_000)
            var maxIso = Self.safeRoundedInt32(Double(device.activeFormat.maxISO), fallback: 3200, min: 100, max: 1_000_000)

            for fmt in device.formats {
                let fmtMinExp = Self.safeDurationNs(fmt.minExposureDuration, fallback: 0)
                let fmtMaxExp = Self.safeDurationNs(fmt.maxExposureDuration, fallback: 0)
                if fmtMinExp > 0 { minExpNs = min(minExpNs > 0 ? minExpNs : fmtMinExp, fmtMinExp) }
                if fmtMaxExp > 0 { maxExpNs = max(maxExpNs, fmtMaxExp) }
                if fmt.minISO.isFinite && fmt.minISO > 0 {
                    minIso = min(minIso, Self.safeRoundedInt32(Double(fmt.minISO), fallback: minIso, min: 10, max: 100_000))
                }
                if fmt.maxISO.isFinite && fmt.maxISO > 0 {
                    maxIso = max(maxIso, Self.safeRoundedInt32(Double(fmt.maxISO), fallback: maxIso, min: 100, max: 1_000_000))
                }
            }

            let minZoomX100 = Self.safeRoundedInt32(Double(device.minAvailableVideoZoomFactor) * 100.0, fallback: 100, min: 50, max: 1000)
            let maxZoomX100 = max(
                minZoomX100,
                Self.safeRoundedInt32(Double(device.maxAvailableVideoZoomFactor) * 100.0, fallback: 100, min: 100, max: 1000)
            )
            let defZoomX100 = min(max(100, minZoomX100), maxZoomX100)
            let minEv = Self.safeRoundedInt32(Double(device.minExposureTargetBias), fallback: -4, min: -12, max: 0)
            let maxEv = max(
                minEv,
                Self.safeRoundedInt32(Double(device.maxExposureTargetBias), fallback: 4, min: 0, max: 12)
            )
            let defEv = min(max(0, minEv), maxEv)
            let clampedMinExpNs = min(33_333_333, max(1_000, minExpNs))
            let clampedMaxExpNs = max(clampedMinExpNs, min(33_333_333, max(1_000_000, maxExpNs)))
            let clampedMinIso = max(10, minIso)
            let clampedMaxIso = max(clampedMinIso, max(100, maxIso))

            let lensCap = LensCapability(
                lensId: device.uniqueID,
                label: label,
                minZoomRatioX100: minZoomX100,
                maxZoomRatioX100: maxZoomX100,
                defaultZoomRatioX100: defZoomX100,
                minExposureCompensation: minEv,
                maxExposureCompensation: maxEv,
                defaultExposureCompensation: defEv,
                antibandingModes: [.auto, .hz50, .hz60, .off],
                defaultAntibandingMode: .hz50,
                manualSensorSupported: device.isExposureModeSupported(.custom),
                minExposureTimeNs: clampedMinExpNs,
                maxExposureTimeNs: clampedMaxExpNs,
                minSensitivityIso: clampedMinIso,
                maxSensitivityIso: clampedMaxIso,
                maxFocusDistanceMillidiopters: device.isLockingFocusWithCustomLensPositionSupported ? 10_000 : 0
            )
            lenses.append(lensCap)

            let maxFullFov = maxFullSensorFieldOfView(for: device)
            var sensorW: Int32 = 0
            var sensorH: Int32 = 0
            var maxPhotoArea: Int64 = 0
            var maxVideoArea: Int64 = 0
            var fallbackVideoW: Int32 = 0
            var fallbackVideoH: Int32 = 0
            var hasAnyFullFovFormat = false
            var discoveredSizes: [SizeKey: (fullFov: [AVFrameRateRange], cropped: [AVFrameRateRange])] = [:]

            for fmt in device.formats {
                guard let dims = isValidDynamicFormat(fmt) else { continue }
                let isFullFov = isFullSensorFieldOfView(fmt, maxFullFov: maxFullFov)
                let key = SizeKey(width: dims.width, height: dims.height)
                if isFullFov {
                    hasAnyFullFovFormat = true
                    discoveredSizes[key, default: ([], [])].fullFov.append(contentsOf: fmt.videoSupportedFrameRateRanges)

                    let vArea = Int64(dims.width) * Int64(dims.height)
                    if vArea > maxVideoArea {
                        maxVideoArea = vArea
                        fallbackVideoW = dims.width
                        fallbackVideoH = dims.height
                    }
                    for photoDim in fmt.supportedMaxPhotoDimensions {
                        let pArea = Int64(photoDim.width) * Int64(photoDim.height)
                        if pArea > maxPhotoArea {
                            maxPhotoArea = pArea
                            sensorW = photoDim.width
                            sensorH = photoDim.height
                        }
                    }
                } else {
                    discoveredSizes[key, default: ([], [])].cropped.append(contentsOf: fmt.videoSupportedFrameRateRanges)
                }
            }
            if sensorW <= 0 || sensorH <= 0 {
                sensorW = fallbackVideoW
                sensorH = fallbackVideoH
            }

            let sortedSizes = discoveredSizes.keys.sorted { lhs, rhs in
                let areaL = Int64(lhs.width) * Int64(lhs.height)
                let areaR = Int64(rhs.width) * Int64(rhs.height)
                return areaL != areaR ? areaL < areaR : lhs.width < rhs.width
            }

            var lensLive: [MediaProfile] = []
            var lensRecord: [MediaProfile] = []
            for sz in sortedSizes {
                let entry = discoveredSizes[sz] ?? ([], [])
                var liveFpsSet: Set<Int32> = []
                var recordFpsSet: Set<Int32> = []

                let regularSourceRanges = hasAnyFullFovFormat ? entry.fullFov : entry.cropped
                for range in regularSourceRanges {
                    let ceilingFps = Self.safeRoundedInt32(range.maxFrameRate, fallback: 0, min: 0, max: 1000)
                    if ceilingFps >= 15 && ceilingFps <= 60 {
                        liveFpsSet.insert(ceilingFps)
                    }
                    if ceilingFps >= 24 && ceilingFps <= 240 {
                        recordFpsSet.insert(ceilingFps)
                    }
                    for step in kLiveReferenceSteps {
                        if range.minFrameRate <= Double(step) + 0.01 && range.maxFrameRate >= Double(step) - 0.01 {
                            liveFpsSet.insert(step)
                        }
                    }
                    for step in kRecordReferenceSteps {
                        if range.minFrameRate <= Double(step) + 0.01 && range.maxFrameRate >= Double(step) - 0.01 {
                            recordFpsSet.insert(step)
                        }
                    }
                }

                // Retain reduced-FOV >=120fps HFR formats (tagged isFullFrame = false) when no full-FOV
                // format covers that (width, height, fps) so manual 120/240fps switching remains available.
                if hasAnyFullFovFormat {
                    for range in entry.cropped {
                        let ceilingFps = Self.safeRoundedInt32(range.maxFrameRate, fallback: 0, min: 0, max: 1000)
                        if ceilingFps >= 120 && ceilingFps <= 240 {
                            recordFpsSet.insert(ceilingFps)
                        }
                        for step in kRecordReferenceSteps where step >= 120 {
                            if range.minFrameRate <= Double(step) + 0.01 && range.maxFrameRate >= Double(step) - 0.01 {
                                recordFpsSet.insert(step)
                            }
                        }
                    }
                }

                for fps in liveFpsSet.sorted() {
                    if let (bestFormat, _) = selectBestFormat(device: device, width: sz.width, height: sz.height, fps: fps) {
                        let fullFov = isFullSensorFieldOfView(bestFormat, maxFullFov: maxFullFov)
                        if hasAnyFullFovFormat && !fullFov {
                            continue
                        }
                        let fullFrame = fullFov && isFullFrameAspect(
                            width: sz.width,
                            height: sz.height,
                            sensorWidth: sensorW,
                            sensorHeight: sensorH
                        )
                        let bps = computeDefaultBitrateBps(
                            mode: CaptureMode.live.rawValue,
                            width: sz.width,
                            height: sz.height,
                            fps: fps
                        )
                        lensLive.append(
                            MediaProfile(
                                profileId: "\(device.uniqueID):\(sz.width)x\(sz.height)@\(fps)",
                                width: sz.width,
                                height: sz.height,
                                framesPerSecond: fps,
                                bitrateBps: bps,
                                lensId: device.uniqueID,
                                constrainedHighSpeed: false,
                                isFullFrame: fullFrame
                            )
                        )
                    }
                }

                for fps in recordFpsSet.sorted() {
                    if let (bestFormat, _) = selectBestFormat(device: device, width: sz.width, height: sz.height, fps: fps) {
                        let fullFov = isFullSensorFieldOfView(bestFormat, maxFullFov: maxFullFov)
                        if hasAnyFullFovFormat && fps <= 60 && !fullFov {
                            continue
                        }
                        let fullFrame = fullFov && isFullFrameAspect(
                            width: sz.width,
                            height: sz.height,
                            sensorWidth: sensorW,
                            sensorHeight: sensorH
                        )
                        let bps = computeDefaultBitrateBps(
                            mode: CaptureMode.record.rawValue,
                            width: sz.width,
                            height: sz.height,
                            fps: fps
                        )
                        lensRecord.append(
                            MediaProfile(
                                profileId: "\(device.uniqueID):\(sz.width)x\(sz.height)@\(fps)",
                                width: sz.width,
                                height: sz.height,
                                framesPerSecond: fps,
                                bitrateBps: bps,
                                lensId: device.uniqueID,
                                constrainedHighSpeed: false,
                                isFullFrame: fullFrame
                            )
                        )
                    }
                }
            }
            lensLive.sort(by: liveProfileHigherPriority)
            lensRecord.sort(by: recordProfileHigherPriority)
            liveProfiles.append(contentsOf: lensLive)
            recordProfiles.append(contentsOf: lensRecord)
        }

        let wideId = discovery.devices.first(where: { $0.deviceType == .builtInWideAngleCamera })?.uniqueID
        let lensRankInputs = lenses.map { lens in
            LensCandidateRankInput(
                lensId: lens.lensId,
                bestRecordProfile: recordProfiles.first { $0.lensId == lens.lensId }?.priorityKey
            )
        }
        let bestLensId = selectBestLensId(
            candidates: lensRankInputs,
            preferredWideLensId: wideId
        )

        let defaultLive = liveProfiles.first { $0.lensId == bestLensId }
            ?? liveProfiles.first
        let defaultRecord = recordProfiles.first { $0.lensId == bestLensId }
            ?? recordProfiles.first

        let selection = MediaSelection(
            liveProfileId: defaultLive?.profileId ?? "",
            liveBitrateBps: defaultLive?.bitrateBps ?? computeDefaultBitrateBps(
                mode: CaptureMode.live.rawValue,
                width: 1440,
                height: 1080,
                fps: 60
            ),
            recordProfileId: defaultRecord?.profileId ?? "",
            recordBitrateBps: defaultRecord?.bitrateBps ?? computeDefaultBitrateBps(
                mode: CaptureMode.record.rawValue,
                width: 1440,
                height: 1080,
                fps: 120
            ),
            lensId: bestLensId,
            rotationAdjustmentDegrees: 0,
            zoomRatioX100: 100,
            exposureCompensation: 0,
            antibandingMode: .hz50,
            mirrorHorizontal: false,
            exposureMode: .auto,
            exposureTimeNs: 0,
            sensitivityIso: 0,
            focusMode: .auto,
            focusDistanceMillidiopters: 0,
            ispDenoiseMinimal: false
        )

        return DeviceCapabilities(
            bluetoothAudio: bluetoothAudio,
            lenses: lenses,
            liveProfiles: liveProfiles,
            recordProfiles: recordProfiles,
            currentSelection: selection
        )
    }
}
