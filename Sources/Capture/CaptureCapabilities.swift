import AVFoundation
import CoreMedia
import CoreVideo
import Foundation
import LumaCore

struct CaptureSizeKey: Hashable {
    let width: Int32
    let height: Int32
}

struct CachedLensFormatCatalog {
    let device: AVCaptureDevice
    let descriptor: PhysicalCameraDescriptor
    let maxFullFov: Float
    let formatsBySize: [CaptureSizeKey: [AVCaptureDevice.Format]]
}

struct CapabilityDiscoveryResult {
    let capabilities: DeviceCapabilities
    let defaultPrimaryLensId: String
    let lensCatalogById: [String: CachedLensFormatCatalog]
    let orderedDevices: [AVCaptureDevice]
}

private let kMinDynamicDim: Int32 = 240
private let kMaxDynamicDim: Int32 = 4096
private let kLiveReferenceSteps: [Int32] = [15, 20, 24, 30, 60]
private let kRecordReferenceSteps: [Int32] = [30, 60, 120, 240]

extension CaptureEngine {
    // MARK: - Open Gate Priority Policy, Format Scoring & Capability Discovery

    /// Orders profiles from highest to lowest priority using `LumaCore`'s authoritative UniFFI
    /// selector (`selectDefaultLiveProfileIndex` / `selectDefaultRecordProfileIndex`) as the
    /// single source of truth across all platforms.
    static func orderProfilesByPriority(
        _ profiles: [MediaProfile],
        selectBestIndex: ([MediaProfile]) -> UInt32?
    ) -> [MediaProfile] {
        guard profiles.count > 1 else { return profiles }
        var remaining = profiles
        var ordered: [MediaProfile] = []
        ordered.reserveCapacity(profiles.count)
        while !remaining.isEmpty {
            guard let rawIdx = selectBestIndex(remaining) else {
                ordered.append(contentsOf: remaining)
                break
            }
            let idx = Int(rawIdx)
            guard remaining.indices.contains(idx) else {
                ordered.append(contentsOf: remaining)
                break
            }
            ordered.append(remaining.remove(at: idx))
        }
        return ordered
    }

    static func selectBestLiveProfile(in profiles: [MediaProfile]) -> MediaProfile? {
        guard let rawIdx = selectDefaultLiveProfileIndex(profiles: profiles) else { return nil }
        let idx = Int(rawIdx)
        return profiles.indices.contains(idx) ? profiles[idx] : nil
    }

    static func selectBestRecordProfile(in profiles: [MediaProfile]) -> MediaProfile? {
        guard let rawIdx = selectDefaultRecordProfileIndex(profiles: profiles) else { return nil }
        let idx = Int(rawIdx)
        return profiles.indices.contains(idx) ? profiles[idx] : nil
    }

    static func orderLiveProfiles(_ profiles: [MediaProfile]) -> [MediaProfile] {
        orderProfilesByPriority(profiles, selectBestIndex: selectDefaultLiveProfileIndex(profiles:))
    }

    static func orderRecordProfiles(_ profiles: [MediaProfile]) -> [MediaProfile] {
        orderProfilesByPriority(profiles, selectBestIndex: selectDefaultRecordProfileIndex(profiles:))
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

    struct DiscoveredPhysicalCamera {
        let device: AVCaptureDevice
        let descriptor: PhysicalCameraDescriptor
    }

    private struct ProbedLensHardware {
        let minZoomX100: Int32
        let maxZoomX100: Int32
        let defZoomX100: Int32
        let minEv: Int32
        let maxEv: Int32
        let defEv: Int32
        let manualSensorSupported: Bool
        let minExpNs: Int64
        let maxExpNs: Int64
        let minIso: Int32
        let maxIso: Int32
        let maxFocusDistanceMillidiopters: Int32
    }

    private static func mapPositionKind(_ position: AVCaptureDevice.Position) -> CameraPositionKind {
        switch position {
        case .back: .back
        case .front: .front
        default: .other
        }
    }

    private static func mapLensKind(_ deviceType: AVCaptureDevice.DeviceType) -> CameraLensKind {
        switch deviceType {
        case .builtInWideAngleCamera: .wide
        case .builtInUltraWideCamera: .ultraWide
        case .builtInTelephotoCamera: .telephoto
        default: .other
        }
    }

    /// Discovers every independent physical video camera across all positions (front, back, and
    /// external UVC), excluding virtual multi-camera / TrueDepth IR composites so every selectable
    /// physical lens appears once with canonical ordering (`front -> back -> other`).
    static func discoverPhysicalCameras() -> [DiscoveredPhysicalCamera] {
        let rawDevices = AVCaptureDevice.DiscoverySession(
            deviceTypes: [
                .builtInWideAngleCamera,
                .builtInUltraWideCamera,
                .builtInTelephotoCamera,
                .external,
            ],
            mediaType: .video,
            position: .unspecified
        ).devices.filter { !$0.isVirtualDevice }

        var byId: [String: AVCaptureDevice] = [:]
        var descriptors: [PhysicalCameraDescriptor] = []
        for device in rawDevices where byId[device.uniqueID] == nil {
            byId[device.uniqueID] = device
            descriptors.append(
                PhysicalCameraDescriptor(
                    uniqueId: device.uniqueID,
                    position: mapPositionKind(device.position),
                    lensKind: mapLensKind(device.deviceType),
                    minimumFocusDistanceMm: device.minimumFocusDistance
                )
            )
        }

        return orderPhysicalCameras(descriptors).compactMap { desc in
            guard let device = byId[desc.uniqueId] else { return nil }
            return DiscoveredPhysicalCamera(
                device: device,
                descriptor: desc
            )
        }
    }

    static func makeDefaultSelection(
        forLensId targetLensId: String,
        preserving previous: MediaSelection?,
        in capabilities: DeviceCapabilities
    ) -> MediaSelection? {
        guard let lens = capabilities.lenses.first(where: { $0.lensId == targetLensId }) else {
            return nil
        }
        let bestLive = selectBestLiveProfile(
            in: capabilities.liveProfiles.filter { $0.lensId == targetLensId }
        ).map { LocalLensSelectedProfile(profileId: $0.profileId, bitrateBps: $0.bitrateBps) }
        let bestRecord = selectBestRecordProfile(
            in: capabilities.recordProfiles.filter { $0.lensId == targetLensId }
        ).map { LocalLensSelectedProfile(profileId: $0.profileId, bitrateBps: $0.bitrateBps) }
        guard let plan = planLocalLensSwitch(
            targetLensId: targetLensId,
            defaultZoomRatioX100: lens.defaultZoomRatioX100,
            defaultExposureCompensation: lens.defaultExposureCompensation,
            previousRotationAdjustmentDegrees: previous?.rotationAdjustmentDegrees ?? 0,
            previousMirrorHorizontal: previous?.mirrorHorizontal ?? false,
            bestLiveProfile: bestLive,
            bestRecordProfile: bestRecord
        ) else {
            return nil
        }
        return MediaSelection(
            liveProfileId: plan.liveProfileId,
            liveBitrateBps: plan.liveBitrateBps,
            recordProfileId: plan.recordProfileId,
            recordBitrateBps: plan.recordBitrateBps,
            lensId: plan.lensId,
            rotationAdjustmentDegrees: plan.rotationAdjustmentDegrees,
            zoomRatioX100: plan.zoomRatioX100,
            exposureCompensation: plan.exposureCompensation,
            antibandingMode: lens.defaultAntibandingMode,
            mirrorHorizontal: plan.mirrorHorizontal,
            exposureMode: .auto,
            exposureTimeNs: 0,
            sensitivityIso: 0,
            focusMode: .auto,
            focusDistanceMillidiopters: 0,
            ispDenoiseMinimal: false
        )
    }

    private static func selectBestFormat(
        in formats: [AVCaptureDevice.Format],
        maxFullFov: Float,
        fps: Int32
    ) -> (AVCaptureDevice.Format, CMTime)? {
        let targetFps = Double(fps)
        let requestedDuration = CMTime(value: 1, timescale: CMTimeScale(max(1, fps)))
        var bestMatch: (AVCaptureDevice.Format, CMTime)?
        var bestScore = -Double.infinity

        for format in formats {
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

    static func clampFrameDuration(
        on format: AVCaptureDevice.Format,
        fps: Int32
    ) -> CMTime? {
        let targetFps = Double(max(1, fps))
        let requestedDuration = CMTime(value: 1, timescale: CMTimeScale(max(1, fps)))
        guard let matchedRange = format.videoSupportedFrameRateRanges.first(where: { range in
            range.minFrameRate <= targetFps + 0.01 && range.maxFrameRate >= targetFps - 0.01
        }) else {
            return nil
        }
        return CMTimeClampToRange(
            requestedDuration,
            range: CMTimeRangeFromTimeToTime(
                start: matchedRange.minFrameDuration,
                end: matchedRange.maxFrameDuration
            )
        )
    }

    static func selectBestFormat(
        in catalog: CachedLensFormatCatalog,
        width: Int32,
        height: Int32,
        fps: Int32
    ) -> (AVCaptureDevice.Format, CMTime)? {
        guard let bucket = catalog.formatsBySize[CaptureSizeKey(width: width, height: height)] else {
            return nil
        }
        return selectBestFormat(in: bucket, maxFullFov: catalog.maxFullFov, fps: fps)
    }

    static func selectBestFormat(
        device: AVCaptureDevice,
        width: Int32,
        height: Int32,
        fps: Int32
    ) -> (AVCaptureDevice.Format, CMTime)? {
        var maxFullFov: Float = 0
        var matchingFormats: [AVCaptureDevice.Format] = []
        for format in device.formats {
            guard let dims = isValidDynamicFormat(format) else { continue }
            if format.videoFieldOfView > maxFullFov {
                maxFullFov = format.videoFieldOfView
            }
            if dims.width == width && dims.height == height {
                matchingFormats.append(format)
            }
        }
        return selectBestFormat(in: matchingFormats, maxFullFov: maxFullFov, fps: fps)
    }

    static func discoverCapabilities(
        bluetoothAudio: Bool,
        persistedLocalLens: LocalLensPersistenceState? = nil
    ) -> CapabilityDiscoveryResult {
        let discovered = discoverPhysicalCameras()

        var probedHardwareById: [String: ProbedLensHardware] = [:]
        var lensCatalogById: [String: CachedLensFormatCatalog] = [:]
        var liveProfiles: [MediaProfile] = []
        var recordProfiles: [MediaProfile] = []

        for entry in discovered {
            let device = entry.device

            var minExpNs = Self.safeDurationNs(device.activeFormat.minExposureDuration, fallback: 100_000)
            var maxExpNs = Self.safeDurationNs(device.activeFormat.maxExposureDuration, fallback: 33_333_333)
            var minIso = Self.safeRoundedInt32(Double(device.activeFormat.minISO), fallback: 50, min: 10, max: 100_000)
            var maxIso = Self.safeRoundedInt32(Double(device.activeFormat.maxISO), fallback: 3200, min: 100, max: 1_000_000)
            var maxFullFov: Float = 0
            var formatsBySize: [CaptureSizeKey: [AVCaptureDevice.Format]] = [:]

            for fmt in device.formats {
                let fmtMinExp = Self.safeDurationNs(fmt.minExposureDuration, fallback: 0)
                let fmtMaxExp = Self.safeDurationNs(fmt.maxExposureDuration, fallback: 0)
                if fmtMinExp > 0 { minExpNs = min(minExpNs, fmtMinExp) }
                if fmtMaxExp > 0 { maxExpNs = max(maxExpNs, fmtMaxExp) }
                if fmt.minISO.isFinite && fmt.minISO > 0 {
                    minIso = min(minIso, Self.safeRoundedInt32(Double(fmt.minISO), fallback: minIso, min: 10, max: 100_000))
                }
                if fmt.maxISO.isFinite && fmt.maxISO > 0 {
                    maxIso = max(maxIso, Self.safeRoundedInt32(Double(fmt.maxISO), fallback: maxIso, min: 100, max: 1_000_000))
                }
                if let dims = isValidDynamicFormat(fmt) {
                    if fmt.videoFieldOfView > maxFullFov {
                        maxFullFov = fmt.videoFieldOfView
                    }
                    formatsBySize[CaptureSizeKey(width: dims.width, height: dims.height), default: []].append(fmt)
                }
            }

            lensCatalogById[device.uniqueID] = CachedLensFormatCatalog(
                device: device,
                descriptor: entry.descriptor,
                maxFullFov: maxFullFov,
                formatsBySize: formatsBySize
            )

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

            probedHardwareById[device.uniqueID] = ProbedLensHardware(
                minZoomX100: minZoomX100,
                maxZoomX100: maxZoomX100,
                defZoomX100: defZoomX100,
                minEv: minEv,
                maxEv: maxEv,
                defEv: defEv,
                manualSensorSupported: device.isExposureModeSupported(.custom),
                minExpNs: clampedMinExpNs,
                maxExpNs: clampedMaxExpNs,
                minIso: clampedMinIso,
                maxIso: clampedMaxIso,
                maxFocusDistanceMillidiopters: device.isLockingFocusWithCustomLensPositionSupported ? 10_000 : 0
            )

            var sensorW: Int32 = 0
            var sensorH: Int32 = 0
            var maxPhotoArea: Int64 = 0
            var maxVideoArea: Int64 = 0
            var fallbackVideoW: Int32 = 0
            var fallbackVideoH: Int32 = 0
            var hasAnyFullFovFormat = false
            var discoveredSizes: [CaptureSizeKey: (fullFov: [AVFrameRateRange], cropped: [AVFrameRateRange])] = [:]

            let sortedSizes = formatsBySize.keys.sorted { lhs, rhs in
                let areaL = Int64(lhs.width) * Int64(lhs.height)
                let areaR = Int64(rhs.width) * Int64(rhs.height)
                return areaL != areaR ? areaL < areaR : lhs.width < rhs.width
            }

            for sz in sortedSizes {
                guard let bucket = formatsBySize[sz] else { continue }
                var fullFovRanges: [AVFrameRateRange] = []
                var croppedRanges: [AVFrameRateRange] = []
                for fmt in bucket {
                    if isFullSensorFieldOfView(fieldOfView: fmt.videoFieldOfView, maxFullFov: maxFullFov) {
                        hasAnyFullFovFormat = true
                        fullFovRanges.append(contentsOf: fmt.videoSupportedFrameRateRanges)

                        let vArea = Int64(sz.width) * Int64(sz.height)
                        if vArea > maxVideoArea {
                            maxVideoArea = vArea
                            fallbackVideoW = sz.width
                            fallbackVideoH = sz.height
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
                        croppedRanges.append(contentsOf: fmt.videoSupportedFrameRateRanges)
                    }
                }
                discoveredSizes[sz] = (fullFovRanges, croppedRanges)
            }
            if sensorW <= 0 || sensorH <= 0 {
                sensorW = fallbackVideoW
                sensorH = fallbackVideoH
            }

            var lensLive: [MediaProfile] = []
            var lensRecord: [MediaProfile] = []
            for sz in sortedSizes {
                let bucket = formatsBySize[sz] ?? []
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

                func appendProfiles(
                    fpsSet: Set<Int32>,
                    mode: CaptureMode,
                    allowCroppedAbove60Fps: Bool,
                    into target: inout [MediaProfile]
                ) {
                    for fps in fpsSet.sorted() {
                        guard let (bestFormat, _) = Self.selectBestFormat(
                            in: bucket,
                            maxFullFov: maxFullFov,
                            fps: fps
                        ) else {
                            continue
                        }
                        let fullFov = isFullSensorFieldOfView(
                            fieldOfView: bestFormat.videoFieldOfView,
                            maxFullFov: maxFullFov
                        )
                        if hasAnyFullFovFormat && !fullFov && (!allowCroppedAbove60Fps || fps <= 60) {
                            continue
                        }
                        let fullFrame = fullFov && isFullFrameAspect(
                            width: sz.width,
                            height: sz.height,
                            sensorWidth: sensorW,
                            sensorHeight: sensorH
                        )
                        let bps = computeDefaultBitrateBps(
                            mode: mode.rawValue,
                            width: sz.width,
                            height: sz.height,
                            fps: fps
                        )
                        target.append(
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

                appendProfiles(fpsSet: liveFpsSet, mode: .live, allowCroppedAbove60Fps: false, into: &lensLive)
                appendProfiles(fpsSet: recordFpsSet, mode: .record, allowCroppedAbove60Fps: true, into: &lensRecord)
            }
            liveProfiles.append(contentsOf: orderLiveProfiles(lensLive))
            recordProfiles.append(contentsOf: orderRecordProfiles(lensRecord))
        }

        let usableLensIds = Set(
            discovered.map(\.device.uniqueID).filter { lensId in
                liveProfiles.contains { $0.lensId == lensId }
                    && recordProfiles.contains { $0.lensId == lensId }
            }
        )
        let visibleEntries = usableLensIds.isEmpty
            ? discovered
            : discovered.filter { usableLensIds.contains($0.device.uniqueID) }
        if !usableLensIds.isEmpty {
            liveProfiles.removeAll { !usableLensIds.contains($0.lensId) }
            recordProfiles.removeAll { !usableLensIds.contains($0.lensId) }
        }

        let labeledLenses = labelOrderedPhysicalCameras(visibleEntries.map(\.descriptor))
        let lenses: [LensCapability] = labeledLenses.compactMap { labeled in
            guard let hw = probedHardwareById[labeled.uniqueId] else { return nil }
            return LensCapability(
                lensId: labeled.uniqueId,
                label: labeled.label,
                minZoomRatioX100: hw.minZoomX100,
                maxZoomRatioX100: hw.maxZoomX100,
                defaultZoomRatioX100: hw.defZoomX100,
                minExposureCompensation: hw.minEv,
                maxExposureCompensation: hw.maxEv,
                defaultExposureCompensation: hw.defEv,
                antibandingModes: [.auto, .hz50, .hz60, .off],
                defaultAntibandingMode: .hz50,
                manualSensorSupported: hw.manualSensorSupported,
                minExposureTimeNs: hw.minExpNs,
                maxExposureTimeNs: hw.maxExpNs,
                minSensitivityIso: hw.minIso,
                maxSensitivityIso: hw.maxIso,
                maxFocusDistanceMillidiopters: hw.maxFocusDistanceMillidiopters
            )
        }

        let discoveredById = Dictionary(uniqueKeysWithValues: visibleEntries.map { ($0.device.uniqueID, $0) })
        let preferredBackWideId = visibleEntries.first {
            $0.descriptor.position == .back && $0.descriptor.lensKind == .wide
        }?.device.uniqueID

        let bestRecordByLensId: [String: MediaProfile] = Dictionary(
            uniqueKeysWithValues: lenses.compactMap { lens in
                let lensRecords = recordProfiles.filter { $0.lensId == lens.lensId }
                guard let best = selectBestRecordProfile(in: lensRecords) else { return nil }
                return (lens.lensId, best)
            }
        )
        let orderedBestRecords = orderRecordProfiles(Array(bestRecordByLensId.values))
        var rankByLensId: [String: Int] = [:]
        for (idx, profile) in orderedBestRecords.enumerated() {
            rankByLensId[profile.lensId] = orderedBestRecords.count - idx
        }

        let lensRankInputs = lenses.map { lens in
            let meta = discoveredById[lens.lensId]
            let bestRecord = bestRecordByLensId[lens.lensId]
            return LensCandidateRankInput(
                lensId: lens.lensId,
                isBackFacing: meta?.descriptor.position == .back,
                isPreferredWide: lens.lensId == preferredBackWideId,
                hasRecordProfile: bestRecord != nil,
                bestRecordIsFullFrame: bestRecord?.isFullFrame ?? false,
                recordPriorityRank: rankByLensId[lens.lensId] ?? 0
            )
        }
        let defaultPrimaryLensId = selectBestLensId(candidates: lensRankInputs)

        let activePersistedLensId: String? = persistedLocalLens.flatMap { state in
            usableLensIds.contains(state.lensId) ? state.lensId : nil
        }
        let initialLensId = activePersistedLensId ?? defaultPrimaryLensId
        let initialLocalOverride = activePersistedLensId != nil && (persistedLocalLens?.pendingOverride == true)

        let defaultLive = selectBestLiveProfile(in: liveProfiles.filter { $0.lensId == initialLensId })
            ?? selectBestLiveProfile(in: liveProfiles)
        let defaultRecord = selectBestRecordProfile(in: recordProfiles.filter { $0.lensId == initialLensId })
            ?? selectBestRecordProfile(in: recordProfiles)
        let initialLensCap = lenses.first { $0.lensId == initialLensId }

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
            lensId: initialLensId,
            rotationAdjustmentDegrees: 0,
            zoomRatioX100: initialLensCap?.defaultZoomRatioX100 ?? 100,
            exposureCompensation: initialLensCap?.defaultExposureCompensation ?? 0,
            antibandingMode: initialLensCap?.defaultAntibandingMode ?? .hz50,
            mirrorHorizontal: false,
            exposureMode: .auto,
            exposureTimeNs: 0,
            sensitivityIso: 0,
            focusMode: .auto,
            focusDistanceMillidiopters: 0,
            ispDenoiseMinimal: false
        )

        let caps = DeviceCapabilities(
            bluetoothAudio: bluetoothAudio,
            lenses: lenses,
            liveProfiles: liveProfiles,
            recordProfiles: recordProfiles,
            currentSelection: selection,
            localSelectionOverride: initialLocalOverride
        )
        return CapabilityDiscoveryResult(
            capabilities: caps,
            defaultPrimaryLensId: defaultPrimaryLensId,
            lensCatalogById: lensCatalogById,
            orderedDevices: visibleEntries.map(\.device)
        )
    }
}
