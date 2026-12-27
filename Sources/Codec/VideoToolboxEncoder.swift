import CoreMedia
import CoreVideo
import Foundation
import LumaCore
import VideoToolbox

final class VideoToolboxEncoder: @unchecked Sendable {
    private let client: LumaMobileClient
    private let onEncoderError: (@Sendable (VideoToolboxEncoder, OSStatus) -> Void)?

    private static let pliCooldownSeconds: TimeInterval = 0.12

    // Non-nested lock design:
    // - `stateLock` protects lightweight flags & format/CSD caches (never held across VT calls).
    // - `sessionLock` serializes `VTCompressionSession` encode/property calls against `stop()`.
    //   `VTCompressionSessionCompleteFrames` runs outside all locks after detaching `session`.
    private let sessionLock = NSLock()
    private let stateLock = NSLock()
    private var session: VTCompressionSession?
    private var appliedBitrateBps: Int32
    private var appliedGopFrames: UInt16
    private var appliedExpectedFps: Int32

    private var acceptingFrames: Bool = true
    private var forceNextKeyframe: Bool = true
    private var lastKeyFrameRequestUptime: TimeInterval? = nil
    private var isStopped: Bool = false
    private var hasReportedError: Bool = false

    private var cachedFormatDesc: CMFormatDescription?
    private var cachedCsdAnnexb: Data = Data()
    private var cachedNalLenSize: UInt8 = 4
    private var cachedInputPixelFormat: OSType = 0
    private var cachedColorSpec: ColorSpec?
    private var needsTrackColorSpecSync: Bool = true

    init(
        client: LumaMobileClient,
        width: Int32,
        height: Int32,
        fps: Int32,
        bitrateBps: Int32,
        mode: CaptureMode,
        onEncoderError: (@Sendable (VideoToolboxEncoder, OSStatus) -> Void)? = nil
    ) throws {
        self.client = client
        self.onEncoderError = onEncoderError
        let clampedInitialBps = max(250_000, bitrateBps)
        let gopFrames = computeGopFrames(mode: mode.rawValue, nominalFps: UInt16(clamping: fps))
        self.appliedBitrateBps = clampedInitialBps
        self.appliedGopFrames = gopFrames
        self.appliedExpectedFps = fps

        let spec: [CFString: Any] = [
            kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: kCFBooleanTrue as Any
        ]

        var createdSession: VTCompressionSession?
        let status = VTCompressionSessionCreate(
            allocator: kCFAllocatorDefault,
            width: width,
            height: height,
            codecType: kCMVideoCodecType_HEVC,
            encoderSpecification: spec as CFDictionary,
            imageBufferAttributes: nil,
            compressedDataAllocator: nil,
            outputCallback: nil,
            refcon: nil,
            compressionSessionOut: &createdSession
        )
        guard status == noErr, let createdSession else {
            throw ClientError.Codec(message: "VTCompressionSessionCreate failed: \(status)")
        }

        VTSessionSetProperty(createdSession, key: kVTCompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        VTSessionSetProperty(createdSession, key: kVTCompressionPropertyKey_AllowFrameReordering, value: kCFBooleanFalse)
        VTSessionSetProperty(
            createdSession,
            key: kVTCompressionPropertyKey_ProfileLevel,
            value: kVTProfileLevel_HEVC_Main_AutoLevel
        )
        VTSessionSetProperty(
            createdSession,
            key: kVTCompressionPropertyKey_MaxKeyFrameInterval,
            value: NSNumber(value: gopFrames)
        )
        VTSessionSetProperty(
            createdSession,
            key: kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration,
            value: NSNumber(value: Double(gopFrames) / Double(max(1, fps)))
        )
        VTSessionSetProperty(
            createdSession,
            key: kVTCompressionPropertyKey_ExpectedFrameRate,
            value: NSNumber(value: fps)
        )
        if fps >= 30 {
            VTSessionSetProperty(
                createdSession,
                key: kVTCompressionPropertyKey_BaseLayerFrameRateFraction,
                value: NSNumber(value: 0.5)
            )
        }
        applyBitrateProperties(to: createdSession, bitrateBps: clampedInitialBps)
        VTSessionSetProperty(
            createdSession,
            key: kVTCompressionPropertyKey_ColorPrimaries,
            value: kCMFormatDescriptionColorPrimaries_ITU_R_709_2
        )
        VTSessionSetProperty(
            createdSession,
            key: kVTCompressionPropertyKey_TransferFunction,
            value: kCMFormatDescriptionTransferFunction_ITU_R_709_2
        )
        VTSessionSetProperty(
            createdSession,
            key: kVTCompressionPropertyKey_YCbCrMatrix,
            value: kCMFormatDescriptionYCbCrMatrix_ITU_R_709_2
        )

        let prepStatus = VTCompressionSessionPrepareToEncodeFrames(createdSession)
        if prepStatus != noErr {
            VTCompressionSessionInvalidate(createdSession)
            throw ClientError.Codec(message: "VTCompressionSessionPrepareToEncodeFrames failed: \(prepStatus)")
        }
        self.session = createdSession
    }

    deinit {
        stop(drain: false)
    }

    func notifyTrackRestarted() {
        stateLock.lock()
        needsTrackColorSpecSync = true
        stateLock.unlock()
    }

    func reconfigureDynamic(bitrateBps: Int32, gopFrames: UInt16, expectedFps: Int32? = nil) {
        let clampedBps = max(250_000, bitrateBps)
        sessionLock.lock()
        defer { sessionLock.unlock() }
        guard let activeSession = session else { return }

        let nextFps = expectedFps ?? appliedExpectedFps
        let bitrateChanged = clampedBps != appliedBitrateBps
        let gopChanged = gopFrames != appliedGopFrames
        let fpsChanged = nextFps != appliedExpectedFps
        guard bitrateChanged || gopChanged || fpsChanged else { return }

        if bitrateChanged {
            applyBitrateProperties(to: activeSession, bitrateBps: clampedBps)
            appliedBitrateBps = clampedBps
        }
        if fpsChanged {
            VTSessionSetProperty(
                activeSession,
                key: kVTCompressionPropertyKey_ExpectedFrameRate,
                value: NSNumber(value: nextFps)
            )
            appliedExpectedFps = nextFps
        }
        if gopChanged || fpsChanged {
            VTSessionSetProperty(
                activeSession,
                key: kVTCompressionPropertyKey_MaxKeyFrameInterval,
                value: NSNumber(value: gopFrames)
            )
            VTSessionSetProperty(
                activeSession,
                key: kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration,
                value: NSNumber(value: Double(gopFrames) / Double(max(1, nextFps)))
            )
            appliedGopFrames = gopFrames
        }
    }

    func requestKeyFrame(force: Bool = false) {
        let now = ProcessInfo.processInfo.systemUptime
        stateLock.lock()
        if !force, let prev = lastKeyFrameRequestUptime, (now - prev) < Self.pliCooldownSeconds {
            stateLock.unlock()
            return
        }
        lastKeyFrameRequestUptime = now
        forceNextKeyframe = true
        stateLock.unlock()
    }

    func encode(sampleBuffer: CMSampleBuffer, captureCenterMonoUs: Int64) {
        guard let imageBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        let inputPixelFormat = CVPixelBufferGetPixelFormatType(imageBuffer)

        stateLock.lock()
        guard acceptingFrames && !isStopped else {
            stateLock.unlock()
            return
        }
        let shouldForceKey = forceNextKeyframe
        forceNextKeyframe = false
        stateLock.unlock()

        let pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
        let duration = CMSampleBufferGetDuration(sampleBuffer)
        let frameProps: CFDictionary? = shouldForceKey
            ? ([kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue as Any] as CFDictionary)
            : nil

        let encodeStatus: OSStatus
        do {
            sessionLock.lock()
            defer { sessionLock.unlock() }
            guard let activeSession = session else { return }

            var infoFlagsOut = VTEncodeInfoFlags()
            encodeStatus = VTCompressionSessionEncodeFrame(
                activeSession,
                imageBuffer: imageBuffer,
                presentationTimeStamp: pts,
                duration: duration,
                frameProperties: frameProps,
                infoFlagsOut: &infoFlagsOut
            ) { [weak self] status, infoFlags, encodedSampleBuffer in
                self?.handleEncodedFrame(
                    status: status,
                    infoFlags: infoFlags,
                    sampleBuffer: encodedSampleBuffer,
                    captureCenterMonoUs: captureCenterMonoUs,
                    inputPixelFormat: inputPixelFormat
                )
            }
        }
        if encodeStatus != noErr {
            reportEncoderErrorIfActive(encodeStatus)
        }
    }

    func stop(drain: Bool = false) {
        if drain {
            // Stop accepting new camera frames first, while keeping `isStopped == false`
            // so `VTCompressionSessionCompleteFrames` flushes the final 1-3 encoded frames
            // into Rust `MobileEpochSpool` before the session is invalidated.
            stateLock.lock()
            acceptingFrames = false
            stateLock.unlock()

            sessionLock.lock()
            let activeSession = session
            session = nil
            sessionLock.unlock()

            if let activeSession {
                VTCompressionSessionCompleteFrames(activeSession, untilPresentationTimeStamp: .invalid)
                stateLock.lock()
                isStopped = true
                stateLock.unlock()
                VTCompressionSessionInvalidate(activeSession)
            } else {
                stateLock.lock()
                isStopped = true
                stateLock.unlock()
            }
        } else {
            stateLock.lock()
            acceptingFrames = false
            isStopped = true
            stateLock.unlock()

            sessionLock.lock()
            let activeSession = session
            session = nil
            sessionLock.unlock()

            if let activeSession {
                VTCompressionSessionInvalidate(activeSession)
            }
        }
    }

    private func applyBitrateProperties(to session: VTCompressionSession, bitrateBps: Int32) {
        let clampedBps = max(250_000, bitrateBps)
        VTSessionSetProperty(
            session,
            key: kVTCompressionPropertyKey_AverageBitRate,
            value: NSNumber(value: clampedBps)
        )
        let dataRateLimits: [NSNumber] = [
            NSNumber(value: max(1.0, Double(clampedBps) * 1.5 / 8.0)),
            NSNumber(value: 1.0)
        ]
        VTSessionSetProperty(
            session,
            key: kVTCompressionPropertyKey_DataRateLimits,
            value: dataRateLimits as CFArray
        )
    }

    private func reportEncoderErrorIfActive(_ status: OSStatus) {
        stateLock.lock()
        let shouldReport = !isStopped && !hasReportedError
        if shouldReport {
            hasReportedError = true
        }
        stateLock.unlock()
        if shouldReport {
            onEncoderError?(self, status)
        }
    }

    private static func extractColorSpec(
        from formatDesc: CMFormatDescription,
        inputPixelFormat: OSType
    ) -> ColorSpec {
        let extracted = extractHevcColorSpecComponents(
            from: formatDesc,
            inputPixelFormat: inputPixelFormat
        )
        let matrix: ColorMatrix = switch extracted.matrix {
        case .bt709: .bt709
        case .bt601: .bt601
        }
        let range: ColorRange = switch extracted.range {
        case .limited: .limited
        case .full: .full
        }
        let siting: ChromaSiting = switch extracted.siting {
        case .left: .left
        case .center: .center
        case .topLeft: .topLeft
        }
        return ColorSpec(matrix: matrix, range: range, siting: siting)
    }

    private func handleEncodedFrame(
        status: OSStatus,
        infoFlags: VTEncodeInfoFlags,
        sampleBuffer: CMSampleBuffer?,
        captureCenterMonoUs: Int64,
        inputPixelFormat: OSType
    ) {
        if status != noErr {
            reportEncoderErrorIfActive(status)
            return
        }
        guard !infoFlags.contains(.frameDropped),
              let sampleBuffer
        else {
            return
        }

        let isKeyframe = isHevcSampleBufferKeyframe(sampleBuffer)
        let formatDesc = CMSampleBufferGetFormatDescription(sampleBuffer)

        var csdData = Data()
        var nalLenSize: UInt8 = 4
        var colorSpecToReport: ColorSpec?

        stateLock.lock()
        if isStopped {
            stateLock.unlock()
            return
        }
        if let formatDesc {
            let samePtr = (cachedFormatDesc === formatDesc)
            let formatChanged: Bool
            if samePtr {
                formatChanged = false
            } else if let prevDesc = cachedFormatDesc {
                formatChanged = !CMFormatDescriptionEqual(formatDesc, otherFormatDescription: prevDesc)
            } else {
                formatChanged = true
            }
            if formatChanged {
                let extracted = extractHevcCsd(from: formatDesc)
                cachedFormatDesc = formatDesc
                cachedCsdAnnexb = extracted.0
                cachedNalLenSize = extracted.1
            } else if !samePtr {
                cachedFormatDesc = formatDesc
            }
            if formatChanged || inputPixelFormat != cachedInputPixelFormat || cachedColorSpec == nil {
                let derivedSpec = Self.extractColorSpec(from: formatDesc, inputPixelFormat: inputPixelFormat)
                cachedInputPixelFormat = inputPixelFormat
                if derivedSpec != cachedColorSpec {
                    cachedColorSpec = derivedSpec
                    needsTrackColorSpecSync = true
                }
            }
            if needsTrackColorSpecSync, let spec = cachedColorSpec {
                needsTrackColorSpecSync = false
                colorSpecToReport = spec
            }
            if isKeyframe {
                csdData = cachedCsdAnnexb
            }
            nalLenSize = cachedNalLenSize
        }
        stateLock.unlock()

        if let colorSpecToReport {
            client.updateTrackColorSpec(colorSpec: colorSpecToReport)
        }

        guard let blockBuffer = CMSampleBufferGetDataBuffer(sampleBuffer) else { return }
        var lenAtOffset: Int = 0
        var totalLen: Int = 0
        var rawPtr: UnsafeMutablePointer<CChar>?
        let ptrStatus = CMBlockBufferGetDataPointer(
            blockBuffer,
            atOffset: 0,
            lengthAtOffsetOut: &lenAtOffset,
            totalLengthOut: &totalLen,
            dataPointerOut: &rawPtr
        )

        if ptrStatus == kCMBlockBufferNoErr, totalLen > 0, lenAtOffset == totalLen, let rawPtr {
            withExtendedLifetime(blockBuffer) {
                let zeroCopyData = Data(
                    bytesNoCopy: UnsafeMutableRawPointer(rawPtr),
                    count: totalLen,
                    deallocator: .none
                )
                try? client.pushHvccFrame(
                    hvccData: zeroCopyData,
                    csdAnnexb: csdData,
                    nalLenSize: nalLenSize,
                    captureMonoUs: captureCenterMonoUs,
                    isKeyframe: isKeyframe
                )
            }
        } else {
            let copyLen = totalLen > 0 ? totalLen : CMBlockBufferGetDataLength(blockBuffer)
            if copyLen > 0 {
                var copyData = Data(count: copyLen)
                let copyStatus = copyData.withUnsafeMutableBytes { buf -> OSStatus in
                    guard let base = buf.baseAddress else { return OSStatus(kCMBlockBufferBadPointerParameterErr) }
                    return CMBlockBufferCopyDataBytes(
                        blockBuffer,
                        atOffset: 0,
                        dataLength: copyLen,
                        destination: base
                    )
                }
                if copyStatus == kCMBlockBufferNoErr {
                    try? client.pushHvccFrame(
                        hvccData: copyData,
                        csdAnnexb: csdData,
                        nalLenSize: nalLenSize,
                        captureMonoUs: captureCenterMonoUs,
                        isKeyframe: isKeyframe
                    )
                }
            }
        }
    }
}
