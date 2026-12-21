import CoreMedia
import CoreVideo
import Foundation
import LumaCore
import VideoToolbox

final class VideoToolboxEncoder: @unchecked Sendable {
    private let client: LumaMobileClient
    private let width: Int32
    private let height: Int32
    private let fps: Int32
    private let onColorSpecChanged: @Sendable (ColorSpec) -> Void
    private let onEncoderError: (@Sendable (VideoToolboxEncoder, OSStatus) -> Void)?

    private static let pliCooldownSeconds: TimeInterval = 1.0

    // Lock hierarchy: `sessionLock` serializes VTCompressionSession API calls (encode/reconfigure/stop)
    // and may briefly acquire `stateLock`; VideoToolbox output callbacks only ever acquire `stateLock`
    // so synchronous `VTCompressionSessionCompleteFrames` cannot deadlock.
    private let sessionLock = NSLock()
    private let stateLock = NSLock()
    private var session: VTCompressionSession?
    private var forceNextKeyframe: Bool = true
    private var lastKeyFrameRequestUptime: TimeInterval? = nil
    private var isStopped: Bool = false
    private var outputSuppressed: Bool = false
    private var hasReportedError: Bool = false

    private var cachedFormatDesc: CMFormatDescription?
    private var cachedCsdAnnexb: Data = Data()
    private var cachedNalLenSize: UInt8 = 4
    private var cachedInputPixelFormat: OSType = 0
    private var cachedColorSpec: ColorSpec?

    init(
        client: LumaMobileClient,
        width: Int32,
        height: Int32,
        fps: Int32,
        bitrateBps: Int32,
        mode: CaptureMode,
        onColorSpecChanged: @escaping @Sendable (ColorSpec) -> Void,
        onEncoderError: (@Sendable (VideoToolboxEncoder, OSStatus) -> Void)? = nil
    ) throws {
        self.client = client
        self.width = width
        self.height = height
        self.fps = fps
        self.onColorSpecChanged = onColorSpecChanged
        self.onEncoderError = onEncoderError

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

        let gopFrames = computeGopFrames(mode: mode.rawValue, nominalFps: UInt16(clamping: fps))
        VTSessionSetProperty(createdSession, key: kVTCompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        VTSessionSetProperty(createdSession, key: kVTCompressionPropertyKey_AllowFrameReordering, value: kCFBooleanFalse)
        VTSessionSetProperty(createdSession, key: kVTCompressionPropertyKey_MaxFrameDelayCount, value: 0 as CFNumber)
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
        applyBitrateProperties(to: createdSession, bitrateBps: bitrateBps)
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
        stop()
    }

    func reconfigureDynamic(bitrateBps: Int32, gopFrames: UInt16) {
        sessionLock.lock()
        defer { sessionLock.unlock() }
        guard let activeSession = session else { return }

        applyBitrateProperties(to: activeSession, bitrateBps: bitrateBps)
        VTSessionSetProperty(
            activeSession,
            key: kVTCompressionPropertyKey_MaxKeyFrameInterval,
            value: NSNumber(value: gopFrames)
        )
        VTSessionSetProperty(
            activeSession,
            key: kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration,
            value: NSNumber(value: Double(gopFrames) / Double(max(1, fps)))
        )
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

        let encodeStatus: OSStatus
        do {
            sessionLock.lock()
            defer { sessionLock.unlock() }
            guard let activeSession = session else { return }

            stateLock.lock()
            let stopped = isStopped
            let shouldForceKey = forceNextKeyframe
            forceNextKeyframe = false
            stateLock.unlock()
            guard !stopped else { return }

            let pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
            let duration = CMSampleBufferGetDuration(sampleBuffer)
            let frameProps: CFDictionary? = shouldForceKey
                ? ([kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue as Any] as CFDictionary)
                : nil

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

    func stop() {
        stateLock.lock()
        isStopped = true
        outputSuppressed = true
        stateLock.unlock()

        sessionLock.lock()
        defer { sessionLock.unlock() }
        guard let activeSession = session else { return }
        session = nil

        VTCompressionSessionCompleteFrames(activeSession, untilPresentationTimeStamp: .invalid)
        VTCompressionSessionInvalidate(activeSession)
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
        let shouldReport = !isStopped && !outputSuppressed && !hasReportedError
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
        let matrixStr = CMFormatDescriptionGetExtension(
            formatDesc,
            extensionKey: kCMFormatDescriptionExtension_YCbCrMatrix
        ) as? String
        let matrix: ColorMatrix = (matrixStr == (kCMFormatDescriptionYCbCrMatrix_ITU_R_601_4 as String))
            ? .bt601
            : .bt709

        let range: ColorRange
        if let fullRange = CMFormatDescriptionGetExtension(
            formatDesc,
            extensionKey: kCMFormatDescriptionExtension_FullRangeVideo
        ) as? Bool {
            range = fullRange ? .full : .limited
        } else if inputPixelFormat == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange {
            range = .full
        } else {
            range = .limited
        }

        let siting: ChromaSiting
        if let chromaStr = (CMFormatDescriptionGetExtension(
            formatDesc,
            extensionKey: kCMFormatDescriptionExtension_ChromaLocationTopField
        ) as? String) ?? (CMFormatDescriptionGetExtension(
            formatDesc,
            extensionKey: kCMFormatDescriptionExtension_ChromaLocationBottomField
        ) as? String) {
            if chromaStr == (kCMFormatDescriptionChromaLocation_Center as String) {
                siting = .center
            } else if chromaStr == (kCMFormatDescriptionChromaLocation_TopLeft as String) {
                siting = .topLeft
            } else {
                siting = .left
            }
        } else {
            // HEVC VUI default (ISO/IEC 23008-2 E.3.1): chroma_sample_loc_type = 0 (Left).
            siting = .left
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

        stateLock.lock()
        let suppressed = outputSuppressed || isStopped
        stateLock.unlock()
        guard !suppressed else { return }

        var isKeyframe = true
        if let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false) as? [[CFString: Any]],
           let first = attachments.first,
           let notSync = first[kCMSampleAttachmentKey_NotSync] as? Bool,
           notSync
        {
            isKeyframe = false
        }

        var csdData = Data()
        var nalLenSize: UInt8 = 4
        var colorSpecToReport: ColorSpec?
        if let formatDesc = CMSampleBufferGetFormatDescription(sampleBuffer) {
            stateLock.lock()
            let formatChanged = cachedFormatDesc.map {
                !CMFormatDescriptionEqual(formatDesc, otherFormatDescription: $0)
            } ?? true
            if formatChanged {
                let extracted = extractHevcCsd(from: formatDesc)
                cachedFormatDesc = formatDesc
                cachedCsdAnnexb = extracted.0
                cachedNalLenSize = extracted.1
            }
            if formatChanged || inputPixelFormat != cachedInputPixelFormat || cachedColorSpec == nil {
                let derivedSpec = Self.extractColorSpec(from: formatDesc, inputPixelFormat: inputPixelFormat)
                cachedInputPixelFormat = inputPixelFormat
                if derivedSpec != cachedColorSpec {
                    cachedColorSpec = derivedSpec
                    colorSpecToReport = derivedSpec
                }
            }
            if colorSpecToReport == nil && isKeyframe, let spec = cachedColorSpec {
                // Re-sync Rust track ColorSpec on keyframes so Level 0 track restarts stay race-free;
                // MediaIngestEngine::update_track_color_spec deduplicates unchanged specs with zero wire traffic.
                colorSpecToReport = spec
            }
            if isKeyframe {
                csdData = cachedCsdAnnexb
            }
            nalLenSize = cachedNalLenSize
            stateLock.unlock()
        }
        if let colorSpecToReport {
            onColorSpecChanged(colorSpecToReport)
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
                var copyBuf = [UInt8](repeating: 0, count: copyLen)
                let copyStatus = copyBuf.withUnsafeMutableBytes { buf -> OSStatus in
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
                        hvccData: Data(copyBuf),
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
