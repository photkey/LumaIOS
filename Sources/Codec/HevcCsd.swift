import CoreMedia
import CoreVideo
import Foundation

enum HevcColorMatrix: Equatable {
    case bt709
    case bt601
}

enum HevcColorRange: Equatable {
    case limited
    case full
}

enum HevcChromaSiting: Equatable {
    case left
    case center
    case topLeft
}

struct HevcExtractedColorSpec: Equatable {
    let matrix: HevcColorMatrix
    let range: HevcColorRange
    let siting: HevcChromaSiting
}

func extractHevcColorSpecComponents(
    from formatDesc: CMFormatDescription,
    inputPixelFormat: OSType
) -> HevcExtractedColorSpec {
    let matrixStr = CMFormatDescriptionGetExtension(
        formatDesc,
        extensionKey: kCMFormatDescriptionExtension_YCbCrMatrix
    ) as? String
    let matrix: HevcColorMatrix = (matrixStr == (kCMFormatDescriptionYCbCrMatrix_ITU_R_601_4 as String))
        ? .bt601
        : .bt709

    let range: HevcColorRange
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

    let siting: HevcChromaSiting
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

    return HevcExtractedColorSpec(matrix: matrix, range: range, siting: siting)
}

func extractHevcCsd(from formatDesc: CMFormatDescription) -> (Data, UInt8) {
    var paramCount: Int = 0
    var nalLenSizeOut: Int32 = 4
    let countStatus = CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
        formatDesc,
        parameterSetIndex: 0,
        parameterSetPointerOut: nil,
        parameterSetSizeOut: nil,
        parameterSetCountOut: &paramCount,
        nalUnitHeaderLengthOut: &nalLenSizeOut
    )
    guard countStatus == noErr, paramCount > 0 else {
        return (Data(), 4)
    }

    var csd = Data()
    let startCode: [UInt8] = [0x00, 0x00, 0x00, 0x01]
    for idx in 0..<paramCount {
        var ptr: UnsafePointer<UInt8>?
        var size: Int = 0
        let psStatus = CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(
            formatDesc,
            parameterSetIndex: idx,
            parameterSetPointerOut: &ptr,
            parameterSetSizeOut: &size,
            parameterSetCountOut: nil,
            nalUnitHeaderLengthOut: nil
        )
        if psStatus == noErr, let ptr, size > 0 {
            csd.append(contentsOf: startCode)
            csd.append(ptr, count: size)
        }
    }
    let nalSize = UInt8(clamping: max(1, min(4, Int(nalLenSizeOut))))
    return (csd, nalSize)
}

/// Zero-allocation CoreFoundation sample-attachment check for HEVC sync frames.
/// Per CoreMedia contract, absence of `kCMSampleAttachmentKey_NotSync` (or `false`) denotes a sync keyframe.
func isHevcSampleBufferKeyframe(_ sampleBuffer: CMSampleBuffer) -> Bool {
    guard let attachments = CMSampleBufferGetSampleAttachmentsArray(
        sampleBuffer,
        createIfNecessary: false
    ),
    CFArrayGetCount(attachments) > 0,
    let rawDict = CFArrayGetValueAtIndex(attachments, 0)
    else {
        return true
    }
    let dict = unsafeBitCast(rawDict, to: CFDictionary.self)
    var rawVal: UnsafeRawPointer?
    let notSyncKey: CFString = kCMSampleAttachmentKey_NotSync
    guard CFDictionaryGetValueIfPresent(
        dict,
        Unmanaged.passUnretained(notSyncKey).toOpaque(),
        &rawVal
    ), let rawVal else {
        return true
    }
    let cfBool = unsafeBitCast(rawVal, to: CFBoolean.self)
    return !CFBooleanGetValue(cfBool)
}
