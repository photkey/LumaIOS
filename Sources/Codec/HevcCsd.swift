import CoreMedia
import Foundation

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
