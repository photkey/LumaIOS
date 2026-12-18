import CoreGraphics
import Foundation

enum CaptureMode: UInt8, Sendable {
    case standby = 0
    case live = 1
    case record = 2
}

func normalizedRotation90(adjustmentDegrees: Int32) -> Int {
    ((1 + Int(adjustmentDegrees) / 90) % 4 + 4) % 4
}

func mapNormalizedTapToSensorPoint(
    normXX10000: UInt16,
    normYX10000: UInt16,
    rotationAdjustmentDegrees: Int32,
    mirrorHorizontal: Bool
) -> CGPoint {
    let rot90 = normalizedRotation90(adjustmentDegrees: rotationAdjustmentDegrees)
    let u = min(1.0, max(0.0, Double(normXX10000) / 10_000.0))
    let v = min(1.0, max(0.0, Double(normYX10000) / 10_000.0))
    let um = mirrorHorizontal ? (1.0 - u) : u
    switch rot90 {
    case 0: return CGPoint(x: um, y: v)
    case 1: return CGPoint(x: v, y: 1.0 - um)
    case 2: return CGPoint(x: 1.0 - um, y: 1.0 - v)
    default: return CGPoint(x: 1.0 - v, y: um)
    }
}

func isFullSensorFieldOfView(fieldOfView: Float, maxFullFov: Float) -> Bool {
    maxFullFov <= 0 || fieldOfView >= max(maxFullFov - 3.0, maxFullFov * 0.95)
}

func scoreCaptureFormat(
    fieldOfView: Float,
    maxFullFov: Float,
    isVideoRangeYuv: Bool,
    isBinned: Bool,
    isHdrSupported: Bool,
    formatMaxFps: Double,
    targetFps: Int32
) -> Double {
    var score = Double(fieldOfView)
    if isFullSensorFieldOfView(fieldOfView: fieldOfView, maxFullFov: maxFullFov) {
        score += 1000.0
    }
    if isVideoRangeYuv {
        score += 100.0
    }
    if isBinned {
        score += 50.0
    }
    if !isHdrSupported {
        score += 20.0
    }
    // Avoid locking sensor into high-power 120/240fps readout clocks during <=60fps modes
    if targetFps <= 60 && formatMaxFps <= 60.5 {
        score += 40.0
    }
    return score
}

struct LensCandidateRankInput: Equatable, Sendable {
    let lensId: String
    let bestRecordProfile: ProfilePriorityKey?
}

func selectBestLensId(
    candidates: [LensCandidateRankInput],
    preferredWideLensId: String?
) -> String {
    candidates.max { lhs, rhs in
        let fullL = lhs.bestRecordProfile?.isFullFrame ?? false
        let fullR = rhs.bestRecordProfile?.isFullFrame ?? false
        if fullL != fullR {
            return !fullL && fullR
        }
        if lhs.lensId != rhs.lensId {
            if lhs.lensId == preferredWideLensId { return false }
            if rhs.lensId == preferredWideLensId { return true }
        }
        if let bestL = lhs.bestRecordProfile, let bestR = rhs.bestRecordProfile {
            return ProfilePriorityKey.isHigherPriority(bestR, bestL)
        }
        return lhs.bestRecordProfile == nil && rhs.bestRecordProfile != nil
    }?.lensId ?? preferredWideLensId ?? ""
}

struct ProfilePriorityKey: Equatable, Sendable {
    let isFullFrame: Bool
    let width: Int32
    let height: Int32
    let framesPerSecond: Int32
    let constrainedHighSpeed: Bool
    let bitrateBps: Int32

    static func isHigherPriority(_ lhs: ProfilePriorityKey, _ rhs: ProfilePriorityKey) -> Bool {
        if lhs.isFullFrame != rhs.isFullFrame {
            return lhs.isFullFrame
        }
        let pixelsL = Int64(max(1, lhs.width)) * Int64(max(1, lhs.height))
        let pixelsR = Int64(max(1, rhs.width)) * Int64(max(1, rhs.height))
        if pixelsL != pixelsR {
            return pixelsL > pixelsR
        }
        if lhs.framesPerSecond != rhs.framesPerSecond {
            return lhs.framesPerSecond > rhs.framesPerSecond
        }
        if lhs.constrainedHighSpeed != rhs.constrainedHighSpeed {
            return !lhs.constrainedHighSpeed
        }
        return lhs.bitrateBps > rhs.bitrateBps
    }
}

struct EffectivePipelineTarget: Equatable, Sendable {
    let effectiveMode: CaptureMode
    let emitTrack: Bool

    var activeCaptureMode: CaptureMode {
        emitTrack ? effectiveMode : .standby
    }
}

func resolveEffectivePipelineTarget(
    isConnected: Bool,
    isPaired: Bool,
    isUnpaired: Bool,
    hostRequestedMode: CaptureMode,
    isAlignmentPreviewActive: Bool
) -> EffectivePipelineTarget {
    // Keep hardware capture & encoder running across transient Wi-Fi/cellular drops while
    // paired and recording so frames continue feeding the 512 MiB outage RAM pool.
    let isRecordingOutage = isPaired && hostRequestedMode == .record && !isUnpaired
    if (isConnected && hostRequestedMode != .standby) || isRecordingOutage {
        return EffectivePipelineTarget(effectiveMode: hostRequestedMode, emitTrack: true)
    } else if isAlignmentPreviewActive {
        return EffectivePipelineTarget(effectiveMode: .live, emitTrack: false)
    } else {
        return EffectivePipelineTarget(effectiveMode: .standby, emitTrack: false)
    }
}

func shouldStopCaptureSessionOnFailure(
    sessionRunning: Bool,
    hasInput: Bool,
    emitTrack: Bool,
    hasEncoder: Bool
) -> Bool {
    sessionRunning && (!hasInput || (emitTrack && !hasEncoder))
}
