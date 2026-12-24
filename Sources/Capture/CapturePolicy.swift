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

enum PointFocusPollDecision: Equatable, Sendable {
    case keepWaiting
    case lockCurrentLensPosition
    case fallbackContinuousAutoFocus
}

func pointFocusStartupGraceSeconds(nominalFps: Int32) -> Double {
    let clampedFps = Double(max(15, nominalFps))
    return max(0.36, min(0.60, 8.0 / clampedFps))
}

func isMacroCapableUltraWide(minimumFocusDistanceMm: Int) -> Bool {
    minimumFocusDistanceMm > 0 && minimumFocusDistanceMm <= 50
}

func evaluatePointFocusConvergence(
    isAdjustingNow: Bool,
    sawAdjusting: Bool,
    deviceFocusLocked: Bool,
    elapsedSec: Double,
    sinceAdjustingEndedSec: Double?,
    lensPositionDelta: Float,
    minStartupSettleSec: Double,
    postScanSettleSec: Double = 0.040,
    unconfirmedStartupSettleSec: Double = 0.75,
    maxTimeoutSec: Double = 2.00
) -> PointFocusPollDecision {
    let timedOut = elapsedSec >= maxTimeoutSec
    if isAdjustingNow {
        return timedOut ? .fallbackContinuousAutoFocus : .keepWaiting
    }
    let lensStable = lensPositionDelta.isFinite && lensPositionDelta <= 0.004
    if sawAdjusting {
        let settled = (sinceAdjustingEndedSec ?? 0.0) >= postScanSettleSec
        let modeConfirmed = deviceFocusLocked || (sinceAdjustingEndedSec ?? 0.0) >= 0.12
        if (settled && modeConfirmed && lensStable) || timedOut {
            return .lockCurrentLensPosition
        }
        return .keepWaiting
    }
    if deviceFocusLocked {
        if (elapsedSec >= 0.12 && lensStable) || timedOut {
            return .lockCurrentLensPosition
        }
        return .keepWaiting
    }
    let requiredStationaryGrace = max(minStartupSettleSec, unconfirmedStartupSettleSec)
    if elapsedSec < requiredStationaryGrace {
        return .keepWaiting
    }
    if lensStable || timedOut {
        return .lockCurrentLensPosition
    }
    return .keepWaiting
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
            return ProfilePriorityKey.isHigherRecordPriority(bestR, bestL)
        }
        return lhs.bestRecordProfile == nil && rhs.bestRecordProfile != nil
    }?.lensId ?? preferredWideLensId ?? ""
}

struct ProfilePriorityKey: Equatable, Sendable {
    let isFullFrame: Bool
    let width: Int32
    let height: Int32
    let framesPerSecond: Int32
    let bitrateBps: Int32

    var near1080pTier: UInt8 {
        let short = max(0, min(width, height))
        let pixels = Int64(max(1, width)) * Int64(max(1, height))
        if short >= 1080 && pixels <= 2_800_000 {
            return 2
        } else if short >= 720 && pixels <= 2_800_000 {
            return 1
        } else {
            return 0
        }
    }

    private var shortSide1080Distance: Int32 {
        let short = max(0, min(width, height))
        return abs(short - 1080)
    }

    static func isHigherRecordPriority(_ lhs: ProfilePriorityKey, _ rhs: ProfilePriorityKey) -> Bool {
        if lhs.near1080pTier != rhs.near1080pTier {
            return lhs.near1080pTier > rhs.near1080pTier
        }
        if lhs.isFullFrame != rhs.isFullFrame {
            return lhs.isFullFrame
        }
        if lhs.framesPerSecond != rhs.framesPerSecond {
            return lhs.framesPerSecond > rhs.framesPerSecond
        }
        if lhs.shortSide1080Distance != rhs.shortSide1080Distance {
            return lhs.shortSide1080Distance < rhs.shortSide1080Distance
        }
        return lhs.bitrateBps > rhs.bitrateBps
    }

    static func isHigherLivePriority(_ lhs: ProfilePriorityKey, _ rhs: ProfilePriorityKey) -> Bool {
        let lhsLe60 = lhs.framesPerSecond <= 60
        let rhsLe60 = rhs.framesPerSecond <= 60
        if lhsLe60 != rhsLe60 {
            return lhsLe60
        }
        if lhs.near1080pTier != rhs.near1080pTier {
            return lhs.near1080pTier > rhs.near1080pTier
        }
        if lhs.isFullFrame != rhs.isFullFrame {
            return lhs.isFullFrame
        }
        if lhs.framesPerSecond != rhs.framesPerSecond {
            return lhs.framesPerSecond > rhs.framesPerSecond
        }
        if lhs.shortSide1080Distance != rhs.shortSide1080Distance {
            return lhs.shortSide1080Distance < rhs.shortSide1080Distance
        }
        return lhs.bitrateBps > rhs.bitrateBps
    }
}

func shouldEnableCellularHotStandby(
    mode: CaptureMode,
    isPaired: Bool,
    postStopDraining: Bool
) -> Bool {
    guard isPaired else { return false }
    return mode == .record || postStopDraining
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
    // paired and recording so frames continue feeding the disk spool.
    let isRecordingOutage = isPaired && hostRequestedMode == .record && !isUnpaired
    if (isConnected && hostRequestedMode != .standby) || isRecordingOutage {
        return EffectivePipelineTarget(effectiveMode: hostRequestedMode, emitTrack: true)
    } else if isAlignmentPreviewActive {
        return EffectivePipelineTarget(effectiveMode: .live, emitTrack: false)
    } else {
        return EffectivePipelineTarget(effectiveMode: .standby, emitTrack: false)
    }
}

enum IosConnectionPhase: Equatable, Sendable {
    case idle
    case connecting
    case connected
    case reconnecting
}

struct IosConnectionTransition: Equatable, Sendable {
    let boundHostId: String
    let isPaired: Bool
    let nextRequestedMode: CaptureMode
    let invalidateClientTrack: Bool
    let clearNormalStatusMessage: Bool
}

func reduceIosConnectionChanged(
    phase: IosConnectionPhase,
    previousHostId: String,
    nextHostId: String,
    clientReportsPaired: Bool,
    currentRequestedMode: CaptureMode
) -> IosConnectionTransition {
    let resolvedHostId = nextHostId.isEmpty ? previousHostId : nextHostId
    let paired = clientReportsPaired || !resolvedHostId.isEmpty || phase == .connected
    if phase == .connected {
        return IosConnectionTransition(
            boundHostId: resolvedHostId,
            isPaired: paired,
            nextRequestedMode: currentRequestedMode,
            invalidateClientTrack: !nextHostId.isEmpty && nextHostId != previousHostId,
            clearNormalStatusMessage: true
        )
    }
    return IosConnectionTransition(
        boundHostId: resolvedHostId,
        isPaired: paired,
        nextRequestedMode: currentRequestedMode == .live ? .standby : currentRequestedMode,
        invalidateClientTrack: false,
        clearNormalStatusMessage: false
    )
}

func shouldStopCaptureSessionOnFailure(
    sessionRunning: Bool,
    hasInput: Bool,
    emitTrack: Bool,
    hasEncoder: Bool
) -> Bool {
    sessionRunning && (!hasInput || (emitTrack && !hasEncoder))
}

func shouldPollIosUiTelemetry(
    isInBackground: Bool,
    isBlackoutActive: Bool,
    isDetailsExpanded: Bool,
    isAlignmentPreviewActive: Bool
) -> Bool {
    !isInBackground && !isBlackoutActive && (isDetailsExpanded || isAlignmentPreviewActive)
}

func shouldRunIosTelemetryTask(
    isInBackground: Bool,
    isBlackoutActive: Bool,
    isDetailsExpanded: Bool,
    isAlignmentPreviewActive: Bool,
    postStopDraining: Bool,
    hasDrainBackgroundTask: Bool
) -> Bool {
    shouldPollIosUiTelemetry(
        isInBackground: isInBackground,
        isBlackoutActive: isBlackoutActive,
        isDetailsExpanded: isDetailsExpanded,
        isAlignmentPreviewActive: isAlignmentPreviewActive
    ) || postStopDraining || hasDrainBackgroundTask
}

func formatIosLatencyText(isDisconnected: Bool, srttUs: UInt64) -> String {
    guard !isDisconnected, srttUs > 0 else { return "--" }
    return String(format: "%.1f ms", Double(srttUs) / 1000.0)
}

func formatIosSpecText(
    activeResolutionLabel: String,
    activeCaptureMode: CaptureMode,
    isAlignmentPreviewActive: Bool,
    actualFpsX10: UInt16,
    nominalFps: Int32,
    bitrateBps: UInt32
) -> String {
    guard !activeResolutionLabel.isEmpty,
          activeCaptureMode != .standby || isAlignmentPreviewActive
    else {
        return "休眠中"
    }
    let fps = actualFpsX10 > 0
        ? Int((Double(actualFpsX10) / 10.0).rounded())
        : max(Int(nominalFps), 30)
    if activeCaptureMode != .standby && bitrateBps > 0 {
        let mbps = Double(bitrateBps) / 1_000_000.0
        return String(format: "%@ · %dfps · %.1fM", activeResolutionLabel, fps, mbps)
    }
    return "\(activeResolutionLabel) · \(fps)fps"
}

func formatIosQueueText(
    activeCaptureMode: CaptureMode,
    unackedFrames: UInt32,
    ramBufferBytes: UInt64
) -> String {
    let ramMb = ramBufferBytes / (1024 * 1024)
    let capMb: UInt64 = (activeCaptureMode == .record || unackedFrames > 0) ? 16 : 4
    if activeCaptureMode == .standby && unackedFrames == 0 && ramMb == 0 {
        return "空闲 · 0 / 4 MB"
    }
    return "\(unackedFrames) 帧 · \(ramMb) / \(capMb) MB"
}

func formatDeviceCodeDisplay(_ raw: String) -> String {
    let digits = Array(raw.unicodeScalars.filter { $0.value >= 48 && $0.value <= 57 })
    let clean = String(String.UnicodeScalarView(digits))
    guard digits.count == 12 else { return clean }
    let i4 = clean.index(clean.startIndex, offsetBy: 4)
    let i8 = clean.index(i4, offsetBy: 4)
    return "\(clean[..<i4]) \(clean[i4..<i8]) \(clean[i8...])"
}

enum IosCameraHealthKind: UInt8, Equatable, Sendable {
    case ok = 0
    case permissionDenied = 1
    case noProfile = 2
    case configFailed = 3
    case encoderError = 4
}

func classifyIosCameraHealthCode(_ code: String) -> IosCameraHealthKind {
    if code.isEmpty || code == "ok" { return .ok }
    if code == "camera_permission_denied" { return .permissionDenied }
    if code == "no_camera_profile" { return .noProfile }
    if code.hasPrefix("encoder_") || code.hasPrefix("vt_encode_error_") { return .encoderError }
    return .configFailed
}
