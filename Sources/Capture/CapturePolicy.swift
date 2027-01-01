import CoreGraphics
import CoreMedia
import Foundation

enum CaptureMode: UInt8, Sendable {
    case standby = 0
    case live = 1
    case record = 2
}

enum CameraPositionKind: Int, Equatable, Sendable {
    case front = 0
    case back = 1
    case other = 2
}

enum CameraLensKind: Int, Equatable, Sendable {
    case wide = 0
    case ultraWide = 1
    case telephoto = 2
    case other = 3
}

struct PhysicalCameraDescriptor: Equatable, Sendable {
    let uniqueId: String
    let position: CameraPositionKind
    let lensKind: CameraLensKind
    let minimumFocusDistanceMm: Int
}

struct LabeledPhysicalCamera: Equatable, Sendable {
    let uniqueId: String
    let label: String
    let position: CameraPositionKind
    let lensKind: CameraLensKind
}

private func formatSimplifiedPhysicalCameraBaseLabel(
    position: CameraPositionKind,
    lensKind: CameraLensKind,
    minimumFocusDistanceMm: Int,
    sideCount: Int,
    includeSidePrefix: Bool
) -> String {
    if sideCount <= 1 {
        switch position {
        case .front: return "前置"
        case .back: return "后置"
        case .other: return "外接"
        }
    }
    let prefix: String
    switch position {
    case .front: prefix = includeSidePrefix ? "前置" : ""
    case .back: prefix = includeSidePrefix ? "后置" : ""
    case .other: prefix = "外接"
    }

    switch lensKind {
    case .wide:
        return "\(prefix)广角"
    case .ultraWide:
        let macro = isMacroCapableUltraWide(minimumFocusDistanceMm: minimumFocusDistanceMm)
        return macro ? "\(prefix)超广角 (微距)" : "\(prefix)超广角"
    case .telephoto:
        return "\(prefix)长焦"
    case .other:
        return position == .other ? "外接" : "\(prefix)副摄"
    }
}

func orderPhysicalCameras(
    _ descriptors: [PhysicalCameraDescriptor]
) -> [PhysicalCameraDescriptor] {
    var seenIds: Set<String> = []
    var deduplicated: [PhysicalCameraDescriptor] = []
    for desc in descriptors where seenIds.insert(desc.uniqueId).inserted {
        deduplicated.append(desc)
    }

    return deduplicated.enumerated().sorted { lhs, rhs in
        if lhs.element.position.rawValue != rhs.element.position.rawValue {
            return lhs.element.position.rawValue < rhs.element.position.rawValue
        }
        if lhs.element.lensKind.rawValue != rhs.element.lensKind.rawValue {
            return lhs.element.lensKind.rawValue < rhs.element.lensKind.rawValue
        }
        return lhs.offset < rhs.offset
    }.map(\.element)
}

func labelOrderedPhysicalCameras(
    _ ordered: [PhysicalCameraDescriptor]
) -> [LabeledPhysicalCamera] {
    guard !ordered.isEmpty else { return [] }

    var countByPos: [CameraPositionKind: Int] = [:]
    for desc in ordered {
        countByPos[desc.position, default: 0] += 1
    }
    let frontCount = countByPos[.front] ?? 0
    let backCount = countByPos[.back] ?? 0
    let includeSidePrefix = frontCount >= 2 && backCount >= 2

    let baseLabels = ordered.map { desc in
        formatSimplifiedPhysicalCameraBaseLabel(
            position: desc.position,
            lensKind: desc.lensKind,
            minimumFocusDistanceMm: desc.minimumFocusDistanceMm,
            sideCount: countByPos[desc.position] ?? 1,
            includeSidePrefix: includeSidePrefix
        )
    }

    var totalCounts: [String: Int] = [:]
    for label in baseLabels {
        totalCounts[label, default: 0] += 1
    }

    var seenCounts: [String: Int] = [:]
    return zip(ordered, baseLabels).map { desc, baseLabel in
        let count = totalCounts[baseLabel] ?? 0
        let finalLabel: String
        if count > 1 {
            let ordinal = (seenCounts[baseLabel] ?? 0) + 1
            seenCounts[baseLabel] = ordinal
            finalLabel = "\(baseLabel) \(ordinal)"
        } else {
            finalLabel = baseLabel
        }
        return LabeledPhysicalCamera(
            uniqueId: desc.uniqueId,
            label: finalLabel,
            position: desc.position,
            lensKind: desc.lensKind
        )
    }
}

func sortAndDisambiguatePhysicalCameras(
    _ descriptors: [PhysicalCameraDescriptor]
) -> [LabeledPhysicalCamera] {
    labelOrderedPhysicalCameras(orderPhysicalCameras(descriptors))
}

/// Computes the portrait upright quarter-turn rotation (`0..3`) for a physical camera whose newly
/// created `AVCaptureVideoDataOutput` connection reports `initialConnectionAngleDegrees` before
/// zero-rotation pass-through is applied (`0°` -> `1` on legacy back/front; `270°` -> `0` on
/// iPhone 17 square Center Stage front sensors).
func computeBasePortraitRotation90(initialConnectionAngleDegrees: Double) -> Int {
    guard initialConnectionAngleDegrees.isFinite else { return 1 }
    let initialQuarters = Int((initialConnectionAngleDegrees / 90.0).rounded())
    return ((initialQuarters + 1) % 4 + 4) % 4
}

func resolvedRotation90(basePortraitRotation90: Int, adjustmentDegrees: Int32) -> Int {
    ((basePortraitRotation90 + Int(adjustmentDegrees) / 90) % 4 + 4) % 4
}

func mapNormalizedTapToSensorPoint(
    normXX10000: UInt16,
    normYX10000: UInt16,
    basePortraitRotation90: Int,
    rotationAdjustmentDegrees: Int32,
    mirrorHorizontal: Bool
) -> CGPoint {
    let rot90 = resolvedRotation90(
        basePortraitRotation90: basePortraitRotation90,
        adjustmentDegrees: rotationAdjustmentDegrees
    )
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
    let isBackFacing: Bool
    let isPreferredWide: Bool
    let hasRecordProfile: Bool
    let bestRecordIsFullFrame: Bool
    let recordPriorityRank: Int
}

func selectBestLensId(candidates: [LensCandidateRankInput]) -> String {
    candidates.max { lhs, rhs in
        if lhs.isBackFacing != rhs.isBackFacing {
            return !lhs.isBackFacing && rhs.isBackFacing
        }
        if lhs.hasRecordProfile != rhs.hasRecordProfile {
            return !lhs.hasRecordProfile && rhs.hasRecordProfile
        }
        if lhs.bestRecordIsFullFrame != rhs.bestRecordIsFullFrame {
            return !lhs.bestRecordIsFullFrame && rhs.bestRecordIsFullFrame
        }
        if lhs.isPreferredWide != rhs.isPreferredWide {
            return !lhs.isPreferredWide && rhs.isPreferredWide
        }
        return lhs.recordPriorityRank < rhs.recordPriorityRank
    }?.lensId ?? ""
}

struct LocalLensPersistenceState: Codable, Equatable, Sendable {
    let lensId: String
    let pendingOverride: Bool
}

struct LocalLensSelectionPlan: Equatable, Sendable {
    let lensId: String
    let liveProfileId: String
    let liveBitrateBps: Int32
    let recordProfileId: String
    let recordBitrateBps: Int32
    let rotationAdjustmentDegrees: Int32
    let mirrorHorizontal: Bool
    let zoomRatioX100: Int32
    let exposureCompensation: Int32
}

struct LocalLensSelectedProfile: Equatable, Sendable {
    let profileId: String
    let bitrateBps: Int32
}

func planLocalLensSwitch(
    targetLensId: String,
    defaultZoomRatioX100: Int32,
    defaultExposureCompensation: Int32,
    previousRotationAdjustmentDegrees: Int32,
    previousMirrorHorizontal: Bool,
    bestLiveProfile: LocalLensSelectedProfile?,
    bestRecordProfile: LocalLensSelectedProfile?
) -> LocalLensSelectionPlan? {
    guard let bestLive = bestLiveProfile,
          let bestRecord = bestRecordProfile
    else {
        return nil
    }
    return LocalLensSelectionPlan(
        lensId: targetLensId,
        liveProfileId: bestLive.profileId,
        liveBitrateBps: bestLive.bitrateBps,
        recordProfileId: bestRecord.profileId,
        recordBitrateBps: bestRecord.bitrateBps,
        rotationAdjustmentDegrees: previousRotationAdjustmentDegrees,
        mirrorHorizontal: previousMirrorHorizontal,
        zoomRatioX100: defaultZoomRatioX100,
        exposureCompensation: defaultExposureCompensation
    )
}

func shouldEnableCellularHotStandby(
    mode: CaptureMode,
    isPaired: Bool,
    postStopDraining: Bool,
    holdHysteresisActive: Bool = false
) -> Bool {
    guard isPaired else { return false }
    return mode == .record || postStopDraining || holdHysteresisActive
}

struct LiveFormatPreAlignmentPlan: Equatable, Sendable {
    let sensorFps: Int32
    let decimationStride: Int
}

/// Guardrail #1: Pre-aligns the `120/240fps` record sensor format during `MODE_LIVE` ONLY when
/// the selected record profile on the same lens is `>= 120fps`, not blacklisted, and matches
/// the live profile's aspect ratio within 5%. `<= 60fps` record profiles NEVER pre-align.
func shouldPreAlignHighFpsRecordFormat(
    mode: CaptureMode,
    liveLensId: String,
    liveWidth: Int32,
    liveHeight: Int32,
    liveFps: Int32,
    recordLensId: String,
    recordWidth: Int32,
    recordHeight: Int32,
    recordFps: Int32,
    isRecordProfileUnsupported: Bool
) -> Bool {
    guard mode == .live,
          recordFps >= 120,
          !isRecordProfileUnsupported,
          !liveLensId.isEmpty,
          liveLensId == recordLensId,
          liveWidth > 0, liveHeight > 0,
          recordWidth > 0, recordHeight > 0,
          liveFps > 0
    else {
        return false
    }
    let liveAspect = Double(liveWidth) / Double(liveHeight)
    let recAspect = Double(recordWidth) / Double(recordHeight)
    return abs(liveAspect - recAspect) / recAspect <= 0.05
}

/// Resolves the low-rate sensor frame rate and frame-decimation stride when running a
/// pre-aligned `120/240fps` format during `MODE_LIVE`.
func resolvePreAlignedLiveSensorTiming(
    desiredLiveFps: Int32,
    supportedRanges: [(minFps: Double, maxFps: Double)]
) -> LiveFormatPreAlignmentPlan? {
    guard desiredLiveFps > 0, !supportedRanges.isEmpty else { return nil }
    let target = Double(desiredLiveFps)
    if supportedRanges.contains(where: { $0.minFps <= target + 0.01 && $0.maxFps >= target - 0.01 }) {
        return LiveFormatPreAlignmentPlan(sensorFps: desiredLiveFps, decimationStride: 1)
    }
    guard let lowestAbove = supportedRanges
        .filter({ $0.maxFps >= target - 0.01 })
        .min(by: { $0.minFps < $1.minFps })
    else {
        return nil
    }
    let sensorFps = Int32(max(target, lowestAbove.minFps).rounded())
    let stride = max(1, Int((Double(sensorFps) / target).rounded()))
    return LiveFormatPreAlignmentPlan(sensorFps: sensorFps, decimationStride: stride)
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

func shouldSkipCapturePipelineApply(
    previousMode: CaptureMode,
    previousEpoch: UInt32,
    previousEmitTrack: Bool,
    nextMode: CaptureMode,
    nextEpoch: UInt32,
    nextEmitTrack: Bool,
    sessionRunning: Bool,
    hasInput: Bool,
    hasEncoder: Bool,
    hasActiveTrack: Bool
) -> Bool {
    guard previousMode == nextMode,
          previousEpoch == nextEpoch,
          previousEmitTrack == nextEmitTrack
    else {
        return false
    }
    if nextMode == .standby {
        return !sessionRunning && !hasEncoder && !hasActiveTrack
    }
    let trackMatches = nextEmitTrack ? (hasEncoder && hasActiveTrack) : (!hasEncoder && !hasActiveTrack)
    return sessionRunning && hasInput && trackMatches
}

/// Creates a shallow `CMSampleBuffer` copy sharing the underlying `CVPixelBuffer` IOSurface
/// without pixel copying, and mutates its CoreFoundation sample-attachment dictionary in place
/// to mark `kCMSampleAttachmentKey_DisplayImmediately = kCFBooleanTrue` without mutating the source buffer.
func makeImmediatePreviewSampleBuffer(_ sampleBuffer: CMSampleBuffer) -> CMSampleBuffer? {
    var copied: CMSampleBuffer?
    guard CMSampleBufferCreateCopy(
        allocator: kCFAllocatorDefault,
        sampleBuffer: sampleBuffer,
        sampleBufferOut: &copied
    ) == noErr, let copy = copied else {
        return nil
    }
    guard let attachments = CMSampleBufferGetSampleAttachmentsArray(copy, createIfNecessary: true),
          CFArrayGetCount(attachments) > 0,
          let rawDict = CFArrayGetValueAtIndex(attachments, 0)
    else {
        return nil
    }
    let dict = unsafeBitCast(rawDict, to: CFMutableDictionary.self)
    let key: CFString = kCMSampleAttachmentKey_DisplayImmediately
    let trueVal: CFBoolean = kCFBooleanTrue
    CFDictionarySetValue(
        dict,
        Unmanaged.passUnretained(key).toOpaque(),
        Unmanaged.passUnretained(trueVal).toOpaque()
    )
    return copy
}

func isSampleBufferMarkedDisplayImmediately(_ sampleBuffer: CMSampleBuffer) -> Bool {
    guard let rawAttachments = CMSampleBufferGetSampleAttachmentsArray(
        sampleBuffer,
        createIfNecessary: false
    ),
    let first = (rawAttachments as NSArray).firstObject as? NSDictionary
    else {
        return false
    }
    return (first[kCMSampleAttachmentKey_DisplayImmediately] as? Bool) == true
}

enum IosCameraPermissionState: Equatable, Sendable {
    case authorized
    case notDetermined
    case denied
}

func classifyCameraAuthorizationStatus(
    isAuthorized: Bool,
    isNotDetermined: Bool
) -> IosCameraPermissionState {
    if isAuthorized { return .authorized }
    if isNotDetermined { return .notDetermined }
    return .denied
}

enum IosLocalNetworkPermissionState: Equatable, Sendable {
    case authorized
    case denied
    case pending
}

let iosDnsPolicyDeniedErrorCode: Int32 = -65570

func isDnsPolicyDeniedErrorCode(_ code: Int32) -> Bool {
    code == iosDnsPolicyDeniedErrorCode
}

func classifyLocalNetworkBrowserState(
    isWaitingPolicyDenied: Bool,
    isReady: Bool,
    hasLanConnection: Bool
) -> IosLocalNetworkPermissionState {
    if hasLanConnection { return .authorized }
    if isWaitingPolicyDenied { return .denied }
    if isReady { return .authorized }
    return .pending
}

enum IosBreathingLedMode: Equatable, Sendable {
    case off
    case amberFast
    case greenSlow
    case redMid
}

func resolveIosConnectionLedMode(
    phase: IosConnectionPhase,
    isUnpaired: Bool
) -> IosBreathingLedMode {
    if isUnpaired { return .off }
    switch phase {
    case .connected: return .greenSlow
    case .connecting, .reconnecting: return .amberFast
    case .idle: return .off
    }
}

func resolveIosRunLedMode(captureMode: CaptureMode) -> IosBreathingLedMode {
    switch captureMode {
    case .record: return .redMid
    case .live: return .greenSlow
    case .standby: return .off
    }
}

func canIosTapReconnect(isPaired: Bool, isConnected: Bool) -> Bool {
    isPaired && !isConnected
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

let iosStorageFullStatusMessage = "存储空间不足 (<512MB)，已自动切回待命"

enum IosTimerAction: Equatable, Sendable {
    case keep
    case start
    case cancel
}

typealias IosCellularHysteresisAction = IosTimerAction
typealias IosPostStopDrainFallbackAction = IosTimerAction

struct IosControllerEventState: Equatable, Sendable {
    var hostRequestedMode: CaptureMode
    var activeCaptureMode: CaptureMode
    var epoch: UInt32
    var isPaired: Bool
    var postStopDraining: Bool
    var statusMessage: String
}

enum IosControllerEvent: Equatable, Sendable {
    case setCaptureState(mode: CaptureMode, epoch: UInt32)
    case recordTrackEnded(unackedFrames: UInt64)
    case postStopDrainFallbackTimeout(unackedFrames: UInt64)
    case storageFull(epoch: UInt32, unackedFrames: UInt64)
    case backfillDrainStateChanged(active: Bool, remainingFrames: UInt64)
    case protocolVersionMismatch(reason: String)
}

struct IosControllerEventTransition: Equatable, Sendable {
    let state: IosControllerEventState
    let handled: Bool
    let invalidateClientTrack: Bool
    let closeAlignmentPreview: Bool
    let postStopDrainFallbackAction: IosPostStopDrainFallbackAction
    let cellularHysteresisAction: IosCellularHysteresisAction
    let endDrainBackgroundTask: Bool
    let syncCapturePipeline: Bool
    let syncCellularStandby: Bool
}

func reduceIosControllerEvent(
    state: IosControllerEventState,
    event: IosControllerEvent
) -> IosControllerEventTransition {
    switch event {
    case let .setCaptureState(newMode, newEpoch):
        var next = state
        let wasRecord = state.hostRequestedMode == .record
        next.hostRequestedMode = newMode
        next.epoch = newEpoch
        if newMode == .record {
            next.postStopDraining = false
            if next.statusMessage.contains("存储空间不足") {
                next.statusMessage = ""
            }
            return IosControllerEventTransition(
                state: next,
                handled: true,
                invalidateClientTrack: false,
                closeAlignmentPreview: true,
                postStopDrainFallbackAction: .cancel,
                cellularHysteresisAction: .cancel,
                endDrainBackgroundTask: false,
                syncCapturePipeline: true,
                syncCellularStandby: true
            )
        }
        if wasRecord {
            if state.isPaired {
                next.postStopDraining = true
                return IosControllerEventTransition(
                    state: next,
                    handled: true,
                    invalidateClientTrack: false,
                    closeAlignmentPreview: false,
                    postStopDrainFallbackAction: .start,
                    cellularHysteresisAction: .cancel,
                    endDrainBackgroundTask: false,
                    syncCapturePipeline: true,
                    syncCellularStandby: true
                )
            }
            next.postStopDraining = false
            return IosControllerEventTransition(
                state: next,
                handled: true,
                invalidateClientTrack: false,
                closeAlignmentPreview: false,
                postStopDrainFallbackAction: .cancel,
                cellularHysteresisAction: .cancel,
                endDrainBackgroundTask: true,
                syncCapturePipeline: true,
                syncCellularStandby: true
            )
        }
        return IosControllerEventTransition(
            state: next,
            handled: true,
            invalidateClientTrack: false,
            closeAlignmentPreview: false,
            postStopDrainFallbackAction: .keep,
            cellularHysteresisAction: .keep,
            endDrainBackgroundTask: false,
            syncCapturePipeline: true,
            syncCellularStandby: true
        )

    case let .recordTrackEnded(unackedFrames),
         let .postStopDrainFallbackTimeout(unackedFrames):
        guard state.postStopDraining,
              state.hostRequestedMode != .record,
              state.activeCaptureMode != .record
        else {
            return IosControllerEventTransition(
                state: state,
                handled: false,
                invalidateClientTrack: false,
                closeAlignmentPreview: false,
                postStopDrainFallbackAction: .keep,
                cellularHysteresisAction: .keep,
                endDrainBackgroundTask: false,
                syncCapturePipeline: false,
                syncCellularStandby: false
            )
        }
        if !state.isPaired {
            var next = state
            next.postStopDraining = false
            return IosControllerEventTransition(
                state: next,
                handled: true,
                invalidateClientTrack: false,
                closeAlignmentPreview: false,
                postStopDrainFallbackAction: .cancel,
                cellularHysteresisAction: .cancel,
                endDrainBackgroundTask: true,
                syncCapturePipeline: false,
                syncCellularStandby: true
            )
        }
        if unackedFrames > 0 {
            return IosControllerEventTransition(
                state: state,
                handled: true,
                invalidateClientTrack: false,
                closeAlignmentPreview: false,
                postStopDrainFallbackAction: .start,
                cellularHysteresisAction: .keep,
                endDrainBackgroundTask: false,
                syncCapturePipeline: false,
                syncCellularStandby: false
            )
        }
        var next = state
        next.postStopDraining = false
        return IosControllerEventTransition(
            state: next,
            handled: true,
            invalidateClientTrack: false,
            closeAlignmentPreview: false,
            postStopDrainFallbackAction: .cancel,
            cellularHysteresisAction: .start,
            endDrainBackgroundTask: true,
            syncCapturePipeline: false,
            syncCellularStandby: true
        )

    case let .storageFull(fullEpoch, unackedFrames):
        guard state.hostRequestedMode == .record && (fullEpoch == state.epoch || fullEpoch == 0) else {
            return IosControllerEventTransition(
                state: state,
                handled: false,
                invalidateClientTrack: false,
                closeAlignmentPreview: false,
                postStopDrainFallbackAction: .keep,
                cellularHysteresisAction: .keep,
                endDrainBackgroundTask: false,
                syncCapturePipeline: false,
                syncCellularStandby: false
            )
        }
        var next = state
        next.hostRequestedMode = .standby
        next.activeCaptureMode = .standby
        let shouldDrain = state.isPaired && unackedFrames > 0
        next.postStopDraining = shouldDrain
        next.statusMessage = iosStorageFullStatusMessage
        let hysteresisAction: IosCellularHysteresisAction = if !state.isPaired {
            .cancel
        } else if shouldDrain {
            .cancel
        } else {
            .start
        }
        return IosControllerEventTransition(
            state: next,
            handled: true,
            invalidateClientTrack: true,
            closeAlignmentPreview: false,
            postStopDrainFallbackAction: shouldDrain ? .start : .cancel,
            cellularHysteresisAction: hysteresisAction,
            endDrainBackgroundTask: !shouldDrain,
            syncCapturePipeline: true,
            syncCellularStandby: true
        )

    case let .backfillDrainStateChanged(active, remainingFrames):
        var next = state
        let isRecording = state.hostRequestedMode == .record || state.activeCaptureMode == .record
        let draining = state.isPaired && !isRecording && active && remainingFrames > 0
        let startedDraining = !state.postStopDraining && draining
        let finishedDraining = state.postStopDraining && !draining
        next.postStopDraining = draining
        let hysteresisAction: IosCellularHysteresisAction = if !state.isPaired || startedDraining {
            .cancel
        } else if finishedDraining && !isRecording {
            .start
        } else {
            .keep
        }
        return IosControllerEventTransition(
            state: next,
            handled: true,
            invalidateClientTrack: false,
            closeAlignmentPreview: false,
            postStopDrainFallbackAction: draining ? .start : ((finishedDraining || !state.isPaired) ? .cancel : .keep),
            cellularHysteresisAction: hysteresisAction,
            endDrainBackgroundTask: !draining && !isRecording,
            syncCapturePipeline: false,
            syncCellularStandby: true
        )

    case let .protocolVersionMismatch(reason):
        var next = state
        next.hostRequestedMode = .standby
        next.activeCaptureMode = .standby
        next.postStopDraining = false
        next.statusMessage = reason
        return IosControllerEventTransition(
            state: next,
            handled: true,
            invalidateClientTrack: false,
            closeAlignmentPreview: false,
            postStopDrainFallbackAction: .cancel,
            cellularHysteresisAction: .cancel,
            endDrainBackgroundTask: true,
            syncCapturePipeline: true,
            syncCellularStandby: true
        )
    }
}
