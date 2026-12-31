import Foundation

/// Well-known VideoToolbox `OSStatus` codes indicating the hardware compression session was
/// invalidated, preempted (e.g. background transition), or malfunctioned and must be recreated.
let vtInvalidSessionStatus: Int32 = -12903
let vtEncoderMalfunctionStatus: Int32 = -12911
let vtEncoderNotAvailableNowStatus: Int32 = -12915
let vtEncoderRemovedStatus: Int32 = -17690

func isVideoToolboxSessionInvalidatedStatus(_ status: Int32) -> Bool {
    status == vtInvalidSessionStatus
        || status == vtEncoderMalfunctionStatus
        || status == vtEncoderNotAvailableNowStatus
        || status == vtEncoderRemovedStatus
}

enum VideoToolboxEncoderPhase: Equatable, Sendable {
    case running
    case draining
    case stopped
}

enum VideoToolboxStopPlan: Equatable, Sendable {
    case drainThenInvalidate
    case invalidateImmediately
    case alreadyStopped
}

enum VideoToolboxErrorReportDecision: Equatable, Sendable {
    case report(status: Int32, isSessionInvalidated: Bool)
    case ignore
}

struct VideoToolboxInputEncodeDecision: Equatable, Sendable {
    let shouldEncode: Bool
    let forceKeyFrame: Bool
}

/// Pure encoder lifecycle, PLI cooldown, drain completion, and single-shot error-reporting state
/// machine decoupled from `VTCompressionSession` C handles so macOS `LumaTests` can verify it directly.
struct VideoToolboxEncoderLifecycleState: Equatable, Sendable {
    static let defaultPliCooldownSec: Double = 0.12

    private(set) var phase: VideoToolboxEncoderPhase = .running
    private(set) var forceNextKeyframe: Bool = true
    private(set) var lastKeyFrameRequestUptime: Double? = nil
    private(set) var hasReportedError: Bool = false

    var canAcceptInputFrame: Bool {
        phase == .running
    }

    var canDeliverEncodedOutput: Bool {
        phase != .stopped
    }

    @discardableResult
    mutating func requestKeyFrame(
        force: Bool,
        nowSec: Double,
        cooldownSec: Double = defaultPliCooldownSec
    ) -> Bool {
        if !force, let prev = lastKeyFrameRequestUptime, (nowSec - prev) < cooldownSec {
            return false
        }
        lastKeyFrameRequestUptime = nowSec
        forceNextKeyframe = true
        return true
    }

    mutating func consumeInputEncodeDecision() -> VideoToolboxInputEncodeDecision {
        guard phase == .running else {
            return VideoToolboxInputEncodeDecision(shouldEncode: false, forceKeyFrame: false)
        }
        let shouldForce = forceNextKeyframe
        forceNextKeyframe = false
        return VideoToolboxInputEncodeDecision(shouldEncode: true, forceKeyFrame: shouldForce)
    }

    /// Transitions the encoder into draining or stopped state:
    /// - `drain == true`: rejects new input frames immediately while keeping encoded output delivery
    ///   open until `finishDrain()` runs after `VTCompressionSessionCompleteFrames`.
    /// - `drain == false`: stops both input acceptance and output delivery immediately.
    mutating func beginStop(drain: Bool) -> VideoToolboxStopPlan {
        switch phase {
        case .stopped:
            return .alreadyStopped
        case .draining:
            if drain {
                return .alreadyStopped
            }
            phase = .stopped
            return .invalidateImmediately
        case .running:
            if drain {
                phase = .draining
                return .drainThenInvalidate
            }
            phase = .stopped
            return .invalidateImmediately
        }
    }

    mutating func finishDrain() {
        phase = .stopped
    }

    /// Emits at most one recovery signal per active encoder instance; suppresses errors during
    /// intentional teardown (`draining` / `stopped`) or duplicate callback bursts.
    mutating func recordEncodeStatus(_ status: Int32) -> VideoToolboxErrorReportDecision {
        guard status != 0, phase == .running, !hasReportedError else {
            return .ignore
        }
        hasReportedError = true
        return .report(
            status: status,
            isSessionInvalidated: isVideoToolboxSessionInvalidatedStatus(status)
        )
    }
}

enum VideoToolboxRecoveryAction: Equatable, Sendable {
    case ignore
    case recoverImmediately(healthCode: String)
    case recoverAfterDelay(delaySec: Double, healthCode: String)
}

/// Pure encoder error and session-invalidation recovery cooldown scheduler.
struct VideoToolboxRecoveryPolicy: Equatable, Sendable {
    static let defaultRecoveryCooldownSec: Double = 1.0
    static let defaultMinimumRetryDelaySec: Double = 0.1

    let cooldownSec: Double
    let minDelaySec: Double
    private(set) var lastRecoveryAtSec: Double? = nil

    init(
        cooldownSec: Double = defaultRecoveryCooldownSec,
        minDelaySec: Double = defaultMinimumRetryDelaySec
    ) {
        self.cooldownSec = max(0.0, cooldownSec)
        self.minDelaySec = max(0.0, minDelaySec)
    }

    mutating func evaluateError(
        status: Int32,
        isActiveEncoder: Bool,
        isStandby: Bool,
        emitTrack: Bool,
        nowSec: Double
    ) -> VideoToolboxRecoveryAction {
        guard isActiveEncoder, !isStandby, emitTrack else {
            return .ignore
        }
        let healthCode = "vt_encode_error_\(status)"
        if let last = lastRecoveryAtSec {
            let elapsed = nowSec - last
            if elapsed < cooldownSec {
                let remaining = cooldownSec - max(0.0, elapsed)
                return .recoverAfterDelay(
                    delaySec: max(minDelaySec, remaining),
                    healthCode: healthCode
                )
            }
        }
        lastRecoveryAtSec = nowSec
        return .recoverImmediately(healthCode: healthCode)
    }

    mutating func markDelayedRecoveryStarted(nowSec: Double) {
        lastRecoveryAtSec = nowSec
    }

    mutating func reset() {
        lastRecoveryAtSec = nil
    }
}
