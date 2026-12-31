import Foundation

struct LanPathSnapshot: Equatable, Sendable {
    let defaultPathSatisfied: Bool
    let usesWiredEthernet: Bool
    let usesWifi: Bool
    let usesCellular: Bool
    let defaultInterfaces: Set<String>
    let defaultLanInterfaces: Set<String>
    let defaultGateways: Set<String>
    let wifiLanUp: Bool
    let wifiLanInterfaces: Set<String>
}

struct LanPathFingerprint: Equatable, Sendable {
    let satisfied: Bool
    let lanUp: Bool
    let cellularUp: Bool
    let interfaces: Set<String>
    let lanInterfaces: Set<String>
    let gateways: Set<String>

    init(snapshot: LanPathSnapshot) {
        let lanUp = snapshot.usesWifi || snapshot.usesWiredEthernet || snapshot.wifiLanUp
        self.satisfied = snapshot.defaultPathSatisfied || snapshot.wifiLanUp
        self.lanUp = lanUp
        self.cellularUp = snapshot.usesCellular
        self.interfaces = snapshot.defaultInterfaces.union(snapshot.wifiLanInterfaces)
        self.lanInterfaces = snapshot.defaultLanInterfaces.union(snapshot.wifiLanInterfaces)
        self.gateways = snapshot.defaultGateways
    }
}

enum LanPathDebounceSchedule: Equatable, Sendable {
    case reconcileImmediately
    case scheduleDebounce(delayMs: Int)
}

enum LanBonjourBrowserAction: Equatable, Sendable {
    case keep
    case stop
    case restart
}

struct LanPathReconcileDecision: Equatable, Sendable {
    let forceReportNetworkKind: Bool
    let fingerprintChanged: Bool
    let notifyNetworkChangeClearLanAddrs: Bool?
    let browserAction: LanBonjourBrowserAction
}

/// Pure network path fingerprint & debounce state machine shared by `LanDiscoveryBridge` and macOS `LumaTests`.
struct LanDiscoveryPolicyState: Equatable, Sendable {
    static let defaultDebounceMs: Int = 150
    static let defaultBonjourProbeTimeoutSec: Double = 3.0

    let debounceMs: Int
    private(set) var lastFingerprint: LanPathFingerprint?
    private(set) var pendingReconcileDeadlineMs: Int64?

    init(debounceMs: Int = defaultDebounceMs) {
        self.debounceMs = max(0, debounceMs)
    }

    var hasLanPath: Bool {
        lastFingerprint?.lanUp ?? false
    }

    mutating func reset() {
        lastFingerprint = nil
        pendingReconcileDeadlineMs = nil
    }

    /// Cold-start path snapshots reconcile immediately; subsequent flapping updates debounce.
    mutating func onPathUpdate(nowMs: Int64) -> LanPathDebounceSchedule {
        if lastFingerprint == nil {
            pendingReconcileDeadlineMs = nil
            return .reconcileImmediately
        }
        pendingReconcileDeadlineMs = nowMs + Int64(debounceMs)
        return .scheduleDebounce(delayMs: debounceMs)
    }

    func isDebounceDue(nowMs: Int64) -> Bool {
        guard let deadline = pendingReconcileDeadlineMs else { return false }
        return nowMs >= deadline
    }

    mutating func reconcile(
        snapshot: LanPathSnapshot,
        isStarted: Bool,
        isConnected: Bool,
        isLanPath: Bool
    ) -> LanPathReconcileDecision {
        pendingReconcileDeadlineMs = nil
        let nextFp = LanPathFingerprint(snapshot: snapshot)
        let prevFp = lastFingerprint
        let isInitial = (prevFp == nil)
        guard prevFp != nextFp else {
            return LanPathReconcileDecision(
                forceReportNetworkKind: isInitial,
                fingerprintChanged: false,
                notifyNetworkChangeClearLanAddrs: nil,
                browserAction: .keep
            )
        }

        let lanRouteChanged = (nextFp.lanUp != (prevFp?.lanUp ?? false))
            || (prevFp?.lanInterfaces != nextFp.lanInterfaces)
            || (prevFp?.gateways != nextFp.gateways)
        lastFingerprint = nextFp

        let notifyClearLan: Bool? = isInitial ? nil : (!nextFp.lanUp || lanRouteChanged)
        let shouldBrowse = isStarted && nextFp.lanUp && (!isConnected || !isLanPath)
        let browserAction: LanBonjourBrowserAction
        if !nextFp.lanUp {
            browserAction = .stop
        } else if (isInitial || lanRouteChanged) && shouldBrowse {
            browserAction = .restart
        } else {
            browserAction = .keep
        }

        return LanPathReconcileDecision(
            forceReportNetworkKind: isInitial,
            fingerprintChanged: true,
            notifyNetworkChangeClearLanAddrs: notifyClearLan,
            browserAction: browserAction
        )
    }
}

struct LanBonjourProbeKey: Hashable, Sendable {
    let serviceId: String
    let isIPv6: Bool
}

struct LanBonjourProbeStart: Equatable, Sendable {
    let token: UInt64
    let replacedToken: UInt64?
    let deadlineSec: Double
}

struct LanBonjourExpiredProbe: Equatable, Sendable {
    let key: LanBonjourProbeKey
    let token: UInt64
}

/// Pure Bonjour dual-stack probe tracker enforcing strict per-probe timeouts and stale-callback rejection.
struct LanBonjourProbeTracker: Equatable, Sendable {
    private struct Entry: Equatable, Sendable {
        let token: UInt64
        let deadlineSec: Double
    }

    let timeoutSec: Double
    private var nextToken: UInt64 = 1
    private var active: [LanBonjourProbeKey: Entry] = [:]

    init(timeoutSec: Double = LanDiscoveryPolicyState.defaultBonjourProbeTimeoutSec) {
        self.timeoutSec = max(0.1, timeoutSec)
    }

    var activeCount: Int {
        active.count
    }

    mutating func beginProbe(for key: LanBonjourProbeKey, nowSec: Double) -> LanBonjourProbeStart {
        let token = nextToken
        nextToken &+= 1
        let replacedToken = active[key]?.token
        let deadlineSec = nowSec + timeoutSec
        active[key] = Entry(token: token, deadlineSec: deadlineSec)
        return LanBonjourProbeStart(
            token: token,
            replacedToken: replacedToken,
            deadlineSec: deadlineSec
        )
    }

    mutating func cancelProbes(forServiceId serviceId: String) -> [UInt64] {
        var cancelled: [UInt64] = []
        for isIPv6 in [false, true] {
            let key = LanBonjourProbeKey(serviceId: serviceId, isIPv6: isIPv6)
            if let removed = active.removeValue(forKey: key) {
                cancelled.append(removed.token)
            }
        }
        return cancelled
    }

    /// Marks an active probe resolved/failed/cancelled; returns `false` if already timed out or superseded.
    mutating func completeProbe(for key: LanBonjourProbeKey, token: UInt64) -> Bool {
        guard active[key]?.token == token else { return false }
        active.removeValue(forKey: key)
        return true
    }

    /// Expires a specific probe when its scheduled timeout work item fires.
    mutating func expireProbe(for key: LanBonjourProbeKey, token: UInt64) -> Bool {
        guard active[key]?.token == token else { return false }
        active.removeValue(forKey: key)
        return true
    }

    /// Collects and removes all active probes whose deadline has elapsed at `nowSec`.
    mutating func collectExpiredProbes(nowSec: Double) -> [LanBonjourExpiredProbe] {
        var expired: [LanBonjourExpiredProbe] = []
        for (key, entry) in active where nowSec >= entry.deadlineSec {
            expired.append(LanBonjourExpiredProbe(key: key, token: entry.token))
        }
        for item in expired {
            active.removeValue(forKey: item.key)
        }
        return expired.sorted { $0.token < $1.token }
    }

    mutating func reset() -> [UInt64] {
        let tokens = active.values.map(\.token).sorted()
        active.removeAll()
        return tokens
    }
}
