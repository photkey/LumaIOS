import CoreTelephony
import Darwin
import Foundation
import LumaCore
import Network

final class LanDiscoveryBridge: @unchecked Sendable {
    private struct PathFingerprint: Equatable {
        let satisfied: Bool
        let lanUp: Bool
        let cellularUp: Bool
        let interfaces: Set<String>
        let lanInterfaces: Set<String>
        let gateways: Set<String>
    }

    private struct ProbeKey: Hashable {
        let endpoint: NWEndpoint
        let isIPv6: Bool
    }

    private struct ActiveBonjourProbe {
        let connection: NWConnection
        let timeoutItem: DispatchWorkItem
    }

    private static let pathReconcileDebounceMs: Int = 150
    private static let bonjourProbeTimeoutSec: Double = 3.0

    private let client: LumaMobileClient
    private let onLocalNetworkPermissionChanged: (@Sendable (IosLocalNetworkPermissionState) -> Void)?
    private let queue = DispatchQueue(label: "com.luma.network.discovery", qos: .utility)

    private var pathMonitor: NWPathMonitor?
    private var wifiPathMonitor: NWPathMonitor?
    private var pathReconcileDebounceItem: DispatchWorkItem?
    private var cellularStandbyMonitor: NWPathMonitor?
    private var cellularStandbyConn: NWConnection?
    private var cellularStandbyRetryWorkItem: DispatchWorkItem?
    private var cellularStandbyRetryAttempt: Int = 0
    private var cellularStandbyEnabled: Bool = false
    private var lastCellularStandbySatisfied: Bool?
    private var boundCellularIfIndex: Int64 = 0
    private var telephonyInfo: CTTelephonyNetworkInfo?
    private var radioObserver: NSObjectProtocol?
    private var browser: NWBrowser?
    private var browserGeneration: UInt64 = 0
    private var browserRetryWorkItem: DispatchWorkItem?
    private var activeProbes: [ProbeKey: ActiveBonjourProbe] = [:]
    private var resolvedEndpointsByService: [String: [NWEndpoint]] = [:]
    private var lastPathFingerprint: PathFingerprint?
    private var lastPathSatisfied: Bool = false
    private var lastUsesWiredEthernet: Bool = false
    private var lastUsesWifi: Bool = false
    private var lastUsesCellular: Bool = false
    private var lastDefaultInterfaces: Set<String> = []
    private var lastDefaultLanInterfaces: Set<String> = []
    private var lastDefaultGateways: Set<String> = []
    private var lastWifiLanUp: Bool = false
    private var lastWifiLanInterfaces: Set<String> = []
    private var lastReportedNetworkKind: MobileNetworkKind = .unknown
    private var lastReportedLocalNetState: IosLocalNetworkPermissionState = .pending
    private var isStarted: Bool = false
    private var isConnected: Bool = false
    private var pathKind: LinkPathKind = .disconnected

    private var hasLanPath: Bool {
        lastPathFingerprint?.lanUp ?? false
    }

    private var shouldBrowseLan: Bool {
        shouldBrowseLanService(
            isStarted: isStarted,
            hasLanPath: hasLanPath,
            isConnected: isConnected,
            isLanPath: pathKind == .lan
        )
    }

    init(
        client: LumaMobileClient,
        onLocalNetworkPermissionChanged: (@Sendable (IosLocalNetworkPermissionState) -> Void)? = nil
    ) {
        self.client = client
        self.onLocalNetworkPermissionChanged = onLocalNetworkPermissionChanged
    }

    deinit {
        pathReconcileDebounceItem?.cancel()
        pathMonitor?.cancel()
        wifiPathMonitor?.cancel()
        cellularStandbyRetryWorkItem?.cancel()
        cellularStandbyMonitor?.cancel()
        cellularStandbyConn?.cancel()
        if let radioObserver {
            NotificationCenter.default.removeObserver(radioObserver)
        }
        browserRetryWorkItem?.cancel()
        browser?.cancel()
        for (_, probe) in activeProbes {
            probe.timeoutItem.cancel()
            probe.connection.cancel()
        }
    }

    func start() {
        queue.async { [weak self] in
            guard let self, !self.isStarted else { return }
            self.isStarted = true
            self.startRadioMonitor()
            self.startPathMonitor()
            if self.cellularStandbyEnabled {
                self.startCellularStandbyMonitor()
            }
        }
    }

    func stop() {
        queue.async { [weak self] in
            guard let self, self.isStarted else { return }
            self.isStarted = false
            self.isConnected = false
            self.pathKind = .disconnected
            self.lastPathFingerprint = nil
            self.lastPathSatisfied = false
            self.lastUsesWiredEthernet = false
            self.lastUsesWifi = false
            self.lastUsesCellular = false
            self.lastDefaultInterfaces.removeAll()
            self.lastDefaultLanInterfaces.removeAll()
            self.lastDefaultGateways.removeAll()
            self.lastWifiLanUp = false
            self.lastWifiLanInterfaces.removeAll()
            self.lastReportedNetworkKind = .unknown
            self.lastReportedLocalNetState = .pending
            self.cellularStandbyEnabled = false
            self.pathReconcileDebounceItem?.cancel()
            self.pathReconcileDebounceItem = nil
            self.pathMonitor?.cancel()
            self.pathMonitor = nil
            self.wifiPathMonitor?.cancel()
            self.wifiPathMonitor = nil
            self.stopCellularStandbyMonitor()
            if let radioObserver = self.radioObserver {
                NotificationCenter.default.removeObserver(radioObserver)
                self.radioObserver = nil
            }
            self.telephonyInfo = nil
            self.stopBonjourBrowser()
        }
    }

    func updateLinkState(connected: Bool, pathKind: LinkPathKind) {
        queue.async { [weak self] in
            guard let self else { return }
            let changed = (self.isConnected != connected) || (self.pathKind != pathKind)
            guard changed else { return }
            self.isConnected = connected
            self.pathKind = pathKind
            self.refreshNetworkKindFromCurrentPath()
            if connected && pathKind == .lan {
                self.reportLocalNetworkPermission(.authorized)
            }
            if self.shouldBrowseLan {
                if self.browser == nil {
                    self.startBonjourBrowser()
                }
            } else {
                self.stopBonjourBrowser()
            }
        }
    }

    func recheckLocalNetworkIfNeeded() {
        queue.async { [weak self] in
            guard let self, self.isStarted else { return }
            if self.isConnected && self.pathKind == .lan {
                self.reportLocalNetworkPermission(.authorized)
                return
            }
            if self.shouldBrowseLan {
                self.stopBonjourBrowser()
                self.startBonjourBrowser()
            }
        }
    }

    private func reportLocalNetworkPermission(_ next: IosLocalNetworkPermissionState) {
        guard next != lastReportedLocalNetState else { return }
        lastReportedLocalNetState = next
        onLocalNetworkPermissionChanged?(next)
    }

    private static func isPolicyDeniedError(_ error: NWError) -> Bool {
        if case .dns(let code) = error {
            return isDnsPolicyDeniedErrorCode(Int32(code))
        }
        return false
    }

    /// Strictly gates 5G cellular hot-standby NWPathMonitor to `MODE_RECORD || (postStopDraining && unackedFrames > 0)`.
    func setCellularHotStandbyEnabled(_ enabled: Bool) {
        queue.async { [weak self] in
            guard let self else { return }
            guard self.cellularStandbyEnabled != enabled else { return }
            self.cellularStandbyEnabled = enabled
            guard self.isStarted else { return }
            if enabled {
                self.startCellularStandbyMonitor()
            } else {
                self.stopCellularStandbyMonitor()
            }
        }
    }

    private func startCellularStandbyMonitor() {
        if cellularStandbyMonitor == nil {
            let monitor = NWPathMonitor(requiredInterfaceType: .cellular)
            monitor.pathUpdateHandler = { [weak self] path in
                guard let self, self.cellularStandbyEnabled else { return }
                let satisfied = (path.status == .satisfied)
                let prev = self.lastCellularStandbySatisfied
                self.lastCellularStandbySatisfied = satisfied
                self.updateCellularInterface(from: path)
                if satisfied && self.cellularStandbyConn == nil {
                    self.cellularStandbyRetryWorkItem?.cancel()
                    self.cellularStandbyRetryWorkItem = nil
                    self.cellularStandbyRetryAttempt = 0
                    self.ensureCellularStandbyConn()
                }
                self.refreshNetworkKindFromCurrentPath()
                if let prev, prev != satisfied {
                    self.client.notifyNetworkChange(clearLanAddrs: false)
                }
            }
            monitor.start(queue: queue)
            cellularStandbyMonitor = monitor
        }
        ensureCellularStandbyConn()
    }

    private func ensureCellularStandbyConn() {
        guard cellularStandbyEnabled,
              isStarted,
              cellularStandbyConn == nil,
              let target = parseUdpRelayHostPort(client.effectiveUdpRelayAddr())
        else {
            return
        }
        // Bring up the cellular PDP interface (`pdp_ip0`) alongside Wi-Fi so `IP_BOUND_IF` /
        // `IPV6_BOUND_IF` on the LUMAUDP2 socket has an active routed cellular interface.
        let params = NWParameters.udp
        params.requiredInterfaceType = .cellular
        let conn = NWConnection(host: target.host, port: target.port, using: params)
        conn.pathUpdateHandler = { [weak self, weak conn] path in
            guard let self, let conn, self.cellularStandbyConn === conn, self.cellularStandbyEnabled else { return }
            self.updateCellularInterface(from: path)
        }
        conn.stateUpdateHandler = { [weak self, weak conn] state in
            guard let self, let conn, self.cellularStandbyConn === conn else { return }
            switch state {
            case .ready:
                self.cellularStandbyRetryAttempt = 0
                self.cellularStandbyRetryWorkItem?.cancel()
                self.cellularStandbyRetryWorkItem = nil
                if self.cellularStandbyEnabled, let path = conn.currentPath {
                    self.updateCellularInterface(from: path)
                }
            case .failed:
                conn.cancel()
                self.cellularStandbyConn = nil
                self.syncCellularBackupInterface(0)
                if self.cellularStandbyEnabled && self.lastCellularStandbySatisfied != false {
                    self.scheduleCellularStandbyRetry()
                }
            default:
                break
            }
        }
        conn.start(queue: queue)
        cellularStandbyConn = conn
    }

    private func scheduleCellularStandbyRetry() {
        guard cellularStandbyEnabled, isStarted, cellularStandbyConn == nil else { return }
        cellularStandbyRetryWorkItem?.cancel()
        let attempt = min(cellularStandbyRetryAttempt, 3)
        cellularStandbyRetryAttempt = attempt + 1
        let delaySec = Double(1 << attempt)
        let item = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.cellularStandbyRetryWorkItem = nil
            self.ensureCellularStandbyConn()
        }
        cellularStandbyRetryWorkItem = item
        queue.asyncAfter(deadline: .now() + delaySec, execute: item)
    }

    private func updateCellularInterface(from path: NWPath) {
        if path.status == .satisfied,
           let iface = path.availableInterfaces.first(where: { $0.type == .cellular })
        {
            let idx = Int64(if_nametoindex(iface.name))
            if idx > 0 {
                syncCellularBackupInterface(idx)
            }
        } else if path.status != .satisfied {
            syncCellularBackupInterface(0)
        }
    }

    private func syncCellularBackupInterface(_ nextIdx: Int64) {
        guard nextIdx != boundCellularIfIndex else { return }
        boundCellularIfIndex = nextIdx
        client.setCellularBackupInterface(target: nextIdx)
        refreshNetworkKindFromCurrentPath()
    }

    private func stopCellularStandbyMonitor() {
        cellularStandbyRetryWorkItem?.cancel()
        cellularStandbyRetryWorkItem = nil
        cellularStandbyRetryAttempt = 0
        cellularStandbyConn?.cancel()
        cellularStandbyConn = nil
        cellularStandbyMonitor?.cancel()
        cellularStandbyMonitor = nil
        lastCellularStandbySatisfied = nil
        syncCellularBackupInterface(0)
    }

    private func cancelProbes(for endpoint: NWEndpoint) {
        for isV6 in [false, true] {
            let key = ProbeKey(endpoint: endpoint, isIPv6: isV6)
            if let existing = activeProbes.removeValue(forKey: key) {
                existing.timeoutItem.cancel()
                existing.connection.cancel()
            }
        }
    }

    private func stopBonjourBrowser() {
        browserGeneration &+= 1
        browserRetryWorkItem?.cancel()
        browserRetryWorkItem = nil
        browser?.cancel()
        browser = nil
        for (_, probe) in activeProbes {
            probe.timeoutItem.cancel()
            probe.connection.cancel()
        }
        activeProbes.removeAll()
        resolvedEndpointsByService.removeAll()
    }

    private func scheduleBonjourRetry() {
        guard shouldBrowseLan && browser == nil else { return }
        browserRetryWorkItem?.cancel()
        let item = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.browserRetryWorkItem = nil
            guard self.shouldBrowseLan && self.browser == nil else {
                return
            }
            self.startBonjourBrowser()
        }
        browserRetryWorkItem = item
        queue.asyncAfter(deadline: .now() + 3.0, execute: item)
    }

    private func startRadioMonitor() {
        let info = CTTelephonyNetworkInfo()
        self.telephonyInfo = info
        let observer = NotificationCenter.default.addObserver(
            forName: .CTServiceRadioAccessTechnologyDidChange,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            self?.queue.async { [weak self] in
                self?.refreshNetworkKindFromCurrentPath()
            }
        }
        self.radioObserver = observer
    }

    private func currentRadioAccessTechnology() -> String? {
        guard let info = telephonyInfo,
              let dict = info.serviceCurrentRadioAccessTechnology,
              !dict.isEmpty
        else {
            return nil
        }
        if let dataId = info.dataServiceIdentifier, let rat = dict[dataId] {
            return rat
        }
        return dict.values.first
    }

    private func refreshNetworkKindFromCurrentPath(forceReport: Bool = false) {
        let usingCellularBackupRelay = (pathKind == .udpRelay && boundCellularIfIndex > 0)
        let resolved = resolveNetworkAccess(
            satisfied: lastPathSatisfied,
            usesWiredEthernet: lastUsesWiredEthernet,
            usesWifi: lastUsesWifi,
            usesCellular: lastUsesCellular,
            radioAccessTechnology: currentRadioAccessTechnology(),
            usingCellularBackupRelay: usingCellularBackupRelay
        )
        let nextKind: MobileNetworkKind = switch resolved {
        case .unknown: .unknown
        case .wifi: .wifi
        case .ethernet: .ethernet
        case .cellular5g: .cellular5g
        case .cellular4g: .cellular4g
        case .cellular3g: .cellular3g
        }
        guard forceReport || nextKind != lastReportedNetworkKind else { return }
        lastReportedNetworkKind = nextKind
        client.setNetworkKind(networkKind: nextKind)
    }

    private func reconcileNetworkPathState() {
        let lanUp = lastUsesWifi || lastUsesWiredEthernet || lastWifiLanUp
        let lanInterfaces = lastDefaultLanInterfaces.union(lastWifiLanInterfaces)
        let interfaces = lastDefaultInterfaces.union(lastWifiLanInterfaces)
        let nextFp = PathFingerprint(
            satisfied: lastPathSatisfied || lastWifiLanUp,
            lanUp: lanUp,
            cellularUp: lastUsesCellular,
            interfaces: interfaces,
            lanInterfaces: lanInterfaces,
            gateways: lastDefaultGateways
        )
        let prevFp = lastPathFingerprint
        let isInitial = (prevFp == nil)
        refreshNetworkKindFromCurrentPath(forceReport: isInitial)
        guard prevFp != nextFp else { return }
        let lanRouteChanged = (lanUp != (prevFp?.lanUp ?? false))
            || (prevFp?.lanInterfaces != lanInterfaces)
            || (prevFp?.gateways != lastDefaultGateways)
        lastPathFingerprint = nextFp

        if !isInitial {
            client.notifyNetworkChange(clearLanAddrs: !lanUp || lanRouteChanged)
        }
        if !lanUp {
            stopBonjourBrowser()
        } else if (isInitial || lanRouteChanged) && shouldBrowseLan {
            stopBonjourBrowser()
            startBonjourBrowser()
        }
    }

    private func scheduleReconcileNetworkPathState() {
        if lastPathFingerprint == nil {
            reconcileNetworkPathState()
            return
        }
        pathReconcileDebounceItem?.cancel()
        let item = DispatchWorkItem { [weak self] in
            guard let self, self.isStarted else { return }
            self.pathReconcileDebounceItem = nil
            self.reconcileNetworkPathState()
        }
        pathReconcileDebounceItem = item
        queue.asyncAfter(
            deadline: .now() + .milliseconds(Self.pathReconcileDebounceMs),
            execute: item
        )
    }

    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let satisfied = (path.status == .satisfied)
            let usesEth = satisfied && path.usesInterfaceType(.wiredEthernet)
            let usesWifi = satisfied && path.usesInterfaceType(.wifi)
            let cellularUp = satisfied && path.usesInterfaceType(.cellular)
            self.lastPathSatisfied = satisfied
            self.lastUsesWiredEthernet = usesEth
            self.lastUsesWifi = usesWifi
            self.lastUsesCellular = cellularUp
            self.lastDefaultInterfaces = Set(path.availableInterfaces.map(\.name))
            self.lastDefaultLanInterfaces = Set(
                path.availableInterfaces
                    .filter { $0.type == .wifi || $0.type == .wiredEthernet }
                    .map(\.name)
            )
            self.lastDefaultGateways = Set(path.gateways.map { "\($0)" })
            self.scheduleReconcileNetworkPathState()
        }
        monitor.start(queue: queue)
        self.pathMonitor = monitor

        // Dedicated Wi-Fi monitor ensures offline local Wi-Fi routers still drive Bonjour LAN
        // discovery even when iOS selects 5G cellular as the default Internet route.
        let wifiMonitor = NWPathMonitor(requiredInterfaceType: .wifi)
        wifiMonitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let wifiUp = (path.status == .satisfied)
            self.lastWifiLanUp = wifiUp
            self.lastWifiLanInterfaces = wifiUp
                ? Set(path.availableInterfaces.filter { $0.type == .wifi }.map(\.name))
                : []
            self.scheduleReconcileNetworkPathState()
        }
        wifiMonitor.start(queue: queue)
        self.wifiPathMonitor = wifiMonitor
    }

    private func startBonjourBrowser() {
        browserRetryWorkItem?.cancel()
        browserRetryWorkItem = nil
        browserGeneration &+= 1
        let gen = browserGeneration

        let params = NWParameters.udp
        params.includePeerToPeer = true

        let browser = NWBrowser(
            for: .bonjour(type: "_luma1._udp", domain: nil),
            using: params
        )

        browser.stateUpdateHandler = { [weak self] state in
            guard let self, self.browserGeneration == gen else { return }
            switch state {
            case .ready:
                let next = classifyLocalNetworkBrowserState(
                    isWaitingPolicyDenied: false,
                    isReady: true,
                    hasLanConnection: self.isConnected && self.pathKind == .lan
                )
                self.reportLocalNetworkPermission(next)
            case .waiting(let error):
                if Self.isPolicyDeniedError(error) {
                    let next = classifyLocalNetworkBrowserState(
                        isWaitingPolicyDenied: true,
                        isReady: false,
                        hasLanConnection: self.isConnected && self.pathKind == .lan
                    )
                    self.reportLocalNetworkPermission(next)
                }
            case .failed(let error):
                if Self.isPolicyDeniedError(error) {
                    let next = classifyLocalNetworkBrowserState(
                        isWaitingPolicyDenied: true,
                        isReady: false,
                        hasLanConnection: self.isConnected && self.pathKind == .lan
                    )
                    self.reportLocalNetworkPermission(next)
                }
                self.stopBonjourBrowser()
                self.scheduleBonjourRetry()
            default:
                break
            }
        }

        browser.browseResultsChangedHandler = { [weak self] _, changes in
            guard let self, self.browserGeneration == gen else { return }
            if !changes.isEmpty {
                self.reportLocalNetworkPermission(.authorized)
            }
            for change in changes {
                switch change {
                case .removed(let result):
                    self.cancelProbes(for: result.endpoint)
                    if case .service(let serviceName, _, _, _) = result.endpoint {
                        self.resolvedEndpointsByService.removeValue(forKey: serviceName)
                    }
                case .added(let result), .changed(old: _, new: let result, flags: _):
                    self.resolveEndpoint(result.endpoint)
                case .identical:
                    break
                @unknown default:
                    break
                }
            }
        }

        browser.start(queue: queue)
        self.browser = browser
    }

    private func resolveEndpoint(_ endpoint: NWEndpoint) {
        guard case .service(let serviceName, _, _, _) = endpoint else {
            return
        }

        cancelProbes(for: endpoint)
        resolvedEndpointsByService[serviceName] = []

        // Probe both IPv4 and IPv6 in parallel so dual-stack LAN hosts report all routable IPs,
        // bounded by a strict 3.0s timeout so stalled mDNS/ARP probes never leak connections.
        startEndpointFamilyProbe(endpoint: endpoint, serviceName: serviceName, isIPv6: false)
        startEndpointFamilyProbe(endpoint: endpoint, serviceName: serviceName, isIPv6: true)
    }

    private func startEndpointFamilyProbe(
        endpoint: NWEndpoint,
        serviceName: String,
        isIPv6: Bool
    ) {
        let key = ProbeKey(endpoint: endpoint, isIPv6: isIPv6)
        let params = NWParameters.udp
        params.includePeerToPeer = true
        if let ipOpts = params.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options {
            ipOpts.version = isIPv6 ? .v6 : .v4
        }

        let conn = NWConnection(to: endpoint, using: params)
        let timeoutItem = DispatchWorkItem { [weak self, weak conn] in
            guard let self, let conn else { return }
            if self.activeProbes[key]?.connection === conn {
                self.activeProbes.removeValue(forKey: key)
                conn.cancel()
            }
        }
        activeProbes[key] = ActiveBonjourProbe(connection: conn, timeoutItem: timeoutItem)
        queue.asyncAfter(deadline: .now() + Self.bonjourProbeTimeoutSec, execute: timeoutItem)

        conn.stateUpdateHandler = { [weak self, weak conn] state in
            guard let self, let conn else { return }
            switch state {
            case .ready:
                if let active = self.activeProbes.removeValue(forKey: key), active.connection === conn {
                    active.timeoutItem.cancel()
                }
                if let remoteEndpoint = conn.currentPath?.remoteEndpoint {
                    var list = self.resolvedEndpointsByService[serviceName] ?? []
                    list.append(remoteEndpoint)
                    self.resolvedEndpointsByService[serviceName] = list
                    if let csv = formatLanSocketAddressesCsv(list) {
                        self.client.addLanAddr(hostEndpointId: serviceName, socketAddrsCsv: csv)
                    }
                }
                conn.cancel()
            case .failed, .cancelled:
                if let active = self.activeProbes[key], active.connection === conn {
                    active.timeoutItem.cancel()
                    self.activeProbes.removeValue(forKey: key)
                }
            default:
                break
            }
        }

        conn.start(queue: queue)
    }
}
