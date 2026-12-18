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

    private let client: LumaMobileClient
    private let queue = DispatchQueue(label: "com.luma.network.discovery", qos: .utility)

    private var pathMonitor: NWPathMonitor?
    private var browser: NWBrowser?
    private var browserGeneration: UInt64 = 0
    private var browserRetryWorkItem: DispatchWorkItem?
    private var activeProbes: [NWEndpoint: NWConnection] = [:]
    private var resolvedEndpoints: Set<NWEndpoint> = []
    private var lastPathFingerprint: PathFingerprint?
    private var hasLanPath: Bool = false
    private var isStarted: Bool = false
    private var isConnected: Bool = false

    init(client: LumaMobileClient) {
        self.client = client
    }

    deinit {
        pathMonitor?.cancel()
        browserRetryWorkItem?.cancel()
        browser?.cancel()
        for (_, conn) in activeProbes {
            conn.cancel()
        }
    }

    func start() {
        queue.async { [weak self] in
            guard let self, !self.isStarted else { return }
            self.isStarted = true
            self.startPathMonitor()
        }
    }

    func stop() {
        queue.async { [weak self] in
            guard let self, self.isStarted else { return }
            self.isStarted = false
            self.isConnected = false
            self.lastPathFingerprint = nil
            self.hasLanPath = false
            self.pathMonitor?.cancel()
            self.pathMonitor = nil
            self.stopBonjourBrowser()
        }
    }

    func setConnected(_ connected: Bool) {
        queue.async { [weak self] in
            guard let self, self.isConnected != connected else { return }
            self.isConnected = connected
            if connected {
                self.stopBonjourBrowser()
            } else if self.isStarted && self.hasLanPath {
                self.startBonjourBrowser()
            }
        }
    }

    private func stopBonjourBrowser() {
        browserGeneration &+= 1
        browserRetryWorkItem?.cancel()
        browserRetryWorkItem = nil
        browser?.cancel()
        browser = nil
        for (_, conn) in activeProbes {
            conn.cancel()
        }
        activeProbes.removeAll()
        resolvedEndpoints.removeAll()
    }

    private func scheduleBonjourRetry() {
        guard isStarted && hasLanPath && !isConnected && browser == nil else { return }
        browserRetryWorkItem?.cancel()
        let item = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.browserRetryWorkItem = nil
            guard self.isStarted && self.hasLanPath && !self.isConnected && self.browser == nil else {
                return
            }
            self.startBonjourBrowser()
        }
        browserRetryWorkItem = item
        queue.asyncAfter(deadline: .now() + 3.0, execute: item)
    }

    private func startPathMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let satisfied = (path.status == .satisfied)
            let lanUp = satisfied
                && (path.usesInterfaceType(.wifi) || path.usesInterfaceType(.wiredEthernet))
            let cellularUp = satisfied && path.usesInterfaceType(.cellular)
            let interfaces = Set(path.availableInterfaces.map(\.name))
            let lanInterfaces = Set(
                path.availableInterfaces
                    .filter { $0.type == .wifi || $0.type == .wiredEthernet }
                    .map(\.name)
            )
            let gateways = Set(path.gateways.map { "\($0)" })
            let nextFp = PathFingerprint(
                satisfied: satisfied,
                lanUp: lanUp,
                cellularUp: cellularUp,
                interfaces: interfaces,
                lanInterfaces: lanInterfaces,
                gateways: gateways
            )
            let prevFp = self.lastPathFingerprint
            let isInitial = (prevFp == nil)
            guard prevFp != nextFp else { return }
            let lanRouteChanged = (lanUp != self.hasLanPath)
                || (prevFp?.lanInterfaces != lanInterfaces)
                || (prevFp?.gateways != gateways)
            self.lastPathFingerprint = nextFp
            self.hasLanPath = lanUp

            if !isInitial {
                self.client.notifyNetworkChange(clearLanAddrs: !lanUp || lanRouteChanged)
            }
            if !lanUp {
                self.stopBonjourBrowser()
            } else if (isInitial || lanRouteChanged) && self.isStarted && !self.isConnected {
                self.stopBonjourBrowser()
                self.startBonjourBrowser()
            }
        }
        monitor.start(queue: queue)
        self.pathMonitor = monitor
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
            if case .failed = state {
                self.stopBonjourBrowser()
                self.scheduleBonjourRetry()
            }
        }

        browser.browseResultsChangedHandler = { [weak self] _, changes in
            guard let self, self.browserGeneration == gen else { return }
            for change in changes {
                switch change {
                case .removed(let result):
                    self.resolvedEndpoints.remove(result.endpoint)
                    if let existing = self.activeProbes.removeValue(forKey: result.endpoint) {
                        existing.cancel()
                    }
                case .added(let result), .changed(old: _, new: let result, flags: _):
                    self.resolvedEndpoints.remove(result.endpoint)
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
        guard !resolvedEndpoints.contains(endpoint),
              case .service(let serviceName, _, _, _) = endpoint
        else {
            return
        }

        if let prev = activeProbes.removeValue(forKey: endpoint) {
            prev.cancel()
        }

        let params = NWParameters.udp
        params.includePeerToPeer = true
        let conn = NWConnection(to: endpoint, using: params)
        activeProbes[endpoint] = conn

        conn.stateUpdateHandler = { [weak self, weak conn] state in
            guard let self, let conn else { return }
            switch state {
            case .ready:
                if let remoteEndpoint = conn.currentPath?.remoteEndpoint,
                   let socketAddr = formatLanSocketAddress(remoteEndpoint)
                {
                    self.resolvedEndpoints.insert(endpoint)
                    self.client.addLanAddr(hostEndpointId: serviceName, socketAddrsCsv: socketAddr)
                }
                conn.cancel()
                if self.activeProbes[endpoint] === conn {
                    self.activeProbes.removeValue(forKey: endpoint)
                }
            case .failed, .cancelled:
                if self.activeProbes[endpoint] === conn {
                    self.activeProbes.removeValue(forKey: endpoint)
                }
            default:
                break
            }
        }

        conn.start(queue: queue)
    }
}
