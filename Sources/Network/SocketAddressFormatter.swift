import Foundation
import Network

enum ResolvedNetworkAccess: UInt8, Equatable, Sendable {
    case unknown = 0
    case wifi = 1
    case ethernet = 2
    case cellular5g = 3
    case cellular4g = 4
    case cellular3g = 5
}

func resolveNetworkAccess(
    satisfied: Bool,
    usesWiredEthernet: Bool,
    usesWifi: Bool,
    usesCellular: Bool,
    radioAccessTechnology: String?
) -> ResolvedNetworkAccess {
    guard satisfied else { return .unknown }
    if usesWiredEthernet { return .ethernet }
    if usesWifi { return .wifi }
    guard usesCellular else { return .unknown }
    switch radioAccessTechnology {
    case "CTRadioAccessTechnologyNR", "CTRadioAccessTechnologyNRNSA":
        return .cellular5g
    case "CTRadioAccessTechnologyLTE":
        return .cellular4g
    case "CTRadioAccessTechnologyWCDMA",
         "CTRadioAccessTechnologyHSDPA",
         "CTRadioAccessTechnologyHSUPA",
         "CTRadioAccessTechnologyCDMAEVDORev0",
         "CTRadioAccessTechnologyCDMAEVDORevA",
         "CTRadioAccessTechnologyCDMAEVDORevB",
         "CTRadioAccessTechnologyeHRPD":
        return .cellular3g
    default:
        return .unknown
    }
}

func formatLanSocketAddress(_ endpoint: NWEndpoint) -> String? {
    guard case .hostPort(let host, let port) = endpoint, port.rawValue > 0 else {
        return nil
    }
    switch host {
    case .ipv4(let addr):
        if addr.isLoopback || addr.isLinkLocal || addr.isMulticast || addr.rawValue.allSatisfy({ $0 == 0 }) {
            return nil
        }
        let raw = "\(addr)".split(separator: "%", maxSplits: 1).first.map(String.init) ?? "\(addr)"
        return "\(raw):\(port.rawValue)"
    case .ipv6(let addr):
        if addr.isLoopback || addr.isLinkLocal || addr.isMulticast || addr.rawValue.allSatisfy({ $0 == 0 }) {
            return nil
        }
        let raw = "\(addr)".split(separator: "%", maxSplits: 1).first.map(String.init) ?? "\(addr)"
        return "[\(raw)]:\(port.rawValue)"
    case .name:
        return nil
    @unknown default:
        return nil
    }
}
