import Foundation
import Network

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
