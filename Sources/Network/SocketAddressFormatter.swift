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

private func resolveCellularRadioAccess(_ radioAccessTechnology: String?) -> ResolvedNetworkAccess {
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

func resolveNetworkAccess(
    satisfied: Bool,
    usesWiredEthernet: Bool,
    usesWifi: Bool,
    usesCellular: Bool,
    radioAccessTechnology: String?,
    usingCellularBackupRelay: Bool = false
) -> ResolvedNetworkAccess {
    if usingCellularBackupRelay {
        return resolveCellularRadioAccess(radioAccessTechnology)
    }
    guard satisfied else { return .unknown }
    if usesWiredEthernet { return .ethernet }
    if usesWifi { return .wifi }
    guard usesCellular else { return .unknown }
    return resolveCellularRadioAccess(radioAccessTechnology)
}

func shouldBrowseLanService(
    isStarted: Bool,
    hasLanPath: Bool,
    isConnected: Bool,
    isLanPath: Bool
) -> Bool {
    isStarted && hasLanPath && (!isConnected || !isLanPath)
}

func parseUdpRelayHostPort(_ raw: String) -> (host: NWEndpoint.Host, port: NWEndpoint.Port)? {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty, trimmed.lowercased() != "disabled" else {
        return nil
    }
    let hostPart: Substring
    let portPart: Substring
    if trimmed.hasPrefix("[") {
        guard let closeBracket = trimmed.range(of: "]:") else { return nil }
        hostPart = trimmed[trimmed.index(after: trimmed.startIndex)..<closeBracket.lowerBound]
        portPart = trimmed[closeBracket.upperBound...]
    } else {
        guard let colon = trimmed.lastIndex(of: ":") else { return nil }
        hostPart = trimmed[..<colon]
        portPart = trimmed[trimmed.index(after: colon)...]
        if hostPart.contains(":") { return nil }
    }
    guard !hostPart.isEmpty,
          let portNum = UInt16(portPart),
          portNum > 0,
          let port = NWEndpoint.Port(rawValue: portNum)
    else {
        return nil
    }
    return (NWEndpoint.Host(String(hostPart)), port)
}

private func formatRoutableIp<T: IPAddress>(_ addr: T) -> String? {
    if addr.isLoopback || addr.isLinkLocal || addr.isMulticast || addr.rawValue.allSatisfy({ $0 == 0 }) {
        return nil
    }
    let text = "\(addr)"
    return text.split(separator: "%", maxSplits: 1).first.map(String.init) ?? text
}

func formatLanSocketAddress(_ endpoint: NWEndpoint) -> String? {
    guard case .hostPort(let host, let port) = endpoint, port.rawValue > 0 else {
        return nil
    }
    switch host {
    case .ipv4(let addr):
        guard let ip = formatRoutableIp(addr) else { return nil }
        return "\(ip):\(port.rawValue)"
    case .ipv6(let addr):
        guard let ip = formatRoutableIp(addr) else { return nil }
        return "[\(ip)]:\(port.rawValue)"
    case .name:
        return nil
    @unknown default:
        return nil
    }
}

func formatLanSocketAddressesCsv(_ endpoints: [NWEndpoint]) -> String? {
    var seen: Set<String> = []
    var ordered: [String] = []
    for ep in endpoints {
        if let formatted = formatLanSocketAddress(ep), seen.insert(formatted).inserted {
            ordered.append(formatted)
        }
    }
    return ordered.isEmpty ? nil : ordered.joined(separator: ",")
}
