import Foundation

enum ExposureAntibanding: Sendable {
    case off
    case hz50
    case hz60
}

func solveMatchedExposureParams(
    minExpNs: Int64,
    maxExpNs: Int64,
    minIso fmtMinIso: Float,
    maxIso rawMaxIso: Float,
    aeExposureNs: Double,
    aeIso: Double,
    targetExposureTimeNs: Int64,
    antibanding: ExposureAntibanding
) -> (Int64, Float) {
    let safeMinExpNs = max(1, minExpNs)
    let clampedMaxExpNs = max(safeMinExpNs, maxExpNs)
    let clampedTargetNs = min(clampedMaxExpNs, max(safeMinExpNs, targetExposureTimeNs))

    let safeFmtMinIso: Float = fmtMinIso.isFinite ? max(1.0, fmtMinIso) : 50.0
    let safeFmtMaxIso: Float = rawMaxIso.isFinite ? max(safeFmtMinIso, rawMaxIso) : max(safeFmtMinIso, 3200.0)
    let minIso = Double(safeFmtMinIso)
    let maxIso = max(minIso, Double(safeFmtMaxIso))

    let safeAeExpNs = aeExposureNs.isFinite ? max(1.0, aeExposureNs) : Double(clampedTargetNs)
    let safeAeIso = aeIso.isFinite ? max(1.0, aeIso) : minIso
    let totalEv = safeAeExpNs * safeAeIso
    let rawIso = totalEv / Double(clampedTargetNs)

    func clampNs(_ raw: Double, lo: Int64, hi: Int64) -> Int64 {
        let loD = Double(lo)
        let hiD = Double(hi)
        guard !raw.isNaN else { return lo }
        if raw <= loD { return lo }
        if raw >= hiD { return hi }
        let rounded = raw.rounded()
        if rounded >= hiD { return hi }
        if rounded <= loD { return lo }
        return Int64(rounded)
    }

    func clampIso(_ raw: Double) -> Float {
        guard raw.isFinite else { return safeFmtMaxIso }
        return max(safeFmtMinIso, min(safeFmtMaxIso, Float(raw)))
    }

    if rawIso < minIso {
        let fasterNs = clampNs(totalEv / minIso, lo: safeMinExpNs, hi: clampedTargetNs)
        return (fasterNs, safeFmtMinIso)
    }

    if clampedTargetNs <= 2_000_000 {
        return (clampedTargetNs, clampIso(rawIso))
    }

    let shortShutterKneeIso = max(minIso, min(2_000.0, maxIso * 0.625))
    if clampedTargetNs <= 4_200_000 && rawIso <= shortShutterKneeIso {
        return (clampedTargetNs, clampIso(min(shortShutterKneeIso, rawIso)))
    }

    let cycle1IsoCap = max(shortShutterKneeIso, min(4_800.0, maxIso))
    if antibanding == .off {
        let dcShutterNs = clampNs(totalEv / cycle1IsoCap, lo: clampedTargetNs, hi: clampedMaxExpNs)
        return (dcShutterNs, clampIso(totalEv / Double(dcShutterNs)))
    }

    let rawCycles: [Int64] = if antibanding == .hz60 {
        [8_333_333, 16_666_667, 25_000_000, 33_333_333]
    } else {
        [10_000_000, 20_000_000, 30_000_000]
    }
    let minCycleNs = max(clampedTargetNs, rawCycles[0])
    let cycles = rawCycles.filter { $0 >= minCycleNs && $0 <= clampedMaxExpNs }
    if let firstCycle = cycles.first, let longestCycle = cycles.last {
        let isoAtFirst = totalEv / Double(firstCycle)
        if isoAtFirst <= cycle1IsoCap {
            return (firstCycle, clampIso(isoAtFirst))
        }
        for cycleNs in cycles.dropFirst() {
            let isoAtCycle = totalEv / Double(cycleNs)
            if isoAtCycle <= maxIso {
                return (cycleNs, clampIso(isoAtCycle))
            }
        }
        let relaxedNs = clampNs(totalEv / maxIso, lo: longestCycle, hi: clampedMaxExpNs)
        return (relaxedNs, clampIso(totalEv / Double(relaxedNs)))
    }

    let fallbackNs = clampNs(totalEv / maxIso, lo: clampedTargetNs, hi: clampedMaxExpNs)
    return (fallbackNs, clampIso(totalEv / Double(fallbackNs)))
}
