import AVFoundation
import CoreMedia
import Foundation
import LumaCore

/// Owns anti-blur exposure rebalance KVO/scheduling, matched exposure calculation, subject-area
/// auto-rebalance, and hardware exposure control application.
/// All mutable state is confined to `CaptureEngine.configQueue` (plus `deinit` KVO cleanup).
final class CaptureExposureController: @unchecked Sendable {
    static let defaultAntiBlurShutterNs: Int64 = 3_333_333

    private var lockedAntiBlurShutterNs: Int64 = 0
    private var lockedAntiBlurIso: Float = 0
    private var lockedExposureTargetOffset: Float = 0
    private var meteredAeExposureNs: Double = 0
    private var meteredAeIso: Double = 0
    private var rebalanceGeneration: UInt64 = 0
    private var exposureAdjustKvoToken: NSKeyValueObservation?
    private var whiteBalanceAdjustKvoToken: NSKeyValueObservation?
    private var exposureRebalanceInFlightDeviceId: String?
    private var exposureRebalanceTargetNs: Int64 = 0
    private var exposureRebalanceFrameDuration: CMTime = CMTime(value: 1, timescale: 60)
    private var exposureRebalanceStartedAt: TimeInterval = 0
    private var exposureRebalanceSawAdjusting: Bool = false
    private var lastSubjectAreaRebalanceAt: TimeInterval = 0

    deinit {
        exposureAdjustKvoToken?.invalidate()
        exposureAdjustKvoToken = nil
        whiteBalanceAdjustKvoToken?.invalidate()
        whiteBalanceAdjustKvoToken = nil
    }

    static func shouldEnableLowLightBoost(
        exposureMode: ExposureMode,
        supportsCustomExposure: Bool
    ) -> Bool {
        exposureMode == .auto || !supportsCustomExposure
    }

    static func exposureDurationBounds(
        device: AVCaptureDevice,
        frameDuration: CMTime
    ) -> (min: CMTime, max: CMTime) {
        let minDur = device.activeFormat.minExposureDuration
        let videoCeiling = CMTimeMinimum(frameDuration, CMTime(value: 1, timescale: 30))
        let maxDur = CMTimeMaximum(minDur, CMTimeMinimum(device.activeFormat.maxExposureDuration, videoCeiling))
        return (minDur, maxDur)
    }

    static func solveMatchedExposure(
        device: AVCaptureDevice,
        frameDuration: CMTime,
        aeExposureNs: Double,
        aeIso: Double,
        targetExposureTimeNs: Int64,
        antibandingMode: AntibandingMode
    ) -> (Int64, Float) {
        let (minDur, maxDur) = exposureDurationBounds(device: device, frameDuration: frameDuration)
        let minExpNs = max(1_000, CaptureEngine.safeDurationNs(minDur, fallback: 100_000))
        let maxExpNs = max(minExpNs, CaptureEngine.safeDurationNs(maxDur, fallback: 33_333_333))
        let mode: LumaCore.ExposureAntibanding = switch antibandingMode {
        case .off: .off
        case .hz60: .hz60
        case .auto, .hz50: .hz50
        }
        let maxIso = device.activeFormat.maxISO
        let matched = solveMatchedExposureParams(
            aeExposureNs: aeExposureNs,
            aeIso: aeIso,
            targetExposureTimeNs: targetExposureTimeNs,
            minExposureNs: minExpNs,
            maxExposureNs: maxExpNs,
            minIso: device.activeFormat.minISO,
            maxIso: maxIso,
            analogMaxIso: maxIso,
            antibanding: mode
        )
        return (matched.exposureTimeNs, matched.iso)
    }

    private func anchorExposureInputsLocked() -> (aeExpNs: Double, aeIso: Double) {
        if meteredAeExposureNs > 0 && meteredAeIso > 0 {
            return (meteredAeExposureNs, meteredAeIso)
        }
        return (Double(lockedAntiBlurShutterNs), Double(lockedAntiBlurIso))
    }

    private func invalidateKvoLocked() {
        exposureAdjustKvoToken?.invalidate()
        exposureAdjustKvoToken = nil
        whiteBalanceAdjustKvoToken?.invalidate()
        whiteBalanceAdjustKvoToken = nil
        exposureRebalanceInFlightDeviceId = nil
    }

    func resetAntiBlurLockLocked(engine: CaptureEngine) {
        rebalanceGeneration &+= 1
        invalidateKvoLocked()
        lockedAntiBlurShutterNs = 0
        lockedAntiBlurIso = 0
        lockedExposureTargetOffset = 0
        meteredAeExposureNs = 0
        meteredAeIso = 0
        engine.setLockedHalfExposureUs(0)
    }

    func reconcileMediaSelectionLocked(
        engine: CaptureEngine,
        previousSelection: MediaSelection,
        nextSelection: MediaSelection,
        device: AVCaptureDevice?,
        frameDuration: CMTime
    ) {
        if nextSelection.exposureMode != .antiBlurAutoIso
            || previousSelection.exposureMode != .antiBlurAutoIso
            || nextSelection.lensId != previousSelection.lensId
        {
            resetAntiBlurLockLocked(engine: engine)
        } else if lockedAntiBlurIso > 0,
                  lockedAntiBlurShutterNs > 0,
                  (nextSelection.exposureTimeNs != previousSelection.exposureTimeNs
                      || nextSelection.antibandingMode != previousSelection.antibandingMode),
                  let device
        {
            let anchor = anchorExposureInputsLocked()
            let (newSh, newIso) = Self.solveMatchedExposure(
                device: device,
                frameDuration: frameDuration,
                aeExposureNs: anchor.aeExpNs,
                aeIso: anchor.aeIso,
                targetExposureTimeNs: nextSelection.exposureTimeNs,
                antibandingMode: nextSelection.antibandingMode
            )
            lockedAntiBlurShutterNs = newSh
            lockedAntiBlurIso = newIso
        } else if exposureRebalanceInFlightDeviceId == nextSelection.lensId,
                  nextSelection.exposureMode == .antiBlurAutoIso
        {
            exposureRebalanceTargetNs = nextSelection.exposureTimeNs > 0
                ? nextSelection.exposureTimeNs
                : Self.defaultAntiBlurShutterNs
        }
    }

    func rebalanceLocked(engine: CaptureEngine, targetExposureTimeNs: Int64) {
        engine.capabilitiesLock.lock()
        let fallbackNs = engine.cachedCapabilities.currentSelection.exposureTimeNs
        let targetNs: Int64 = if targetExposureTimeNs > 0 {
            targetExposureTimeNs
        } else if fallbackNs > 0 {
            fallbackNs
        } else {
            Self.defaultAntiBlurShutterNs
        }
        engine.cachedCapabilities.currentSelection.exposureMode = .antiBlurAutoIso
        engine.cachedCapabilities.currentSelection.exposureTimeNs = targetNs
        engine.cachedCapabilities.currentSelection.sensitivityIso = 0
        engine.capabilitiesLock.unlock()
        resetAntiBlurLockLocked(engine: engine)

        guard engine.desiredMode != .standby,
              engine.session.isRunning,
              let device = engine.currentInput?.device,
              device.isExposureModeSupported(.custom),
              device.isExposureModeSupported(.continuousAutoExposure)
        else {
            return
        }

        let frameDur = CMTime(value: 1, timescale: CMTimeScale(max(1, engine.currentFps)))
        do {
            try device.lockForConfiguration()
            if device.isLowLightBoostSupported {
                // Keep low-light boost off during anti-blur EV metering so measured exposureDuration * iso
                // matches the unboosted custom exposure locked immediately afterward.
                device.automaticallyEnablesLowLightBoostWhenAvailable = false
            }
            if device.isExposurePointOfInterestSupported {
                device.exposurePointOfInterest = engine.focusController.effectiveExposurePoi
            }
            device.exposureMode = .continuousAutoExposure
            device.setExposureTargetBias(0.0, completionHandler: nil)
            if device.isWhiteBalanceModeSupported(.continuousAutoWhiteBalance) {
                device.whiteBalanceMode = .continuousAutoWhiteBalance
            }
            device.unlockForConfiguration()
            if !engine.focusController.deferExposureRebalanceIfFocusingLocked(targetExposureTimeNs: targetNs) {
                scheduleRebalanceLocked(
                    engine: engine,
                    device: device,
                    targetExposureTimeNs: targetNs,
                    frameDuration: engine.currentAppliedFrameDuration.isValid
                        ? engine.currentAppliedFrameDuration
                        : frameDur
                )
            }
        } catch {
            // Keep existing device state if lock transiently fails
        }
    }

    func handleSubjectAreaDidChangeLocked(
        engine: CaptureEngine,
        senderUniqueId: String?
    ) {
        let now = ProcessInfo.processInfo.systemUptime
        let selection = engine.readSelectionSnapshot()
        guard engine.desiredMode == .live,
              engine.session.isRunning,
              selection.exposureMode == .antiBlurAutoIso,
              lockedAntiBlurIso > 0,
              now - lastSubjectAreaRebalanceAt >= 3.0,
              let device = engine.currentInput?.device,
              senderUniqueId == nil || senderUniqueId == device.uniqueID,
              abs(device.exposureTargetOffset - lockedExposureTargetOffset) >= 0.80
        else {
            return
        }
        lastSubjectAreaRebalanceAt = now
        rebalanceLocked(engine: engine, targetExposureTimeNs: selection.exposureTimeNs)
    }

    func computeLockedHalfExposureUs(
        device: AVCaptureDevice,
        selection: MediaSelection,
        frameDuration: CMTime
    ) -> Int64 {
        guard device.isExposureModeSupported(.custom) else { return 0 }
        let isAntiBlurLocked = selection.exposureMode == .antiBlurAutoIso
            && lockedAntiBlurIso > 0
            && lockedAntiBlurShutterNs > 0
        guard selection.exposureMode == .manual || isAntiBlurLocked else { return 0 }
        let (minDur, maxDur) = Self.exposureDurationBounds(device: device, frameDuration: frameDuration)
        let appliedNs = isAntiBlurLocked ? lockedAntiBlurShutterNs : selection.exposureTimeNs
        let reqNs = appliedNs > 0 ? appliedNs : Self.defaultAntiBlurShutterNs
        let reqDur = CMTime(value: max(1, reqNs), timescale: 1_000_000_000)
        let clampedDur = CMTimeMaximum(minDur, CMTimeMinimum(maxDur, reqDur))
        let sec = CMTimeGetSeconds(clampedDur)
        guard sec.isFinite, sec > 0 else { return 0 }
        return max(1, Int64((sec * 500_000.0).rounded()))
    }

    func updateLockedHalfExposureMetaLocked(
        engine: CaptureEngine,
        device: AVCaptureDevice,
        selection: MediaSelection,
        frameDuration: CMTime
    ) {
        let halfUs = computeLockedHalfExposureUs(
            device: device,
            selection: selection,
            frameDuration: frameDuration
        )
        engine.setLockedHalfExposureUs(halfUs)
    }

    func rescaleSameLensAntiBlurExposureLocked(
        engine: CaptureEngine,
        device: AVCaptureDevice,
        selection: MediaSelection,
        previousLensId: String,
        frameDuration: CMTime
    ) {
        guard selection.exposureMode == .antiBlurAutoIso else { return }
        if !previousLensId.isEmpty && previousLensId != device.uniqueID {
            resetAntiBlurLockLocked(engine: engine)
            return
        }
        if lockedAntiBlurIso > 0 && lockedAntiBlurShutterNs > 0 {
            let targetNs = selection.exposureTimeNs > 0
                ? selection.exposureTimeNs
                : Self.defaultAntiBlurShutterNs
            let anchor = anchorExposureInputsLocked()
            let (newSh, newIso) = Self.solveMatchedExposure(
                device: device,
                frameDuration: frameDuration,
                aeExposureNs: anchor.aeExpNs,
                aeIso: anchor.aeIso,
                targetExposureTimeNs: targetNs,
                antibandingMode: selection.antibandingMode
            )
            lockedAntiBlurShutterNs = newSh
            lockedAntiBlurIso = newIso
        } else if exposureRebalanceInFlightDeviceId == device.uniqueID {
            exposureRebalanceFrameDuration = frameDuration
        }
    }

    func applyExposureControlsLocked(
        engine: CaptureEngine,
        device: AVCaptureDevice,
        selection: MediaSelection,
        frameDuration: CMTime
    ) {
        device.isSubjectAreaChangeMonitoringEnabled = (selection.exposureMode == .antiBlurAutoIso)
        if device.isWhiteBalanceModeSupported(.continuousAutoWhiteBalance) {
            device.whiteBalanceMode = .continuousAutoWhiteBalance
        }

        let supportsCustomExposure = device.isExposureModeSupported(.custom)
        let isAntiBlurLocked = selection.exposureMode == .antiBlurAutoIso
            && lockedAntiBlurIso > 0
            && lockedAntiBlurShutterNs > 0
        let lockFixedShutter = (selection.exposureMode == .manual || isAntiBlurLocked)
            && supportsCustomExposure

        if device.isLowLightBoostSupported {
            device.automaticallyEnablesLowLightBoostWhenAvailable = Self.shouldEnableLowLightBoost(
                exposureMode: selection.exposureMode,
                supportsCustomExposure: supportsCustomExposure
            )
        }

        if lockFixedShutter {
            let fmtMinIso = device.activeFormat.minISO
            let fmtMaxIso = max(fmtMinIso, device.activeFormat.maxISO)
            let (minDur, maxDur) = Self.exposureDurationBounds(device: device, frameDuration: frameDuration)
            let appliedNs = isAntiBlurLocked ? lockedAntiBlurShutterNs : selection.exposureTimeNs
            let reqNs = appliedNs > 0 ? appliedNs : Self.defaultAntiBlurShutterNs
            let reqDur = CMTime(value: max(1, reqNs), timescale: 1_000_000_000)
            let clampedDur = CMTimeMaximum(minDur, CMTimeMinimum(maxDur, reqDur))
            let appliedIso = isAntiBlurLocked ? lockedAntiBlurIso : Float(selection.sensitivityIso)
            let clampedIso = max(fmtMinIso, min(fmtMaxIso, appliedIso))
            device.setExposureModeCustom(duration: clampedDur, iso: clampedIso, completionHandler: nil)
        } else if device.isExposureModeSupported(.continuousAutoExposure) {
            if device.isExposurePointOfInterestSupported {
                device.exposurePointOfInterest = engine.focusController.effectiveExposurePoi
            }
            device.exposureMode = .continuousAutoExposure
            let biasVal: Float = selection.exposureMode == .antiBlurAutoIso
                ? 0.0
                : Float(selection.exposureCompensation)
            let clampedBias = max(
                device.minExposureTargetBias,
                min(device.maxExposureTargetBias, biasVal)
            )
            device.setExposureTargetBias(clampedBias, completionHandler: nil)
            if selection.exposureMode == .antiBlurAutoIso && supportsCustomExposure {
                let targetNs: Int64 = selection.exposureTimeNs > 0
                    ? selection.exposureTimeNs
                    : Self.defaultAntiBlurShutterNs
                if !engine.focusController.deferExposureRebalanceIfFocusingLocked(targetExposureTimeNs: targetNs) {
                    scheduleRebalanceLocked(
                        engine: engine,
                        device: device,
                        targetExposureTimeNs: targetNs,
                        frameDuration: frameDuration
                    )
                }
            }
        }
    }

    func scheduleRebalanceLocked(
        engine: CaptureEngine,
        device: AVCaptureDevice,
        targetExposureTimeNs: Int64,
        frameDuration: CMTime
    ) {
        let deviceUniqueId = device.uniqueID
        if exposureRebalanceInFlightDeviceId == deviceUniqueId {
            exposureRebalanceTargetNs = targetExposureTimeNs
            exposureRebalanceFrameDuration = frameDuration
            return
        }

        invalidateKvoLocked()
        rebalanceGeneration &+= 1
        let gen = rebalanceGeneration
        let startedAt = ProcessInfo.processInfo.systemUptime
        exposureRebalanceInFlightDeviceId = deviceUniqueId
        exposureRebalanceTargetNs = targetExposureTimeNs
        exposureRebalanceFrameDuration = frameDuration
        exposureRebalanceStartedAt = startedAt
        exposureRebalanceSawAdjusting = device.isAdjustingExposure || device.isAdjustingWhiteBalance

        let handleKvoSignal: @Sendable (Bool) -> Void = { [weak self, weak engine] adjusting in
            engine?.configQueue.async { [weak self, weak engine] in
                guard let self,
                      let engine,
                      self.rebalanceGeneration == gen,
                      let dev = engine.currentInput?.device,
                      dev.uniqueID == deviceUniqueId
                else {
                    return
                }
                if adjusting {
                    self.exposureRebalanceSawAdjusting = true
                } else if !dev.isAdjustingExposure && !dev.isAdjustingWhiteBalance {
                    // Brief 24ms settle after KVO quiet transition ensures `exposureDuration` & `iso`
                    // reflect the final converged frame before locking custom exposure.
                    engine.configQueue.asyncAfter(deadline: .now() + .milliseconds(24)) { [weak self, weak engine] in
                        guard let self, let engine else { return }
                        self.tryCommitRebalanceLocked(
                            engine: engine,
                            deviceUniqueId: deviceUniqueId,
                            generation: gen,
                            forceOnTimeout: false
                        )
                    }
                }
            }
        }

        exposureAdjustKvoToken = device.observe(\.isAdjustingExposure, options: [.new]) { observed, change in
            handleKvoSignal(change.newValue ?? observed.isAdjustingExposure)
        }
        whiteBalanceAdjustKvoToken = device.observe(\.isAdjustingWhiteBalance, options: [.new]) { observed, change in
            handleKvoSignal(change.newValue ?? observed.isAdjustingWhiteBalance)
        }

        // Stationary fallback (+120ms) when scene brightness was already converged (no KVO edge),
        // plus a bounded +1250ms ceiling for continuously moving lighting.
        engine.configQueue.asyncAfter(deadline: .now() + .milliseconds(120)) { [weak self, weak engine] in
            guard let self, let engine else { return }
            self.tryCommitRebalanceLocked(
                engine: engine,
                deviceUniqueId: deviceUniqueId,
                generation: gen,
                forceOnTimeout: false
            )
        }
        engine.configQueue.asyncAfter(deadline: .now() + .milliseconds(1250)) { [weak self, weak engine] in
            guard let self, let engine else { return }
            self.tryCommitRebalanceLocked(
                engine: engine,
                deviceUniqueId: deviceUniqueId,
                generation: gen,
                forceOnTimeout: true
            )
        }
    }

    private func tryCommitRebalanceLocked(
        engine: CaptureEngine,
        deviceUniqueId: String,
        generation: UInt64,
        forceOnTimeout: Bool
    ) {
        guard generation == rebalanceGeneration,
              engine.desiredMode != .standby,
              engine.session.isRunning,
              let device = engine.currentInput?.device,
              device.uniqueID == deviceUniqueId
        else {
            return
        }

        if engine.focusController.deferExposureRebalanceIfFocusingLocked(
            targetExposureTimeNs: exposureRebalanceTargetNs
        ) {
            invalidateKvoLocked()
            return
        }

        let adjustingNow = device.isAdjustingExposure || device.isAdjustingWhiteBalance
        if adjustingNow {
            exposureRebalanceSawAdjusting = true
            if !forceOnTimeout {
                return
            }
        }

        let elapsed = ProcessInfo.processInfo.systemUptime - exposureRebalanceStartedAt
        if !forceOnTimeout && !exposureRebalanceSawAdjusting && elapsed < 0.11 {
            return
        }

        let rawExpSec = CMTimeGetSeconds(device.exposureDuration)
        let aeExpNs = (rawExpSec.isFinite && rawExpSec > 0)
            ? max(10_000.0, rawExpSec * 1_000_000_000.0)
            : 8_333_333.0
        let rawIso = Double(device.iso)
        let aeIso = (rawIso.isFinite && rawIso > 0) ? max(1.0, rawIso) : 100.0

        let frameDuration = exposureRebalanceFrameDuration
        let targetExposureTimeNs = exposureRebalanceTargetNs
        let selection = engine.readSelectionSnapshot()
        let (lockedShutterNs, lockedIso) = Self.solveMatchedExposure(
            device: device,
            frameDuration: frameDuration,
            aeExposureNs: aeExpNs,
            aeIso: aeIso,
            targetExposureTimeNs: targetExposureTimeNs,
            antibandingMode: selection.antibandingMode
        )

        let (minDur, maxDur) = Self.exposureDurationBounds(device: device, frameDuration: frameDuration)
        let lockedDur = CMTimeMaximum(
            minDur,
            CMTimeMinimum(maxDur, CMTime(value: lockedShutterNs, timescale: 1_000_000_000))
        )
        do {
            try device.lockForConfiguration()
            if device.isLowLightBoostSupported {
                device.automaticallyEnablesLowLightBoostWhenAvailable = false
            }
            device.setExposureModeCustom(duration: lockedDur, iso: lockedIso, completionHandler: nil)
            device.unlockForConfiguration()
        } catch {
            return
        }

        rebalanceGeneration &+= 1
        invalidateKvoLocked()
        meteredAeExposureNs = aeExpNs
        meteredAeIso = aeIso
        lockedAntiBlurShutterNs = lockedShutterNs
        lockedAntiBlurIso = lockedIso
        lockedExposureTargetOffset = device.exposureTargetOffset
        updateLockedHalfExposureMetaLocked(
            engine: engine,
            device: device,
            selection: selection,
            frameDuration: frameDuration
        )
    }
}
