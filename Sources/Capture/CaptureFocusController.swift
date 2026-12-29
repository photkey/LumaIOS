import AVFoundation
import CoreGraphics
import CoreMedia
import Foundation
import LumaCore

/// Owns point-focus KVO convergence, bounded fallback scheduling, and focus control application.
/// All mutable state is confined to `CaptureEngine.configQueue` (plus `deinit` KVO cleanup).
final class CaptureFocusController: @unchecked Sendable {
    private(set) var activePointFocusTarget: CGPoint?
    private var lockedPointFocusPoi: CGPoint?
    private var pendingPointFocusRebalanceNs: Int64 = 0
    private var focusGeneration: UInt64 = 0
    private var pointFocusKvoToken: NSKeyValueObservation?
    private var pointFocusModeKvoToken: NSKeyValueObservation?
    private var pointFocusSawAdjusting: Bool = false
    private var pointFocusAdjustingEndedAt: TimeInterval?

    deinit {
        pointFocusKvoToken?.invalidate()
        pointFocusKvoToken = nil
        pointFocusModeKvoToken?.invalidate()
        pointFocusModeKvoToken = nil
    }

    var effectiveExposurePoi: CGPoint {
        activePointFocusTarget ?? lockedPointFocusPoi ?? CGPoint(x: 0.5, y: 0.5)
    }

    func deferExposureRebalanceIfFocusingLocked(targetExposureTimeNs: Int64) -> Bool {
        guard activePointFocusTarget != nil else { return false }
        pendingPointFocusRebalanceNs = targetExposureTimeNs
        return true
    }

    func resetLocked() {
        lockedPointFocusPoi = nil
        cancelActivePointFocusLocked()
    }

    private func cancelActivePointFocusLocked() {
        focusGeneration &+= 1
        activePointFocusTarget = nil
        pendingPointFocusRebalanceNs = 0
        pointFocusSawAdjusting = false
        pointFocusAdjustingEndedAt = nil
        pointFocusKvoToken?.invalidate()
        pointFocusKvoToken = nil
        pointFocusModeKvoToken?.invalidate()
        pointFocusModeKvoToken = nil
    }

    func triggerPointFocusLocked(
        engine: CaptureEngine,
        normXX10000: UInt16,
        normYX10000: UInt16
    ) {
        guard engine.desiredMode != .standby,
              engine.session.isRunning,
              let device = engine.currentInput?.device,
              device.isFocusPointOfInterestSupported,
              device.isFocusModeSupported(.autoFocus),
              device.isLockingFocusWithCustomLensPositionSupported
        else {
            return
        }

        let selection = engine.readSelectionSnapshot()
        let baseRot90 = engine.basePortraitRotation90(forLensId: device.uniqueID)
        let rawPt = mapNormalizedTapToSensorPoint(
            normXX10000: normXX10000,
            normYX10000: normYX10000,
            basePortraitRotation90: baseRot90,
            rotationAdjustmentDegrees: selection.rotationAdjustmentDegrees,
            mirrorHorizontal: selection.mirrorHorizontal
        )

        cancelActivePointFocusLocked()
        let gen = focusGeneration
        activePointFocusTarget = rawPt
        lockedPointFocusPoi = rawPt
        let shouldRebalanceAfterFocus = selection.exposureMode == .antiBlurAutoIso
            && device.isExposureModeSupported(.custom)
            && device.isExposureModeSupported(.continuousAutoExposure)
        if shouldRebalanceAfterFocus {
            // Defer `setExposureModeCustom` until single-shot AF completes so `AE_UPDATE_SUSPEND`
            // never stalls an in-flight PDAF `AF_FOCUS_NOW` sweep on the Wide lens.
            engine.exposureController.resetAntiBlurLockLocked(engine: engine)
            pendingPointFocusRebalanceNs = selection.exposureTimeNs > 0
                ? selection.exposureTimeNs
                : CaptureExposureController.defaultAntiBlurShutterNs
        }
        let initialLensPos = max(0.0, min(1.0, device.lensPosition))
        let deviceUniqueId = device.uniqueID
        let startedAt = ProcessInfo.processInfo.systemUptime
        let minStartupSettleSec = pointFocusStartupGraceSeconds(nominalFps: engine.currentFps)

        // KVO-driven focus convergence: triggers immediate post-settle check when PDAF/LiDAR
        // finishes adjusting or `focusMode` flips to `.locked` without continuous 45ms polling.
        pointFocusKvoToken = device.observe(\.isAdjustingFocus, options: [.new]) { [weak self, weak engine] observedDevice, change in
            let adjusting = change.newValue ?? observedDevice.isAdjustingFocus
            let changedAt = ProcessInfo.processInfo.systemUptime
            engine?.configQueue.async { [weak self, weak engine] in
                guard let self, let engine, self.focusGeneration == gen else { return }
                if adjusting {
                    self.pointFocusSawAdjusting = true
                    self.pointFocusAdjustingEndedAt = nil
                } else if self.pointFocusSawAdjusting {
                    self.pointFocusAdjustingEndedAt = changedAt
                    self.schedulePointFocusCheckLocked(
                        engine: engine,
                        deviceUniqueId: deviceUniqueId,
                        generation: gen,
                        startedAt: startedAt,
                        minStartupSettleSec: minStartupSettleSec,
                        lastLensPosition: initialLensPos,
                        delayMs: 42
                    )
                }
            }
        }
        pointFocusModeKvoToken = device.observe(\.focusMode, options: [.new]) { [weak self, weak engine] observedDevice, change in
            let lockedNow = (change.newValue ?? observedDevice.focusMode) == .locked
            guard lockedNow else { return }
            engine?.configQueue.async { [weak self, weak engine] in
                guard let self, let engine, self.focusGeneration == gen else { return }
                self.schedulePointFocusCheckLocked(
                    engine: engine,
                    deviceUniqueId: deviceUniqueId,
                    generation: gen,
                    startedAt: startedAt,
                    minStartupSettleSec: minStartupSettleSec,
                    lastLensPosition: initialLensPos,
                    delayMs: 45
                )
            }
        }

        do {
            try device.lockForConfiguration()
            if device.isSmoothAutoFocusSupported {
                device.isSmoothAutoFocusEnabled = false
            }
            device.focusPointOfInterest = rawPt
            device.focusMode = .autoFocus
            if selection.exposureMode != .manual,
               device.isExposurePointOfInterestSupported,
               device.isExposureModeSupported(.continuousAutoExposure)
            {
                if device.isLowLightBoostSupported {
                    device.automaticallyEnablesLowLightBoostWhenAvailable = CaptureExposureController.shouldEnableLowLightBoost(
                        exposureMode: selection.exposureMode,
                        supportsCustomExposure: device.isExposureModeSupported(.custom)
                    )
                }
                device.exposurePointOfInterest = rawPt
                device.exposureMode = .continuousAutoExposure
                let biasVal: Float = selection.exposureMode == .antiBlurAutoIso
                    ? 0.0
                    : Float(selection.exposureCompensation)
                let clampedBias = max(
                    device.minExposureTargetBias,
                    min(device.maxExposureTargetBias, biasVal)
                )
                device.setExposureTargetBias(clampedBias, completionHandler: nil)
            }
            device.unlockForConfiguration()
        } catch {
            resetLocked()
            return
        }

        // Bounded stationary / timeout fallback checks only if KVO did not already lock focus.
        schedulePointFocusCheckLocked(
            engine: engine,
            deviceUniqueId: deviceUniqueId,
            generation: gen,
            startedAt: startedAt,
            minStartupSettleSec: minStartupSettleSec,
            lastLensPosition: initialLensPos,
            delayMs: Int((max(minStartupSettleSec, 0.76) * 1000.0).rounded())
        )
        schedulePointFocusCheckLocked(
            engine: engine,
            deviceUniqueId: deviceUniqueId,
            generation: gen,
            startedAt: startedAt,
            minStartupSettleSec: minStartupSettleSec,
            lastLensPosition: initialLensPos,
            delayMs: 2020
        )
    }

    func applyFocusControlsLocked(
        device: AVCaptureDevice,
        selection: MediaSelection
    ) {
        if let activePt = activePointFocusTarget,
           device.isFocusPointOfInterestSupported,
           device.isFocusModeSupported(.autoFocus)
        {
            // Keep an in-flight point-focus scan intact across concurrent zoom/exposure/format updates.
            if device.focusMode != .autoFocus && device.focusMode != .locked {
                if device.isSmoothAutoFocusSupported {
                    device.isSmoothAutoFocusEnabled = false
                }
                device.focusPointOfInterest = activePt
                device.focusMode = .autoFocus
            }
        } else if selection.focusMode == .manual && device.isLockingFocusWithCustomLensPositionSupported {
            let normalizedMacro = max(0.0, min(1.0, Float(selection.focusDistanceMillidiopters) / 10_000.0))
            let lensPos = 1.0 - normalizedMacro
            device.setFocusModeLocked(lensPosition: lensPos, completionHandler: nil)
        } else if device.isFocusModeSupported(.continuousAutoFocus) {
            if device.isSmoothAutoFocusSupported {
                device.isSmoothAutoFocusEnabled = false
            }
            if device.isFocusPointOfInterestSupported {
                device.focusPointOfInterest = CGPoint(x: 0.5, y: 0.5)
            }
            device.focusMode = .continuousAutoFocus
        }
    }

    private func schedulePointFocusCheckLocked(
        engine: CaptureEngine,
        deviceUniqueId: String,
        generation: UInt64,
        startedAt: TimeInterval,
        minStartupSettleSec: Double,
        lastLensPosition: Float,
        delayMs: Int
    ) {
        engine.configQueue.asyncAfter(deadline: .now() + .milliseconds(max(1, delayMs))) { [weak self, weak engine] in
            guard let self, let engine, generation == self.focusGeneration else {
                return
            }
            guard engine.desiredMode != .standby,
                  engine.session.isRunning,
                  let device = engine.currentInput?.device,
                  device.uniqueID == deviceUniqueId
            else {
                self.resetLocked()
                return
            }

            let now = ProcessInfo.processInfo.systemUptime
            let adjustingNow = device.isAdjustingFocus
            if adjustingNow {
                self.pointFocusSawAdjusting = true
                self.pointFocusAdjustingEndedAt = nil
            } else if self.pointFocusSawAdjusting && self.pointFocusAdjustingEndedAt == nil {
                self.pointFocusAdjustingEndedAt = now
            }

            let lensPos = max(0.0, min(1.0, device.lensPosition))
            let lensDelta = abs(lensPos - lastLensPosition)
            let elapsed = now - startedAt
            let sinceEnded = self.pointFocusAdjustingEndedAt.map { max(0.0, now - $0) }
            let decision = evaluatePointFocusConvergence(
                isAdjustingNow: adjustingNow,
                sawAdjusting: self.pointFocusSawAdjusting,
                deviceFocusLocked: device.focusMode == .locked,
                elapsedSec: elapsed,
                sinceAdjustingEndedSec: sinceEnded,
                lensPositionDelta: lensDelta,
                minStartupSettleSec: minStartupSettleSec
            )

            if decision == .keepWaiting {
                // Only re-check briefly when `isAdjustingFocus` already finished and we are merely
                // waiting for `lensPositionDelta <= 0.004` / `modeConfirmed` mechanical settle.
                if !adjustingNow && (self.pointFocusSawAdjusting || device.focusMode == .locked) {
                    self.schedulePointFocusCheckLocked(
                        engine: engine,
                        deviceUniqueId: deviceUniqueId,
                        generation: generation,
                        startedAt: startedAt,
                        minStartupSettleSec: minStartupSettleSec,
                        lastLensPosition: lensPos,
                        delayMs: 45
                    )
                }
                return
            }

            let pendingRebalanceNs = self.pendingPointFocusRebalanceNs
            if decision == .fallbackContinuousAutoFocus {
                self.lockedPointFocusPoi = nil
            }
            self.cancelActivePointFocusLocked()
            defer {
                self.startDeferredPointFocusRebalanceIfNeededLocked(
                    engine: engine,
                    device: device,
                    pendingTargetNs: pendingRebalanceNs
                )
            }

            switch decision {
            case .keepWaiting:
                return

            case .fallbackContinuousAutoFocus:
                let sel = engine.readSelectionSnapshot()
                do {
                    try device.lockForConfiguration()
                    if device.isFocusModeSupported(.continuousAutoFocus) {
                        if device.isSmoothAutoFocusSupported {
                            device.isSmoothAutoFocusEnabled = false
                        }
                        if device.isFocusPointOfInterestSupported {
                            device.focusPointOfInterest = CGPoint(x: 0.5, y: 0.5)
                        }
                        device.focusMode = .continuousAutoFocus
                    }
                    if sel.exposureMode != .manual,
                       device.isExposurePointOfInterestSupported,
                       device.isExposureModeSupported(.continuousAutoExposure)
                    {
                        device.exposurePointOfInterest = CGPoint(x: 0.5, y: 0.5)
                    }
                    device.unlockForConfiguration()
                } catch {
                    return
                }
                engine.publishFocusSelectionLocked(mode: .auto, distanceMd: 0)

            case .lockCurrentLensPosition:
                do {
                    try device.lockForConfiguration()
                    device.setFocusModeLocked(lensPosition: lensPos, completionHandler: nil)
                    device.unlockForConfiguration()
                } catch {
                    return
                }

                let lockedMd = Int32(((1.0 - lensPos) * 10_000.0).rounded())
                engine.publishFocusSelectionLocked(mode: .manual, distanceMd: max(0, min(10_000, lockedMd)))
            }
        }
    }

    private func startDeferredPointFocusRebalanceIfNeededLocked(
        engine: CaptureEngine,
        device: AVCaptureDevice,
        pendingTargetNs: Int64
    ) {
        let selection = engine.readSelectionSnapshot()
        guard pendingTargetNs > 0,
              engine.desiredMode != .standby,
              engine.session.isRunning,
              selection.exposureMode == .antiBlurAutoIso,
              device.isExposureModeSupported(.custom),
              device.isExposureModeSupported(.continuousAutoExposure)
        else {
            return
        }
        let targetNs = selection.exposureTimeNs > 0 ? selection.exposureTimeNs : pendingTargetNs
        let frameDur = engine.currentAppliedFrameDuration.isValid
            ? engine.currentAppliedFrameDuration
            : CMTime(value: 1, timescale: CMTimeScale(max(1, engine.currentFps)))
        engine.exposureController.scheduleRebalanceLocked(
            engine: engine,
            device: device,
            targetExposureTimeNs: targetNs,
            frameDuration: frameDur
        )
    }
}
