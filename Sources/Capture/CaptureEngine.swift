import AVFoundation
import CoreMedia
import CoreVideo
import Foundation
import LumaCore

/// Zero-copy local preview frame sink decoupled from `AVCaptureSession`.
/// Enqueues raw NV12 `CMSampleBuffer` frames directly onto an `AVSampleBufferVideoRenderer`
/// without mutating the running `AVCaptureSession` graph on the Main Thread.
final class PreviewVideoSink: @unchecked Sendable {
    private let lock = NSLock()
    private var renderer: AVSampleBufferVideoRenderer?

    init(renderer: AVSampleBufferVideoRenderer) {
        self.renderer = renderer
    }

    func enqueue(_ sampleBuffer: CMSampleBuffer) {
        lock.lock()
        defer { lock.unlock() }
        guard let activeRenderer = renderer else { return }

        if activeRenderer.status == .failed || activeRenderer.requiresFlushToResumeDecoding {
            activeRenderer.flush()
        }
        guard activeRenderer.isReadyForMoreMediaData,
              let copy = makeImmediatePreviewSampleBuffer(sampleBuffer)
        else {
            return
        }
        activeRenderer.enqueue(copy)
    }

    func flushAndRemoveImage() {
        lock.lock()
        defer { lock.unlock() }
        renderer?.flush(removingDisplayedImage: true, completionHandler: nil)
    }

    func detach() {
        lock.lock()
        let prev = renderer
        renderer = nil
        lock.unlock()
        prev?.flush(removingDisplayedImage: true, completionHandler: nil)
    }
}

private struct ActiveTrackKey: Equatable {
    let mode: UInt8
    let epoch: UInt32
    let width: UInt16
    let height: UInt16
    let nominalFps: UInt16
    let rotation90: Rotation90
    let mirrorH: Bool
}

final class CaptureEngine: NSObject,
    AVCaptureVideoDataOutputSampleBufferDelegate,
    @unchecked Sendable
{
    private static let defaultAntiBlurShutterNs: Int64 = 3_333_333

    private let client: LumaMobileClient
    private let localLensStateURL: URL
    private let onCapabilitiesRefreshed: @Sendable (DeviceCapabilities) -> Void
    private let onPipelineReconfigured: @Sendable () -> Void
    private let configQueue = DispatchQueue(label: "com.luma.capture.config", qos: .userInitiated)
    private let videoQueue = DispatchQueue(label: "com.luma.capture.video", qos: .userInteractive)

    private let session = AVCaptureSession()
    private let videoOutput = AVCaptureVideoDataOutput()

    private struct RuntimeCaptureMeta {
        var device: AVCaptureDevice?
        var connection: AVCaptureConnection?
        var fallbackExposureSec: Double = 1.0 / 120.0
        var lockedHalfExposureUs: Int64 = 0
        var decimationStride: Int = 1
    }

    private var currentInput: AVCaptureDeviceInput?
    private var lastCommittedConnection: AVCaptureConnection?
    private var currentLensId: String = ""
    private var currentWidth: Int32 = 0
    private var currentHeight: Int32 = 0
    private var currentFps: Int32 = 0
    private var currentActiveProfile: MediaProfile?
    private var currentAppliedFrameDuration: CMTime = CMTime(value: 1, timescale: 60)
    private var lastAppliedBitrateBps: Int32 = 0
    private var desiredMode: CaptureMode = .standby
    private var desiredEpoch: UInt32 = 1
    private var desiredEmitTrack: Bool = false
    private var cachedCapabilities: DeviceCapabilities
    private var cachedLensCatalogById: [String: CachedLensFormatCatalog]
    private var cachedOrderedDevices: [AVCaptureDevice]
    private var lastPersistedLensState: LocalLensPersistenceState?
    private var primaryLensId: String
    private var unsupportedProfileIds: Set<String> = []
    private var activeTrackKey: ActiveTrackKey?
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
    private var focusGeneration: UInt64 = 0
    private var activePointFocusTarget: CGPoint?
    private var lockedPointFocusPoi: CGPoint?
    private var pendingPointFocusRebalanceNs: Int64 = 0
    private var pointFocusKvoToken: NSKeyValueObservation?
    private var pointFocusModeKvoToken: NSKeyValueObservation?
    private var pointFocusSawAdjusting: Bool = false
    private var pointFocusAdjustingEndedAt: TimeInterval?
    private var lastSubjectAreaRebalanceAt: TimeInterval = 0
    private var lastEncoderRecoveryAt: TimeInterval = 0

    private let pendingSelectionLock = NSLock()
    private var pendingMediaSelection: MediaSelection?
    private var selectionDrainScheduled: Bool = false

    private var activeEncoder: VideoToolboxEncoder?
    private let encoderLock = NSLock()
    private var previewSink: PreviewVideoSink?
    private let previewSinkLock = NSLock()
    private let capabilitiesLock = NSLock()
    private let runtimeMetaLock = NSLock()
    private var lensBasePortraitRotations90: [String: Int] = [:]
    private var runtimeMeta = RuntimeCaptureMeta()
    private var videoFrameCounter: UInt64 = 0
    private var lastUnlockedExposurePollHostUs: Int64 = 0
    private var cachedUnlockedHalfExposureUs: Int64 = 4_167

    private let healthLock = NSLock()
    private var healthCode: String = "ok"
    private var lastReportedHealth: CameraHealth = .ok
    private var recordingPipelineActive: Bool = false
    private let onHealthChanged: @Sendable (CameraHealth) -> Void
    private let onRecordTrackEnded: @Sendable () -> Void

    private var notificationTokens: [NSObjectProtocol] = []

    init(
        client: LumaMobileClient,
        localLensStateURL: URL,
        bluetoothAudio: Bool,
        onCapabilitiesRefreshed: @escaping @Sendable (DeviceCapabilities) -> Void,
        onPipelineReconfigured: @escaping @Sendable () -> Void = {},
        onHealthChanged: @escaping @Sendable (CameraHealth) -> Void = { _ in },
        onRecordTrackEnded: @escaping @Sendable () -> Void = {}
    ) {
        self.client = client
        self.localLensStateURL = localLensStateURL
        self.onCapabilitiesRefreshed = onCapabilitiesRefreshed
        self.onPipelineReconfigured = onPipelineReconfigured
        self.onHealthChanged = onHealthChanged
        self.onRecordTrackEnded = onRecordTrackEnded
        let persisted = Self.loadLocalLensState(from: localLensStateURL)
        let discovery = Self.discoverCapabilities(
            bluetoothAudio: bluetoothAudio,
            persistedLocalLens: persisted
        )
        self.cachedCapabilities = discovery.capabilities
        self.cachedLensCatalogById = discovery.lensCatalogById
        self.cachedOrderedDevices = discovery.orderedDevices
        self.lastPersistedLensState = persisted
        self.primaryLensId = discovery.defaultPrimaryLensId
        super.init()
        setupSessionNotifications()
    }

    deinit {
        exposureAdjustKvoToken?.invalidate()
        exposureAdjustKvoToken = nil
        whiteBalanceAdjustKvoToken?.invalidate()
        whiteBalanceAdjustKvoToken = nil
        pointFocusKvoToken?.invalidate()
        pointFocusKvoToken = nil
        pointFocusModeKvoToken?.invalidate()
        pointFocusModeKvoToken = nil
        for token in notificationTokens {
            NotificationCenter.default.removeObserver(token)
        }
        notificationTokens.removeAll()
        swapEncoder(nil)?.stop(drain: false)
    }

    var currentHealthCode: String {
        healthLock.lock()
        defer { healthLock.unlock() }
        return healthCode
    }

    var currentCameraHealth: CameraHealth {
        Self.mapCameraHealth(currentHealthCode)
    }

    static func mapCameraHealth(_ code: String) -> CameraHealth {
        switch classifyIosCameraHealthCode(code) {
        case .ok: .ok
        case .permissionDenied: .permissionDenied
        case .noProfile: .noProfile
        case .configFailed: .configFailed
        case .encoderError: .encoderError
        }
    }

    var isRecordingPipelineActive: Bool {
        healthLock.lock()
        defer { healthLock.unlock() }
        return recordingPipelineActive
    }

    private func updateRecordingPipelineActiveLocked() {
        let active = (desiredMode == .record) || (activeTrackKey?.mode == CaptureMode.record.rawValue)
        healthLock.lock()
        recordingPipelineActive = active
        healthLock.unlock()
    }

    func capabilities(bluetoothAudio: Bool) -> DeviceCapabilities {
        capabilitiesLock.lock()
        defer { capabilitiesLock.unlock() }
        cachedCapabilities.bluetoothAudio = bluetoothAudio
        return cachedCapabilities
    }

    func basePortraitRotation90(forLensId lensId: String) -> Int {
        runtimeMetaLock.lock()
        defer { runtimeMetaLock.unlock() }
        return lensBasePortraitRotations90[lensId] ?? 1
    }

    private func recordBasePortraitRotation90(_ rot90: Int, forLensId lensId: String) {
        runtimeMetaLock.lock()
        lensBasePortraitRotations90[lensId] = rot90
        runtimeMetaLock.unlock()
    }

    private static func loadLocalLensState(from url: URL) -> LocalLensPersistenceState? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(LocalLensPersistenceState.self, from: data)
    }

    private func saveLocalLensStateIfNeeded(_ state: LocalLensPersistenceState?) {
        guard state != lastPersistedLensState else { return }
        lastPersistedLensState = state
        if let state {
            if let data = try? JSONEncoder().encode(state) {
                try? data.write(to: localLensStateURL, options: .atomic)
            }
        } else {
            try? FileManager.default.removeItem(at: localLensStateURL)
        }
    }

    func selectLocalLens(lensId: String) {
        configQueue.async { [weak self] in
            guard let self else { return }
            guard self.desiredMode != .record else { return }

            let capsSnapshot = self.readCapabilitiesSnapshot()
            guard capsSnapshot.currentSelection.lensId != lensId,
                  let nextSelection = Self.makeDefaultSelection(
                      forLensId: lensId,
                      preserving: capsSnapshot.currentSelection,
                      in: capsSnapshot
                  )
            else {
                return
            }

            self.cancelActivePointFocusLocked()
            self.lockedPointFocusPoi = nil
            self.resetAntiBlurLockLocked()

            self.capabilitiesLock.lock()
            self.cachedCapabilities.currentSelection = nextSelection
            self.cachedCapabilities.localSelectionOverride = true
            let updatedCaps = self.cachedCapabilities
            self.capabilitiesLock.unlock()

            self.saveLocalLensStateIfNeeded(
                LocalLensPersistenceState(lensId: lensId, pendingOverride: true)
            )
            self.client.updateCapabilities(caps: updatedCaps)

            if self.desiredMode != .standby {
                self.applyCapturePipelineLocked()
                self.onCapabilitiesRefreshed(self.readCapabilitiesSnapshot())
            } else {
                self.onCapabilitiesRefreshed(updatedCaps)
            }
        }
    }

    func clearLocalSelectionOverride() {
        configQueue.async { [weak self] in
            guard let self else { return }
            self.capabilitiesLock.lock()
            self.cachedCapabilities.localSelectionOverride = false
            self.capabilitiesLock.unlock()
            self.saveLocalLensStateIfNeeded(nil)
        }
    }

    func setPreviewSink(_ sink: PreviewVideoSink?) {
        previewSinkLock.lock()
        previewSink = sink
        previewSinkLock.unlock()
    }

    func clearPreviewSink(ifMatching sink: PreviewVideoSink) {
        previewSinkLock.lock()
        if previewSink === sink {
            previewSink = nil
        }
        previewSinkLock.unlock()
    }

    func applyTarget(mode: CaptureMode, epoch: UInt32, emitTrackToHost: Bool) {
        configQueue.async { [weak self] in
            guard let self else { return }
            let skip = shouldSkipCapturePipelineApply(
                previousMode: self.desiredMode,
                previousEpoch: self.desiredEpoch,
                previousEmitTrack: self.desiredEmitTrack,
                nextMode: mode,
                nextEpoch: epoch,
                nextEmitTrack: emitTrackToHost,
                sessionRunning: self.session.isRunning,
                hasInput: self.currentInput != nil,
                hasEncoder: self.currentEncoder() != nil,
                hasActiveTrack: self.activeTrackKey != nil
            )
            self.desiredMode = mode
            self.desiredEpoch = epoch
            self.desiredEmitTrack = emitTrackToHost
            self.updateRecordingPipelineActiveLocked()
            if skip {
                return
            }
            self.applyCapturePipelineLocked()
        }
    }

    func applyMediaSelection(_ rawSelection: MediaSelection) {
        pendingSelectionLock.lock()
        pendingMediaSelection = rawSelection
        let shouldSchedule = !selectionDrainScheduled
        if shouldSchedule {
            selectionDrainScheduled = true
        }
        pendingSelectionLock.unlock()

        guard shouldSchedule else { return }
        configQueue.async { [weak self] in
            self?.drainPendingMediaSelectionsLocked()
        }
    }

    private func drainPendingMediaSelectionsLocked() {
        while true {
            pendingSelectionLock.lock()
            guard let nextSelection = pendingMediaSelection else {
                selectionDrainScheduled = false
                pendingSelectionLock.unlock()
                return
            }
            pendingMediaSelection = nil
            pendingSelectionLock.unlock()

            processMediaSelectionLocked(nextSelection)
        }
    }

    private func anchorExposureInputsLocked() -> (aeExpNs: Double, aeIso: Double) {
        if meteredAeExposureNs > 0 && meteredAeIso > 0 {
            return (meteredAeExposureNs, meteredAeIso)
        }
        return (Double(lockedAntiBlurShutterNs), Double(lockedAntiBlurIso))
    }

    private func processMediaSelectionLocked(_ rawSelection: MediaSelection) {
        let previousSelection = readSelectionSnapshot()
        var selection = rawSelection
        if selection.exposureMode == .antiBlurAutoIso {
            if selection.exposureTimeNs <= 0 {
                selection.exposureTimeNs = Self.defaultAntiBlurShutterNs
            }
            selection.sensitivityIso = 0
        }
        if selection.focusMode != previousSelection.focusMode
            || selection.focusDistanceMillidiopters != previousSelection.focusDistanceMillidiopters
            || selection.lensId != previousSelection.lensId
        {
            cancelActivePointFocusLocked()
            lockedPointFocusPoi = nil
        }
        if selection.exposureMode != .antiBlurAutoIso
            || previousSelection.exposureMode != .antiBlurAutoIso
            || selection.lensId != previousSelection.lensId
        {
            resetAntiBlurLockLocked()
        } else if lockedAntiBlurIso > 0,
                  lockedAntiBlurShutterNs > 0,
                  (selection.exposureTimeNs != previousSelection.exposureTimeNs
                      || selection.antibandingMode != previousSelection.antibandingMode),
                  let device = currentInput?.device
        {
            let anchor = anchorExposureInputsLocked()
            let (newSh, newIso) = Self.solveMatchedExposure(
                device: device,
                frameDuration: currentAppliedFrameDuration,
                aeExposureNs: anchor.aeExpNs,
                aeIso: anchor.aeIso,
                targetExposureTimeNs: selection.exposureTimeNs,
                antibandingMode: selection.antibandingMode
            )
            lockedAntiBlurShutterNs = newSh
            lockedAntiBlurIso = newIso
        } else if exposureRebalanceInFlightDeviceId == selection.lensId,
                  selection.exposureMode == .antiBlurAutoIso
        {
            exposureRebalanceTargetNs = selection.exposureTimeNs > 0
                ? selection.exposureTimeNs
                : Self.defaultAntiBlurShutterNs
        }

        capabilitiesLock.lock()
        cachedCapabilities.currentSelection = selection
        cachedCapabilities.localSelectionOverride = false
        capabilitiesLock.unlock()

        saveLocalLensStateIfNeeded(
            LocalLensPersistenceState(lensId: selection.lensId, pendingOverride: false)
        )

        guard desiredMode != .standby else { return }

        // Controls-Only fast-path (< 0.3ms): when lens, profile IDs, and orientation topology
        // are unchanged on a live running session, apply 3A/zoom controls directly without
        // re-discovering cameras, re-scanning formats, or contending on VT `sessionLock`.
        let topologyUnchanged =
            selection.lensId == previousSelection.lensId
            && selection.liveProfileId == previousSelection.liveProfileId
            && selection.recordProfileId == previousSelection.recordProfileId
            && selection.rotationAdjustmentDegrees == previousSelection.rotationAdjustmentDegrees
            && selection.mirrorHorizontal == previousSelection.mirrorHorizontal

        if topologyUnchanged,
           session.isRunning,
           let device = currentInput?.device,
           device.uniqueID == selection.lensId,
           (!desiredEmitTrack || (currentEncoder() != nil && activeTrackKey != nil))
        {
            let frameDur = currentAppliedFrameDuration
            do {
                try device.lockForConfiguration()
                applyDeviceControlsLocked(device: device, selection: selection, frameDuration: frameDur)
                device.unlockForConfiguration()
                updateLockedHalfExposureMetaLocked(
                    device: device,
                    selection: selection,
                    frameDuration: frameDur
                )
            } catch {
                // Transient hardware lock contention leaves current 3A state intact.
            }

            if desiredEmitTrack,
               let enc = currentEncoder(),
               let activeProfile = currentActiveProfile
            {
                let nextBitrate = computeEffectiveBitrate(
                    mode: desiredMode,
                    selection: selection,
                    profile: activeProfile
                )
                if nextBitrate != lastAppliedBitrateBps {
                    let gop = computeGopFrames(
                        mode: desiredMode.rawValue,
                        nominalFps: UInt16(clamping: max(1, currentFps))
                    )
                    enc.reconfigureDynamic(
                        bitrateBps: nextBitrate,
                        gopFrames: gop,
                        expectedFps: currentFps
                    )
                    lastAppliedBitrateBps = nextBitrate
                }
            }
            return
        }

        applyCapturePipelineLocked()
    }

    func rebalanceExposure(targetExposureTimeNs: Int64) {
        configQueue.async { [weak self] in
            self?.rebalanceExposureLocked(targetExposureTimeNs: targetExposureTimeNs)
        }
    }

    private func invalidateExposureRebalanceKvoLocked() {
        exposureAdjustKvoToken?.invalidate()
        exposureAdjustKvoToken = nil
        whiteBalanceAdjustKvoToken?.invalidate()
        whiteBalanceAdjustKvoToken = nil
        exposureRebalanceInFlightDeviceId = nil
    }

    private func resetAntiBlurLockLocked() {
        rebalanceGeneration &+= 1
        invalidateExposureRebalanceKvoLocked()
        lockedAntiBlurShutterNs = 0
        lockedAntiBlurIso = 0
        lockedExposureTargetOffset = 0
        meteredAeExposureNs = 0
        meteredAeIso = 0
        runtimeMetaLock.lock()
        runtimeMeta.lockedHalfExposureUs = 0
        runtimeMetaLock.unlock()
    }

    private func publishFocusSelectionLocked(mode: FocusMode, distanceMd: Int32) {
        capabilitiesLock.lock()
        cachedCapabilities.currentSelection.focusMode = mode
        cachedCapabilities.currentSelection.focusDistanceMillidiopters = distanceMd
        let updatedCaps = cachedCapabilities
        capabilitiesLock.unlock()
        client.updateCapabilities(caps: updatedCaps)
        onCapabilitiesRefreshed(updatedCaps)
    }

    private func rebalanceExposureLocked(targetExposureTimeNs: Int64) {
        capabilitiesLock.lock()
        let fallbackNs = cachedCapabilities.currentSelection.exposureTimeNs
        let targetNs: Int64 = if targetExposureTimeNs > 0 {
            targetExposureTimeNs
        } else if fallbackNs > 0 {
            fallbackNs
        } else {
            Self.defaultAntiBlurShutterNs
        }
        cachedCapabilities.currentSelection.exposureMode = .antiBlurAutoIso
        cachedCapabilities.currentSelection.exposureTimeNs = targetNs
        cachedCapabilities.currentSelection.sensitivityIso = 0
        capabilitiesLock.unlock()
        resetAntiBlurLockLocked()

        guard desiredMode != .standby,
              session.isRunning,
              let device = currentInput?.device,
              device.isExposureModeSupported(.custom),
              device.isExposureModeSupported(.continuousAutoExposure)
        else {
            return
        }

        let frameDur = CMTime(value: 1, timescale: CMTimeScale(max(1, currentFps)))
        do {
            try device.lockForConfiguration()
            if device.isLowLightBoostSupported {
                // Keep low-light boost off during anti-blur EV metering so measured exposureDuration * iso
                // matches the unboosted custom exposure locked immediately afterward.
                device.automaticallyEnablesLowLightBoostWhenAvailable = false
            }
            if device.isExposurePointOfInterestSupported {
                device.exposurePointOfInterest = activePointFocusTarget
                    ?? lockedPointFocusPoi
                    ?? CGPoint(x: 0.5, y: 0.5)
            }
            device.exposureMode = .continuousAutoExposure
            device.setExposureTargetBias(0.0, completionHandler: nil)
            if device.isWhiteBalanceModeSupported(.continuousAutoWhiteBalance) {
                device.whiteBalanceMode = .continuousAutoWhiteBalance
            }
            device.unlockForConfiguration()
            if activePointFocusTarget != nil {
                pendingPointFocusRebalanceNs = targetNs
            } else {
                scheduleExposureRebalanceLocked(
                    device: device,
                    targetExposureTimeNs: targetNs,
                    frameDuration: currentAppliedFrameDuration.isValid ? currentAppliedFrameDuration : frameDur
                )
            }
        } catch {
            // Keep existing device state if lock transiently fails
        }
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

    func triggerPointFocus(normXX10000: UInt16, normYX10000: UInt16) {
        configQueue.async { [weak self] in
            guard let self else { return }
            guard self.desiredMode != .standby,
                  self.session.isRunning,
                  let device = self.currentInput?.device,
                  device.isFocusPointOfInterestSupported,
                  device.isFocusModeSupported(.autoFocus),
                  device.isLockingFocusWithCustomLensPositionSupported
            else {
                return
            }

            let selection = self.readSelectionSnapshot()
            let baseRot90 = self.basePortraitRotation90(forLensId: device.uniqueID)
            let rawPt = mapNormalizedTapToSensorPoint(
                normXX10000: normXX10000,
                normYX10000: normYX10000,
                basePortraitRotation90: baseRot90,
                rotationAdjustmentDegrees: selection.rotationAdjustmentDegrees,
                mirrorHorizontal: selection.mirrorHorizontal
            )

            self.cancelActivePointFocusLocked()
            let gen = self.focusGeneration
            self.activePointFocusTarget = rawPt
            self.lockedPointFocusPoi = rawPt
            let shouldRebalanceAfterFocus = selection.exposureMode == .antiBlurAutoIso
                && device.isExposureModeSupported(.custom)
                && device.isExposureModeSupported(.continuousAutoExposure)
            if shouldRebalanceAfterFocus {
                // Defer `setExposureModeCustom` until single-shot AF completes so `AE_UPDATE_SUSPEND`
                // never stalls an in-flight PDAF `AF_FOCUS_NOW` sweep on the Wide lens.
                self.resetAntiBlurLockLocked()
                self.pendingPointFocusRebalanceNs = selection.exposureTimeNs > 0
                    ? selection.exposureTimeNs
                    : Self.defaultAntiBlurShutterNs
            }
            let initialLensPos = max(0.0, min(1.0, device.lensPosition))
            let deviceUniqueId = device.uniqueID
            let startedAt = ProcessInfo.processInfo.systemUptime
            let minStartupSettleSec = pointFocusStartupGraceSeconds(nominalFps: self.currentFps)

            // KVO-driven focus convergence: triggers immediate post-settle check when PDAF/LiDAR
            // finishes adjusting or `focusMode` flips to `.locked` without continuous 45ms polling.
            self.pointFocusKvoToken = device.observe(\.isAdjustingFocus, options: [.new]) { [weak self] observedDevice, change in
                let adjusting = change.newValue ?? observedDevice.isAdjustingFocus
                let changedAt = ProcessInfo.processInfo.systemUptime
                self?.configQueue.async { [weak self] in
                    guard let self, self.focusGeneration == gen else { return }
                    if adjusting {
                        self.pointFocusSawAdjusting = true
                        self.pointFocusAdjustingEndedAt = nil
                    } else if self.pointFocusSawAdjusting {
                        self.pointFocusAdjustingEndedAt = changedAt
                        self.schedulePointFocusCheckLocked(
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
            self.pointFocusModeKvoToken = device.observe(\.focusMode, options: [.new]) { [weak self] observedDevice, change in
                let lockedNow = (change.newValue ?? observedDevice.focusMode) == .locked
                guard lockedNow else { return }
                self?.configQueue.async { [weak self] in
                    guard let self, self.focusGeneration == gen else { return }
                    self.schedulePointFocusCheckLocked(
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
                        device.automaticallyEnablesLowLightBoostWhenAvailable = Self.shouldEnableLowLightBoost(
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
                self.lockedPointFocusPoi = nil
                self.cancelActivePointFocusLocked()
                return
            }

            // Bounded stationary / timeout fallback checks only if KVO did not already lock focus.
            self.schedulePointFocusCheckLocked(
                deviceUniqueId: deviceUniqueId,
                generation: gen,
                startedAt: startedAt,
                minStartupSettleSec: minStartupSettleSec,
                lastLensPosition: initialLensPos,
                delayMs: Int((max(minStartupSettleSec, 0.76) * 1000.0).rounded())
            )
            self.schedulePointFocusCheckLocked(
                deviceUniqueId: deviceUniqueId,
                generation: gen,
                startedAt: startedAt,
                minStartupSettleSec: minStartupSettleSec,
                lastLensPosition: initialLensPos,
                delayMs: 2020
            )
        }
    }

    func requestKeyframe() {
        currentEncoder()?.requestKeyFrame()
    }

    func applyDynamicLiveBitrate(bitrateBps: UInt32) {
        configQueue.async { [weak self] in
            guard let self,
                  self.desiredMode == .live,
                  self.desiredEmitTrack,
                  let enc = self.currentEncoder()
            else {
                return
            }
            let nextBps = Int32(clamping: bitrateBps)
            guard nextBps != self.lastAppliedBitrateBps else { return }
            let gop = computeGopFrames(
                mode: CaptureMode.live.rawValue,
                nominalFps: UInt16(clamping: max(1, self.currentFps))
            )
            enc.reconfigureDynamic(
                bitrateBps: nextBps,
                gopFrames: gop,
                expectedFps: self.currentFps
            )
            self.lastAppliedBitrateBps = nextBps
        }
    }

    func invalidateClientTrack() {
        configQueue.async { [weak self] in
            guard let self else { return }
            self.activeTrackKey = nil
            self.updateRecordingPipelineActiveLocked()
        }
    }

    func recoverIfNeeded(forceCapabilityRefresh: Bool = false) {
        configQueue.async { [weak self] in
            guard let self else { return }
            switch AVCaptureDevice.authorizationStatus(for: .video) {
            case .authorized:
                if forceCapabilityRefresh || self.readCapabilitiesSnapshot().lenses.isEmpty {
                    self.refreshDiscoveredCapabilitiesLocked()
                }
                if self.currentHealthCode == "camera_permission_denied" {
                    self.setHealthCode("ok")
                }
            case .denied, .restricted:
                self.setHealthCode("camera_permission_denied")
            case .notDetermined:
                break
            @unknown default:
                break
            }

            guard self.desiredMode != .standby else { return }
            let missingEncoder = self.desiredEmitTrack && self.currentEncoder() == nil
            if !self.session.isRunning || self.currentInput == nil || missingEncoder {
                self.applyCapturePipelineLocked()
            }
        }
    }

    func shutdown() {
        setPreviewSink(nil)
        configQueue.sync {
            desiredMode = .standby
            resetAntiBlurLockLocked()
            cancelActivePointFocusLocked()
            lockedPointFocusPoi = nil
            teardownEncoderAndTrackLocked()
            if session.isRunning {
                session.stopRunning()
            }
            lastCommittedConnection = nil
            currentActiveProfile = nil
            lastAppliedBitrateBps = 0
            setRuntimeMeta(
                device: nil,
                connection: nil,
                fallbackExposureSec: 1.0 / 120.0,
                lockedHalfExposureUs: 0,
                decimationStride: 1
            )
        }
    }

    // MARK: - Unified Pipeline Configuration & HFR Fallback

    private func refreshDiscoveredCapabilitiesLocked() {
        capabilitiesLock.lock()
        let initialBluetoothAudio = cachedCapabilities.bluetoothAudio
        let hadExistingLens = !cachedCapabilities.currentSelection.lensId.isEmpty
        let existingSelection = cachedCapabilities.currentSelection
        let existingOverride = cachedCapabilities.localSelectionOverride
        capabilitiesLock.unlock()

        let persisted = Self.loadLocalLensState(from: localLensStateURL)
        lastPersistedLensState = persisted
        let discovery = Self.discoverCapabilities(
            bluetoothAudio: initialBluetoothAudio,
            persistedLocalLens: persisted
        )
        var refreshed = discovery.capabilities
        let discoveredPrimaryLensId = discovery.defaultPrimaryLensId
        cachedLensCatalogById = discovery.lensCatalogById
        cachedOrderedDevices = discovery.orderedDevices

        capabilitiesLock.lock()
        refreshed.bluetoothAudio = cachedCapabilities.bluetoothAudio
        if hadExistingLens,
           refreshed.lenses.contains(where: { $0.lensId == existingSelection.lensId })
        {
            refreshed.currentSelection = existingSelection
            refreshed.localSelectionOverride = existingOverride
        }
        cachedCapabilities = refreshed
        capabilitiesLock.unlock()

        primaryLensId = discoveredPrimaryLensId
        client.updateCapabilities(caps: refreshed)
        onCapabilitiesRefreshed(refreshed)
    }

    private func teardownEncoderAndTrackLocked() {
        let hadTrack = (activeTrackKey != nil)
        let shouldDrain = (activeTrackKey?.mode == CaptureMode.record.rawValue)
        activeTrackKey = nil
        lastAppliedBitrateBps = 0
        swapEncoder(nil)?.stop(drain: shouldDrain)
        if hadTrack {
            try? client.endTrack()
            if shouldDrain {
                onRecordTrackEnded()
            }
        }
        updateRecordingPipelineActiveLocked()
    }

    private func applyCapturePipelineLocked() {
        let mode = desiredMode
        let epoch = desiredEpoch
        let emitTrack = desiredEmitTrack

        if mode == .standby {
            resetAntiBlurLockLocked()
            cancelActivePointFocusLocked()
            lockedPointFocusPoi = nil
            teardownEncoderAndTrackLocked()
            if session.isRunning {
                session.stopRunning()
            }
            lastCommittedConnection = nil
            currentActiveProfile = nil
            setRuntimeMeta(
                device: nil,
                connection: nil,
                fallbackExposureSec: 1.0 / 120.0,
                lockedHalfExposureUs: 0,
                decimationStride: 1
            )
            currentWidth = 0
            currentHeight = 0
            currentFps = 0
            if currentHealthCode == "track_begin_failed" {
                setHealthCode("ok")
            }
            return
        }

        guard AVCaptureDevice.authorizationStatus(for: .video) == .authorized else {
            setHealthCode("camera_permission_denied")
            return
        }
        if readCapabilitiesSnapshot().lenses.isEmpty || cachedOrderedDevices.isEmpty {
            refreshDiscoveredCapabilitiesLocked()
        }
        let selection = readSelectionSnapshot()

        let candidates = buildProfileCandidatesLocked(mode: mode, selection: selection)
        guard !candidates.isEmpty else {
            setHealthCode("no_camera_profile")
            return
        }

        let devices = cachedOrderedDevices

        var lastFailureCode = "hs_config_failed"
        for candidate in candidates {
            guard let targetDevice = cachedLensCatalogById[candidate.lensId]?.device
                ?? devices.first(where: { $0.uniqueID == candidate.lensId })
                ?? devices.first
            else {
                lastFailureCode = "no_camera_device"
                continue
            }

            let effectiveBitrate = computeEffectiveBitrate(mode: mode, selection: selection, profile: candidate)
            if configureCandidateLocked(
                device: targetDevice,
                profile: candidate,
                mode: mode,
                epoch: epoch,
                bitrateBps: effectiveBitrate,
                selection: selection,
                emitTrack: emitTrack,
                failureCodeOut: &lastFailureCode
            ) {
                applyFallbackSelectionLocked(
                    mode: mode,
                    candidate: candidate,
                    effectiveBitrate: effectiveBitrate,
                    selection: selection
                )
                setHealthCode("ok")
                return
            }

            // Only blacklist a profile when the camera hardware genuinely lacks a matching format;
            // transient background/preemption errors (`encoder_init_failed`, `device_lock_failed`, etc.)
            // must leave valid hardware profiles eligible for recovery.
            if lastFailureCode == "track_begin_failed" {
                break
            }
            if mode == .record && lastFailureCode == "hs_config_failed" {
                unsupportedProfileIds.insert(candidate.profileId)
            }
        }

        if shouldStopCaptureSessionOnFailure(
            sessionRunning: session.isRunning,
            hasInput: currentInput != nil,
            emitTrack: emitTrack,
            hasEncoder: currentEncoder() != nil
        ) {
            session.stopRunning()
            lastCommittedConnection = nil
            currentActiveProfile = nil
            setRuntimeMeta(
                device: nil,
                connection: nil,
                fallbackExposureSec: 1.0 / 120.0,
                lockedHalfExposureUs: 0,
                decimationStride: 1
            )
            currentWidth = 0
            currentHeight = 0
            currentFps = 0
        }
        setHealthCode(lastFailureCode)
    }

    private func applyFallbackSelectionLocked(
        mode: CaptureMode,
        candidate: MediaProfile,
        effectiveBitrate: Int32,
        selection: MediaSelection
    ) {
        let crossLens = candidate.lensId != selection.lensId
        let activeProfileId = (mode == .record) ? selection.recordProfileId : selection.liveProfileId
        guard candidate.profileId != activeProfileId || crossLens else { return }

        var updatedSel = selection
        updatedSel.lensId = candidate.lensId
        let capsSnapshot = readCapabilitiesSnapshot()
        if mode == .record {
            updatedSel.recordProfileId = candidate.profileId
            updatedSel.recordBitrateBps = effectiveBitrate
            if crossLens,
               let companionLive = capsSnapshot.liveProfiles
                .filter({ $0.lensId == candidate.lensId })
                .sorted(by: Self.liveProfileHigherPriority)
                .first
            {
                updatedSel.liveProfileId = companionLive.profileId
                updatedSel.liveBitrateBps = companionLive.bitrateBps
            }
        } else if mode == .live {
            updatedSel.liveProfileId = candidate.profileId
            updatedSel.liveBitrateBps = effectiveBitrate
            if crossLens,
               let companionRecord = capsSnapshot.recordProfiles
                .filter({ $0.lensId == candidate.lensId })
                .sorted(by: Self.recordProfileHigherPriority)
                .first
            {
                updatedSel.recordProfileId = companionRecord.profileId
                updatedSel.recordBitrateBps = companionRecord.bitrateBps
            }
        }
        syncCapabilitiesAfterFallbackLocked(updatedSelection: updatedSel)
    }

    private func lookupBestFormatLocked(
        device: AVCaptureDevice,
        width: Int32,
        height: Int32,
        fps: Int32
    ) -> (AVCaptureDevice.Format, CMTime)? {
        if let catalog = cachedLensCatalogById[device.uniqueID] {
            return Self.selectBestFormat(in: catalog, width: width, height: height, fps: fps)
        }
        return Self.selectBestFormat(device: device, width: width, height: height, fps: fps)
    }

    private func resolveFormatPlanLocked(
        device: AVCaptureDevice,
        profile: MediaProfile,
        mode: CaptureMode,
        selection: MediaSelection
    ) -> (format: AVCaptureDevice.Format, frameDuration: CMTime, decimationStride: Int)? {
        guard let (stdFormat, stdDuration) = lookupBestFormatLocked(
            device: device,
            width: profile.width,
            height: profile.height,
            fps: profile.framesPerSecond
        ) else {
            return nil
        }

        // Guardrail #1: Pre-align `120/240fps` `activeFormat` during `MODE_LIVE` ONLY when
        // the selected record profile on the same lens & aspect ratio is >= 120fps.
        // `<= 60fps` record profiles strictly keep `stdFormat` with zero extra sensor power.
        if mode == .live,
           let recProfile = readCapabilitiesSnapshot().recordProfiles.first(where: {
               $0.profileId == selection.recordProfileId
           }),
           shouldPreAlignHighFpsRecordFormat(
               mode: mode,
               liveLensId: profile.lensId,
               liveWidth: profile.width,
               liveHeight: profile.height,
               liveFps: profile.framesPerSecond,
               recordLensId: recProfile.lensId,
               recordWidth: recProfile.width,
               recordHeight: recProfile.height,
               recordFps: recProfile.framesPerSecond,
               isRecordProfileUnsupported: unsupportedProfileIds.contains(recProfile.profileId)
           ),
           let (recFormat, _) = lookupBestFormatLocked(
               device: device,
               width: recProfile.width,
               height: recProfile.height,
               fps: recProfile.framesPerSecond
           )
        {
            let ranges = recFormat.videoSupportedFrameRateRanges.map {
                (minFps: $0.minFrameRate, maxFps: $0.maxFrameRate)
            }
            if let timing = resolvePreAlignedLiveSensorTiming(
                desiredLiveFps: profile.framesPerSecond,
                supportedRanges: ranges
            ),
            let preAlignedDur = Self.clampFrameDuration(on: recFormat, fps: timing.sensorFps) {
                return (recFormat, preAlignedDur, timing.decimationStride)
            }
        }

        return (stdFormat, stdDuration, 1)
    }

    private func computeLockedHalfExposureUs(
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

    private func updateLockedHalfExposureMetaLocked(
        device: AVCaptureDevice,
        selection: MediaSelection,
        frameDuration: CMTime
    ) {
        let halfUs = computeLockedHalfExposureUs(
            device: device,
            selection: selection,
            frameDuration: frameDuration
        )
        runtimeMetaLock.lock()
        runtimeMeta.lockedHalfExposureUs = halfUs
        runtimeMetaLock.unlock()
    }

    private func rescaleSameLensAntiBlurExposureLocked(
        device: AVCaptureDevice,
        selection: MediaSelection,
        previousLensId: String,
        frameDuration: CMTime
    ) {
        guard selection.exposureMode == .antiBlurAutoIso else { return }
        if !previousLensId.isEmpty && previousLensId != device.uniqueID {
            resetAntiBlurLockLocked()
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

    private func makeEncoderLocked(
        width: Int32,
        height: Int32,
        fps: Int32,
        bitrateBps: Int32,
        mode: CaptureMode
    ) throws -> VideoToolboxEncoder {
        try VideoToolboxEncoder(
            client: client,
            width: width,
            height: height,
            fps: fps,
            bitrateBps: bitrateBps,
            mode: mode,
            onEncoderError: { [weak self] failedEnc, status in
                guard let self else { return }
                self.configQueue.async {
                    guard self.currentEncoder() === failedEnc,
                          self.desiredMode != .standby,
                          self.desiredEmitTrack
                    else {
                        return
                    }
                    self.setHealthCode("vt_encode_error_\(status)")
                    self.swapEncoder(nil)?.stop(drain: false)
                    let now = ProcessInfo.processInfo.systemUptime
                    let elapsed = now - self.lastEncoderRecoveryAt
                    if elapsed >= 1.0 {
                        self.lastEncoderRecoveryAt = now
                        self.applyCapturePipelineLocked()
                    } else {
                        let delay = max(0.1, 1.0 - elapsed)
                        self.configQueue.asyncAfter(deadline: .now() + delay) { [weak self] in
                            guard let self,
                                  self.desiredMode != .standby,
                                  self.desiredEmitTrack,
                                  self.currentEncoder() == nil
                            else {
                                return
                            }
                            self.lastEncoderRecoveryAt = ProcessInfo.processInfo.systemUptime
                            self.applyCapturePipelineLocked()
                        }
                    }
                }
            }
        )
    }

    private func configureCandidateLocked(
        device targetDevice: AVCaptureDevice,
        profile: MediaProfile,
        mode: CaptureMode,
        epoch: UInt32,
        bitrateBps: Int32,
        selection: MediaSelection,
        emitTrack: Bool,
        failureCodeOut: inout String
    ) -> Bool {
        let width = profile.width
        let height = profile.height
        let fps = profile.framesPerSecond
        let previousLensId = currentLensId

        guard let formatPlan = resolveFormatPlanLocked(
            device: targetDevice,
            profile: profile,
            mode: mode,
            selection: selection
        ) else {
            failureCodeOut = "hs_config_failed"
            return false
        }
        let bestFormat = formatPlan.format
        let frameDuration = formatPlan.frameDuration
        let decimationStride = formatPlan.decimationStride

        func buildTrackDescriptor(baseRot90: Int) -> (TrackBeginParams, ActiveTrackKey)? {
            let resolved = resolvedRotation90(
                basePortraitRotation90: baseRot90,
                adjustmentDegrees: selection.rotationAdjustmentDegrees
            )
            guard let rot90 = UInt8(exactly: resolved).flatMap(Rotation90.init(rawValue:)) else {
                return nil
            }
            let params = TrackBeginParams(
                mode: mode.rawValue,
                epoch: epoch,
                width: UInt16(clamping: width),
                height: UInt16(clamping: height),
                nominalFps: UInt16(clamping: fps),
                bitrateBps: UInt32(clamping: bitrateBps),
                rotation90: rot90.rawValue,
                mirrorH: selection.mirrorHorizontal
            )
            let key = ActiveTrackKey(
                mode: params.mode,
                epoch: params.epoch,
                width: params.width,
                height: params.height,
                nominalFps: params.nominalFps,
                rotation90: rot90,
                mirrorH: params.mirrorH
            )
            return (params, key)
        }

        let leavingRecord = activeTrackKey.map { prev in
            prev.mode == CaptureMode.record.rawValue
                && (!emitTrack || prev.mode != mode.rawValue || prev.epoch != epoch)
        } ?? false

        let formatAlreadyActive = session.isRunning
            && session.outputs.contains(videoOutput)
            && currentLensId == targetDevice.uniqueID
            && targetDevice.activeFormat == bestFormat

        // Fast Path A (< 3ms, zero `session.beginConfiguration()`, zero sensor blackout):
        // Active `AVCaptureDevice.Format` already matches `bestFormat` (including pre-aligned
        // 120/240fps `LIVE -> RECORD`) and encode resolution is unchanged, while not sealing `.record`.
        if formatAlreadyActive && !leavingRecord && currentWidth == width && currentHeight == height {
            guard let (trackParams, desiredTrackKey) = buildTrackDescriptor(
                baseRot90: basePortraitRotation90(forLensId: targetDevice.uniqueID)
            ) else {
                failureCodeOut = "invalid_rotation"
                return false
            }
            do {
                try targetDevice.lockForConfiguration()
                targetDevice.activeVideoMinFrameDuration = frameDuration
                targetDevice.activeVideoMaxFrameDuration = frameDuration
                rescaleSameLensAntiBlurExposureLocked(
                    device: targetDevice,
                    selection: selection,
                    previousLensId: previousLensId,
                    frameDuration: frameDuration
                )
                applyDeviceControlsLocked(device: targetDevice, selection: selection, frameDuration: frameDuration)
                targetDevice.unlockForConfiguration()
            } catch {
                failureCodeOut = "device_lock_failed"
                return false
            }

            currentFps = fps
            currentActiveProfile = profile
            currentAppliedFrameDuration = frameDuration
            setRuntimeMeta(
                device: targetDevice,
                connection: videoOutput.connection(with: .video),
                fallbackExposureSec: 1.0 / Double(max(1, fps)),
                lockedHalfExposureUs: computeLockedHalfExposureUs(
                    device: targetDevice,
                    selection: selection,
                    frameDuration: frameDuration
                ),
                decimationStride: decimationStride
            )

            if emitTrack {
                if let existingEnc = currentEncoder() {
                    let gop = computeGopFrames(mode: mode.rawValue, nominalFps: UInt16(clamping: fps))
                    existingEnc.reconfigureDynamic(
                        bitrateBps: bitrateBps,
                        gopFrames: gop,
                        expectedFps: fps
                    )
                    lastAppliedBitrateBps = bitrateBps
                    if desiredTrackKey != activeTrackKey {
                        do {
                            try client.beginTrack(params: trackParams)
                            activeTrackKey = desiredTrackKey
                            updateRecordingPipelineActiveLocked()
                            existingEnc.notifyTrackRestarted()
                            existingEnc.requestKeyFrame(force: true)
                        } catch {
                            swapEncoder(nil)?.stop(drain: false)
                            activeTrackKey = nil
                            lastAppliedBitrateBps = 0
                            updateRecordingPipelineActiveLocked()
                            failureCodeOut = "track_begin_failed"
                            return false
                        }
                    }
                    return true
                } else {
                    let newEncoder: VideoToolboxEncoder
                    do {
                        newEncoder = try makeEncoderLocked(
                            width: width,
                            height: height,
                            fps: fps,
                            bitrateBps: bitrateBps,
                            mode: mode
                        )
                    } catch {
                        failureCodeOut = "encoder_init_failed"
                        return false
                    }
                    do {
                        try client.beginTrack(params: trackParams)
                        activeTrackKey = desiredTrackKey
                        lastAppliedBitrateBps = bitrateBps
                        updateRecordingPipelineActiveLocked()
                        _ = swapEncoder(newEncoder)
                        return true
                    } catch {
                        newEncoder.stop(drain: false)
                        activeTrackKey = nil
                        lastAppliedBitrateBps = 0
                        updateRecordingPipelineActiveLocked()
                        failureCodeOut = "track_begin_failed"
                        return false
                    }
                }
            } else {
                teardownEncoderAndTrackLocked()
                return true
            }
        }

        // Release previous hardware encoder synchronously before creating the next one
        // so full-throughput 1080p@240 HEVC sessions never contend on single-VPU hardware.
        // Drain final 1-3 frames ONLY when sealing an active `.record` track (`leavingRecord`).
        let shouldEndTrack = activeTrackKey.map { prev in
            !emitTrack || prev.mode != mode.rawValue || prev.epoch != epoch
        } ?? false
        swapEncoder(nil)?.stop(drain: leavingRecord)
        lastAppliedBitrateBps = 0
        if shouldEndTrack {
            activeTrackKey = nil
            try? client.endTrack()
            if leavingRecord {
                onRecordTrackEnded()
            }
            updateRecordingPipelineActiveLocked()
        }

        var newEncoder: VideoToolboxEncoder?
        if emitTrack {
            do {
                newEncoder = try makeEncoderLocked(
                    width: width,
                    height: height,
                    fps: fps,
                    bitrateBps: bitrateBps,
                    mode: mode
                )
            } catch {
                failureCodeOut = "encoder_init_failed"
                return false
            }
        }

        if formatAlreadyActive {
            // Fast Path B (< 8ms, zero `session.beginConfiguration()`, zero sensor blackout):
            // `activeFormat` is already pre-aligned on the same lens, only encoder dimensions
            // changed or `.record` just drained back to `.live`.
            do {
                try targetDevice.lockForConfiguration()
                targetDevice.activeVideoMinFrameDuration = frameDuration
                targetDevice.activeVideoMaxFrameDuration = frameDuration
                rescaleSameLensAntiBlurExposureLocked(
                    device: targetDevice,
                    selection: selection,
                    previousLensId: previousLensId,
                    frameDuration: frameDuration
                )
                applyDeviceControlsLocked(device: targetDevice, selection: selection, frameDuration: frameDuration)
                targetDevice.unlockForConfiguration()
            } catch {
                newEncoder?.stop(drain: false)
                failureCodeOut = "device_lock_failed"
                return false
            }

            setRuntimeMeta(
                device: targetDevice,
                connection: videoOutput.connection(with: .video),
                fallbackExposureSec: 1.0 / Double(max(1, fps)),
                lockedHalfExposureUs: computeLockedHalfExposureUs(
                    device: targetDevice,
                    selection: selection,
                    frameDuration: frameDuration
                ),
                decimationStride: decimationStride
            )
        } else {
            // Full Level 1 / Level 2 `AVCaptureSession` configuration when initializing session,
            // changing physical lens, or switching `AVCaptureDevice.Format`.
            let swappedInput = (currentInput == nil || currentLensId != targetDevice.uniqueID)
            let addedVideoOutput = !session.outputs.contains(videoOutput)
            session.beginConfiguration()
            if swappedInput {
                if !currentLensId.isEmpty && currentLensId != targetDevice.uniqueID {
                    cancelActivePointFocusLocked()
                    lockedPointFocusPoi = nil
                }
                if let existingInput = currentInput {
                    session.removeInput(existingInput)
                    currentInput = nil
                    setRuntimeMeta(
                        device: nil,
                        connection: nil,
                        fallbackExposureSec: 1.0 / 120.0,
                        lockedHalfExposureUs: 0,
                        decimationStride: 1
                    )
                    currentLensId = ""
                    currentWidth = 0
                    currentHeight = 0
                    currentFps = 0
                }
                do {
                    let nextInput = try AVCaptureDeviceInput(device: targetDevice)
                    guard session.canAddInput(nextInput) else {
                        session.commitConfiguration()
                        newEncoder?.stop(drain: false)
                        failureCodeOut = "camera_input_failed"
                        return false
                    }
                    session.addInput(nextInput)
                    currentInput = nextInput
                    currentLensId = targetDevice.uniqueID
                } catch {
                    session.commitConfiguration()
                    newEncoder?.stop(drain: false)
                    failureCodeOut = "camera_input_failed"
                    return false
                }
            }

            if addedVideoOutput {
                videoOutput.alwaysDiscardsLateVideoFrames = true
                videoOutput.videoSettings = [
                    kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
                ]
                videoOutput.setSampleBufferDelegate(self, queue: videoQueue)
                guard session.canAddOutput(videoOutput) else {
                    session.commitConfiguration()
                    newEncoder?.stop(drain: false)
                    failureCodeOut = "camera_output_failed"
                    return false
                }
                session.addOutput(videoOutput)
            }

            if (swappedInput || addedVideoOutput),
               let freshConn = videoOutput.connection(with: .video)
            {
                let derivedBase = computeBasePortraitRotation90(
                    initialConnectionAngleDegrees: Double(freshConn.videoRotationAngle)
                )
                recordBasePortraitRotation90(derivedBase, forLensId: targetDevice.uniqueID)
            }

            currentWidth = 0
            currentHeight = 0
            currentFps = 0
            do {
                try targetDevice.lockForConfiguration()
                targetDevice.activeFormat = bestFormat
                targetDevice.activeVideoMinFrameDuration = frameDuration
                targetDevice.activeVideoMaxFrameDuration = frameDuration
                rescaleSameLensAntiBlurExposureLocked(
                    device: targetDevice,
                    selection: selection,
                    previousLensId: previousLensId,
                    frameDuration: frameDuration
                )
                applyDeviceControlsLocked(device: targetDevice, selection: selection, frameDuration: frameDuration)
                targetDevice.unlockForConfiguration()
            } catch {
                session.commitConfiguration()
                newEncoder?.stop(drain: false)
                failureCodeOut = "device_lock_failed"
                return false
            }

            configureVideoConnectionZeroRotationLocked()
            let nextConnection = videoOutput.connection(with: .video)
            let switchedConnection = (lastCommittedConnection != nil && lastCommittedConnection !== nextConnection)
            lastCommittedConnection = nextConnection
            setRuntimeMeta(
                device: targetDevice,
                connection: nextConnection,
                fallbackExposureSec: 1.0 / Double(max(1, fps)),
                lockedHalfExposureUs: computeLockedHalfExposureUs(
                    device: targetDevice,
                    selection: selection,
                    frameDuration: frameDuration
                ),
                decimationStride: decimationStride
            )
            if switchedConnection {
                videoQueue.async { [weak self] in
                    self?.currentPreviewSink()?.flushAndRemoveImage()
                }
            }
            session.commitConfiguration()
        }

        onPipelineReconfigured()

        if emitTrack, let newEncoder {
            guard let (trackParams, desiredTrackKey) = buildTrackDescriptor(
                baseRot90: basePortraitRotation90(forLensId: targetDevice.uniqueID)
            ) else {
                newEncoder.stop(drain: false)
                activeTrackKey = nil
                updateRecordingPipelineActiveLocked()
                setRuntimeMeta(
                    device: nil,
                    connection: nil,
                    fallbackExposureSec: 1.0 / 120.0,
                    lockedHalfExposureUs: 0,
                    decimationStride: 1
                )
                failureCodeOut = "invalid_rotation"
                return false
            }
            do {
                try client.beginTrack(params: trackParams)
                activeTrackKey = desiredTrackKey
                lastAppliedBitrateBps = bitrateBps
                updateRecordingPipelineActiveLocked()
                _ = swapEncoder(newEncoder)
            } catch {
                newEncoder.stop(drain: false)
                activeTrackKey = nil
                lastAppliedBitrateBps = 0
                updateRecordingPipelineActiveLocked()
                setRuntimeMeta(
                    device: nil,
                    connection: nil,
                    fallbackExposureSec: 1.0 / 120.0,
                    lockedHalfExposureUs: 0,
                    decimationStride: 1
                )
                failureCodeOut = "track_begin_failed"
                return false
            }
        }

        if !session.isRunning {
            session.startRunning()
        }

        currentLensId = targetDevice.uniqueID
        currentWidth = width
        currentHeight = height
        currentFps = fps
        currentActiveProfile = profile
        currentAppliedFrameDuration = frameDuration
        return true
    }

    private func syncCapabilitiesAfterFallbackLocked(updatedSelection: MediaSelection) {
        capabilitiesLock.lock()
        let prunedRecord = cachedCapabilities.recordProfiles.filter { p in
            !unsupportedProfileIds.contains(p.profileId)
                || !cachedCapabilities.recordProfiles.contains { other in
                    other.lensId == p.lensId && !unsupportedProfileIds.contains(other.profileId)
                }
        }
        cachedCapabilities.recordProfiles = prunedRecord
        cachedCapabilities.currentSelection = updatedSelection
        let updatedCaps = cachedCapabilities
        capabilitiesLock.unlock()

        client.updateCapabilities(caps: updatedCaps)
        onCapabilitiesRefreshed(updatedCaps)
    }

    private func computeEffectiveBitrate(
        mode: CaptureMode,
        selection: MediaSelection,
        profile: MediaProfile
    ) -> Int32 {
        if mode == .record {
            if profile.profileId == selection.recordProfileId && selection.recordBitrateBps > 0 {
                return selection.recordBitrateBps
            }
            let recordProfiles = readCapabilitiesSnapshot().recordProfiles
            if let requested = recordProfiles.first(where: { $0.profileId == selection.recordProfileId }),
               requested.bitrateBps > 0,
               selection.recordBitrateBps > 0
            {
                let ratio = min(2.0, max(0.5, Double(selection.recordBitrateBps) / Double(requested.bitrateBps)))
                return max(250_000, Int32((Double(profile.bitrateBps) * ratio).rounded()))
            }
            return profile.bitrateBps
        }
        if profile.profileId == selection.liveProfileId && selection.liveBitrateBps > 0 {
            return selection.liveBitrateBps
        }
        return profile.bitrateBps
    }

    private func buildProfileCandidatesLocked(
        mode: CaptureMode,
        selection: MediaSelection
    ) -> [MediaProfile] {
        let capsSnapshot = readCapabilitiesSnapshot()
        if mode == .record {
            let all = capsSnapshot.recordProfiles
            guard !all.isEmpty else { return [] }
            let usable = all.filter { !unsupportedProfileIds.contains($0.profileId) }
            let pool = usable.isEmpty ? all : usable

            var ordered: [MediaProfile] = []
            var seen: Set<String> = []
            func appendUnique(_ p: MediaProfile) {
                if seen.insert(p.profileId).inserted {
                    ordered.append(p)
                }
            }

            let exact = pool.first {
                $0.profileId == selection.recordProfileId && $0.lensId == selection.lensId
            }
            let sameLensSorted = pool
                .filter { $0.lensId == selection.lensId }
                .sorted(by: Self.recordProfileHigherPriority)

            if let exact {
                appendUnique(exact)
                for p in sameLensSorted where p.framesPerSecond <= exact.framesPerSecond {
                    appendUnique(p)
                }
                for p in sameLensSorted {
                    appendUnique(p)
                }
            } else {
                for p in sameLensSorted {
                    appendUnique(p)
                }
            }

            if primaryLensId != selection.lensId {
                for p in pool.filter({ $0.lensId == primaryLensId }).sorted(by: Self.recordProfileHigherPriority) {
                    appendUnique(p)
                }
            }
            for p in pool.filter({ $0.lensId != selection.lensId && $0.lensId != primaryLensId }).sorted(by: Self.recordProfileHigherPriority) {
                appendUnique(p)
            }
            return ordered
        }

        let livePool = capsSnapshot.liveProfiles
        guard !livePool.isEmpty else { return [] }
        var ordered: [MediaProfile] = []
        var seen: Set<String> = []
        func appendUnique(_ p: MediaProfile) {
            if seen.insert(p.profileId).inserted {
                ordered.append(p)
            }
        }
        if let exact = livePool.first(where: { $0.profileId == selection.liveProfileId && $0.lensId == selection.lensId }) {
            appendUnique(exact)
        }
        for p in livePool.filter({ $0.lensId == selection.lensId }).sorted(by: Self.liveProfileHigherPriority) {
            appendUnique(p)
        }
        for p in livePool.sorted(by: Self.liveProfileHigherPriority) {
            appendUnique(p)
        }
        return ordered
    }

    private func configureVideoConnectionZeroRotationLocked() {
        guard let conn = videoOutput.connection(with: .video) else { return }
        if conn.isVideoRotationAngleSupported(0.0) {
            conn.videoRotationAngle = 0.0
        }
        if conn.isVideoMirroringSupported {
            conn.automaticallyAdjustsVideoMirroring = false
            conn.isVideoMirrored = false
        }
        if conn.isVideoStabilizationSupported {
            conn.preferredVideoStabilizationMode = .off
        }
    }

    private func applyDeviceControlsLocked(
        device: AVCaptureDevice,
        selection: MediaSelection,
        frameDuration: CMTime
    ) {
        let minZoom = device.minAvailableVideoZoomFactor
        let maxZoom = min(device.activeFormat.videoMaxZoomFactor, device.maxAvailableVideoZoomFactor)
        let desiredZoom = CGFloat(selection.zoomRatioX100) / 100.0
        device.videoZoomFactor = max(minZoom, min(maxZoom, desiredZoom))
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
                device.exposurePointOfInterest = activePointFocusTarget
                    ?? lockedPointFocusPoi
                    ?? CGPoint(x: 0.5, y: 0.5)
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
                if activePointFocusTarget != nil {
                    pendingPointFocusRebalanceNs = targetNs
                } else {
                    scheduleExposureRebalanceLocked(
                        device: device,
                        targetExposureTimeNs: targetNs,
                        frameDuration: frameDuration
                    )
                }
            }
        }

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

    static func shouldEnableLowLightBoost(
        exposureMode: ExposureMode,
        supportsCustomExposure: Bool
    ) -> Bool {
        exposureMode == .auto || !supportsCustomExposure
    }

    private func scheduleExposureRebalanceLocked(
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

        invalidateExposureRebalanceKvoLocked()
        rebalanceGeneration &+= 1
        let gen = rebalanceGeneration
        let startedAt = ProcessInfo.processInfo.systemUptime
        exposureRebalanceInFlightDeviceId = deviceUniqueId
        exposureRebalanceTargetNs = targetExposureTimeNs
        exposureRebalanceFrameDuration = frameDuration
        exposureRebalanceStartedAt = startedAt
        exposureRebalanceSawAdjusting = device.isAdjustingExposure || device.isAdjustingWhiteBalance

        let handleKvoSignal: @Sendable (Bool) -> Void = { [weak self] adjusting in
            self?.configQueue.async { [weak self] in
                guard let self,
                      self.rebalanceGeneration == gen,
                      let dev = self.currentInput?.device,
                      dev.uniqueID == deviceUniqueId
                else {
                    return
                }
                if adjusting {
                    self.exposureRebalanceSawAdjusting = true
                } else if !dev.isAdjustingExposure && !dev.isAdjustingWhiteBalance {
                    // Brief 24ms settle after KVO quiet transition ensures `exposureDuration` & `iso`
                    // reflect the final converged frame before locking custom exposure.
                    self.configQueue.asyncAfter(deadline: .now() + .milliseconds(24)) { [weak self] in
                        self?.tryCommitExposureRebalanceLocked(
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
        configQueue.asyncAfter(deadline: .now() + .milliseconds(120)) { [weak self] in
            self?.tryCommitExposureRebalanceLocked(
                deviceUniqueId: deviceUniqueId,
                generation: gen,
                forceOnTimeout: false
            )
        }
        configQueue.asyncAfter(deadline: .now() + .milliseconds(1250)) { [weak self] in
            self?.tryCommitExposureRebalanceLocked(
                deviceUniqueId: deviceUniqueId,
                generation: gen,
                forceOnTimeout: true
            )
        }
    }

    private func tryCommitExposureRebalanceLocked(
        deviceUniqueId: String,
        generation: UInt64,
        forceOnTimeout: Bool
    ) {
        guard generation == rebalanceGeneration,
              desiredMode != .standby,
              session.isRunning,
              let device = currentInput?.device,
              device.uniqueID == deviceUniqueId
        else {
            return
        }

        if activePointFocusTarget != nil {
            pendingPointFocusRebalanceNs = exposureRebalanceTargetNs
            invalidateExposureRebalanceKvoLocked()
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
        let selection = readSelectionSnapshot()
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
        invalidateExposureRebalanceKvoLocked()
        meteredAeExposureNs = aeExpNs
        meteredAeIso = aeIso
        lockedAntiBlurShutterNs = lockedShutterNs
        lockedAntiBlurIso = lockedIso
        lockedExposureTargetOffset = device.exposureTargetOffset
        updateLockedHalfExposureMetaLocked(
            device: device,
            selection: selection,
            frameDuration: frameDuration
        )
    }

    private static func exposureDurationBounds(
        device: AVCaptureDevice,
        frameDuration: CMTime
    ) -> (min: CMTime, max: CMTime) {
        let minDur = device.activeFormat.minExposureDuration
        let videoCeiling = CMTimeMinimum(frameDuration, CMTime(value: 1, timescale: 30))
        let maxDur = CMTimeMaximum(minDur, CMTimeMinimum(device.activeFormat.maxExposureDuration, videoCeiling))
        return (minDur, maxDur)
    }

    private static func solveMatchedExposure(
        device: AVCaptureDevice,
        frameDuration: CMTime,
        aeExposureNs: Double,
        aeIso: Double,
        targetExposureTimeNs: Int64,
        antibandingMode: AntibandingMode
    ) -> (Int64, Float) {
        let (minDur, maxDur) = exposureDurationBounds(device: device, frameDuration: frameDuration)
        let minExpNs = max(1_000, Self.safeDurationNs(minDur, fallback: 100_000))
        let maxExpNs = max(minExpNs, Self.safeDurationNs(maxDur, fallback: 33_333_333))
        let mode: ExposureAntibanding = switch antibandingMode {
        case .off: .off
        case .hz60: .hz60
        case .auto, .hz50: .hz50
        }
        return solveMatchedExposureParams(
            minExpNs: minExpNs,
            maxExpNs: maxExpNs,
            minIso: device.activeFormat.minISO,
            maxIso: device.activeFormat.maxISO,
            aeExposureNs: aeExposureNs,
            aeIso: aeIso,
            targetExposureTimeNs: targetExposureTimeNs,
            antibanding: mode
        )
    }

    private func schedulePointFocusCheckLocked(
        deviceUniqueId: String,
        generation: UInt64,
        startedAt: TimeInterval,
        minStartupSettleSec: Double,
        lastLensPosition: Float,
        delayMs: Int
    ) {
        configQueue.asyncAfter(deadline: .now() + .milliseconds(max(1, delayMs))) { [weak self] in
            guard let self, generation == self.focusGeneration else {
                return
            }
            guard self.desiredMode != .standby,
                  self.session.isRunning,
                  let device = self.currentInput?.device,
                  device.uniqueID == deviceUniqueId
            else {
                self.lockedPointFocusPoi = nil
                self.cancelActivePointFocusLocked()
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
                    device: device,
                    pendingTargetNs: pendingRebalanceNs
                )
            }

            switch decision {
            case .keepWaiting:
                return

            case .fallbackContinuousAutoFocus:
                let sel = self.readSelectionSnapshot()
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
                self.publishFocusSelectionLocked(mode: .auto, distanceMd: 0)

            case .lockCurrentLensPosition:
                do {
                    try device.lockForConfiguration()
                    device.setFocusModeLocked(lensPosition: lensPos, completionHandler: nil)
                    device.unlockForConfiguration()
                } catch {
                    return
                }

                let lockedMd = Int32(((1.0 - lensPos) * 10_000.0).rounded())
                self.publishFocusSelectionLocked(mode: .manual, distanceMd: max(0, min(10_000, lockedMd)))
            }
        }
    }

    private func startDeferredPointFocusRebalanceIfNeededLocked(
        device: AVCaptureDevice,
        pendingTargetNs: Int64
    ) {
        let selection = readSelectionSnapshot()
        guard pendingTargetNs > 0,
               desiredMode != .standby,
               session.isRunning,
               selection.exposureMode == .antiBlurAutoIso,
               device.isExposureModeSupported(.custom),
               device.isExposureModeSupported(.continuousAutoExposure)
        else {
            return
        }
        let targetNs = selection.exposureTimeNs > 0 ? selection.exposureTimeNs : pendingTargetNs
        let frameDur = currentAppliedFrameDuration.isValid
            ? currentAppliedFrameDuration
            : CMTime(value: 1, timescale: CMTimeScale(max(1, currentFps)))
        scheduleExposureRebalanceLocked(
            device: device,
            targetExposureTimeNs: targetNs,
            frameDuration: frameDur
        )
    }

    // MARK: - AVCaptureVideoDataOutputSampleBufferDelegate

    func captureOutput(
        _ output: AVCaptureOutput,
        didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {
        let meta = readRuntimeMeta()
        guard let activeConn = meta.connection, connection === activeConn else { return }

        if meta.decimationStride > 1 {
            videoFrameCounter &+= 1
            if (videoFrameCounter % UInt64(meta.decimationStride)) != 1 {
                return
            }
        }

        if let sink = currentPreviewSink() {
            sink.enqueue(sampleBuffer)
        }
        guard let enc = currentEncoder() else { return }

        let pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
        let hostClock = CMClockGetHostTimeClock()
        let hostTime: CMTime
        if let syncClock = session.synchronizationClock {
            hostTime = CMSyncConvertTime(pts, from: syncClock, to: hostClock)
        } else {
            hostTime = pts
        }
        guard hostTime.isValid, !hostTime.isIndefinite else { return }
        let hostSec = CMTimeGetSeconds(hostTime)
        guard hostSec.isFinite, abs(hostSec) < 1e12 else { return }
        let hostUs = Int64((hostSec * 1_000_000.0).rounded())

        let halfExpUs: Int64
        if meta.lockedHalfExposureUs > 0 {
            halfExpUs = meta.lockedHalfExposureUs
        } else {
            if abs(hostUs - lastUnlockedExposurePollHostUs) >= 100_000 {
                lastUnlockedExposurePollHostUs = hostUs
                if let dev = meta.device {
                    let devExp = CMTimeGetSeconds(dev.exposureDuration)
                    if devExp.isFinite && devExp > 0 && devExp < 60.0 {
                        cachedUnlockedHalfExposureUs = Int64((devExp * 500_000.0).rounded())
                    } else {
                        cachedUnlockedHalfExposureUs = Int64((meta.fallbackExposureSec * 500_000.0).rounded())
                    }
                } else {
                    cachedUnlockedHalfExposureUs = Int64((meta.fallbackExposureSec * 500_000.0).rounded())
                }
            }
            halfExpUs = cachedUnlockedHalfExposureUs
        }

        let captureCenterMonoUs = hostUs - halfExpUs
        enc.encode(sampleBuffer: sampleBuffer, captureCenterMonoUs: captureCenterMonoUs)
    }

    // MARK: - Helpers

    private func currentPreviewSink() -> PreviewVideoSink? {
        previewSinkLock.lock()
        defer { previewSinkLock.unlock() }
        return previewSink
    }

    private func currentEncoder() -> VideoToolboxEncoder? {
        encoderLock.lock()
        defer { encoderLock.unlock() }
        return activeEncoder
    }

    @discardableResult
    private func swapEncoder(_ next: VideoToolboxEncoder?) -> VideoToolboxEncoder? {
        encoderLock.lock()
        let prev = activeEncoder
        activeEncoder = next
        encoderLock.unlock()
        return prev
    }

    private func setHealthCode(_ code: String) {
        let mapped = Self.mapCameraHealth(code)
        var notify: CameraHealth?
        healthLock.lock()
        healthCode = code
        if lastReportedHealth != mapped {
            lastReportedHealth = mapped
            notify = mapped
        }
        healthLock.unlock()
        if let notify {
            onHealthChanged(notify)
        }
    }

    private func readSelectionSnapshot() -> MediaSelection {
        capabilitiesLock.lock()
        defer { capabilitiesLock.unlock() }
        return cachedCapabilities.currentSelection
    }

    private func readCapabilitiesSnapshot() -> DeviceCapabilities {
        capabilitiesLock.lock()
        defer { capabilitiesLock.unlock() }
        return cachedCapabilities
    }

    private func setRuntimeMeta(
        device: AVCaptureDevice?,
        connection: AVCaptureConnection?,
        fallbackExposureSec: Double,
        lockedHalfExposureUs: Int64,
        decimationStride: Int
    ) {
        runtimeMetaLock.lock()
        runtimeMeta.device = device
        runtimeMeta.connection = connection
        runtimeMeta.fallbackExposureSec = fallbackExposureSec
        runtimeMeta.lockedHalfExposureUs = lockedHalfExposureUs
        runtimeMeta.decimationStride = max(1, decimationStride)
        runtimeMetaLock.unlock()
    }

    private func readRuntimeMeta() -> RuntimeCaptureMeta {
        runtimeMetaLock.lock()
        let snap = runtimeMeta
        runtimeMetaLock.unlock()
        return snap
    }

    private func setupSessionNotifications() {
        let interruptedToken = NotificationCenter.default.addObserver(
            forName: AVCaptureSession.interruptionEndedNotification,
            object: session,
            queue: nil
        ) { [weak self] _ in
            guard let self else { return }
            self.configQueue.async {
                guard self.desiredMode != .standby else { return }
                if (self.desiredEmitTrack && self.currentEncoder() == nil) || self.currentInput == nil {
                    self.applyCapturePipelineLocked()
                } else if !self.session.isRunning {
                    self.session.startRunning()
                }
            }
        }

        let runtimeErrToken = NotificationCenter.default.addObserver(
            forName: AVCaptureSession.runtimeErrorNotification,
            object: session,
            queue: nil
        ) { [weak self] _ in
            guard let self else { return }
            self.configQueue.async {
                if self.desiredMode != .standby {
                    self.applyCapturePipelineLocked()
                }
            }
        }

        let subjectAreaToken = NotificationCenter.default.addObserver(
            forName: AVCaptureDevice.subjectAreaDidChangeNotification,
            object: nil,
            queue: nil
        ) { [weak self] note in
            let senderUniqueId = (note.object as? AVCaptureDevice)?.uniqueID
            guard let self else { return }
            self.configQueue.async {
                let now = ProcessInfo.processInfo.systemUptime
                let selection = self.readSelectionSnapshot()
                guard self.desiredMode == .live,
                      self.session.isRunning,
                      selection.exposureMode == .antiBlurAutoIso,
                      self.lockedAntiBlurIso > 0,
                      now - self.lastSubjectAreaRebalanceAt >= 3.0,
                      let device = self.currentInput?.device,
                      senderUniqueId == nil || senderUniqueId == device.uniqueID,
                      abs(device.exposureTargetOffset - self.lockedExposureTargetOffset) >= 0.80
                else {
                    return
                }
                self.lastSubjectAreaRebalanceAt = now
                self.rebalanceExposureLocked(targetExposureTimeNs: selection.exposureTimeNs)
            }
        }

        notificationTokens = [interruptedToken, runtimeErrToken, subjectAreaToken]
    }
}
