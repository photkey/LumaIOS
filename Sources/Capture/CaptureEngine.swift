import AVFoundation
import CoreMedia
import CoreVideo
import Foundation
import ImageIO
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

    private var currentInput: AVCaptureDeviceInput?
    private var currentDevice: AVCaptureDevice?
    private var currentConnection: AVCaptureConnection?
    private var lastCommittedConnection: AVCaptureConnection?
    private var currentLensId: String = ""
    private var currentWidth: Int32 = 0
    private var currentHeight: Int32 = 0
    private var currentFps: Int32 = 0
    private var desiredMode: CaptureMode = .standby
    private var desiredEpoch: UInt32 = 1
    private var desiredEmitTrack: Bool = false
    private var cachedCapabilities: DeviceCapabilities
    private var primaryLensId: String
    private var unsupportedProfileIds: Set<String> = []
    private var activeTrackKey: ActiveTrackKey?
    private var lockedAntiBlurShutterNs: Int64 = 0
    private var lockedAntiBlurIso: Float = 0
    private var lockedExposureTargetOffset: Float = 0
    private var rebalanceGeneration: UInt64 = 0
    private var focusGeneration: UInt64 = 0
    private var activePointFocusTarget: CGPoint?
    private var lockedPointFocusPoi: CGPoint?
    private var pendingPointFocusRebalanceNs: Int64 = 0
    private var pointFocusKvoToken: NSKeyValueObservation?
    private var pointFocusSawAdjusting: Bool = false
    private var pointFocusAdjustingEndedAt: TimeInterval?
    private var lastSubjectAreaRebalanceAt: TimeInterval = 0
    private var lastEncoderRecoveryAt: TimeInterval = 0

    private var activeEncoder: VideoToolboxEncoder?
    private let encoderLock = NSLock()
    private var previewSink: PreviewVideoSink?
    private let previewSinkLock = NSLock()
    private let capabilitiesLock = NSLock()
    private let runtimeMetaLock = NSLock()
    private var lensBasePortraitRotations90: [String: Int] = [:]
    private var fallbackExposureDurationSec: Double = 1.0 / 120.0

    private let healthLock = NSLock()
    private var healthCode: String = "ok"
    private var lastReportedHealth: CameraHealth = .ok
    private var recordingPipelineActive: Bool = false
    private let onHealthChanged: @Sendable (CameraHealth) -> Void

    private var notificationTokens: [NSObjectProtocol] = []

    init(
        client: LumaMobileClient,
        localLensStateURL: URL,
        bluetoothAudio: Bool,
        onCapabilitiesRefreshed: @escaping @Sendable (DeviceCapabilities) -> Void,
        onPipelineReconfigured: @escaping @Sendable () -> Void = {},
        onHealthChanged: @escaping @Sendable (CameraHealth) -> Void = { _ in }
    ) {
        self.client = client
        self.localLensStateURL = localLensStateURL
        self.onCapabilitiesRefreshed = onCapabilitiesRefreshed
        self.onPipelineReconfigured = onPipelineReconfigured
        self.onHealthChanged = onHealthChanged
        let persisted = Self.loadLocalLensState(from: localLensStateURL)
        let discovery = Self.discoverCapabilities(
            bluetoothAudio: bluetoothAudio,
            persistedLocalLens: persisted
        )
        self.cachedCapabilities = discovery.capabilities
        self.primaryLensId = discovery.defaultPrimaryLensId
        super.init()
        setupSessionNotifications()
    }

    deinit {
        pointFocusKvoToken?.invalidate()
        pointFocusKvoToken = nil
        for token in notificationTokens {
            NotificationCenter.default.removeObserver(token)
        }
        notificationTokens.removeAll()
        swapEncoder(nil)?.stop()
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

    private func saveLocalLensState(_ state: LocalLensPersistenceState?) {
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

            self.saveLocalLensState(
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
            self.saveLocalLensState(nil)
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
        configQueue.async { [weak self] in
            guard let self else { return }
            let previousSelection = self.readSelectionSnapshot()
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
                self.cancelActivePointFocusLocked()
                self.lockedPointFocusPoi = nil
            }
            if selection.exposureMode != .antiBlurAutoIso
                || previousSelection.exposureMode != .antiBlurAutoIso
                || selection.lensId != previousSelection.lensId
            {
                self.resetAntiBlurLockLocked()
            } else if self.lockedAntiBlurIso > 0,
                      self.lockedAntiBlurShutterNs > 0,
                      (selection.exposureTimeNs != previousSelection.exposureTimeNs
                          || selection.antibandingMode != previousSelection.antibandingMode),
                      let device = self.currentInput?.device
            {
                let frameDur = CMTime(value: 1, timescale: CMTimeScale(max(1, self.currentFps)))
                let (newSh, newIso) = Self.solveMatchedExposure(
                    device: device,
                    frameDuration: frameDur,
                    aeExposureNs: Double(self.lockedAntiBlurShutterNs),
                    aeIso: Double(self.lockedAntiBlurIso),
                    targetExposureTimeNs: selection.exposureTimeNs,
                    antibandingMode: selection.antibandingMode
                )
                self.lockedAntiBlurShutterNs = newSh
                self.lockedAntiBlurIso = newIso
            }
            self.capabilitiesLock.lock()
            self.cachedCapabilities.currentSelection = selection
            self.cachedCapabilities.localSelectionOverride = false
            self.capabilitiesLock.unlock()
            self.saveLocalLensState(
                LocalLensPersistenceState(lensId: selection.lensId, pendingOverride: false)
            )
            if self.desiredMode != .standby {
                self.applyCapturePipelineLocked()
            }
        }
    }

    func rebalanceExposure(targetExposureTimeNs: Int64) {
        configQueue.async { [weak self] in
            self?.rebalanceExposureLocked(targetExposureTimeNs: targetExposureTimeNs)
        }
    }

    private func resetAntiBlurLockLocked() {
        rebalanceGeneration &+= 1
        lockedAntiBlurShutterNs = 0
        lockedAntiBlurIso = 0
        lockedExposureTargetOffset = 0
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
                    deviceUniqueId: device.uniqueID,
                    targetExposureTimeNs: targetNs,
                    frameDuration: frameDur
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
            // Observe isAdjustingFocus via KVO so fast LiDAR/PDAF pulses shorter than the 45ms poll are never missed.
            self.pointFocusKvoToken = device.observe(\.isAdjustingFocus, options: [.new]) { [weak self] observedDevice, change in
                guard let self else { return }
                let adjusting = change.newValue ?? observedDevice.isAdjustingFocus
                let changedAt = ProcessInfo.processInfo.systemUptime
                self.configQueue.async { [weak self] in
                    guard let self, self.focusGeneration == gen else { return }
                    if adjusting {
                        self.pointFocusSawAdjusting = true
                        self.pointFocusAdjustingEndedAt = nil
                    } else if self.pointFocusSawAdjusting {
                        self.pointFocusAdjustingEndedAt = changedAt
                    }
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

            let startedAt = ProcessInfo.processInfo.systemUptime
            let minStartupSettleSec = pointFocusStartupGraceSeconds(nominalFps: self.currentFps)
            self.pollPointFocusConvergenceLocked(
                deviceUniqueId: device.uniqueID,
                generation: gen,
                startedAt: startedAt,
                minStartupSettleSec: minStartupSettleSec,
                lastLensPosition: initialLensPos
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
            let gop = computeGopFrames(
                mode: CaptureMode.live.rawValue,
                nominalFps: UInt16(clamping: max(1, self.currentFps))
            )
            enc.reconfigureDynamic(
                bitrateBps: Int32(clamping: bitrateBps),
                gopFrames: gop
            )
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
            cancelActivePointFocusLocked()
            lockedPointFocusPoi = nil
            teardownEncoderAndTrackLocked()
            if session.isRunning {
                session.stopRunning()
            }
            lastCommittedConnection = nil
            setRuntimeMeta(device: nil, connection: nil, fallbackExposureSec: 1.0 / 120.0)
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
        let discovery = Self.discoverCapabilities(
            bluetoothAudio: initialBluetoothAudio,
            persistedLocalLens: persisted
        )
        var refreshed = discovery.capabilities
        let discoveredPrimaryLensId = discovery.defaultPrimaryLensId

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
        activeTrackKey = nil
        swapEncoder(nil)?.stop()
        if hadTrack {
            try? client.endTrack()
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
            setRuntimeMeta(device: nil, connection: nil, fallbackExposureSec: 1.0 / 120.0)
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
        if readCapabilitiesSnapshot().lenses.isEmpty {
            refreshDiscoveredCapabilitiesLocked()
        }
        let selection = readSelectionSnapshot()

        let candidates = buildProfileCandidatesLocked(mode: mode, selection: selection)
        guard !candidates.isEmpty else {
            setHealthCode("no_camera_profile")
            return
        }

        let devices = Self.discoverPhysicalCameras().map(\.device)

        var lastFailureCode = "hs_config_failed"
        for candidate in candidates {
            guard let targetDevice = devices.first(where: { $0.uniqueID == candidate.lensId })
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
            setRuntimeMeta(device: nil, connection: nil, fallbackExposureSec: 1.0 / 120.0)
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
        let previousFps = currentFps

        guard let (bestFormat, frameDuration) = Self.selectBestFormat(
            device: targetDevice,
            width: width,
            height: height,
            fps: fps
        ) else {
            failureCodeOut = "hs_config_failed"
            return false
        }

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

        // Level 0: Same lens, resolution, and fps -> 0ms in-place update
        if session.isRunning,
           session.outputs.contains(videoOutput),
           currentLensId == targetDevice.uniqueID,
           currentWidth == width,
           currentHeight == height,
           currentFps == fps
        {
            guard let (trackParams, desiredTrackKey) = buildTrackDescriptor(
                baseRot90: basePortraitRotation90(forLensId: targetDevice.uniqueID)
            ) else {
                failureCodeOut = "invalid_rotation"
                return false
            }
            do {
                try targetDevice.lockForConfiguration()
                applyDeviceControlsLocked(device: targetDevice, selection: selection, frameDuration: frameDuration)
                targetDevice.unlockForConfiguration()
            } catch {
                failureCodeOut = "device_lock_failed"
                return false
            }

            if emitTrack {
                if let existingEnc = currentEncoder() {
                    let gop = computeGopFrames(mode: mode.rawValue, nominalFps: UInt16(clamping: fps))
                    existingEnc.reconfigureDynamic(bitrateBps: bitrateBps, gopFrames: gop)
                    if desiredTrackKey != activeTrackKey {
                        if let prev = activeTrackKey,
                           prev.mode == CaptureMode.record.rawValue,
                           (prev.mode != trackParams.mode || prev.epoch != trackParams.epoch)
                        {
                            try? client.endTrack()
                        }
                        do {
                            try client.beginTrack(params: trackParams)
                            activeTrackKey = desiredTrackKey
                            updateRecordingPipelineActiveLocked()
                            existingEnc.requestKeyFrame(force: true)
                        } catch {
                            swapEncoder(nil)?.stop()
                            activeTrackKey = nil
                            updateRecordingPipelineActiveLocked()
                            failureCodeOut = "track_begin_failed"
                            return false
                        }
                    }
                    return true
                }
            } else {
                teardownEncoderAndTrackLocked()
                return true
            }
        }

        // Release previous hardware encoder synchronously before creating the next one
        // so full-throughput 1080p@240 HEVC sessions never contend on single-VPU hardware.
        // Only close the Rust track and clear `activeTrackKey` when we are actually leaving
        // the open track (stopping emission, switching mode, or advancing epoch); preserving
        // `activeTrackKey` across same-mode/same-epoch rebuilds ensures a failed rebuild still
        // emits `endTrack()` on subsequent teardown.
        let shouldEndTrack = activeTrackKey.map { prev in
            !emitTrack || prev.mode != mode.rawValue || prev.epoch != epoch
        } ?? false
        swapEncoder(nil)?.stop()
        if shouldEndTrack {
            activeTrackKey = nil
            try? client.endTrack()
            updateRecordingPipelineActiveLocked()
        }

        var newEncoder: VideoToolboxEncoder?
        if emitTrack {
            do {
                newEncoder = try VideoToolboxEncoder(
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
                            // Detach the invalidated encoder without ending an active RECORD track
                            // so `applyCapturePipelineLocked` rebuilds VideoToolbox cleanly.
                            self.swapEncoder(nil)?.stop()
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
            } catch {
                failureCodeOut = "encoder_init_failed"
                return false
            }
        }

        // Unified Level 1 / Level 2 AVCaptureSession configuration:
        // Keeps existing AVCaptureDeviceInput when staying on the same physical lens (Level 1),
        // or swaps input cleanly when initializing / changing physical lens (Level 2).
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
                setRuntimeMeta(device: nil, connection: nil, fallbackExposureSec: 1.0 / 120.0)
                currentLensId = ""
                currentWidth = 0
                currentHeight = 0
                currentFps = 0
            }
            do {
                let nextInput = try AVCaptureDeviceInput(device: targetDevice)
                guard session.canAddInput(nextInput) else {
                    session.commitConfiguration()
                    newEncoder?.stop()
                    failureCodeOut = "camera_input_failed"
                    return false
                }
                session.addInput(nextInput)
                currentInput = nextInput
                currentLensId = targetDevice.uniqueID
            } catch {
                session.commitConfiguration()
                newEncoder?.stop()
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
                newEncoder?.stop()
                failureCodeOut = "camera_output_failed"
                return false
            }
            session.addOutput(videoOutput)
        }

        // Capture AVFoundation's virgin connection rotation angle BEFORE forcing 0° pass-through
        // so both legacy (0° -> 90° portrait) and rotated-sensor (e.g. iPhone 17 front 270° -> 0°)
        // cameras derive exact upright orientation without relying on gravity accelerometers.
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
            if selection.exposureMode == .antiBlurAutoIso && lockedAntiBlurIso > 0 {
                if previousLensId != targetDevice.uniqueID {
                    resetAntiBlurLockLocked()
                } else if previousFps != fps && lockedAntiBlurShutterNs > 0 {
                    let targetNs = selection.exposureTimeNs > 0
                        ? selection.exposureTimeNs
                        : Self.defaultAntiBlurShutterNs
                    let (newSh, newIso) = Self.solveMatchedExposure(
                        device: targetDevice,
                        frameDuration: frameDuration,
                        aeExposureNs: Double(lockedAntiBlurShutterNs),
                        aeIso: Double(lockedAntiBlurIso),
                        targetExposureTimeNs: targetNs,
                        antibandingMode: selection.antibandingMode
                    )
                    lockedAntiBlurShutterNs = newSh
                    lockedAntiBlurIso = newIso
                }
            }
            applyDeviceControlsLocked(device: targetDevice, selection: selection, frameDuration: frameDuration)
            targetDevice.unlockForConfiguration()
        } catch {
            session.commitConfiguration()
            newEncoder?.stop()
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
            fallbackExposureSec: 1.0 / Double(max(1, fps))
        )
        if switchedConnection {
            videoQueue.async { [weak self] in
                self?.currentPreviewSink()?.flushAndRemoveImage()
            }
        }
        session.commitConfiguration()

        onPipelineReconfigured()

        if emitTrack, let newEncoder {
            guard let (trackParams, desiredTrackKey) = buildTrackDescriptor(
                baseRot90: basePortraitRotation90(forLensId: targetDevice.uniqueID)
            ) else {
                newEncoder.stop()
                activeTrackKey = nil
                updateRecordingPipelineActiveLocked()
                setRuntimeMeta(device: nil, connection: nil, fallbackExposureSec: 1.0 / 120.0)
                failureCodeOut = "invalid_rotation"
                return false
            }
            do {
                try client.beginTrack(params: trackParams)
                activeTrackKey = desiredTrackKey
                updateRecordingPipelineActiveLocked()
                _ = swapEncoder(newEncoder)
            } catch {
                newEncoder.stop()
                activeTrackKey = nil
                updateRecordingPipelineActiveLocked()
                setRuntimeMeta(device: nil, connection: nil, fallbackExposureSec: 1.0 / 120.0)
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
                        deviceUniqueId: device.uniqueID,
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
        deviceUniqueId: String,
        targetExposureTimeNs: Int64,
        frameDuration: CMTime
    ) {
        rebalanceGeneration &+= 1
        let gen = rebalanceGeneration
        let startedAt = ProcessInfo.processInfo.systemUptime
        pollExposureRebalanceLocked(
            deviceUniqueId: deviceUniqueId,
            targetExposureTimeNs: targetExposureTimeNs,
            frameDuration: frameDuration,
            generation: gen,
            startedAt: startedAt,
            polls: 0,
            sawAdjusting: false,
            prevEv: 0.0
        )
    }

    private func pollExposureRebalanceLocked(
        deviceUniqueId: String,
        targetExposureTimeNs: Int64,
        frameDuration: CMTime,
        generation: UInt64,
        startedAt: TimeInterval,
        polls: Int,
        sawAdjusting: Bool,
        prevEv: Double
    ) {
        configQueue.asyncAfter(deadline: .now() + .milliseconds(45)) { [weak self] in
            guard let self,
                  generation == self.rebalanceGeneration,
                  self.desiredMode != .standby,
                  self.session.isRunning,
                  let device = self.currentInput?.device,
                  device.uniqueID == deviceUniqueId
            else {
                return
            }

            if self.activePointFocusTarget != nil {
                self.pendingPointFocusRebalanceNs = targetExposureTimeNs
                return
            }

            let elapsed = ProcessInfo.processInfo.systemUptime - startedAt
            let nextPolls = polls + 1
            let rawExpSec = CMTimeGetSeconds(device.exposureDuration)
            let aeExpNs = (rawExpSec.isFinite && rawExpSec > 0) ? max(10_000.0, rawExpSec * 1_000_000_000.0) : 8_333_333.0
            let rawIso = Double(device.iso)
            let aeIso = (rawIso.isFinite && rawIso > 0) ? max(1.0, rawIso) : 100.0
            let curEv = aeExpNs * aeIso
            let evStable = prevEv > 0.0 && (abs(curEv - prevEv) / prevEv) <= 0.08
            let adjustingNow = device.isAdjustingExposure || device.isAdjustingWhiteBalance
            let sawAdj = sawAdjusting || adjustingNow
            let readyToLock = !adjustingNow
                && evStable
                && ((sawAdj && nextPolls >= 4) || (nextPolls >= 6 && elapsed >= 0.25))

            if !readyToLock && elapsed < 1.25 {
                self.pollExposureRebalanceLocked(
                    deviceUniqueId: deviceUniqueId,
                    targetExposureTimeNs: targetExposureTimeNs,
                    frameDuration: frameDuration,
                    generation: generation,
                    startedAt: startedAt,
                    polls: nextPolls,
                    sawAdjusting: sawAdj,
                    prevEv: curEv
                )
                return
            }

            let antibandingMode = self.readSelectionSnapshot().antibandingMode
            let (lockedShutterNs, lockedIso) = Self.solveMatchedExposure(
                device: device,
                frameDuration: frameDuration,
                aeExposureNs: aeExpNs,
                aeIso: aeIso,
                targetExposureTimeNs: targetExposureTimeNs,
                antibandingMode: antibandingMode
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

            self.lockedAntiBlurShutterNs = lockedShutterNs
            self.lockedAntiBlurIso = lockedIso
            self.lockedExposureTargetOffset = device.exposureTargetOffset
        }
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

    private func pollPointFocusConvergenceLocked(
        deviceUniqueId: String,
        generation: UInt64,
        startedAt: TimeInterval,
        minStartupSettleSec: Double,
        lastLensPosition: Float
    ) {
        configQueue.asyncAfter(deadline: .now() + .milliseconds(45)) { [weak self] in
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
                self.pollPointFocusConvergenceLocked(
                    deviceUniqueId: deviceUniqueId,
                    generation: generation,
                    startedAt: startedAt,
                    minStartupSettleSec: minStartupSettleSec,
                    lastLensPosition: lensPos
                )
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
        let frameDur = CMTime(value: 1, timescale: CMTimeScale(max(1, currentFps)))
        scheduleExposureRebalanceLocked(
            deviceUniqueId: device.uniqueID,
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
        let (activeDev, activeConn, fallbackExpSec) = readRuntimeMeta()
        guard let activeConn, connection === activeConn else { return }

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

        var expSec = fallbackExpSec
        if let exif = CMGetAttachment(
            sampleBuffer,
            key: kCGImagePropertyExifDictionary,
            attachmentModeOut: nil
        ) as? NSDictionary,
           let rawExp = (exif[kCGImagePropertyExifExposureTime] as? NSNumber)?.doubleValue,
           rawExp.isFinite, rawExp > 0, rawExp < 60.0
        {
            expSec = rawExp
        } else if let dev = activeDev {
            let devExp = CMTimeGetSeconds(dev.exposureDuration)
            if devExp.isFinite && devExp > 0 && devExp < 60.0 {
                expSec = devExp
            }
        }

        let expUs = Int64((expSec * 1_000_000.0).rounded())
        let captureCenterMonoUs = hostUs - (expUs / 2)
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
        fallbackExposureSec: Double
    ) {
        runtimeMetaLock.lock()
        currentDevice = device
        currentConnection = connection
        fallbackExposureDurationSec = fallbackExposureSec
        runtimeMetaLock.unlock()
    }

    private func readRuntimeMeta() -> (AVCaptureDevice?, AVCaptureConnection?, Double) {
        runtimeMetaLock.lock()
        let dev = currentDevice
        let conn = currentConnection
        let exp = fallbackExposureDurationSec
        runtimeMetaLock.unlock()
        return (dev, conn, exp)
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
