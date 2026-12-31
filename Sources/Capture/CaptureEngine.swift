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

struct ActiveTrackKey: Equatable {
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
    let client: LumaMobileClient
    let localLensStateURL: URL
    let onCapabilitiesRefreshed: @Sendable (DeviceCapabilities) -> Void
    let onPipelineReconfigured: @Sendable () -> Void
    let onRecordTrackEnded: @Sendable () -> Void
    let configQueue = DispatchQueue(label: "com.luma.capture.config", qos: .userInitiated)
    let videoQueue = DispatchQueue(label: "com.luma.capture.video", qos: .userInteractive)

    let session = AVCaptureSession()
    let videoOutput = AVCaptureVideoDataOutput()
    let focusController = CaptureFocusController()
    let exposureController = CaptureExposureController()

    private struct RuntimeCaptureMeta {
        var device: AVCaptureDevice?
        var connection: AVCaptureConnection?
        var fallbackExposureSec: Double = 1.0 / 120.0
        var lockedHalfExposureUs: Int64 = 0
        var decimationStride: Int = 1
    }

    var currentInput: AVCaptureDeviceInput?
    var lastCommittedConnection: AVCaptureConnection?
    var currentLensId: String = ""
    var currentWidth: Int32 = 0
    var currentHeight: Int32 = 0
    var currentFps: Int32 = 0
    var currentActiveProfile: MediaProfile?
    var currentAppliedFrameDuration: CMTime = CMTime(value: 1, timescale: 60)
    var lastAppliedBitrateBps: Int32 = 0
    var desiredMode: CaptureMode = .standby
    var desiredEpoch: UInt32 = 1
    var desiredEmitTrack: Bool = false
    var pendingRecordTrackExit: Bool = false
    var cachedCapabilities: DeviceCapabilities
    var cachedLensCatalogById: [String: CachedLensFormatCatalog]
    var cachedOrderedDevices: [AVCaptureDevice]
    var lastPersistedLensState: LocalLensPersistenceState?
    var primaryLensId: String
    var unsupportedProfileIds: Set<String> = []
    var activeTrackKey: ActiveTrackKey?
    var encoderRecoveryPolicy = VideoToolboxRecoveryPolicy()

    let capabilitiesLock = NSLock()
    private let pendingSelectionLock = NSLock()
    private var pendingMediaSelection: MediaSelection?
    private var selectionDrainScheduled: Bool = false

    private var activeEncoder: VideoToolboxEncoder?
    private let encoderLock = NSLock()
    private var previewSink: PreviewVideoSink?
    private let previewSinkLock = NSLock()
    private let runtimeMetaLock = NSLock()
    private var lensBasePortraitRotations90: [String: Int] = [:]
    private var runtimeMeta = RuntimeCaptureMeta()
    private var videoFrameCounter: UInt64 = 0
    private var lastUnlockedExposurePollHostUs: Int64 = 0
    private var cachedUnlockedHalfExposureUs: Int64 = 4_167

    private let healthLock = NSLock()
    private var healthCode: String = "ok"
    private var lastReportedHealth: CameraHealth = .ok
    private let onHealthChanged: @Sendable (CameraHealth) -> Void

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

    func recordBasePortraitRotation90(_ rot90: Int, forLensId lensId: String) {
        runtimeMetaLock.lock()
        lensBasePortraitRotations90[lensId] = rot90
        runtimeMetaLock.unlock()
    }

    static func loadLocalLensState(from url: URL) -> LocalLensPersistenceState? {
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

            self.focusController.resetLocked()
            self.exposureController.resetAntiBlurLockLocked(engine: self)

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
            let leavingRecordTarget = self.desiredMode == .record && (mode != .record || !emitTrackToHost)
            if mode == .record && emitTrackToHost {
                self.pendingRecordTrackExit = false
            } else if leavingRecordTarget {
                self.pendingRecordTrackExit = true
            }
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
            if skip {
                if self.pendingRecordTrackExit {
                    self.pendingRecordTrackExit = false
                    self.onRecordTrackEnded()
                }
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

    private func processMediaSelectionLocked(_ rawSelection: MediaSelection) {
        let previousSelection = readSelectionSnapshot()
        var selection = rawSelection
        if selection.exposureMode == .antiBlurAutoIso {
            if selection.exposureTimeNs <= 0 {
                selection.exposureTimeNs = CaptureExposureController.defaultAntiBlurShutterNs
            }
            selection.sensitivityIso = 0
        }
        if selection.focusMode != previousSelection.focusMode
            || selection.focusDistanceMillidiopters != previousSelection.focusDistanceMillidiopters
            || selection.lensId != previousSelection.lensId
        {
            focusController.resetLocked()
        }
        exposureController.reconcileMediaSelectionLocked(
            engine: self,
            previousSelection: previousSelection,
            nextSelection: selection,
            device: currentInput?.device,
            frameDuration: currentAppliedFrameDuration
        )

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
                exposureController.updateLockedHalfExposureMetaLocked(
                    engine: self,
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
            guard let self else { return }
            self.exposureController.rebalanceLocked(
                engine: self,
                targetExposureTimeNs: targetExposureTimeNs
            )
        }
    }

    func triggerPointFocus(normXX10000: UInt16, normYX10000: UInt16) {
        configQueue.async { [weak self] in
            guard let self else { return }
            self.focusController.triggerPointFocusLocked(
                engine: self,
                normXX10000: normXX10000,
                normYX10000: normYX10000
            )
        }
    }

    func publishFocusSelectionLocked(mode: FocusMode, distanceMd: Int32) {
        capabilitiesLock.lock()
        cachedCapabilities.currentSelection.focusMode = mode
        cachedCapabilities.currentSelection.focusDistanceMillidiopters = distanceMd
        let updatedCaps = cachedCapabilities
        capabilitiesLock.unlock()
        client.updateCapabilities(caps: updatedCaps)
        onCapabilitiesRefreshed(updatedCaps)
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
            if self.activeTrackKey?.mode == CaptureMode.record.rawValue || self.desiredMode == .record {
                self.pendingRecordTrackExit = true
            }
            self.activeTrackKey = nil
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
            exposureController.resetAntiBlurLockLocked(engine: self)
            focusController.resetLocked()
            teardownEncoderAndTrackLocked(notifyRecordTrackEnded: false)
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

    func currentPreviewSink() -> PreviewVideoSink? {
        previewSinkLock.lock()
        defer { previewSinkLock.unlock() }
        return previewSink
    }

    func currentEncoder() -> VideoToolboxEncoder? {
        encoderLock.lock()
        defer { encoderLock.unlock() }
        return activeEncoder
    }

    @discardableResult
    func swapEncoder(_ next: VideoToolboxEncoder?) -> VideoToolboxEncoder? {
        encoderLock.lock()
        let prev = activeEncoder
        activeEncoder = next
        encoderLock.unlock()
        return prev
    }

    func setHealthCode(_ code: String) {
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

    func readSelectionSnapshot() -> MediaSelection {
        capabilitiesLock.lock()
        defer { capabilitiesLock.unlock() }
        return cachedCapabilities.currentSelection
    }

    func readCapabilitiesSnapshot() -> DeviceCapabilities {
        capabilitiesLock.lock()
        defer { capabilitiesLock.unlock() }
        return cachedCapabilities
    }

    func setRuntimeMeta(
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

    func setLockedHalfExposureUs(_ halfUs: Int64) {
        runtimeMetaLock.lock()
        runtimeMeta.lockedHalfExposureUs = halfUs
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
                self.exposureController.handleSubjectAreaDidChangeLocked(
                    engine: self,
                    senderUniqueId: senderUniqueId
                )
            }
        }

        notificationTokens = [interruptedToken, runtimeErrToken, subjectAreaToken]
    }
}
