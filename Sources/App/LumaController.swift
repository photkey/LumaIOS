import AVFoundation
import Foundation
import LumaCore
import Observation
import Security
import UIKit

private final class MobileEventBridge: MobileEventListener, @unchecked Sendable {
    private let handler: @Sendable (MobileEvent) -> Void

    init(handler: @escaping @Sendable (MobileEvent) -> Void) {
        self.handler = handler
    }

    func onEvent(event: MobileEvent) {
        handler(event)
    }
}

struct PendingBindRequestUi: Equatable, Sendable {
    let requestId: UInt64
    let hostName: String
    var remainingSec: Int
}

@Observable
@MainActor
final class LumaController {
    var connState: MobileConnState = .idle
    @ObservationIgnored private var boundHostId: String = ""
    var pathKind: LinkPathKind = .disconnected
    var networkKind: MobileNetworkKind = .unknown
    var srttUs: UInt64 = 0

    var activeCaptureMode: CaptureMode = .standby
    @ObservationIgnored private var hostRequestedMode: CaptureMode = .standby
    @ObservationIgnored private var epoch: UInt32 = 1
    var actualFpsX10: UInt16 = 0
    var nominalFps: Int32 = 0
    var bitrateBps: UInt32 = 0
    var activeResolutionLabel: String = ""
    var activeDisplayWidth: Int32 = 0
    var activeDisplayHeight: Int32 = 0
    var activeRotation90: Int = 1
    var activeMirrorH: Bool = false
    var availableLenses: [LensCapability] = []
    var activeLensId: String = ""
    var activeLensLabel: String = ""
    var previewPipelineRevision: UInt64 = 0
    var unackedFrames: UInt32 = 0
    var ramBufferBytes: UInt64 = 0
    @ObservationIgnored private var postStopDraining: Bool = false
    @ObservationIgnored private var lastCellularStandbyWanted: Bool?

    var batteryPercent: UInt8 = 100
    var thermalState: ThermalState = .nominal
    var bluetoothAudio: Bool = false

    var isPaired: Bool = false
    var deviceCode: String = ""
    var deviceCodeFormatted: String {
        formatDeviceCodeDisplay(deviceCode)
    }
    var copiedFeedback: Bool = false
    var pendingBindRequest: PendingBindRequestUi?
    var statusMessage: String = ""
    var isDetailsExpanded: Bool = false
    var isAlignmentPreviewActive: Bool = false
    var isBlackoutActive: Bool = false

    @ObservationIgnored private var client: LumaMobileClient?
    @ObservationIgnored private var captureEngine: CaptureEngine?
    @ObservationIgnored private var lanBridge: LanDiscoveryBridge?
    @ObservationIgnored private var currentCapabilities: DeviceCapabilities?

    @ObservationIgnored private var telemetryTask: Task<Void, Never>?
    @ObservationIgnored private var alignmentTimerTask: Task<Void, Never>?
    @ObservationIgnored private var bindCountdownTask: Task<Void, Never>?
    @ObservationIgnored private var copiedResetTask: Task<Void, Never>?
    @ObservationIgnored private var memoryPressureResetTask: Task<Void, Never>?
    @ObservationIgnored private var backgroundTaskId: UIBackgroundTaskIdentifier = .invalid
    @ObservationIgnored private var savedScreenBrightness: CGFloat?
    @ObservationIgnored private var notificationTokens: [NSObjectProtocol] = []
    @ObservationIgnored private var isStarted: Bool = false
    @ObservationIgnored private var isInBackground: Bool = false

    var previewSession: AVCaptureSession? {
        captureEngine?.session
    }

    private var resolutionSummaryMode: CaptureMode {
        (activeCaptureMode == .standby && isAlignmentPreviewActive) ? .live : activeCaptureMode
    }

    private var wantsUiTelemetry: Bool {
        shouldPollIosUiTelemetry(
            isInBackground: isInBackground,
            isBlackoutActive: isBlackoutActive,
            isDetailsExpanded: isDetailsExpanded,
            isAlignmentPreviewActive: isAlignmentPreviewActive
        )
    }

    func start() {
        guard !isStarted else { return }
        isStarted = true

        UIApplication.shared.isIdleTimerDisabled = true
        UIDevice.current.isBatteryMonitoringEnabled = true

        refreshLocalHealthMetrics()

        do {
            let config = try Self.makeClientConfig()
            let bridge = MobileEventBridge { [weak self] event in
                DispatchQueue.main.async { [weak self] in
                    MainActor.assumeIsolated {
                        self?.handleMobileEvent(event)
                    }
                }
            }
            let mobileClient = try LumaMobileClient(config: config, listener: bridge)
            self.client = mobileClient

            let localLensStateURL = URL(fileURLWithPath: config.storageDir, isDirectory: true)
                .appendingPathComponent("local_lens_state.json")
            let engine = CaptureEngine(
                client: mobileClient,
                localLensStateURL: localLensStateURL,
                bluetoothAudio: bluetoothAudio,
                onCapabilitiesRefreshed: { [weak self] refreshedCaps in
                    Task { @MainActor [weak self] in
                        guard let self else { return }
                        self.currentCapabilities = refreshedCaps
                        self.updateResolutionSummary(mode: self.resolutionSummaryMode, caps: refreshedCaps)
                    }
                },
                onPipelineReconfigured: { [weak self] nextRev in
                    DispatchQueue.main.async { [weak self] in
                        MainActor.assumeIsolated {
                            guard let self else { return }
                            self.previewPipelineRevision = nextRev
                            if let caps = self.currentCapabilities {
                                self.updateResolutionSummary(mode: self.resolutionSummaryMode, caps: caps)
                            }
                        }
                    }
                },
                onHealthChanged: { [weak self] nextHealth in
                    DispatchQueue.main.async { [weak self] in
                        MainActor.assumeIsolated {
                            guard let self else { return }
                            self.pushHealthToClient(health: nextHealth)
                        }
                    }
                }
            )
            self.captureEngine = engine
            pushHealthToClient()
            let caps = engine.capabilities(bluetoothAudio: bluetoothAudio)
            self.currentCapabilities = caps
            self.updateResolutionSummary(mode: resolutionSummaryMode, caps: caps)

            let discovery = LanDiscoveryBridge(
                client: mobileClient
            ) { [weak self] nextKind in
                DispatchQueue.main.async { [weak self] in
                    MainActor.assumeIsolated {
                        self?.networkKind = nextKind
                    }
                }
            }
            self.lanBridge = discovery
            discovery.start()

            engine.requestAccessIfNeeded()

            let paired = mobileClient.isPaired()
            self.isPaired = paired
            self.connState = paired ? .idle : .unpaired
            self.deviceCode = mobileClient.deviceCode()

            Task.detached(priority: .userInitiated) { [weak self] in
                do {
                    try mobileClient.start(capabilities: caps)
                } catch {
                    await MainActor.run {
                        guard let self else { return }
                        self.statusMessage = "服务启动失败: \(error.localizedDescription)"
                    }
                }
            }
        } catch {
            statusMessage = "初始化失败: \(error.localizedDescription)"
        }

        setupLifecycleObservers()
        syncTelemetryLoop()
    }

    private func shutdown() {
        guard isStarted else { return }
        isStarted = false
        telemetryTask?.cancel()
        telemetryTask = nil
        alignmentTimerTask?.cancel()
        alignmentTimerTask = nil
        bindCountdownTask?.cancel()
        bindCountdownTask = nil
        copiedResetTask?.cancel()
        copiedResetTask = nil
        memoryPressureResetTask?.cancel()
        memoryPressureResetTask = nil
        endDrainBackgroundTask()

        for token in notificationTokens {
            NotificationCenter.default.removeObserver(token)
        }
        notificationTokens.removeAll()

        lanBridge?.stop()
        captureEngine?.shutdown()
        client?.disconnect()
    }

    func copyDeviceCodeToClipboard() {
        guard !deviceCode.isEmpty else { return }
        UIPasteboard.general.string = deviceCode
        copiedFeedback = true
        copiedResetTask?.cancel()
        copiedResetTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(1800))
            guard !Task.isCancelled else { return }
            self?.copiedFeedback = false
        }
    }

    func respondToBindRequest(requestId: UInt64, accept: Bool) {
        guard let client else { return }
        clearBindCountdown(requestId: requestId)
        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                try client.respondBindRequest(requestId: requestId, accept: accept)
                await MainActor.run {
                    guard let self else { return }
                    self.statusMessage = ""
                }
            } catch {
                await MainActor.run {
                    guard let self else { return }
                    self.statusMessage = "绑定响应失败: \(error.localizedDescription)"
                }
            }
        }
    }

    func connectSavedHost() {
        guard let client, let engine = captureEngine, client.isPaired() else { return }
        if connState != .connected {
            connState = .connecting
            statusMessage = ""
        }
        let caps = engine.capabilities(bluetoothAudio: bluetoothAudio)
        currentCapabilities = caps

        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                client.updateCapabilities(caps: caps)
                try client.connectSavedHost()
                client.notifyNetworkChange(clearLanAddrs: false)
                await MainActor.run {
                    guard let self else { return }
                    self.isPaired = client.isPaired()
                    self.statusMessage = ""
                }
            } catch {
                await MainActor.run {
                    guard let self else { return }
                    self.connState = .reconnecting
                    self.statusMessage = "重连失败: \(error.localizedDescription)"
                }
            }
        }
    }

    func toggleDetailsExpanded() {
        isDetailsExpanded.toggle()
        syncTelemetryLoop()
        if wantsUiTelemetry {
            refreshTelemetryOnce()
        }
    }

    func toggleAlignmentPreview() {
        guard activeCaptureMode != .record, !isBlackoutActive else {
            closeAlignmentPreview()
            return
        }
        if isAlignmentPreviewActive {
            closeAlignmentPreview()
        } else {
            isAlignmentPreviewActive = true
            resetAlignmentTimer()
            syncEffectiveCapturePipeline()
            syncTelemetryLoop()
            refreshTelemetryOnce()
        }
    }

    func closeAlignmentPreview() {
        alignmentTimerTask?.cancel()
        alignmentTimerTask = nil
        if isAlignmentPreviewActive {
            isAlignmentPreviewActive = false
            syncEffectiveCapturePipeline()
            syncTelemetryLoop()
        }
    }

    func resetAlignmentTimer() {
        alignmentTimerTask?.cancel()
        guard isAlignmentPreviewActive else { return }
        alignmentTimerTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(30))
            guard !Task.isCancelled else { return }
            self?.closeAlignmentPreview()
        }
    }

    func selectLocalLens(lensId: String) {
        guard activeCaptureMode != .record else { return }
        resetAlignmentTimer()
        captureEngine?.selectLocalLens(lensId: lensId)
    }

    func enterBlackout() {
        closeAlignmentPreview()
        if let screen = activeWindowScreen() {
            if savedScreenBrightness == nil {
                savedScreenBrightness = screen.brightness
            }
            screen.brightness = 0.01
        }
        isBlackoutActive = true
        syncTelemetryLoop()
    }

    func exitBlackout() {
        if let screen = activeWindowScreen(), let previous = savedScreenBrightness {
            screen.brightness = previous
            savedScreenBrightness = nil
        }
        isBlackoutActive = false
        syncTelemetryLoop()
        if wantsUiTelemetry {
            refreshTelemetryOnce()
        }
    }

    // MARK: - Private Event & Lifecycle Handling

    private func resetToUnpairedState() {
        isPaired = false
        postStopDraining = false
        actualFpsX10 = 0
        bitrateBps = 0
        ramBufferBytes = 0
        unackedFrames = 0
        connState = .unpaired
        boundHostId = ""
        pathKind = .disconnected
        srttUs = 0
        hostRequestedMode = .standby
        lanBridge?.updateLinkState(connected: false, pathKind: .disconnected)
        alignmentTimerTask?.cancel()
        alignmentTimerTask = nil
        isAlignmentPreviewActive = false
        statusMessage = ""
        captureEngine?.invalidateClientTrack()
        syncEffectiveCapturePipeline()
        syncCellularHotStandbyGating()
        syncTelemetryLoop()
    }

    private func startBindCountdown(requestId: UInt64, hostName: String, timeoutSec: UInt32) {
        bindCountdownTask?.cancel()
        if isBlackoutActive {
            exitBlackout()
        }
        closeAlignmentPreview()
        if !statusMessage.contains("存储空间不足") {
            statusMessage = ""
        }
        let initial = max(1, Int(timeoutSec))
        pendingBindRequest = PendingBindRequestUi(
            requestId: requestId,
            hostName: hostName,
            remainingSec: initial
        )
        bindCountdownTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled, let self else { break }
                guard var cur = self.pendingBindRequest, cur.requestId == requestId else { break }
                cur.remainingSec -= 1
                if cur.remainingSec <= 0 {
                    self.pendingBindRequest = nil
                    break
                } else {
                    self.pendingBindRequest = cur
                }
            }
        }
    }

    private func clearBindCountdown(requestId: UInt64) {
        bindCountdownTask?.cancel()
        bindCountdownTask = nil
        if pendingBindRequest?.requestId == requestId {
            pendingBindRequest = nil
        }
    }

    private func syncEffectiveCapturePipeline() {
        let target = resolveEffectivePipelineTarget(
            isConnected: connState == .connected,
            isPaired: isPaired,
            isUnpaired: connState == .unpaired,
            hostRequestedMode: hostRequestedMode,
            isAlignmentPreviewActive: isAlignmentPreviewActive
        )
        let prevActiveMode = activeCaptureMode
        activeCaptureMode = target.activeCaptureMode
        if activeCaptureMode != prevActiveMode {
            actualFpsX10 = 0
            if activeCaptureMode == .standby {
                bitrateBps = 0
                if !postStopDraining {
                    ramBufferBytes = 0
                }
            } else if let caps = currentCapabilities {
                bitrateBps = UInt32(clamping: activeCaptureMode == .record
                    ? caps.currentSelection.recordBitrateBps
                    : caps.currentSelection.liveBitrateBps)
            }
        }
        if let caps = currentCapabilities {
            updateResolutionSummary(mode: target.effectiveMode, caps: caps)
        }
        captureEngine?.applyTarget(
            mode: target.effectiveMode,
            epoch: epoch,
            emitTrackToHost: target.emitTrack
        )
    }

    private func handleMobileEvent(_ event: MobileEvent) {
        switch event {
        case let .deviceCodeUpdated(deviceCode):
            self.deviceCode = deviceCode

        case let .connectionChanged(state, nextHostId, path, rtt):
            let phase: IosConnectionPhase
            switch state {
            case .unpaired:
                if connState != .unpaired {
                    resetToUnpairedState()
                }
                return
            case .idle:
                phase = .idle
            case .connecting:
                phase = .connecting
            case .connected:
                phase = .connected
            case .reconnecting:
                phase = .reconnecting
            }
            let transition = reduceIosConnectionChanged(
                phase: phase,
                previousHostId: boundHostId,
                nextHostId: nextHostId,
                clientReportsPaired: client?.isPaired() ?? false,
                currentRequestedMode: hostRequestedMode
            )
            connState = state
            boundHostId = transition.boundHostId
            isPaired = transition.isPaired
            pathKind = path
            srttUs = rtt
            hostRequestedMode = transition.nextRequestedMode
            lanBridge?.updateLinkState(connected: state == .connected, pathKind: path)
            if transition.clearNormalStatusMessage && !statusMessage.contains("存储空间不足") {
                statusMessage = ""
            }
            if transition.invalidateClientTrack {
                captureEngine?.invalidateClientTrack()
            }
            syncEffectiveCapturePipeline()
            syncCellularHotStandbyGating()

        case let .setCaptureState(newModeRaw, newEpoch):
            let previousMode = hostRequestedMode
            let newMode = CaptureMode(rawValue: newModeRaw) ?? .standby
            hostRequestedMode = newMode
            epoch = newEpoch
            if newMode == .record {
                postStopDraining = false
                if statusMessage.contains("存储空间不足") {
                    statusMessage = ""
                }
                closeAlignmentPreview()
            } else if previousMode == .record {
                // Hold 5G drain until CaptureEngine finishes exiting .record and unackedFrames == 0.
                postStopDraining = (isPaired && connState != .unpaired)
            }
            syncEffectiveCapturePipeline()
            syncCellularHotStandbyGating()
            syncTelemetryLoop()

        case let .applyMediaSelection(selection):
            if var caps = currentCapabilities {
                caps.currentSelection = selection
                currentCapabilities = caps
                updateResolutionSummary(mode: resolutionSummaryMode, caps: caps)
            }
            captureEngine?.applyMediaSelection(selection)

        case let .rebalanceExposure(targetExposureTimeNs):
            captureEngine?.rebalanceExposure(targetExposureTimeNs: targetExposureTimeNs)

        case let .triggerPointFocus(normXX10000, normYX10000):
            captureEngine?.triggerPointFocus(normXX10000: normXX10000, normYX10000: normYX10000)

        case .requestKeyframe:
            captureEngine?.requestKeyframe()

        case let .setDynamicBitrate(nextBitrateBps):
            bitrateBps = nextBitrateBps
            captureEngine?.applyDynamicLiveBitrate(bitrateBps: nextBitrateBps)

        case let .bindRequestReceived(requestId, hostName, timeoutSec):
            if !statusMessage.contains("存储空间不足") {
                statusMessage = ""
            }
            startBindCountdown(
                requestId: requestId,
                hostName: hostName,
                timeoutSec: timeoutSec
            )

        case let .bindRequestCancelled(requestId):
            clearBindCountdown(requestId: requestId)

        case .unpaired:
            captureEngine?.clearLocalSelectionOverride()
            if connState != .unpaired {
                resetToUnpairedState()
            }

        case let .storageFull(fullEpoch):
            guard hostRequestedMode == .record && (fullEpoch == epoch || fullEpoch == 0) else {
                break
            }
            hostRequestedMode = .standby
            captureEngine?.invalidateClientTrack()
            syncEffectiveCapturePipeline()
            postStopDraining = (isPaired && connState != .unpaired)
            syncCellularHotStandbyGating()
            syncTelemetryLoop()
            statusMessage = "存储空间不足 (<512MB)，已自动切回待命"

        case let .protocolVersionMismatch(reason):
            hostRequestedMode = .standby
            postStopDraining = false
            statusMessage = reason
            syncEffectiveCapturePipeline()
            syncCellularHotStandbyGating()
            syncTelemetryLoop()
        }
    }

    private func syncCellularHotStandbyGating() {
        let wanted = shouldEnableCellularHotStandby(
            mode: activeCaptureMode,
            isPaired: isPaired && connState != .unpaired,
            postStopDraining: postStopDraining
        )
        if lastCellularStandbyWanted != wanted {
            lastCellularStandbyWanted = wanted
            lanBridge?.setCellularHotStandbyEnabled(wanted)
        }
    }

    private func updateResolutionSummary(mode: CaptureMode, caps: DeviceCapabilities) {
        let sel = caps.currentSelection
        let usableLenses = caps.lenses.filter { lens in
            caps.liveProfiles.contains { $0.lensId == lens.lensId }
                && caps.recordProfiles.contains { $0.lensId == lens.lensId }
        }
        availableLenses = usableLenses
        activeLensId = sel.lensId
        activeLensLabel = caps.lenses.first { $0.lensId == sel.lensId }?.label
            ?? usableLenses.first?.label
            ?? ""

        let baseRot90 = captureEngine?.basePortraitRotation90(forLensId: sel.lensId) ?? 1
        let rot90 = resolvedRotation90(
            basePortraitRotation90: baseRot90,
            adjustmentDegrees: sel.rotationAdjustmentDegrees
        )
        activeRotation90 = rot90
        activeMirrorH = sel.mirrorHorizontal

        guard mode != .standby else {
            activeResolutionLabel = ""
            activeDisplayWidth = 0
            activeDisplayHeight = 0
            nominalFps = 0
            return
        }

        let isPortrait = (rot90 % 2) == 1
        let profile = (mode == .record)
            ? (caps.recordProfiles.first { $0.profileId == sel.recordProfileId }
                ?? caps.recordProfiles.first { $0.lensId == sel.lensId }
                ?? caps.recordProfiles.first)
            : (caps.liveProfiles.first { $0.profileId == sel.liveProfileId }
                ?? caps.liveProfiles.first { $0.lensId == sel.lensId }
                ?? caps.liveProfiles.first)
        if let profile {
            let dispW = isPortrait ? profile.height : profile.width
            let dispH = isPortrait ? profile.width : profile.height
            activeDisplayWidth = dispW
            activeDisplayHeight = dispH
            activeResolutionLabel = "\(dispW)×\(dispH)"
            nominalFps = profile.framesPerSecond
        } else {
            activeDisplayWidth = 0
            activeDisplayHeight = 0
            activeResolutionLabel = ""
            nominalFps = 0
        }
    }

    private func syncTelemetryLoop() {
        let shouldRun = shouldRunIosTelemetryTask(
            isInBackground: isInBackground,
            isBlackoutActive: isBlackoutActive,
            isDetailsExpanded: isDetailsExpanded,
            isAlignmentPreviewActive: isAlignmentPreviewActive,
            postStopDraining: postStopDraining,
            hasDrainBackgroundTask: backgroundTaskId != .invalid
        )
        if !shouldRun {
            telemetryTask?.cancel()
            telemetryTask = nil
            return
        }
        guard telemetryTask == nil else { return }
        telemetryTask = Task { [weak self] in
            while !Task.isCancelled {
                let intervalMs: Int = (self?.postStopDraining == true) ? 500 : 1000
                try? await Task.sleep(for: .milliseconds(intervalMs))
                guard !Task.isCancelled, let self else { break }
                self.pollTelemetryTick()
            }
        }
    }

    private func updateDrainState(unackedFrames: UInt32) {
        let pipelineRecording = captureEngine?.isRecordingPipelineActive ?? false
        if activeCaptureMode != .record && !pipelineRecording && unackedFrames == 0 {
            postStopDraining = false
            if backgroundTaskId != .invalid {
                endDrainBackgroundTask()
            }
        }
        syncCellularHotStandbyGating()
    }

    private func refreshTelemetryOnce() {
        guard let client else { return }
        let snap = client.getTelemetry()
        actualFpsX10 = snap.actualFpsX10
        bitrateBps = activeCaptureMode == .standby ? 0 : (snap.bitrateBps > 0 ? snap.bitrateBps : bitrateBps)
        ramBufferBytes = snap.ramBufferBytes
        unackedFrames = snap.unackedFrames
        if snap.pathKind == .disconnected {
            srttUs = 0
        } else if snap.srttUs > 0 {
            srttUs = snap.srttUs
        }
        pathKind = snap.pathKind
        updateDrainState(unackedFrames: snap.unackedFrames)
    }

    private func pollTelemetryTick() {
        guard let client else { return }

        if wantsUiTelemetry {
            refreshTelemetryOnce()
        } else if postStopDraining || backgroundTaskId != .invalid {
            let snap = client.getTelemetry()
            updateDrainState(unackedFrames: snap.unackedFrames)
        }
        syncTelemetryLoop()
    }

    private func pushHealthToClient(health: CameraHealth? = nil) {
        guard let client else { return }
        let resolved = health ?? captureEngine?.currentCameraHealth ?? .ok
        client.updateHealth(
            batteryPercent: batteryPercent,
            thermalState: thermalState,
            bluetoothAudio: bluetoothAudio,
            cameraHealth: resolved
        )
    }

    private func refreshLocalHealthMetrics() {
        let rawLevel = UIDevice.current.batteryLevel
        if rawLevel >= 0 {
            batteryPercent = UInt8(clamping: Int((rawLevel * 100.0).rounded()))
        }

        switch ProcessInfo.processInfo.thermalState {
        case .nominal:
            thermalState = .nominal
        case .fair:
            thermalState = .warm
        case .serious, .critical:
            thermalState = .hot
        @unknown default:
            thermalState = .nominal
        }

        let outputs = AVAudioSession.sharedInstance().currentRoute.outputs
        let hasBt = outputs.contains { output in
            output.portType == .bluetoothA2DP
                || output.portType == .bluetoothHFP
                || output.portType == .bluetoothLE
        }
        if hasBt != bluetoothAudio {
            bluetoothAudio = hasBt
            if let engine = captureEngine, let client {
                let updatedCaps = engine.capabilities(bluetoothAudio: hasBt)
                currentCapabilities = updatedCaps
                client.updateCapabilities(caps: updatedCaps)
            }
        }

        pushHealthToClient()
    }

    private func setupLifecycleObservers() {
        let center = NotificationCenter.default

        let memToken = center.addObserver(
            forName: UIApplication.didReceiveMemoryWarningNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.client?.setMemoryPressure(underPressure: true)
                self.memoryPressureResetTask?.cancel()
                self.memoryPressureResetTask = Task { [weak self] in
                    try? await Task.sleep(for: .seconds(60))
                    guard !Task.isCancelled, let self else { return }
                    self.memoryPressureResetTask = nil
                    self.client?.setMemoryPressure(underPressure: false)
                }
            }
        }

        let bgToken = center.addObserver(
            forName: UIApplication.didEnterBackgroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.isInBackground = true
                self.closeAlignmentPreview()
                let pending = self.client?.getTelemetry().unackedFrames ?? self.unackedFrames
                if pending > 0 || self.activeCaptureMode == .record {
                    self.beginDrainBackgroundTask()
                }
                self.syncTelemetryLoop()
            }
        }

        let fgToken = center.addObserver(
            forName: UIApplication.willEnterForegroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.isInBackground = false
                self.endDrainBackgroundTask()
                self.memoryPressureResetTask?.cancel()
                self.memoryPressureResetTask = nil
                self.client?.setMemoryPressure(underPressure: false)
                self.captureEngine?.recoverIfNeeded()
                self.refreshLocalHealthMetrics()
                self.syncTelemetryLoop()
                if self.wantsUiTelemetry {
                    self.refreshTelemetryOnce()
                }
            }
        }

        let resignToken = center.addObserver(
            forName: UIApplication.willResignActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                if self.isBlackoutActive {
                    self.exitBlackout()
                }
            }
        }

        let routeToken = center.addObserver(
            forName: AVAudioSession.routeChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.refreshLocalHealthMetrics()
            }
        }

        let thermalToken = center.addObserver(
            forName: ProcessInfo.thermalStateDidChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.refreshLocalHealthMetrics()
            }
        }

        let batteryToken = center.addObserver(
            forName: UIDevice.batteryLevelDidChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.refreshLocalHealthMetrics()
            }
        }

        let termToken = center.addObserver(
            forName: UIApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.shutdown()
            }
        }

        notificationTokens = [
            memToken,
            bgToken,
            fgToken,
            resignToken,
            routeToken,
            thermalToken,
            batteryToken,
            termToken,
        ]
    }

    private func beginDrainBackgroundTask() {
        guard backgroundTaskId == .invalid else { return }
        backgroundTaskId = UIApplication.shared.beginBackgroundTask(withName: "LumaSpoolDrain") { [weak self] in
            MainActor.assumeIsolated {
                self?.endDrainBackgroundTask()
            }
        }
    }

    private func endDrainBackgroundTask() {
        guard backgroundTaskId != .invalid else { return }
        UIApplication.shared.endBackgroundTask(backgroundTaskId)
        backgroundTaskId = .invalid
    }

    private func activeWindowScreen() -> UIScreen? {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .first?
            .screen
    }

    private static func makeClientConfig() throws -> ClientConfig {
        let fm = FileManager.default
        let appSupport = try fm.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        var lumaDir = appSupport.appendingPathComponent("Luma", isDirectory: true)
        try fm.createDirectory(at: lumaDir, withIntermediateDirectories: true)
        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        try? lumaDir.setResourceValues(resourceValues)

        return ClientConfig(
            deviceSeed: resolveDeviceSeed(fallbackDir: lumaDir),
            storageDir: lumaDir.path
        )
    }

    private static func resolveDeviceSeed(fallbackDir: URL) -> String {
        let service = "com.luma.app.device-seed"
        let account = "v1"
        let fallbackFile = fallbackDir.appendingPathComponent("device_seed")
        let readQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        func readKeychainSeed() -> (OSStatus, String?) {
            var item: CFTypeRef?
            let status = SecItemCopyMatching(readQuery as CFDictionary, &item)
            if status == errSecSuccess,
               let data = item as? Data,
               let existing = String(data: data, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines),
               !existing.isEmpty {
                return (status, existing)
            }
            return (status, nil)
        }

        let (readStatus, keychainSeed) = readKeychainSeed()
        if let existing = keychainSeed {
            if let data = existing.data(using: .utf8) {
                try? data.write(to: fallbackFile, options: .atomic)
            }
            return "ios:\(existing)"
        }

        let fileSeed = (try? String(contentsOf: fallbackFile, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines))
            .flatMap { $0.isEmpty ? nil : $0 }

        // On transient Keychain errors (e.g. errSecInteractionNotAllowed before unlock), prefer the
        // mirrored local file without minting a fresh identity or overwriting Keychain.
        if readStatus != errSecItemNotFound, let fileSeed {
            return "ios:\(fileSeed)"
        }

        let seed = fileSeed ?? UIDevice.current.identifierForVendor?.uuidString ?? UUID().uuidString
        if let data = seed.data(using: .utf8) {
            try? data.write(to: fallbackFile, options: .atomic)
            let addQuery: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                kSecAttrSynchronizable as String: false,
                kSecValueData as String: data,
            ]
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            if addStatus == errSecDuplicateItem {
                let (_, rereadSeed) = readKeychainSeed()
                if let authoritative = rereadSeed {
                    if let authData = authoritative.data(using: .utf8) {
                        try? authData.write(to: fallbackFile, options: .atomic)
                    }
                    return "ios:\(authoritative)"
                }
            }
        }
        return "ios:\(seed)"
    }
}
