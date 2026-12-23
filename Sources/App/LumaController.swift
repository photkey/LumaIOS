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
    private var boundHostId: String = ""
    var pathKind: LinkPathKind = .disconnected
    var networkKind: MobileNetworkKind = .unknown
    var srttUs: UInt64 = 0

    var activeCaptureMode: CaptureMode = .standby
    private var hostRequestedMode: CaptureMode = .standby
    var epoch: UInt64 = 1
    var actualFpsX10: UInt16 = 0
    var nominalFps: Int32 = 0
    var bitrateBps: UInt32 = 0
    var activeResolutionLabel: String = ""
    var activeDisplayWidth: Int32 = 0
    var activeDisplayHeight: Int32 = 0
    var activeRotation90: Int = 1
    var activeMirrorH: Bool = false
    var unackedFrames: UInt32 = 0
    var ramBufferBytes: UInt64 = 0
    private var postStopDraining: Bool = false
    private var lastCellularStandbyWanted: Bool?

    var batteryPercent: UInt8 = 100
    var thermalState: ThermalState = .nominal
    var bluetoothAudio: Bool = false

    var isPaired: Bool = false
    var deviceCode: String = ""
    var deviceCodeFormatted: String = ""
    var copiedFeedback: Bool = false
    var pendingBindRequest: PendingBindRequestUi?
    var statusMessage: String = ""
    var isDetailsExpanded: Bool = false
    var isAlignmentPreviewActive: Bool = false
    var isBlackoutActive: Bool = false

    private var client: LumaMobileClient?
    private var captureEngine: CaptureEngine?
    private var lanBridge: LanDiscoveryBridge?
    private var currentCapabilities: DeviceCapabilities?

    private var telemetryTask: Task<Void, Never>?
    private var alignmentTimerTask: Task<Void, Never>?
    private var bindCountdownTask: Task<Void, Never>?
    private var copiedResetTask: Task<Void, Never>?
    private var memoryPressureResetTask: Task<Void, Never>?
    private var backgroundTaskId: UIBackgroundTaskIdentifier = .invalid
    private var savedScreenBrightness: CGFloat?
    private var notificationTokens: [NSObjectProtocol] = []
    private var isStarted: Bool = false
    private var isInBackground: Bool = false

    var previewSession: AVCaptureSession? {
        captureEngine?.session
    }

    private var resolutionSummaryMode: CaptureMode {
        (activeCaptureMode == .standby && isAlignmentPreviewActive) ? .live : activeCaptureMode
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

            let engine = CaptureEngine(
                client: mobileClient,
                bluetoothAudio: bluetoothAudio,
                onCapabilitiesRefreshed: { [weak self] refreshedCaps in
                    Task { @MainActor [weak self] in
                        guard let self else { return }
                        self.currentCapabilities = refreshedCaps
                        self.updateResolutionSummary(mode: self.resolutionSummaryMode, caps: refreshedCaps)
                    }
                },
                onHealthChanged: { [weak self] nextHealthCode in
                    DispatchQueue.main.async { [weak self] in
                        MainActor.assumeIsolated {
                            guard let self else { return }
                            self.pushHealthToClient(healthCode: nextHealthCode)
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
            self.deviceCode = mobileClient.deviceCode()
            self.deviceCodeFormatted = mobileClient.deviceCodeFormatted()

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

    func shutdown() {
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
        if shouldPollIosUiTelemetry(
            isInBackground: isInBackground,
            isBlackoutActive: isBlackoutActive,
            isDetailsExpanded: isDetailsExpanded,
            isAlignmentPreviewActive: isAlignmentPreviewActive
        ) {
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
        if shouldPollIosUiTelemetry(
            isInBackground: isInBackground,
            isBlackoutActive: false,
            isDetailsExpanded: isDetailsExpanded,
            isAlignmentPreviewActive: isAlignmentPreviewActive
        ) {
            refreshTelemetryOnce()
        }
    }

    // MARK: - Private Event & Lifecycle Handling

    private func resetToUnpairedState(message: String) {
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
        closeAlignmentPreview()
        statusMessage = message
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
        case let .deviceCodeUpdated(deviceCode, deviceCodeFormatted):
            self.deviceCode = deviceCode
            self.deviceCodeFormatted = deviceCodeFormatted

        case let .connectionChanged(state, nextHostId, path, rtt):
            let phase: IosConnectionPhase = switch state {
            case .unpaired: .unpaired
            case .idle: .idle
            case .connecting: .connecting
            case .connected: .connected
            case .reconnecting: .reconnecting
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
            if transition.clearPostStopDraining {
                postStopDraining = false
            }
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
            startBindCountdown(
                requestId: requestId,
                hostName: hostName,
                timeoutSec: timeoutSec
            )

        case let .bindRequestCancelled(requestId, _):
            clearBindCountdown(requestId: requestId)

        case .unpaired:
            postStopDraining = false
            resetToUnpairedState(message: "")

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
        let rot90 = normalizedRotation90(adjustmentDegrees: sel.rotationAdjustmentDegrees)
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

    func refreshTelemetryOnce() {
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
        networkKind = snap.networkKind
        lanBridge?.updateLinkState(connected: connState == .connected, pathKind: snap.pathKind)
        let pipelineRecording = captureEngine?.isRecordingPipelineActive ?? false
        if activeCaptureMode != .record && !pipelineRecording && snap.unackedFrames == 0 {
            postStopDraining = false
        }
        syncCellularHotStandbyGating()
    }

    private func pollTelemetryTick() {
        guard let client else { return }

        let wantUi = shouldPollIosUiTelemetry(
            isInBackground: isInBackground,
            isBlackoutActive: isBlackoutActive,
            isDetailsExpanded: isDetailsExpanded,
            isAlignmentPreviewActive: isAlignmentPreviewActive
        )

        if !wantUi {
            if postStopDraining || backgroundTaskId != .invalid {
                let snap = client.getTelemetry()
                let pipelineRecording = captureEngine?.isRecordingPipelineActive ?? false
                if snap.unackedFrames == 0 && activeCaptureMode != .record && !pipelineRecording {
                    postStopDraining = false
                    if backgroundTaskId != .invalid {
                        endDrainBackgroundTask()
                    }
                }
                syncCellularHotStandbyGating()
            }
            syncTelemetryLoop()
            return
        }

        refreshTelemetryOnce()
        if !postStopDraining && backgroundTaskId != .invalid {
            endDrainBackgroundTask()
        }
        syncTelemetryLoop()
    }

    private func pushHealthToClient(healthCode: String? = nil) {
        guard let client else { return }
        let code = healthCode ?? captureEngine?.currentHealthCode ?? "ok"
        client.updateHealth(
            batteryPercent: batteryPercent,
            thermalState: thermalState,
            bluetoothAudio: bluetoothAudio,
            cameraHealthCode: code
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
                if shouldPollIosUiTelemetry(
                    isInBackground: false,
                    isBlackoutActive: self.isBlackoutActive,
                    isDetailsExpanded: self.isDetailsExpanded,
                    isAlignmentPreviewActive: self.isAlignmentPreviewActive
                ) {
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

        let spoolDir = lumaDir.appendingPathComponent("spool", isDirectory: true)
        try? fm.createDirectory(at: spoolDir, withIntermediateDirectories: true)

        return ClientConfig(
            deviceModel: hardwareModelIdentifier(),
            os: "iOS",
            osVersion: UIDevice.current.systemVersion,
            deviceSeed: resolveDeviceSeed(fallbackDir: lumaDir),
            secretPath: lumaDir.appendingPathComponent("iroh_secret").path,
            pairedHostPath: lumaDir.appendingPathComponent("paired_host.json").path,
            spoolDir: spoolDir.path,
            ramBudgetBytes: 16 * 1024 * 1024,
            irohRelayUrl: "",
            irohRelayToken: "",
            udpRelayAddr: defaultUdpRelayAddr()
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

    private static func hardwareModelIdentifier() -> String {
        var sysinfo = utsname()
        uname(&sysinfo)
        let capacity = MemoryLayout.size(ofValue: sysinfo.machine)
        let id = withUnsafePointer(to: sysinfo.machine) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: capacity) { cStr in
                String(cString: cStr)
            }
        }
        return id.isEmpty ? UIDevice.current.model : id
    }
}
