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
    var isPaired: Bool = false
    var activeCaptureMode: CaptureMode = .standby

    var activeDisplayWidth: Int32 = 0
    var activeDisplayHeight: Int32 = 0
    var activeRotation90: Int = 1
    var activeMirrorH: Bool = false
    var availableLenses: [LensCapability] = []
    var activeLensId: String = ""

    var thermalState: ThermalState = .nominal
    var bluetoothAudio: Bool = false
    var cameraAuthStatus: IosCameraPermissionState = .notDetermined
    var localNetworkStatus: IosLocalNetworkPermissionState = .pending

    var deviceCode: String = ""
    var deviceCodeFormatted: String {
        formatDeviceCodeDisplay(deviceCode)
    }
    var copiedFeedback: Bool = false
    var pendingBindRequest: PendingBindRequestUi?
    var statusMessage: String = ""
    var isAlignmentPreviewActive: Bool = false
    var isBlackoutActive: Bool = false

    @ObservationIgnored private static let cellularPostStopHoldDuration: Duration = .seconds(45)
    @ObservationIgnored private let telemetryQueue = DispatchQueue(label: "com.luma.telemetry", qos: .utility)

    @ObservationIgnored private var boundHostId: String = ""
    @ObservationIgnored private var hostRequestedMode: CaptureMode = .standby
    @ObservationIgnored private var epoch: UInt32 = 1
    @ObservationIgnored private var postStopDraining: Bool = false
    @ObservationIgnored private var cellularHoldHysteresisActive: Bool = false
    @ObservationIgnored private var lastCellularStandbyWanted: Bool?
    @ObservationIgnored private var batteryPercent: UInt8 = 100

    @ObservationIgnored private var client: LumaMobileClient?
    @ObservationIgnored private var captureEngine: CaptureEngine?
    @ObservationIgnored private var lanBridge: LanDiscoveryBridge?
    @ObservationIgnored private var currentCapabilities: DeviceCapabilities?

    @ObservationIgnored private var startupTask: Task<Void, Never>?
    @ObservationIgnored private var cellularHysteresisTask: Task<Void, Never>?
    @ObservationIgnored private var bindCountdownTask: Task<Void, Never>?
    @ObservationIgnored private var copiedResetTask: Task<Void, Never>?
    @ObservationIgnored private var memoryPressureResetTask: Task<Void, Never>?
    @ObservationIgnored private var backgroundTaskId: UIBackgroundTaskIdentifier = .invalid
    @ObservationIgnored private var savedScreenBrightness: CGFloat?
    @ObservationIgnored private var notificationTokens: [NSObjectProtocol] = []
    @ObservationIgnored private var isStarted: Bool = false

    private var resolutionSummaryMode: CaptureMode {
        (activeCaptureMode == .standby && isAlignmentPreviewActive) ? .live : activeCaptureMode
    }

    func start() {
        guard !isStarted else { return }
        isStarted = true

        UIApplication.shared.isIdleTimerDisabled = true
        UIDevice.current.isBatteryMonitoringEnabled = true

        refreshCameraPermissionStatus()
        refreshFastDeviceMetricsOnMain()
        setupLifecycleObservers()

        let initialVendorId = UIDevice.current.identifierForVendor?.uuidString
        startupTask = Task.detached(priority: .userInitiated) { [weak self] in
            let initialBt = Self.detectBluetoothAudioConnected()
            do {
                let config = try Self.makeClientConfig(vendorIdFallback: initialVendorId)
                let bridge = MobileEventBridge { [weak self] event in
                    DispatchQueue.main.async { [weak self] in
                        MainActor.assumeIsolated {
                            self?.handleMobileEvent(event)
                        }
                    }
                }
                let mobileClient = try LumaMobileClient(config: config, listener: bridge)
                let localLensStateURL = URL(fileURLWithPath: config.storageDir, isDirectory: true)
                    .appendingPathComponent("local_lens_state.json")
                let engine = CaptureEngine(
                    client: mobileClient,
                    localLensStateURL: localLensStateURL,
                    bluetoothAudio: initialBt,
                    onCapabilitiesRefreshed: { [weak self] refreshedCaps in
                        DispatchQueue.main.async { [weak self] in
                            MainActor.assumeIsolated {
                                guard let self else { return }
                                self.currentCapabilities = refreshedCaps
                                self.updateResolutionSummary(mode: self.resolutionSummaryMode, caps: refreshedCaps)
                            }
                        }
                    },
                    onPipelineReconfigured: { [weak self] in
                        DispatchQueue.main.async { [weak self] in
                            MainActor.assumeIsolated {
                                guard let self, let caps = self.currentCapabilities else { return }
                                self.updateResolutionSummary(mode: self.resolutionSummaryMode, caps: caps)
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
                    },
                    onRecordTrackEnded: { [weak self] in
                        DispatchQueue.main.async { [weak self] in
                            MainActor.assumeIsolated {
                                self?.reconcilePostStopDrainAfterEncoderFlush()
                            }
                        }
                    }
                )
                let discovery = LanDiscoveryBridge(
                    client: mobileClient
                ) { [weak self] nextPerm in
                    DispatchQueue.main.async { [weak self] in
                        MainActor.assumeIsolated {
                            self?.localNetworkStatus = nextPerm
                        }
                    }
                }

                let caps = engine.capabilities(bluetoothAudio: initialBt)
                let camHealth = engine.currentCameraHealth
                let paired = mobileClient.isPaired()
                let code = mobileClient.deviceCode()

                let attached = await MainActor.run { () -> Bool in
                    guard let self, self.isStarted, !Task.isCancelled else {
                        return false
                    }
                    self.client = mobileClient
                    self.captureEngine = engine
                    self.lanBridge = discovery
                    self.bluetoothAudio = initialBt
                    self.currentCapabilities = caps
                    self.isPaired = paired
                    self.connState = paired ? .idle : .unpaired
                    self.deviceCode = code
                    self.updateResolutionSummary(mode: self.resolutionSummaryMode, caps: caps)
                    self.pushHealthToClient(health: camHealth)
                    self.syncEffectiveCapturePipeline()
                    self.syncCellularHotStandbyGating()
                    return true
                }
                guard attached else {
                    discovery.stop()
                    engine.shutdown()
                    mobileClient.disconnect()
                    return
                }

                engine.recoverIfNeeded()
                discovery.start()
                try mobileClient.start(capabilities: caps)
            } catch {
                await MainActor.run {
                    guard let self, self.isStarted else { return }
                    self.statusMessage = "初始化失败: \(error.localizedDescription)"
                }
            }
        }
    }

    private func shutdown() {
        guard isStarted else { return }
        isStarted = false
        startupTask?.cancel()
        startupTask = nil
        cancelCellularPostStopHoldHysteresis()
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

    func requestOrOpenCameraPermission(openScannerAfterGrant: Bool = false) {
        refreshCameraPermissionStatus()
        switch cameraAuthStatus {
        case .authorized:
            if openScannerAfterGrant {
                openAlignmentPreview()
            }
        case .denied:
            openSystemSettings()
        case .notDetermined:
            Task { @MainActor [weak self] in
                let granted = await AVCaptureDevice.requestAccess(for: .video)
                guard let self else { return }
                self.refreshCameraPermissionStatus()
                self.captureEngine?.recoverIfNeeded(forceCapabilityRefresh: granted)
                if granted && openScannerAfterGrant {
                    self.openAlignmentPreview()
                }
            }
        }
    }

    func openSystemSettings() {
        guard let url = URL(string: UIApplication.openSettingsURLString) else { return }
        UIApplication.shared.open(url)
    }

    func toggleAlignmentPreview() {
        guard activeCaptureMode != .record, !isBlackoutActive else {
            closeAlignmentPreview()
            return
        }
        if isAlignmentPreviewActive {
            closeAlignmentPreview()
        } else if cameraAuthStatus != .authorized {
            requestOrOpenCameraPermission(openScannerAfterGrant: true)
        } else {
            openAlignmentPreview()
        }
    }

    private func openAlignmentPreview() {
        guard activeCaptureMode != .record, !isBlackoutActive, cameraAuthStatus == .authorized else {
            return
        }
        isAlignmentPreviewActive = true
        syncEffectiveCapturePipeline()
    }

    func attachAlignmentPreviewSink(_ sink: PreviewVideoSink) {
        captureEngine?.setPreviewSink(sink)
    }

    func detachAlignmentPreviewSink(_ sink: PreviewVideoSink) {
        captureEngine?.clearPreviewSink(ifMatching: sink)
    }

    func closeAlignmentPreview() {
        captureEngine?.setPreviewSink(nil)
        if isAlignmentPreviewActive {
            isAlignmentPreviewActive = false
            syncEffectiveCapturePipeline()
        }
    }

    func selectLocalLens(lensId: String) {
        guard activeCaptureMode != .record else { return }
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
    }

    func exitBlackout() {
        if let screen = activeWindowScreen(), let previous = savedScreenBrightness {
            screen.brightness = previous
        }
        savedScreenBrightness = nil
        isBlackoutActive = false
    }

    // MARK: - Private Event & Lifecycle Handling

    private func startCellularPostStopHoldHysteresis() {
        guard isPaired && connState != .unpaired else { return }
        cellularHoldHysteresisActive = true
        cellularHysteresisTask?.cancel()
        cellularHysteresisTask = Task { [weak self] in
            try? await Task.sleep(for: Self.cellularPostStopHoldDuration)
            guard !Task.isCancelled, let self else { return }
            self.cellularHoldHysteresisActive = false
            self.cellularHysteresisTask = nil
            self.syncCellularHotStandbyGating()
        }
    }

    private func cancelCellularPostStopHoldHysteresis() {
        cellularHysteresisTask?.cancel()
        cellularHysteresisTask = nil
        cellularHoldHysteresisActive = false
    }

    private func beginPostRecordDrainHold() {
        let pairedNow = isPaired && connState != .unpaired
        postStopDraining = pairedNow
        if pairedNow {
            startCellularPostStopHoldHysteresis()
        } else {
            endDrainBackgroundTask()
        }
    }

    private func reconcilePostStopDrainAfterEncoderFlush() {
        guard postStopDraining, activeCaptureMode != .record else { return }
        let hasUnacked = (client?.getTelemetry().unackedFrames ?? 0) > 0
        if !hasUnacked {
            postStopDraining = false
            endDrainBackgroundTask()
            syncCellularHotStandbyGating()
        }
    }

    private func refreshCameraPermissionStatus() {
        let status = AVCaptureDevice.authorizationStatus(for: .video)
        cameraAuthStatus = classifyCameraAuthorizationStatus(
            isAuthorized: status == .authorized,
            isNotDetermined: status == .notDetermined
        )
    }

    private func resetToUnpairedState() {
        isPaired = false
        postStopDraining = false
        cancelCellularPostStopHoldHysteresis()
        endDrainBackgroundTask()
        connState = .unpaired
        boundHostId = ""
        hostRequestedMode = .standby
        lanBridge?.updateLinkState(connected: false, pathKind: .disconnected)
        captureEngine?.setPreviewSink(nil)
        isAlignmentPreviewActive = false
        statusMessage = ""
        captureEngine?.invalidateClientTrack()
        syncEffectiveCapturePipeline()
        syncCellularHotStandbyGating()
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

    private func currentControllerEventState() -> IosControllerEventState {
        IosControllerEventState(
            hostRequestedMode: hostRequestedMode,
            activeCaptureMode: activeCaptureMode,
            epoch: epoch,
            isPaired: isPaired && connState != .unpaired,
            postStopDraining: postStopDraining,
            statusMessage: statusMessage
        )
    }

    private func applyControllerEventTransition(_ transition: IosControllerEventTransition) {
        guard transition.handled else { return }
        hostRequestedMode = transition.state.hostRequestedMode
        postStopDraining = transition.state.postStopDraining
        statusMessage = transition.state.statusMessage
        if transition.invalidateClientTrack {
            captureEngine?.invalidateClientTrack()
        }
        switch transition.cellularHysteresisAction {
        case .keep:
            break
        case .start:
            startCellularPostStopHoldHysteresis()
        case .cancel:
            cancelCellularPostStopHoldHysteresis()
        }
        if transition.endDrainBackgroundTask {
            endDrainBackgroundTask()
        }
        if transition.syncCapturePipeline {
            syncEffectiveCapturePipeline()
        }
        if transition.syncCellularStandby {
            syncCellularHotStandbyGating()
        }
    }

    private func dispatchMemoryPressure(underPressure: Bool) {
        guard let activeClient = client else { return }
        telemetryQueue.async {
            activeClient.setMemoryPressure(underPressure: underPressure)
        }
    }

    private func dispatchNetworkChange(clearLanAddrs: Bool) {
        guard isStarted, let activeClient = client else { return }
        telemetryQueue.async {
            activeClient.notifyNetworkChange(clearLanAddrs: clearLanAddrs)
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
        activeCaptureMode = target.activeCaptureMode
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

        case let .connectionChanged(state, nextHostId, path, _):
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
                cancelCellularPostStopHoldHysteresis()
                if statusMessage.contains("存储空间不足") {
                    statusMessage = ""
                }
                closeAlignmentPreview()
            } else if previousMode == .record {
                // Hold 5G `pdp_ip0` and drain keepalive across `configQueue`'s async hardware
                // encoder tail flush (`stop(drain: true)` -> `endTrack()`) plus 45s hysteresis.
                beginPostRecordDrainHold()
            }
            syncEffectiveCapturePipeline()
            syncCellularHotStandbyGating()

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
            let unackedFrames = client?.getTelemetry().unackedFrames ?? 0
            applyControllerEventTransition(
                reduceIosControllerEvent(
                    state: currentControllerEventState(),
                    event: .storageFull(epoch: fullEpoch, unackedFrames: unackedFrames)
                )
            )

        case let .protocolVersionMismatch(reason):
            applyControllerEventTransition(
                reduceIosControllerEvent(
                    state: currentControllerEventState(),
                    event: .protocolVersionMismatch(reason: reason)
                )
            )

        case let .backfillDrainStateChanged(active, remainingFrames):
            applyControllerEventTransition(
                reduceIosControllerEvent(
                    state: currentControllerEventState(),
                    event: .backfillDrainStateChanged(
                        active: active,
                        remainingFrames: remainingFrames
                    )
                )
            )
        }
    }

    private func syncCellularHotStandbyGating() {
        let wanted = shouldEnableCellularHotStandby(
            mode: activeCaptureMode,
            isPaired: isPaired && connState != .unpaired,
            postStopDraining: postStopDraining,
            holdHysteresisActive: cellularHoldHysteresisActive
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

        let baseRot90 = captureEngine?.basePortraitRotation90(forLensId: sel.lensId) ?? 1
        let rot90 = resolvedRotation90(
            basePortraitRotation90: baseRot90,
            adjustmentDegrees: sel.rotationAdjustmentDegrees
        )
        activeRotation90 = rot90
        activeMirrorH = sel.mirrorHorizontal

        guard mode != .standby else {
            activeDisplayWidth = 0
            activeDisplayHeight = 0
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
            activeDisplayWidth = isPortrait ? profile.height : profile.width
            activeDisplayHeight = isPortrait ? profile.width : profile.height
        } else {
            activeDisplayWidth = 0
            activeDisplayHeight = 0
        }
    }

    private func pushHealthToClient(health: CameraHealth? = nil) {
        guard let client else { return }
        let resolved = health ?? captureEngine?.currentCameraHealth ?? .ok
        let batt = batteryPercent
        let therm = thermalState
        let bt = bluetoothAudio
        telemetryQueue.async {
            client.updateHealth(
                batteryPercent: batt,
                thermalState: therm,
                bluetoothAudio: bt,
                cameraHealth: resolved
            )
        }
    }

    private func refreshFastDeviceMetricsOnMain() {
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
    }

    nonisolated private static func detectBluetoothAudioConnected() -> Bool {
        let outputs = AVAudioSession.sharedInstance().currentRoute.outputs
        return outputs.contains { output in
            output.portType == .bluetoothA2DP
                || output.portType == .bluetoothHFP
                || output.portType == .bluetoothLE
        }
    }

    private func refreshLocalHealthMetrics() {
        refreshFastDeviceMetricsOnMain()

        let activeClient = client
        let activeEngine = captureEngine
        let batt = batteryPercent
        let therm = thermalState
        let prevBt = bluetoothAudio
        let camHealth = activeEngine?.currentCameraHealth ?? .ok

        telemetryQueue.async { [weak self] in
            let hasBt = Self.detectBluetoothAudioConnected()
            activeClient?.updateHealth(
                batteryPercent: batt,
                thermalState: therm,
                bluetoothAudio: hasBt,
                cameraHealth: camHealth
            )
            guard hasBt != prevBt else { return }
            let updatedCaps = activeEngine?.capabilities(bluetoothAudio: hasBt)
            if let updatedCaps {
                activeClient?.updateCapabilities(caps: updatedCaps)
            }
            DispatchQueue.main.async { [weak self] in
                MainActor.assumeIsolated {
                    guard let self else { return }
                    self.bluetoothAudio = hasBt
                    if let updatedCaps {
                        self.currentCapabilities = updatedCaps
                    }
                }
            }
        }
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
                self.dispatchMemoryPressure(underPressure: true)
                self.memoryPressureResetTask?.cancel()
                self.memoryPressureResetTask = Task { [weak self] in
                    try? await Task.sleep(for: .seconds(60))
                    guard !Task.isCancelled, let self else { return }
                    self.memoryPressureResetTask = nil
                    self.dispatchMemoryPressure(underPressure: false)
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
                self.closeAlignmentPreview()
                if self.isBlackoutActive,
                   let screen = self.activeWindowScreen(),
                   let previous = self.savedScreenBrightness
                {
                    screen.brightness = previous
                }
                let pending = self.client?.getTelemetry().unackedFrames ?? 0
                if self.activeCaptureMode == .record || self.postStopDraining || pending > 0 {
                    self.beginDrainBackgroundTask()
                }
            }
        }

        let fgToken = center.addObserver(
            forName: UIApplication.willEnterForegroundNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.endDrainBackgroundTask()
                self.memoryPressureResetTask?.cancel()
                self.memoryPressureResetTask = nil
                self.dispatchMemoryPressure(underPressure: false)
                if self.isBlackoutActive, let screen = self.activeWindowScreen() {
                    if self.savedScreenBrightness == nil {
                        self.savedScreenBrightness = screen.brightness
                    }
                    screen.brightness = 0.01
                }
                let prevAuth = self.cameraAuthStatus
                self.refreshCameraPermissionStatus()
                let newlyAuthorized = (prevAuth != .authorized && self.cameraAuthStatus == .authorized)
                self.captureEngine?.recoverIfNeeded(forceCapabilityRefresh: newlyAuthorized)
                self.lanBridge?.recheckLocalNetworkIfNeeded()
                self.dispatchNetworkChange(clearLanAddrs: false)
                self.refreshLocalHealthMetrics()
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

    nonisolated private static func makeClientConfig(vendorIdFallback: String?) throws -> ClientConfig {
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
            deviceSeed: resolveDeviceSeed(fallbackDir: lumaDir, vendorIdFallback: vendorIdFallback),
            storageDir: lumaDir.path
        )
    }

    nonisolated private static func resolveDeviceSeed(fallbackDir: URL, vendorIdFallback: String?) -> String {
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

        let seed = fileSeed ?? vendorIdFallback ?? UUID().uuidString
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
