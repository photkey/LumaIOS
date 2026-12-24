import AVFoundation
import CoreMedia
import CoreVideo
import Foundation
import ImageIO
import LumaCore

private struct ActiveTrackKey: Equatable {
    let mode: UInt8
    let epoch: UInt64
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
    private let client: LumaMobileClient
    private let onCapabilitiesRefreshed: @Sendable (DeviceCapabilities) -> Void
    private let configQueue = DispatchQueue(label: "com.luma.capture.config", qos: .userInitiated)
    private let videoQueue = DispatchQueue(label: "com.luma.capture.video", qos: .userInteractive)

    let session = AVCaptureSession()
    private let videoOutput = AVCaptureVideoDataOutput()

    private var currentInput: AVCaptureDeviceInput?
    private var currentDevice: AVCaptureDevice?
    private var currentLensId: String = ""
    private var currentWidth: Int32 = 0
    private var currentHeight: Int32 = 0
    private var currentFps: Int32 = 0
    private var desiredMode: CaptureMode = .standby
    private var desiredEpoch: UInt64 = 1
    private var desiredEmitTrack: Bool = false
    private var currentSelection: MediaSelection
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
    private let capabilitiesLock = NSLock()
    private let runtimeMetaLock = NSLock()
    private var fallbackExposureDurationSec: Double = 1.0 / 120.0

    private let healthLock = NSLock()
    private var healthCode: String = "ok"
    private var recordingPipelineActive: Bool = false
    private let onHealthChanged: @Sendable (String) -> Void

    private var notificationTokens: [NSObjectProtocol] = []

    init(
        client: LumaMobileClient,
        bluetoothAudio: Bool,
        onCapabilitiesRefreshed: @escaping @Sendable (DeviceCapabilities) -> Void,
        onHealthChanged: @escaping @Sendable (String) -> Void = { _ in }
    ) {
        self.client = client
        self.onCapabilitiesRefreshed = onCapabilitiesRefreshed
        self.onHealthChanged = onHealthChanged
        let initialCaps = Self.discoverCapabilities(bluetoothAudio: bluetoothAudio)
        self.cachedCapabilities = initialCaps
        self.currentSelection = initialCaps.currentSelection
        self.primaryLensId = initialCaps.currentSelection.lensId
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
        cachedCapabilities.currentSelection = currentSelection
        return cachedCapabilities
    }

    func requestAccessIfNeeded() {
        configQueue.async { [weak self] in
            guard let self else { return }
            switch AVCaptureDevice.authorizationStatus(for: .video) {
            case .authorized:
                if self.readCapabilitiesSnapshot().lenses.isEmpty {
                    self.refreshDiscoveredCapabilitiesLocked()
                }
                self.setHealthCode("ok")
            case .notDetermined:
                AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                    guard let self else { return }
                    self.configQueue.async {
                        if granted {
                            self.refreshDiscoveredCapabilitiesLocked()
                            self.setHealthCode("ok")
                            if self.desiredMode != .standby {
                                self.applyCapturePipelineLocked()
                            }
                        } else {
                            self.setHealthCode("camera_permission_denied")
                        }
                    }
                }
            default:
                self.setHealthCode("camera_permission_denied")
            }
        }
    }

    func applyTarget(mode: CaptureMode, epoch: UInt64, emitTrackToHost: Bool) {
        configQueue.async { [weak self] in
            guard let self else { return }
            self.desiredMode = mode
            self.desiredEpoch = epoch
            self.desiredEmitTrack = emitTrackToHost
            self.updateRecordingPipelineActiveLocked()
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
                    selection.exposureTimeNs = 3_333_333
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
                self.rebalanceGeneration &+= 1
                self.lockedAntiBlurShutterNs = 0
                self.lockedAntiBlurIso = 0
                self.lockedExposureTargetOffset = 0
            } else if self.lockedAntiBlurIso > 0,
                      self.lockedAntiBlurShutterNs > 0,
                      (selection.exposureTimeNs != previousSelection.exposureTimeNs
                          || selection.antibandingMode != previousSelection.antibandingMode),
                      let device = self.readRuntimeMeta().0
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
            self.currentSelection = selection
            self.cachedCapabilities.currentSelection = selection
            self.capabilitiesLock.unlock()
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

    private func rebalanceExposureLocked(targetExposureTimeNs: Int64) {
        capabilitiesLock.lock()
        let fallbackNs = currentSelection.exposureTimeNs
        let targetNs: Int64 = if targetExposureTimeNs > 0 {
            targetExposureTimeNs
        } else if fallbackNs > 0 {
            fallbackNs
        } else {
            3_333_333
        }
        currentSelection.exposureMode = .antiBlurAutoIso
        currentSelection.exposureTimeNs = targetNs
        currentSelection.sensitivityIso = 0
        cachedCapabilities.currentSelection = currentSelection
        capabilitiesLock.unlock()
        lockedAntiBlurShutterNs = 0
        lockedAntiBlurIso = 0
        lockedExposureTargetOffset = 0

        guard desiredMode != .standby,
              session.isRunning,
              let device = readRuntimeMeta().0,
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
                rebalanceGeneration &+= 1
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
                  let device = self.readRuntimeMeta().0,
                  device.isFocusPointOfInterestSupported,
                  device.isFocusModeSupported(.autoFocus),
                  device.isLockingFocusWithCustomLensPositionSupported
            else {
                return
            }

            let selection = self.readSelectionSnapshot()
            let rawPt = mapNormalizedTapToSensorPoint(
                normXX10000: normXX10000,
                normYX10000: normYX10000,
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
                self.rebalanceGeneration &+= 1
                self.lockedAntiBlurShutterNs = 0
                self.lockedAntiBlurIso = 0
                self.lockedExposureTargetOffset = 0
                self.pendingPointFocusRebalanceNs = selection.exposureTimeNs > 0 ? selection.exposureTimeNs : 3_333_333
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

    func recoverIfNeeded() {
        configQueue.async { [weak self] in
            guard let self else { return }
            switch AVCaptureDevice.authorizationStatus(for: .video) {
            case .authorized:
                if self.readCapabilitiesSnapshot().lenses.isEmpty {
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
        configQueue.sync {
            desiredMode = .standby
            cancelActivePointFocusLocked()
            lockedPointFocusPoi = nil
            teardownEncoderAndTrackLocked()
            if session.isRunning {
                session.stopRunning()
            }
        }
    }

    // MARK: - Unified Pipeline Configuration & HFR Fallback

    private func refreshDiscoveredCapabilitiesLocked() {
        capabilitiesLock.lock()
        let initialBluetoothAudio = cachedCapabilities.bluetoothAudio
        capabilitiesLock.unlock()

        var refreshed = Self.discoverCapabilities(bluetoothAudio: initialBluetoothAudio)
        let discoveredPrimaryLensId = refreshed.currentSelection.lensId

        capabilitiesLock.lock()
        refreshed.bluetoothAudio = cachedCapabilities.bluetoothAudio
        if currentSelection.lensId.isEmpty {
            currentSelection = refreshed.currentSelection
        } else {
            refreshed.currentSelection = currentSelection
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
            rebalanceGeneration &+= 1
            cancelActivePointFocusLocked()
            lockedPointFocusPoi = nil
            lockedAntiBlurShutterNs = 0
            lockedAntiBlurIso = 0
            lockedExposureTargetOffset = 0
            teardownEncoderAndTrackLocked()
            if session.isRunning {
                session.stopRunning()
            }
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

        let discovery = AVCaptureDevice.DiscoverySession(
            deviceTypes: [.builtInWideAngleCamera, .builtInUltraWideCamera, .builtInTelephotoCamera],
            mediaType: .video,
            position: .back
        )

        var lastFailureCode = "hs_config_failed"
        for candidate in candidates {
            guard let targetDevice = discovery.devices.first(where: { $0.uniqueID == candidate.lensId })
                ?? discovery.devices.first
            else {
                lastFailureCode = "no_back_camera"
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
        epoch: UInt64,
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

        guard let rot90 = UInt8(exactly: normalizedRotation90(adjustmentDegrees: selection.rotationAdjustmentDegrees))
            .flatMap(Rotation90.init(rawValue:))
        else {
            failureCodeOut = "invalid_rotation"
            return false
        }
        let trackParams = TrackBeginParams(
            mode: mode.rawValue,
            epoch: epoch,
            width: UInt16(clamping: width),
            height: UInt16(clamping: height),
            nominalFps: UInt16(clamping: fps),
            bitrateBps: UInt32(clamping: bitrateBps),
            rotation90: rot90.rawValue,
            mirrorH: selection.mirrorHorizontal
        )
        let desiredTrackKey = ActiveTrackKey(
            mode: trackParams.mode,
            epoch: trackParams.epoch,
            width: trackParams.width,
            height: trackParams.height,
            nominalFps: trackParams.nominalFps,
            rotation90: rot90,
            mirrorH: trackParams.mirrorH
        )

        // Level 0: Same lens, resolution, and fps -> 0ms in-place update
        if session.isRunning,
           session.outputs.contains(videoOutput),
           currentLensId == targetDevice.uniqueID,
           currentWidth == width,
           currentHeight == height,
           currentFps == fps
        {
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
                    onColorSpecChanged: { [client] colorSpec in
                        client.updateTrackColorSpec(colorSpec: colorSpec)
                    },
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
        session.beginConfiguration()
        if currentInput == nil || currentLensId != targetDevice.uniqueID {
            if !currentLensId.isEmpty && currentLensId != targetDevice.uniqueID {
                cancelActivePointFocusLocked()
                lockedPointFocusPoi = nil
            }
            if let existingInput = currentInput {
                session.removeInput(existingInput)
                currentInput = nil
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

        if !session.outputs.contains(videoOutput) {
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
                    rebalanceGeneration &+= 1
                    lockedAntiBlurShutterNs = 0
                    lockedAntiBlurIso = 0
                    lockedExposureTargetOffset = 0
                } else if previousFps != fps && lockedAntiBlurShutterNs > 0 {
                    let targetNs = selection.exposureTimeNs > 0 ? selection.exposureTimeNs : 3_333_333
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
        session.commitConfiguration()

        if emitTrack, let newEncoder {
            do {
                try client.beginTrack(params: trackParams)
                activeTrackKey = desiredTrackKey
                updateRecordingPipelineActiveLocked()
                _ = swapEncoder(newEncoder)
            } catch {
                newEncoder.stop()
                activeTrackKey = nil
                updateRecordingPipelineActiveLocked()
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
        setRuntimeMeta(device: targetDevice, fallbackExposureSec: 1.0 / Double(max(1, fps)))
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
        currentSelection = updatedSelection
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
        if let exact = livePool.first(where: { $0.profileId == selection.liveProfileId && $0.lensId == selection.lensId }) {
            ordered.append(exact)
        }
        for p in livePool.filter({ $0.lensId == selection.lensId }).sorted(by: Self.liveProfileHigherPriority)
            where !ordered.contains(where: { $0.profileId == p.profileId })
        {
            ordered.append(p)
        }
        for p in livePool.sorted(by: Self.liveProfileHigherPriority)
            where !ordered.contains(where: { $0.profileId == p.profileId })
        {
            ordered.append(p)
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
            let reqNs = appliedNs > 0 ? appliedNs : 3_333_333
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
                let targetNs: Int64 = selection.exposureTimeNs > 0 ? selection.exposureTimeNs : 3_333_333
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
                  let device = self.readRuntimeMeta().0,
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
                  let device = self.readRuntimeMeta().0,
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

            switch decision {
            case .keepWaiting:
                self.pollPointFocusConvergenceLocked(
                    deviceUniqueId: deviceUniqueId,
                    generation: generation,
                    startedAt: startedAt,
                    minStartupSettleSec: minStartupSettleSec,
                    lastLensPosition: lensPos
                )
                return

            case .fallbackContinuousAutoFocus:
                let pendingRebalanceNs = self.pendingPointFocusRebalanceNs
                self.lockedPointFocusPoi = nil
                self.cancelActivePointFocusLocked()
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
                    self.startDeferredPointFocusRebalanceIfNeededLocked(
                        device: device,
                        pendingTargetNs: pendingRebalanceNs
                    )
                    return
                }
                self.capabilitiesLock.lock()
                self.currentSelection.focusMode = .auto
                self.currentSelection.focusDistanceMillidiopters = 0
                self.cachedCapabilities.currentSelection = self.currentSelection
                let updatedCaps = self.cachedCapabilities
                self.capabilitiesLock.unlock()
                self.client.updateCapabilities(caps: updatedCaps)
                self.onCapabilitiesRefreshed(updatedCaps)
                self.startDeferredPointFocusRebalanceIfNeededLocked(
                    device: device,
                    pendingTargetNs: pendingRebalanceNs
                )
                return

            case .lockCurrentLensPosition:
                let pendingRebalanceNs = self.pendingPointFocusRebalanceNs
                self.cancelActivePointFocusLocked()
                do {
                    try device.lockForConfiguration()
                    device.setFocusModeLocked(lensPosition: lensPos, completionHandler: nil)
                    device.unlockForConfiguration()
                } catch {
                    self.startDeferredPointFocusRebalanceIfNeededLocked(
                        device: device,
                        pendingTargetNs: pendingRebalanceNs
                    )
                    return
                }

                let lockedMd = Int32(((1.0 - lensPos) * 10_000.0).rounded())
                self.capabilitiesLock.lock()
                self.currentSelection.focusMode = .manual
                self.currentSelection.focusDistanceMillidiopters = max(0, min(10_000, lockedMd))
                self.cachedCapabilities.currentSelection = self.currentSelection
                let updatedCaps = self.cachedCapabilities
                self.capabilitiesLock.unlock()
                self.client.updateCapabilities(caps: updatedCaps)
                self.onCapabilitiesRefreshed(updatedCaps)
                self.startDeferredPointFocusRebalanceIfNeededLocked(
                    device: device,
                    pendingTargetNs: pendingRebalanceNs
                )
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

    // MARK: - AVCaptureVideoDataOutputSampleBufferDelegate & MetadataDelegate

    func captureOutput(
        _ output: AVCaptureOutput,
        didOutput sampleBuffer: CMSampleBuffer,
        from connection: AVCaptureConnection
    ) {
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

        let (activeDev, fallbackExpSec) = readRuntimeMeta()
        var expSec = fallbackExpSec
        if let exif = CMGetAttachment(
            sampleBuffer,
            key: kCGImagePropertyExifDictionary,
            attachmentModeOut: nil
        ) as? [CFString: Any],
           let rawExp = exif[kCGImagePropertyExifExposureTime] as? Double,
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
        healthLock.lock()
        let changed = (healthCode != code)
        healthCode = code
        healthLock.unlock()
        if changed {
            onHealthChanged(code)
        }
    }

    private func readSelectionSnapshot() -> MediaSelection {
        capabilitiesLock.lock()
        defer { capabilitiesLock.unlock() }
        return currentSelection
    }

    private func readCapabilitiesSnapshot() -> DeviceCapabilities {
        capabilitiesLock.lock()
        defer { capabilitiesLock.unlock() }
        return cachedCapabilities
    }

    private func setRuntimeMeta(device: AVCaptureDevice?, fallbackExposureSec: Double?) {
        runtimeMetaLock.lock()
        if let device {
            currentDevice = device
        }
        if let fallbackExposureSec {
            fallbackExposureDurationSec = fallbackExposureSec
        }
        runtimeMetaLock.unlock()
    }

    private func readRuntimeMeta() -> (AVCaptureDevice?, Double) {
        runtimeMetaLock.lock()
        let dev = currentDevice
        let exp = fallbackExposureDurationSec
        runtimeMetaLock.unlock()
        return (dev, exp)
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
                      let device = self.readRuntimeMeta().0,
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
