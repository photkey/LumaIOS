import AVFoundation
import CoreMedia
import CoreVideo
import Foundation
import LumaCore

extension CaptureEngine {
    // MARK: - Unified Pipeline Configuration & HFR Fallback

    func refreshDiscoveredCapabilitiesLocked() {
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

    func teardownEncoderAndTrackLocked(notifyRecordTrackEnded: Bool = true) {
        let hadTrack = (activeTrackKey != nil)
        let hadRecordTrack = (activeTrackKey?.mode == CaptureMode.record.rawValue)
        let exitingRecord = hadRecordTrack || pendingRecordTrackExit
        activeTrackKey = nil
        if exitingRecord {
            pendingRecordTrackExit = false
        }
        lastAppliedBitrateBps = 0
        swapEncoder(nil)?.stop(drain: hadRecordTrack)
        if hadTrack {
            try? client.endTrack()
        }
        if exitingRecord && notifyRecordTrackEnded {
            onRecordTrackEnded()
        }
    }

    private func flushPendingRecordTrackExitIfNeededLocked() {
        guard pendingRecordTrackExit else { return }
        teardownEncoderAndTrackLocked(notifyRecordTrackEnded: true)
    }

    func applyCapturePipelineLocked() {
        let mode = desiredMode
        let epoch = desiredEpoch
        let emitTrack = desiredEmitTrack

        if mode == .standby {
            exposureController.resetAntiBlurLockLocked(engine: self)
            focusController.resetLocked()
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
            flushPendingRecordTrackExitIfNeededLocked()
            setHealthCode("camera_permission_denied")
            return
        }
        if readCapabilitiesSnapshot().lenses.isEmpty || cachedOrderedDevices.isEmpty {
            refreshDiscoveredCapabilitiesLocked()
        }
        let selection = readSelectionSnapshot()

        let candidates = buildProfileCandidatesLocked(mode: mode, selection: selection)
        guard !candidates.isEmpty else {
            flushPendingRecordTrackExitIfNeededLocked()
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

        flushPendingRecordTrackExitIfNeededLocked()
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
               let companionLive = Self.selectBestLiveProfile(
                   in: capsSnapshot.liveProfiles.filter { $0.lensId == candidate.lensId }
               )
            {
                updatedSel.liveProfileId = companionLive.profileId
                updatedSel.liveBitrateBps = companionLive.bitrateBps
            }
        } else if mode == .live {
            updatedSel.liveProfileId = candidate.profileId
            updatedSel.liveBitrateBps = effectiveBitrate
            if crossLens,
               let companionRecord = Self.selectBestRecordProfile(
                   in: capsSnapshot.recordProfiles.filter { $0.lensId == candidate.lensId }
               )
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
                    let now = ProcessInfo.processInfo.systemUptime
                    let decision = self.encoderRecoveryPolicy.evaluateError(
                        status: status,
                        isActiveEncoder: self.currentEncoder() === failedEnc,
                        isStandby: self.desiredMode == .standby,
                        emitTrack: self.desiredEmitTrack,
                        nowSec: now
                    )
                    switch decision {
                    case .ignore:
                        return
                    case let .recoverImmediately(healthCode):
                        self.setHealthCode(healthCode)
                        self.swapEncoder(nil)?.stop(drain: false)
                        self.applyCapturePipelineLocked()
                    case let .recoverAfterDelay(delaySec, healthCode):
                        self.setHealthCode(healthCode)
                        self.swapEncoder(nil)?.stop(drain: false)
                        self.configQueue.asyncAfter(deadline: .now() + delaySec) { [weak self] in
                            guard let self,
                                  self.desiredMode != .standby,
                                  self.desiredEmitTrack,
                                  self.currentEncoder() == nil
                            else {
                                return
                            }
                            self.encoderRecoveryPolicy.markDelayedRecoveryStarted(
                                nowSec: ProcessInfo.processInfo.systemUptime
                            )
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

        let hadActiveRecordTrack = activeTrackKey.map { prev in
            prev.mode == CaptureMode.record.rawValue
                && (!emitTrack || prev.mode != mode.rawValue || prev.epoch != epoch)
        } ?? false
        let leavingRecord = hadActiveRecordTrack || (pendingRecordTrackExit && (mode != .record || !emitTrack))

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
                exposureController.rescaleSameLensAntiBlurExposureLocked(
                    engine: self,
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
                lockedHalfExposureUs: exposureController.computeLockedHalfExposureUs(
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
                            existingEnc.notifyTrackRestarted()
                            existingEnc.requestKeyFrame(force: true)
                        } catch {
                            swapEncoder(nil)?.stop(drain: false)
                            activeTrackKey = nil
                            lastAppliedBitrateBps = 0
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
                        _ = swapEncoder(newEncoder)
                        return true
                    } catch {
                        newEncoder.stop(drain: false)
                        activeTrackKey = nil
                        lastAppliedBitrateBps = 0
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
        // Drain final 1-3 frames ONLY when sealing an active `.record` track (`hadActiveRecordTrack`),
        // and ALWAYS notify `onRecordTrackEnded()` when leaving `.record` (even if track creation failed
        // or was invalidated earlier) so post-stop drain state never sticks.
        let shouldEndTrack = activeTrackKey.map { prev in
            !emitTrack || prev.mode != mode.rawValue || prev.epoch != epoch
        } ?? false
        swapEncoder(nil)?.stop(drain: hadActiveRecordTrack)
        lastAppliedBitrateBps = 0
        if shouldEndTrack {
            activeTrackKey = nil
            try? client.endTrack()
        }
        if leavingRecord {
            pendingRecordTrackExit = false
            onRecordTrackEnded()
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
                exposureController.rescaleSameLensAntiBlurExposureLocked(
                    engine: self,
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
                lockedHalfExposureUs: exposureController.computeLockedHalfExposureUs(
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
                    focusController.resetLocked()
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
                exposureController.rescaleSameLensAntiBlurExposureLocked(
                    engine: self,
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
                lockedHalfExposureUs: exposureController.computeLockedHalfExposureUs(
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
                _ = swapEncoder(newEncoder)
            } catch {
                newEncoder.stop(drain: false)
                activeTrackKey = nil
                lastAppliedBitrateBps = 0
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

    func computeEffectiveBitrate(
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
            let sameLensSorted = Self.orderRecordProfiles(
                pool.filter { $0.lensId == selection.lensId }
            )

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
                for p in Self.orderRecordProfiles(pool.filter { $0.lensId == primaryLensId }) {
                    appendUnique(p)
                }
            }
            for p in Self.orderRecordProfiles(
                pool.filter { $0.lensId != selection.lensId && $0.lensId != primaryLensId }
            ) {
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
        for p in Self.orderLiveProfiles(livePool.filter { $0.lensId == selection.lensId }) {
            appendUnique(p)
        }
        for p in Self.orderLiveProfiles(livePool) {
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

    func applyDeviceControlsLocked(
        device: AVCaptureDevice,
        selection: MediaSelection,
        frameDuration: CMTime
    ) {
        let minZoom = device.minAvailableVideoZoomFactor
        let maxZoom = min(device.activeFormat.videoMaxZoomFactor, device.maxAvailableVideoZoomFactor)
        let desiredZoom = CGFloat(selection.zoomRatioX100) / 100.0
        device.videoZoomFactor = max(minZoom, min(maxZoom, desiredZoom))

        exposureController.applyExposureControlsLocked(
            engine: self,
            device: device,
            selection: selection,
            frameDuration: frameDuration
        )
        focusController.applyFocusControlsLocked(
            device: device,
            selection: selection
        )
    }
}
