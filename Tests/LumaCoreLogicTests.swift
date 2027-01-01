import CoreGraphics
import CoreMedia
import CoreVideo
import Foundation
import Network
import XCTest

final class LumaCoreLogicTests: XCTestCase {
    func testExtractHevcColorSpecComponentsCoversMatrixRangeAndSitingFallbacks() {
        func makeFormatDesc(_ extensions: [CFString: Any]?) -> CMFormatDescription {
            var desc: CMFormatDescription?
            let cfExt = extensions.map { $0 as CFDictionary }
            let status = CMVideoFormatDescriptionCreate(
                allocator: kCFAllocatorDefault,
                codecType: kCMVideoCodecType_HEVC,
                width: 1920,
                height: 1080,
                extensions: cfExt,
                formatDescriptionOut: &desc
            )
            XCTAssertEqual(status, noErr)
            return desc!
        }

        let explicit601FullCenter = makeFormatDesc([
            kCMFormatDescriptionExtension_YCbCrMatrix: kCMFormatDescriptionYCbCrMatrix_ITU_R_601_4,
            kCMFormatDescriptionExtension_FullRangeVideo: true,
            kCMFormatDescriptionExtension_ChromaLocationTopField: kCMFormatDescriptionChromaLocation_Center,
        ])
        XCTAssertEqual(
            extractHevcColorSpecComponents(
                from: explicit601FullCenter,
                inputPixelFormat: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
            ),
            HevcExtractedColorSpec(matrix: .bt601, range: .full, siting: .center)
        )

        let explicit709LimitedTopLeftBottom = makeFormatDesc([
            kCMFormatDescriptionExtension_YCbCrMatrix: kCMFormatDescriptionYCbCrMatrix_ITU_R_709_2,
            kCMFormatDescriptionExtension_FullRangeVideo: false,
            kCMFormatDescriptionExtension_ChromaLocationBottomField: kCMFormatDescriptionChromaLocation_TopLeft,
        ])
        XCTAssertEqual(
            extractHevcColorSpecComponents(
                from: explicit709LimitedTopLeftBottom,
                inputPixelFormat: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
            ),
            HevcExtractedColorSpec(matrix: .bt709, range: .limited, siting: .topLeft)
        )

        let emptyExt = makeFormatDesc(nil)
        XCTAssertEqual(
            extractHevcColorSpecComponents(
                from: emptyExt,
                inputPixelFormat: kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
            ),
            HevcExtractedColorSpec(matrix: .bt709, range: .full, siting: .left)
        )
        XCTAssertEqual(
            extractHevcColorSpecComponents(
                from: emptyExt,
                inputPixelFormat: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
            ),
            HevcExtractedColorSpec(matrix: .bt709, range: .limited, siting: .left)
        )
    }

    func testExtractHevcCsdPrependsAnnexBStartCodes() {
        // Valid 64x64 HEVC Main profile VPS/SPS/PPS parameter sets (ISO/IEC 23008-2 / libx265).
        let vps: [UInt8] = [
            0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00,
            0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x1e, 0x95, 0x98, 0x09,
        ]
        let sps: [UInt8] = [
            0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00,
            0x03, 0x00, 0x00, 0x03, 0x00, 0x1e, 0xa0, 0x20, 0x81, 0x05, 0x96, 0x56,
            0x69, 0x24, 0xca, 0xf0, 0x16, 0x80, 0x80, 0x00, 0x00, 0x03, 0x00, 0x80,
            0x00, 0x00, 0x0c, 0x84,
        ]
        let pps: [UInt8] = [0x44, 0x01, 0xc1, 0x72, 0xb4, 0x22, 0x40]

        var formatDesc: CMFormatDescription?
        let status = vps.withUnsafeBufferPointer { vpsBuf in
            sps.withUnsafeBufferPointer { spsBuf in
                pps.withUnsafeBufferPointer { ppsBuf -> OSStatus in
                    guard let vPtr = vpsBuf.baseAddress,
                          let sPtr = spsBuf.baseAddress,
                          let pPtr = ppsBuf.baseAddress
                    else {
                        return kCMFormatDescriptionError_InvalidParameter
                    }
                    let pointers = [vPtr, sPtr, pPtr]
                    let sizes = [vps.count, sps.count, pps.count]
                    return CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                        allocator: kCFAllocatorDefault,
                        parameterSetCount: pointers.count,
                        parameterSetPointers: pointers,
                        parameterSetSizes: sizes,
                        nalUnitHeaderLength: 4,
                        extensions: nil,
                        formatDescriptionOut: &formatDesc
                    )
                }
            }
        }
        XCTAssertEqual(status, noErr)
        guard let desc = formatDesc else {
            XCTFail("expected CMFormatDescription")
            return
        }

        let (csd, nalLenSize) = extractHevcCsd(from: desc)
        let startCode: [UInt8] = [0x00, 0x00, 0x00, 0x01]
        var expected = Data()
        expected.append(contentsOf: startCode)
        expected.append(contentsOf: vps)
        expected.append(contentsOf: startCode)
        expected.append(contentsOf: sps)
        expected.append(contentsOf: startCode)
        expected.append(contentsOf: pps)

        XCTAssertEqual(nalLenSize, 4)
        XCTAssertEqual(csd, expected)
    }

    func testShouldEnableCellularHotStandby() {
        XCTAssertFalse(shouldEnableCellularHotStandby(
            mode: .standby, isPaired: true, postStopDraining: false, holdHysteresisActive: false
        ))
        XCTAssertFalse(shouldEnableCellularHotStandby(
            mode: .live, isPaired: true, postStopDraining: false, holdHysteresisActive: false
        ))
        XCTAssertTrue(shouldEnableCellularHotStandby(
            mode: .record, isPaired: true, postStopDraining: false, holdHysteresisActive: false
        ))
        XCTAssertTrue(shouldEnableCellularHotStandby(
            mode: .standby, isPaired: true, postStopDraining: true, holdHysteresisActive: false
        ))
        XCTAssertTrue(shouldEnableCellularHotStandby(
            mode: .live, isPaired: true, postStopDraining: false, holdHysteresisActive: true
        ))
        XCTAssertFalse(shouldEnableCellularHotStandby(
            mode: .live, isPaired: false, postStopDraining: false, holdHysteresisActive: true
        ))
        XCTAssertFalse(shouldEnableCellularHotStandby(
            mode: .record, isPaired: false, postStopDraining: true, holdHysteresisActive: true
        ))
    }

    func testAdaptiveHighFpsPreAlignmentGuardrailAndTiming() {
        // Guardrail #1: <= 60fps record profiles NEVER pre-align sensor format in MODE_LIVE.
        XCTAssertFalse(shouldPreAlignHighFpsRecordFormat(
            mode: .live,
            liveLensId: "back-wide", liveWidth: 1440, liveHeight: 1080, liveFps: 60,
            recordLensId: "back-wide", recordWidth: 1440, recordHeight: 1080, recordFps: 60,
            isRecordProfileUnsupported: false
        ))
        XCTAssertFalse(shouldPreAlignHighFpsRecordFormat(
            mode: .live,
            liveLensId: "back-wide", liveWidth: 1440, liveHeight: 1080, liveFps: 30,
            recordLensId: "back-wide", recordWidth: 1440, recordHeight: 1080, recordFps: 30,
            isRecordProfileUnsupported: false
        ))

        // >= 120fps same-lens same-aspect (4:3 or 16:9) pre-aligns in MODE_LIVE.
        XCTAssertTrue(shouldPreAlignHighFpsRecordFormat(
            mode: .live,
            liveLensId: "back-wide", liveWidth: 1440, liveHeight: 1080, liveFps: 60,
            recordLensId: "back-wide", recordWidth: 1440, recordHeight: 1080, recordFps: 120,
            isRecordProfileUnsupported: false
        ))
        XCTAssertTrue(shouldPreAlignHighFpsRecordFormat(
            mode: .live,
            liveLensId: "back-wide", liveWidth: 1440, liveHeight: 1080, liveFps: 60,
            recordLensId: "back-wide", recordWidth: 1920, recordHeight: 1440, recordFps: 240,
            isRecordProfileUnsupported: false
        ))

        // Mismatched aspect (4:3 live vs 16:9 cropped 240fps), cross-lens, unsupported, or non-live rejected.
        XCTAssertFalse(shouldPreAlignHighFpsRecordFormat(
            mode: .live,
            liveLensId: "back-wide", liveWidth: 1440, liveHeight: 1080, liveFps: 60,
            recordLensId: "back-wide", recordWidth: 1920, recordHeight: 1080, recordFps: 240,
            isRecordProfileUnsupported: false
        ))
        XCTAssertFalse(shouldPreAlignHighFpsRecordFormat(
            mode: .live,
            liveLensId: "back-wide", liveWidth: 1440, liveHeight: 1080, liveFps: 60,
            recordLensId: "back-ultra", recordWidth: 1440, recordHeight: 1080, recordFps: 120,
            isRecordProfileUnsupported: false
        ))
        XCTAssertFalse(shouldPreAlignHighFpsRecordFormat(
            mode: .live,
            liveLensId: "back-wide", liveWidth: 1440, liveHeight: 1080, liveFps: 60,
            recordLensId: "back-wide", recordWidth: 1440, recordHeight: 1080, recordFps: 120,
            isRecordProfileUnsupported: true
        ))
        XCTAssertFalse(shouldPreAlignHighFpsRecordFormat(
            mode: .record,
            liveLensId: "back-wide", liveWidth: 1440, liveHeight: 1080, liveFps: 60,
            recordLensId: "back-wide", recordWidth: 1440, recordHeight: 1080, recordFps: 120,
            isRecordProfileUnsupported: false
        ))

        // Timing resolution: direct 60fps range uses stride 1; HFR-only range uses 1:2 / 1:4 decimation.
        XCTAssertEqual(
            resolvePreAlignedLiveSensorTiming(
                desiredLiveFps: 60,
                supportedRanges: [(minFps: 3.0, maxFps: 240.0)]
            ),
            LiveFormatPreAlignmentPlan(sensorFps: 60, decimationStride: 1)
        )
        XCTAssertEqual(
            resolvePreAlignedLiveSensorTiming(
                desiredLiveFps: 60,
                supportedRanges: [(minFps: 120.0, maxFps: 240.0)]
            ),
            LiveFormatPreAlignmentPlan(sensorFps: 120, decimationStride: 2)
        )
        XCTAssertEqual(
            resolvePreAlignedLiveSensorTiming(
                desiredLiveFps: 60,
                supportedRanges: [(minFps: 240.0, maxFps: 240.0)]
            ),
            LiveFormatPreAlignmentPlan(sensorFps: 240, decimationStride: 4)
        )
    }

    func testResolveEffectivePipelineTarget() {
        let connectedRecord = resolveEffectivePipelineTarget(
            isConnected: true, isPaired: true, isUnpaired: false,
            hostRequestedMode: .record, isAlignmentPreviewActive: false
        )
        XCTAssertEqual(connectedRecord, EffectivePipelineTarget(effectiveMode: .record, emitTrack: true))
        XCTAssertEqual(connectedRecord.activeCaptureMode, .record)

        // Paired outage while recording keeps .record and track emission active.
        let outageRecord = resolveEffectivePipelineTarget(
            isConnected: false, isPaired: true, isUnpaired: false,
            hostRequestedMode: .record, isAlignmentPreviewActive: true
        )
        XCTAssertEqual(outageRecord, EffectivePipelineTarget(effectiveMode: .record, emitTrack: true))
        XCTAssertEqual(outageRecord.activeCaptureMode, .record)

        // Unpaired devices must never remain in outage recording.
        let unpairedRecord = resolveEffectivePipelineTarget(
            isConnected: false, isPaired: true, isUnpaired: true,
            hostRequestedMode: .record, isAlignmentPreviewActive: false
        )
        XCTAssertEqual(unpairedRecord, EffectivePipelineTarget(effectiveMode: .standby, emitTrack: false))
        XCTAssertEqual(unpairedRecord.activeCaptureMode, .standby)

        // Disconnected standby with local alignment preview runs .live without emitting track.
        let alignPreview = resolveEffectivePipelineTarget(
            isConnected: false, isPaired: false, isUnpaired: true,
            hostRequestedMode: .standby, isAlignmentPreviewActive: true
        )
        XCTAssertEqual(alignPreview, EffectivePipelineTarget(effectiveMode: .live, emitTrack: false))
        XCTAssertEqual(alignPreview.activeCaptureMode, .standby)
    }

    func testBasePortraitAndResolvedRotation90() {
        // Legacy back & front cameras report 0° initial video connection angle -> portrait rot90 = 1 (90°).
        XCTAssertEqual(computeBasePortraitRotation90(initialConnectionAngleDegrees: 0), 1)
        // iPhone 17 square Center Stage front camera reports 270° initial angle -> portrait rot90 = 0 (0°).
        XCTAssertEqual(computeBasePortraitRotation90(initialConnectionAngleDegrees: 270), 0)
        XCTAssertEqual(computeBasePortraitRotation90(initialConnectionAngleDegrees: 90), 2)
        XCTAssertEqual(computeBasePortraitRotation90(initialConnectionAngleDegrees: 180), 3)
        XCTAssertEqual(computeBasePortraitRotation90(initialConnectionAngleDegrees: .nan), 1)

        // Legacy sensor (base = 1) with manual desktop adjustments
        XCTAssertEqual(resolvedRotation90(basePortraitRotation90: 1, adjustmentDegrees: 0), 1)
        XCTAssertEqual(resolvedRotation90(basePortraitRotation90: 1, adjustmentDegrees: 90), 2)
        XCTAssertEqual(resolvedRotation90(basePortraitRotation90: 1, adjustmentDegrees: 180), 3)
        XCTAssertEqual(resolvedRotation90(basePortraitRotation90: 1, adjustmentDegrees: 270), 0)
        XCTAssertEqual(resolvedRotation90(basePortraitRotation90: 1, adjustmentDegrees: -90), 0)
        XCTAssertEqual(resolvedRotation90(basePortraitRotation90: 1, adjustmentDegrees: -180), 3)
        XCTAssertEqual(resolvedRotation90(basePortraitRotation90: 1, adjustmentDegrees: 360), 1)

        // Rotated front sensor (base = 0) with manual desktop adjustments
        XCTAssertEqual(resolvedRotation90(basePortraitRotation90: 0, adjustmentDegrees: 0), 0)
        XCTAssertEqual(resolvedRotation90(basePortraitRotation90: 0, adjustmentDegrees: 90), 1)
        XCTAssertEqual(resolvedRotation90(basePortraitRotation90: 0, adjustmentDegrees: 180), 2)
        XCTAssertEqual(resolvedRotation90(basePortraitRotation90: 0, adjustmentDegrees: 270), 3)
        XCTAssertEqual(resolvedRotation90(basePortraitRotation90: 0, adjustmentDegrees: -90), 3)
    }

    func testFormatLanSocketAddressFiltersNonRoutableEndpoints() throws {
        let lanV4 = NWEndpoint.hostPort(
            host: .ipv4(try XCTUnwrap(IPv4Address("192.168.1.42"))),
            port: 39410
        )
        XCTAssertEqual(formatLanSocketAddress(lanV4), "192.168.1.42:39410")

        let ulaV6 = NWEndpoint.hostPort(
            host: .ipv6(try XCTUnwrap(IPv6Address("fd12:3456::1"))),
            port: 39410
        )
        XCTAssertEqual(formatLanSocketAddress(ulaV6), "[fd12:3456::1]:39410")

        let loopbackV4 = NWEndpoint.hostPort(host: .ipv4(.loopback), port: 39410)
        let linkLocalV4 = NWEndpoint.hostPort(
            host: .ipv4(try XCTUnwrap(IPv4Address("169.254.10.20"))),
            port: 39410
        )
        let multicastV4 = NWEndpoint.hostPort(
            host: .ipv4(try XCTUnwrap(IPv4Address("224.0.0.251"))),
            port: 39410
        )
        let anyV4 = NWEndpoint.hostPort(host: .ipv4(.any), port: 39410)
        let loopbackV6 = NWEndpoint.hostPort(host: .ipv6(.loopback), port: 39410)
        let linkLocalV6 = NWEndpoint.hostPort(
            host: .ipv6(try XCTUnwrap(IPv6Address("fe80::1"))),
            port: 39410
        )
        let multicastV6 = NWEndpoint.hostPort(
            host: .ipv6(try XCTUnwrap(IPv6Address("ff02::1"))),
            port: 39410
        )
        let anyV6 = NWEndpoint.hostPort(host: .ipv6(.any), port: 39410)
        let hostName = NWEndpoint.hostPort(host: .name("luma-host.local", nil), port: 39410)
        let zeroPort = NWEndpoint.hostPort(
            host: .ipv4(try XCTUnwrap(IPv4Address("192.168.1.42"))),
            port: .any
        )

        for filtered in [loopbackV4, linkLocalV4, multicastV4, anyV4, loopbackV6, linkLocalV6, multicastV6, anyV6, hostName, zeroPort] {
            XCTAssertNil(formatLanSocketAddress(filtered))
        }

        XCTAssertEqual(
            formatLanSocketAddressesCsv([lanV4, loopbackV4, ulaV6, lanV4, linkLocalV6]),
            "192.168.1.42:39410,[fd12:3456::1]:39410"
        )
        XCTAssertNil(formatLanSocketAddressesCsv([loopbackV4, linkLocalV6, hostName]))
    }

    func testShouldStopCaptureSessionOnFailure() {
        // beginTrack / encoder init failure while session & input remain active must stop session.
        XCTAssertTrue(shouldStopCaptureSessionOnFailure(
            sessionRunning: true, hasInput: true, emitTrack: true, hasEncoder: false
        ))
        // Missing camera input while running must stop session regardless of emitTrack.
        XCTAssertTrue(shouldStopCaptureSessionOnFailure(
            sessionRunning: true, hasInput: false, emitTrack: false, hasEncoder: false
        ))
        XCTAssertTrue(shouldStopCaptureSessionOnFailure(
            sessionRunning: true, hasInput: false, emitTrack: true, hasEncoder: true
        ))
        // Already stopped or healthy active state must not trigger redundant stop.
        XCTAssertFalse(shouldStopCaptureSessionOnFailure(
            sessionRunning: false, hasInput: true, emitTrack: true, hasEncoder: false
        ))
        XCTAssertFalse(shouldStopCaptureSessionOnFailure(
            sessionRunning: true, hasInput: true, emitTrack: false, hasEncoder: false
        ))
        XCTAssertFalse(shouldStopCaptureSessionOnFailure(
            sessionRunning: true, hasInput: true, emitTrack: true, hasEncoder: true
        ))
    }

    func testMapNormalizedTapToSensorPoint() {
        // Center stays (0.5, 0.5) across both base orientations, all 4 rotations, and both mirror settings.
        for baseRot in [0, 1] {
            for deg: Int32 in [0, 90, 180, 270] {
                for mirror in [false, true] {
                    let pt = mapNormalizedTapToSensorPoint(
                        normXX10000: 5000,
                        normYX10000: 5000,
                        basePortraitRotation90: baseRot,
                        rotationAdjustmentDegrees: deg,
                        mirrorHorizontal: mirror
                    )
                    XCTAssertEqual(pt.x, 0.5, accuracy: 1e-6)
                    XCTAssertEqual(pt.y, 0.5, accuracy: 1e-6)
                }
            }
        }

        // Legacy sensor (baseRot = 1): asymmetric tap (u = 0.2, v = 0.3) without horizontal mirror.
        let unmirroredCases: [(Int32, CGFloat, CGFloat)] = [
            (270, 0.2, 0.3), // rot90 = 0: (um, v)
            (0, 0.3, 0.8),   // rot90 = 1: (v, 1 - um)
            (90, 0.8, 0.7),  // rot90 = 2: (1 - um, 1 - v)
            (180, 0.7, 0.2), // rot90 = 3: (1 - v, um)
        ]
        for (deg, expectedX, expectedY) in unmirroredCases {
            let pt = mapNormalizedTapToSensorPoint(
                normXX10000: 2000,
                normYX10000: 3000,
                basePortraitRotation90: 1,
                rotationAdjustmentDegrees: deg,
                mirrorHorizontal: false
            )
            XCTAssertEqual(pt.x, expectedX, accuracy: 1e-6)
            XCTAssertEqual(pt.y, expectedY, accuracy: 1e-6)
        }

        // Rotated front sensor (baseRot = 0) at 0° adjustment maps directly to (um, v).
        let frontRotatedUnmirrored = mapNormalizedTapToSensorPoint(
            normXX10000: 2000,
            normYX10000: 3000,
            basePortraitRotation90: 0,
            rotationAdjustmentDegrees: 0,
            mirrorHorizontal: false
        )
        XCTAssertEqual(frontRotatedUnmirrored.x, 0.2, accuracy: 1e-6)
        XCTAssertEqual(frontRotatedUnmirrored.y, 0.3, accuracy: 1e-6)

        let frontRotatedMirrored = mapNormalizedTapToSensorPoint(
            normXX10000: 2000,
            normYX10000: 3000,
            basePortraitRotation90: 0,
            rotationAdjustmentDegrees: 0,
            mirrorHorizontal: true
        )
        XCTAssertEqual(frontRotatedMirrored.x, 0.8, accuracy: 1e-6)
        XCTAssertEqual(frontRotatedMirrored.y, 0.3, accuracy: 1e-6)

        // Asymmetric tap (u = 0.2, v = 0.3) with horizontal mirror (um = 0.8) across all 4 rotations.
        let mirroredCases: [(Int32, CGFloat, CGFloat)] = [
            (270, 0.8, 0.3), // rot90 = 0: (um, v)
            (0, 0.3, 0.2),   // rot90 = 1: (v, 1 - um)
            (90, 0.2, 0.7),  // rot90 = 2: (1 - um, 1 - v)
            (180, 0.7, 0.8), // rot90 = 3: (1 - v, um)
        ]
        for (deg, expectedX, expectedY) in mirroredCases {
            let pt = mapNormalizedTapToSensorPoint(
                normXX10000: 2000,
                normYX10000: 3000,
                basePortraitRotation90: 1,
                rotationAdjustmentDegrees: deg,
                mirrorHorizontal: true
            )
            XCTAssertEqual(pt.x, expectedX, accuracy: 1e-6)
            XCTAssertEqual(pt.y, expectedY, accuracy: 1e-6)
        }

        // Out-of-range coordinates clamp to [0.0, 1.0].
        let clampedNoMirror = mapNormalizedTapToSensorPoint(
            normXX10000: 15_000,
            normYX10000: 0,
            basePortraitRotation90: 1,
            rotationAdjustmentDegrees: 270,
            mirrorHorizontal: false
        )
        XCTAssertEqual(clampedNoMirror.x, 1.0, accuracy: 1e-6)
        XCTAssertEqual(clampedNoMirror.y, 0.0, accuracy: 1e-6)

        let clampedMirrored = mapNormalizedTapToSensorPoint(
            normXX10000: 15_000,
            normYX10000: 12_000,
            basePortraitRotation90: 1,
            rotationAdjustmentDegrees: 270,
            mirrorHorizontal: true
        )
        XCTAssertEqual(clampedMirrored.x, 0.0, accuracy: 1e-6)
        XCTAssertEqual(clampedMirrored.y, 1.0, accuracy: 1e-6)
    }

    func testIsFullSensorFieldOfView() {
        // Zero/negative maxFullFov disables FOV gating.
        XCTAssertTrue(isFullSensorFieldOfView(fieldOfView: 40.0, maxFullFov: 0.0))
        XCTAssertTrue(isFullSensorFieldOfView(fieldOfView: 0.0, maxFullFov: -1.0))

        // Large FOV where maxFullFov - 3.0 (97.0) exceeds 0.95 * maxFullFov (95.0).
        XCTAssertTrue(isFullSensorFieldOfView(fieldOfView: 97.0, maxFullFov: 100.0))
        XCTAssertFalse(isFullSensorFieldOfView(fieldOfView: 96.9, maxFullFov: 100.0))

        // Narrower FOV where 0.95 * maxFullFov (47.5) exceeds maxFullFov - 3.0 (47.0).
        XCTAssertTrue(isFullSensorFieldOfView(fieldOfView: 47.5, maxFullFov: 50.0))
        XCTAssertFalse(isFullSensorFieldOfView(fieldOfView: 47.4, maxFullFov: 50.0))
    }

    func testScoreCaptureFormat() {
        let baseFull = scoreCaptureFormat(
            fieldOfView: 70.0, maxFullFov: 70.0,
            isVideoRangeYuv: false, isBinned: false, isHdrSupported: true,
            formatMaxFps: 120.0, targetFps: 120
        )
        let cropped = scoreCaptureFormat(
            fieldOfView: 60.0, maxFullFov: 70.0,
            isVideoRangeYuv: true, isBinned: true, isHdrSupported: false,
            formatMaxFps: 60.0, targetFps: 60
        )
        XCTAssertGreaterThan(baseFull, cropped)

        let videoRange = scoreCaptureFormat(
            fieldOfView: 70.0, maxFullFov: 70.0,
            isVideoRangeYuv: true, isBinned: false, isHdrSupported: true,
            formatMaxFps: 120.0, targetFps: 120
        )
        XCTAssertEqual(videoRange - baseFull, 100.0, accuracy: 1e-6)

        let binned = scoreCaptureFormat(
            fieldOfView: 70.0, maxFullFov: 70.0,
            isVideoRangeYuv: false, isBinned: true, isHdrSupported: true,
            formatMaxFps: 120.0, targetFps: 120
        )
        XCTAssertEqual(binned - baseFull, 50.0, accuracy: 1e-6)

        let nonHdr = scoreCaptureFormat(
            fieldOfView: 70.0, maxFullFov: 70.0,
            isVideoRangeYuv: false, isBinned: false, isHdrSupported: false,
            formatMaxFps: 120.0, targetFps: 120
        )
        XCTAssertEqual(nonHdr - baseFull, 20.0, accuracy: 1e-6)

        // Low-power <=60fps readout bonus applies for targetFps <= 60 when formatMaxFps <= 60.5.
        let lowPower60 = scoreCaptureFormat(
            fieldOfView: 70.0, maxFullFov: 70.0,
            isVideoRangeYuv: true, isBinned: true, isHdrSupported: false,
            formatMaxFps: 60.0, targetFps: 60
        )
        let highPower60 = scoreCaptureFormat(
            fieldOfView: 70.0, maxFullFov: 70.0,
            isVideoRangeYuv: true, isBinned: true, isHdrSupported: false,
            formatMaxFps: 120.0, targetFps: 60
        )
        XCTAssertEqual(lowPower60 - highPower60, 40.0, accuracy: 1e-6)

        // Omitted when targetFps > 60 even if comparing formats.
        let target120A = scoreCaptureFormat(
            fieldOfView: 70.0, maxFullFov: 70.0,
            isVideoRangeYuv: true, isBinned: true, isHdrSupported: false,
            formatMaxFps: 120.0, targetFps: 120
        )
        let target120B = scoreCaptureFormat(
            fieldOfView: 70.0, maxFullFov: 70.0,
            isVideoRangeYuv: true, isBinned: true, isHdrSupported: false,
            formatMaxFps: 240.0, targetFps: 120
        )
        XCTAssertEqual(target120A, target120B, accuracy: 1e-6)
    }

    func testSortAndDisambiguatePhysicalCamerasAndLocalLensSwitchPlan() {
        // 1 front + 4 back + 1 external -> 前置 at top, unprefixed rear types below, 外接 at bottom.
        let labeled = sortAndDisambiguatePhysicalCameras([
            PhysicalCameraDescriptor(
                uniqueId: "front-wide", position: .front, lensKind: .wide,
                minimumFocusDistanceMm: 0
            ),
            PhysicalCameraDescriptor(
                uniqueId: "back-tele-b", position: .back, lensKind: .telephoto,
                minimumFocusDistanceMm: 400
            ),
            PhysicalCameraDescriptor(
                uniqueId: "back-ultra", position: .back, lensKind: .ultraWide,
                minimumFocusDistanceMm: 20
            ),
            PhysicalCameraDescriptor(
                uniqueId: "back-wide", position: .back, lensKind: .wide,
                minimumFocusDistanceMm: 150
            ),
            // Duplicate uniqueID must be deduplicated cleanly.
            PhysicalCameraDescriptor(
                uniqueId: "front-wide", position: .front, lensKind: .wide,
                minimumFocusDistanceMm: 0
            ),
            PhysicalCameraDescriptor(
                uniqueId: "back-tele-a", position: .back, lensKind: .telephoto,
                minimumFocusDistanceMm: 300
            ),
            PhysicalCameraDescriptor(
                uniqueId: "usb-cam", position: .other, lensKind: .other,
                minimumFocusDistanceMm: 0
            ),
        ])

        XCTAssertEqual(
            labeled,
            [
                LabeledPhysicalCamera(uniqueId: "front-wide", label: "前置", position: .front, lensKind: .wide),
                LabeledPhysicalCamera(uniqueId: "back-wide", label: "广角", position: .back, lensKind: .wide),
                LabeledPhysicalCamera(uniqueId: "back-ultra", label: "超广角 (微距)", position: .back, lensKind: .ultraWide),
                LabeledPhysicalCamera(uniqueId: "back-tele-b", label: "长焦 1", position: .back, lensKind: .telephoto),
                LabeledPhysicalCamera(uniqueId: "back-tele-a", label: "长焦 2", position: .back, lensKind: .telephoto),
                LabeledPhysicalCamera(uniqueId: "usb-cam", label: "外接", position: .other, lensKind: .other),
            ]
        )

        // 1 front + 1 back -> strictly 前置 / 后置 (even if ultra-wide macro were sole back lens).
        XCTAssertEqual(
            sortAndDisambiguatePhysicalCameras([
                PhysicalCameraDescriptor(uniqueId: "back-only", position: .back, lensKind: .ultraWide, minimumFocusDistanceMm: 20),
                PhysicalCameraDescriptor(uniqueId: "front-only", position: .front, lensKind: .wide, minimumFocusDistanceMm: 0),
            ]).map { "\($0.uniqueId):\($0.label)" },
            ["front-only:前置", "back-only:后置"]
        )

        // 2 front + 1 back -> unprefixed front types above single 后置.
        XCTAssertEqual(
            sortAndDisambiguatePhysicalCameras([
                PhysicalCameraDescriptor(uniqueId: "back-wide", position: .back, lensKind: .wide, minimumFocusDistanceMm: 150),
                PhysicalCameraDescriptor(uniqueId: "front-uw", position: .front, lensKind: .ultraWide, minimumFocusDistanceMm: 0),
                PhysicalCameraDescriptor(uniqueId: "front-wide", position: .front, lensKind: .wide, minimumFocusDistanceMm: 0),
            ]).map { "\($0.uniqueId):\($0.label)" },
            ["front-wide:广角", "front-uw:超广角", "back-wide:后置"]
        )

        // 2 front + 3 back + 2 external -> both front & back keep 前置/后置 prefix; external numbered 外接 1 / 外接 2.
        XCTAssertEqual(
            sortAndDisambiguatePhysicalCameras([
                PhysicalCameraDescriptor(uniqueId: "ext-1", position: .other, lensKind: .other, minimumFocusDistanceMm: 0),
                PhysicalCameraDescriptor(uniqueId: "back-tele", position: .back, lensKind: .telephoto, minimumFocusDistanceMm: 400),
                PhysicalCameraDescriptor(uniqueId: "front-uw", position: .front, lensKind: .ultraWide, minimumFocusDistanceMm: 0),
                PhysicalCameraDescriptor(uniqueId: "back-uw", position: .back, lensKind: .ultraWide, minimumFocusDistanceMm: 25),
                PhysicalCameraDescriptor(uniqueId: "back-wide", position: .back, lensKind: .wide, minimumFocusDistanceMm: 150),
                PhysicalCameraDescriptor(uniqueId: "front-wide", position: .front, lensKind: .wide, minimumFocusDistanceMm: 0),
                PhysicalCameraDescriptor(uniqueId: "ext-2", position: .other, lensKind: .other, minimumFocusDistanceMm: 0),
            ]).map { "\($0.uniqueId):\($0.label)" },
            [
                "front-wide:前置广角",
                "front-uw:前置超广角",
                "back-wide:后置广角",
                "back-uw:后置超广角 (微距)",
                "back-tele:后置长焦",
                "ext-1:外接 1",
                "ext-2:外接 2",
            ]
        )

        // Post-filter single-pass labeling: filtering out unusable rear lens before labeling yields 后置.
        let ordered = orderPhysicalCameras([
            PhysicalCameraDescriptor(uniqueId: "back-wide", position: .back, lensKind: .wide, minimumFocusDistanceMm: 150),
            PhysicalCameraDescriptor(uniqueId: "back-uw", position: .back, lensKind: .ultraWide, minimumFocusDistanceMm: 20),
            PhysicalCameraDescriptor(uniqueId: "front-wide", position: .front, lensKind: .wide, minimumFocusDistanceMm: 0),
        ])
        XCTAssertEqual(
            labelOrderedPhysicalCameras(ordered.filter { $0.uniqueId != "back-uw" }).map { "\($0.uniqueId):\($0.label)" },
            ["front-wide:前置", "back-wide:后置"]
        )

        let bestLive = LocalLensSelectedProfile(
            profileId: "front:1440x1080@60",
            bitrateBps: 8_000_000
        )
        let bestRecord = LocalLensSelectedProfile(
            profileId: "front:1440x1080@60",
            bitrateBps: 12_000_000
        )
        let plan = planLocalLensSwitch(
            targetLensId: "front-wide",
            defaultZoomRatioX100: 100,
            defaultExposureCompensation: 0,
            previousRotationAdjustmentDegrees: 90,
            previousMirrorHorizontal: false,
            bestLiveProfile: bestLive,
            bestRecordProfile: bestRecord
        )
        XCTAssertEqual(
            plan,
            LocalLensSelectionPlan(
                lensId: "front-wide",
                liveProfileId: "front:1440x1080@60",
                liveBitrateBps: 8_000_000,
                recordProfileId: "front:1440x1080@60",
                recordBitrateBps: 12_000_000,
                rotationAdjustmentDegrees: 90,
                mirrorHorizontal: false,
                zoomRatioX100: 100,
                exposureCompensation: 0
            )
        )
        XCTAssertNil(
            planLocalLensSwitch(
                targetLensId: "missing-lens",
                defaultZoomRatioX100: 100,
                defaultExposureCompensation: 0,
                previousRotationAdjustmentDegrees: 0,
                previousMirrorHorizontal: false,
                bestLiveProfile: nil,
                bestRecordProfile: bestRecord
            )
        )
        XCTAssertNil(
            planLocalLensSwitch(
                targetLensId: "missing-lens",
                defaultZoomRatioX100: 100,
                defaultExposureCompensation: 0,
                previousRotationAdjustmentDegrees: 0,
                previousMirrorHorizontal: false,
                bestLiveProfile: bestLive,
                bestRecordProfile: nil
            )
        )
    }

    func testSelectBestLensId() {
        // 1. Back camera always outranks front camera for initial default lens, even when front has full-frame 120fps.
        XCTAssertEqual(
            selectBestLensId(
                candidates: [
                    LensCandidateRankInput(
                        lensId: "front",
                        isBackFacing: false,
                        isPreferredWide: false,
                        hasRecordProfile: true,
                        bestRecordIsFullFrame: true,
                        recordPriorityRank: 10
                    ),
                    LensCandidateRankInput(
                        lensId: "back-wide",
                        isBackFacing: true,
                        isPreferredWide: true,
                        hasRecordProfile: true,
                        bestRecordIsFullFrame: false,
                        recordPriorityRank: 1
                    ),
                ]
            ),
            "back-wide"
        )

        // 2. Within back cameras, full-frame non-wide beats cropped wide.
        XCTAssertEqual(
            selectBestLensId(
                candidates: [
                    LensCandidateRankInput(
                        lensId: "wide",
                        isBackFacing: true,
                        isPreferredWide: true,
                        hasRecordProfile: true,
                        bestRecordIsFullFrame: false,
                        recordPriorityRank: 1
                    ),
                    LensCandidateRankInput(
                        lensId: "ultra",
                        isBackFacing: true,
                        isPreferredWide: false,
                        hasRecordProfile: true,
                        bestRecordIsFullFrame: true,
                        recordPriorityRank: 5
                    ),
                ]
            ),
            "ultra"
        )

        // 3. Preferred back wide wins full-frame tie even when another back lens has higher-ranked full-frame profile.
        XCTAssertEqual(
            selectBestLensId(
                candidates: [
                    LensCandidateRankInput(
                        lensId: "ultra",
                        isBackFacing: true,
                        isPreferredWide: false,
                        hasRecordProfile: true,
                        bestRecordIsFullFrame: true,
                        recordPriorityRank: 10
                    ),
                    LensCandidateRankInput(
                        lensId: "wide",
                        isBackFacing: true,
                        isPreferredWide: true,
                        hasRecordProfile: true,
                        bestRecordIsFullFrame: true,
                        recordPriorityRank: 5
                    ),
                ]
            ),
            "wide"
        )

        // 4. Higher recordPriorityRank (derived from Rust UniFFI selector) breaks ties when neither is preferred wide.
        XCTAssertEqual(
            selectBestLensId(
                candidates: [
                    LensCandidateRankInput(
                        lensId: "tele",
                        isBackFacing: true,
                        isPreferredWide: false,
                        hasRecordProfile: true,
                        bestRecordIsFullFrame: true,
                        recordPriorityRank: 1
                    ),
                    LensCandidateRankInput(
                        lensId: "ultra",
                        isBackFacing: true,
                        isPreferredWide: false,
                        hasRecordProfile: true,
                        bestRecordIsFullFrame: true,
                        recordPriorityRank: 2
                    ),
                ]
            ),
            "ultra"
        )

        // 5. Lens with a record profile beats one without.
        XCTAssertEqual(
            selectBestLensId(
                candidates: [
                    LensCandidateRankInput(
                        lensId: "tele",
                        isBackFacing: true,
                        isPreferredWide: false,
                        hasRecordProfile: false,
                        bestRecordIsFullFrame: false,
                        recordPriorityRank: 0
                    ),
                    LensCandidateRankInput(
                        lensId: "ultra",
                        isBackFacing: true,
                        isPreferredWide: false,
                        hasRecordProfile: true,
                        bestRecordIsFullFrame: false,
                        recordPriorityRank: 1
                    ),
                ]
            ),
            "ultra"
        )

        // 6. Falls back to front camera cleanly when no back camera exists, or "" if empty.
        XCTAssertEqual(
            selectBestLensId(
                candidates: [
                    LensCandidateRankInput(
                        lensId: "front",
                        isBackFacing: false,
                        isPreferredWide: false,
                        hasRecordProfile: true,
                        bestRecordIsFullFrame: true,
                        recordPriorityRank: 1
                    ),
                ]
            ),
            "front"
        )
        XCTAssertEqual(selectBestLensId(candidates: []), "")
    }

    func testResolveNetworkAccessCoversEthernetWifi5g4g3gAndUnknown() {
        XCTAssertEqual(
            resolveNetworkAccess(
                satisfied: false, usesWiredEthernet: true, usesWifi: true, usesCellular: true,
                radioAccessTechnology: "CTRadioAccessTechnologyNR"
            ),
            .unknown
        )
        XCTAssertEqual(
            resolveNetworkAccess(
                satisfied: true, usesWiredEthernet: true, usesWifi: true, usesCellular: false,
                radioAccessTechnology: nil
            ),
            .ethernet
        )
        XCTAssertEqual(
            resolveNetworkAccess(
                satisfied: true, usesWiredEthernet: false, usesWifi: true, usesCellular: true,
                radioAccessTechnology: "CTRadioAccessTechnologyNR"
            ),
            .wifi
        )
        XCTAssertEqual(
            resolveNetworkAccess(
                satisfied: true, usesWiredEthernet: false, usesWifi: false, usesCellular: true,
                radioAccessTechnology: "CTRadioAccessTechnologyNR"
            ),
            .cellular5g
        )
        XCTAssertEqual(
            resolveNetworkAccess(
                satisfied: true, usesWiredEthernet: false, usesWifi: false, usesCellular: true,
                radioAccessTechnology: "CTRadioAccessTechnologyNRNSA"
            ),
            .cellular5g
        )
        XCTAssertEqual(
            resolveNetworkAccess(
                satisfied: true, usesWiredEthernet: false, usesWifi: false, usesCellular: true,
                radioAccessTechnology: "CTRadioAccessTechnologyLTE"
            ),
            .cellular4g
        )
        XCTAssertEqual(
            resolveNetworkAccess(
                satisfied: true, usesWiredEthernet: false, usesWifi: false, usesCellular: true,
                radioAccessTechnology: "CTRadioAccessTechnologyHSDPA"
            ),
            .cellular3g
        )
        XCTAssertEqual(
            resolveNetworkAccess(
                satisfied: true, usesWiredEthernet: false, usesWifi: false, usesCellular: true,
                radioAccessTechnology: nil
            ),
            .unknown
        )
        XCTAssertEqual(
            resolveNetworkAccess(
                satisfied: true, usesWiredEthernet: false, usesWifi: false, usesCellular: false,
                radioAccessTechnology: "CTRadioAccessTechnologyLTE"
            ),
            .unknown
        )
        // Cellular backup UDP relay overrides Wi-Fi default route so desktop shows 5G Relay.
        XCTAssertEqual(
            resolveNetworkAccess(
                satisfied: true, usesWiredEthernet: false, usesWifi: true, usesCellular: false,
                radioAccessTechnology: "CTRadioAccessTechnologyNR",
                usingCellularBackupRelay: true
            ),
            .cellular5g
        )
    }

    func testShouldBrowseLanServiceAndParseUdpRelayHostPort() {
        // Stays active on non-LAN connected paths (DirectP2p, UdpRelay, IrohRelay) so LAN upgrades work.
        XCTAssertTrue(shouldBrowseLanService(isStarted: true, hasLanPath: true, isConnected: false, isLanPath: false))
        XCTAssertTrue(shouldBrowseLanService(isStarted: true, hasLanPath: true, isConnected: true, isLanPath: false))
        XCTAssertFalse(shouldBrowseLanService(isStarted: true, hasLanPath: true, isConnected: true, isLanPath: true))
        XCTAssertFalse(shouldBrowseLanService(isStarted: true, hasLanPath: false, isConnected: false, isLanPath: false))
        XCTAssertFalse(shouldBrowseLanService(isStarted: false, hasLanPath: true, isConnected: false, isLanPath: false))

        let v4 = parseUdpRelayHostPort("101.132.79.194:39411")
        XCTAssertEqual(v4?.port.rawValue, 39411)
        let v6 = parseUdpRelayHostPort("[2001:db8::1]:39411")
        XCTAssertEqual(v6?.port.rawValue, 39411)
        let domain = parseUdpRelayHostPort("relay.example.com:39411")
        XCTAssertEqual(domain?.port.rawValue, 39411)
        XCTAssertNil(parseUdpRelayHostPort(""))
        XCTAssertNil(parseUdpRelayHostPort("disabled"))
        XCTAssertNil(parseUdpRelayHostPort("101.132.79.194:0"))
        XCTAssertNil(parseUdpRelayHostPort("2001:db8::1:39411"))
    }

    func testReduceIosConnectionChangedPreservesPairedStateDuringPostBindReconnect() {
        // 1. Right after accepting bind, even before .connected succeeds, .connecting/.reconnecting
        //    must keep isPaired == true so reconnect controls stay consistent.
        let postBindConnecting = reduceIosConnectionChanged(
            phase: .connecting,
            previousHostId: "",
            nextHostId: "host-endpoint-a",
            clientReportsPaired: true,
            currentRequestedMode: .standby
        )
        XCTAssertEqual(
            postBindConnecting,
            IosConnectionTransition(
                boundHostId: "host-endpoint-a",
                isPaired: true,
                nextRequestedMode: .standby,
                invalidateClientTrack: false,
                clearNormalStatusMessage: false
            )
        )

        let postBindReconnecting = reduceIosConnectionChanged(
            phase: .reconnecting,
            previousHostId: "host-endpoint-a",
            nextHostId: "",
            clientReportsPaired: true,
            currentRequestedMode: .record
        )
        XCTAssertEqual(
            postBindReconnecting,
            IosConnectionTransition(
                boundHostId: "host-endpoint-a",
                isPaired: true,
                nextRequestedMode: .record,
                invalidateClientTrack: false,
                clearNormalStatusMessage: false
            )
        )

        // 2. Transient drop during .live falls back to .standby while preserving pairing.
        let liveDrop = reduceIosConnectionChanged(
            phase: .reconnecting,
            previousHostId: "host-endpoint-a",
            nextHostId: "host-endpoint-a",
            clientReportsPaired: true,
            currentRequestedMode: .live
        )
        XCTAssertEqual(liveDrop.isPaired, true)
        XCTAssertEqual(liveDrop.nextRequestedMode, .standby)

        // 3. Connected to same host preserves active track; switching host invalidates track.
        let sameHostConn = reduceIosConnectionChanged(
            phase: .connected,
            previousHostId: "host-endpoint-a",
            nextHostId: "host-endpoint-a",
            clientReportsPaired: true,
            currentRequestedMode: .live
        )
        XCTAssertFalse(sameHostConn.invalidateClientTrack)
        XCTAssertTrue(sameHostConn.clearNormalStatusMessage)

        let switchedHostConn = reduceIosConnectionChanged(
            phase: .connected,
            previousHostId: "host-endpoint-a",
            nextHostId: "host-endpoint-b",
            clientReportsPaired: true,
            currentRequestedMode: .live
        )
        XCTAssertEqual(switchedHostConn.boundHostId, "host-endpoint-b")
        XCTAssertTrue(switchedHostConn.invalidateClientTrack)
    }

    func testIosPermissionsAndBreathingLedContracts() {
        // Camera permission status mapping
        XCTAssertEqual(
            classifyCameraAuthorizationStatus(isAuthorized: true, isNotDetermined: false),
            .authorized
        )
        XCTAssertEqual(
            classifyCameraAuthorizationStatus(isAuthorized: false, isNotDetermined: true),
            .notDetermined
        )
        XCTAssertEqual(
            classifyCameraAuthorizationStatus(isAuthorized: false, isNotDetermined: false),
            .denied
        )

        // Local network permission detection (DNS policy denied -65570 vs ready vs active LAN)
        XCTAssertTrue(isDnsPolicyDeniedErrorCode(-65570))
        XCTAssertFalse(isDnsPolicyDeniedErrorCode(0))
        XCTAssertFalse(isDnsPolicyDeniedErrorCode(-65537))

        XCTAssertEqual(
            classifyLocalNetworkBrowserState(isWaitingPolicyDenied: true, isReady: false, hasLanConnection: false),
            .denied
        )
        XCTAssertEqual(
            classifyLocalNetworkBrowserState(isWaitingPolicyDenied: false, isReady: true, hasLanConnection: false),
            .authorized
        )
        XCTAssertEqual(
            classifyLocalNetworkBrowserState(isWaitingPolicyDenied: false, isReady: false, hasLanConnection: true),
            .authorized
        )
        XCTAssertEqual(
            classifyLocalNetworkBrowserState(isWaitingPolicyDenied: false, isReady: false, hasLanConnection: false),
            .pending
        )

        // Dual breathing LED state mapping & reconnect tap guard
        XCTAssertEqual(resolveIosConnectionLedMode(phase: .idle, isUnpaired: true), .off)
        XCTAssertEqual(resolveIosConnectionLedMode(phase: .idle, isUnpaired: false), .off)
        XCTAssertEqual(resolveIosConnectionLedMode(phase: .connecting, isUnpaired: false), .amberFast)
        XCTAssertEqual(resolveIosConnectionLedMode(phase: .reconnecting, isUnpaired: false), .amberFast)
        XCTAssertEqual(resolveIosConnectionLedMode(phase: .connected, isUnpaired: false), .greenSlow)

        XCTAssertEqual(resolveIosRunLedMode(captureMode: .standby), .off)
        XCTAssertEqual(resolveIosRunLedMode(captureMode: .live), .greenSlow)
        XCTAssertEqual(resolveIosRunLedMode(captureMode: .record), .redMid)

        XCTAssertFalse(canIosTapReconnect(isPaired: false, isConnected: false))
        XCTAssertFalse(canIosTapReconnect(isPaired: true, isConnected: true))
        XCTAssertTrue(canIosTapReconnect(isPaired: true, isConnected: false))

        XCTAssertEqual(formatDeviceCodeDisplay(""), "")
        XCTAssertEqual(formatDeviceCodeDisplay("582910473621"), "5829 1047 3621")
        XCTAssertEqual(formatDeviceCodeDisplay("5829-1047-3621"), "5829 1047 3621")

        XCTAssertEqual(classifyIosCameraHealthCode(""), .ok)
        XCTAssertEqual(classifyIosCameraHealthCode("ok"), .ok)
        XCTAssertEqual(classifyIosCameraHealthCode("camera_permission_denied"), .permissionDenied)
        XCTAssertEqual(classifyIosCameraHealthCode("no_camera_profile"), .noProfile)
        XCTAssertEqual(classifyIosCameraHealthCode("encoder_init_failed"), .encoderError)
        XCTAssertEqual(classifyIosCameraHealthCode("encoder_format_error"), .encoderError)
        XCTAssertEqual(classifyIosCameraHealthCode("vt_encode_error_-12908"), .encoderError)
        XCTAssertEqual(classifyIosCameraHealthCode("hs_config_failed"), .configFailed)
        XCTAssertEqual(classifyIosCameraHealthCode("device_lock_failed"), .configFailed)
        XCTAssertEqual(classifyIosCameraHealthCode("no_camera_device"), .configFailed)
    }

    func testPointFocusConvergenceStateMachineCoversStartupScanAlreadyFocusedAndTimeout() {
        // Macro ultra-wide identification strictly checks positive <= 50mm hardware focus distance.
        XCTAssertTrue(isMacroCapableUltraWide(minimumFocusDistanceMm: 20))
        XCTAssertTrue(isMacroCapableUltraWide(minimumFocusDistanceMm: 50))
        XCTAssertFalse(isMacroCapableUltraWide(minimumFocusDistanceMm: 0))
        XCTAssertFalse(isMacroCapableUltraWide(minimumFocusDistanceMm: -1))
        XCTAssertFalse(isMacroCapableUltraWide(minimumFocusDistanceMm: 200))

        // Startup grace window stays >= 360ms at 60/120/240fps and relaxes up to ~533ms at 15fps.
        let grace60 = pointFocusStartupGraceSeconds(nominalFps: 60)
        XCTAssertEqual(grace60, 0.36, accuracy: 1e-6)
        XCTAssertEqual(pointFocusStartupGraceSeconds(nominalFps: 240), 0.36, accuracy: 1e-6)
        XCTAssertEqual(pointFocusStartupGraceSeconds(nominalFps: 15), 8.0 / 15.0, accuracy: 1e-6)
        XCTAssertEqual(pointFocusStartupGraceSeconds(nominalFps: 0), 8.0 / 15.0, accuracy: 1e-6)

        // 1. Regression for premature abort: while focusMode is still .autoFocus (!deviceFocusLocked)
        //    and no motor adjustment has been seen yet, wait up to 0.75s so slow ISP startup never
        //    freezes a stale pre-click lens position.
        for elapsed in [0.045, 0.180, 0.360, 0.540, 0.700] {
            XCTAssertEqual(
                evaluatePointFocusConvergence(
                    isAdjustingNow: false,
                    sawAdjusting: false,
                    deviceFocusLocked: false,
                    elapsedSec: elapsed,
                    sinceAdjustingEndedSec: nil,
                    lensPositionDelta: 0.0,
                    minStartupSettleSec: grace60
                ),
                .keepWaiting
            )
        }

        // 2. Normal scan observed: while adjusting, wait until timeout; after scan ends, wait for
        //    post-scan settle (>= 40ms), mode confirmation (deviceFocusLocked or >= 120ms quiet),
        //    and stable lensPosition (delta <= 0.004) before locking.
        XCTAssertEqual(
            evaluatePointFocusConvergence(
                isAdjustingNow: true,
                sawAdjusting: true,
                deviceFocusLocked: false,
                elapsedSec: 0.95,
                sinceAdjustingEndedSec: nil,
                lensPositionDelta: 0.05,
                minStartupSettleSec: grace60
            ),
            .keepWaiting
        )
        XCTAssertEqual(
            evaluatePointFocusConvergence(
                isAdjustingNow: false,
                sawAdjusting: true,
                deviceFocusLocked: true,
                elapsedSec: 0.30,
                sinceAdjustingEndedSec: 0.015,
                lensPositionDelta: 0.001,
                minStartupSettleSec: grace60
            ),
            .keepWaiting
        )
        // Brief mid-sweep pause while focusMode is still .autoFocus (!deviceFocusLocked) must wait.
        XCTAssertEqual(
            evaluatePointFocusConvergence(
                isAdjustingNow: false,
                sawAdjusting: true,
                deviceFocusLocked: false,
                elapsedSec: 0.45,
                sinceAdjustingEndedSec: 0.050,
                lensPositionDelta: 0.001,
                minStartupSettleSec: grace60
            ),
            .keepWaiting
        )
        XCTAssertEqual(
            evaluatePointFocusConvergence(
                isAdjustingNow: false,
                sawAdjusting: true,
                deviceFocusLocked: true,
                elapsedSec: 0.32,
                sinceAdjustingEndedSec: 0.045,
                lensPositionDelta: 0.02,
                minStartupSettleSec: grace60
            ),
            .keepWaiting
        )
        XCTAssertEqual(
            evaluatePointFocusConvergence(
                isAdjustingNow: false,
                sawAdjusting: true,
                deviceFocusLocked: true,
                elapsedSec: 0.365,
                sinceAdjustingEndedSec: 0.045,
                lensPositionDelta: 0.002,
                minStartupSettleSec: grace60
            ),
            .lockCurrentLensPosition
        )

        // 3. Fast KVO-captured pulse (< 45ms) locks once deviceFocusLocked confirms completion.
        XCTAssertEqual(
            evaluatePointFocusConvergence(
                isAdjustingNow: false,
                sawAdjusting: true,
                deviceFocusLocked: true,
                elapsedSec: 0.270,
                sinceAdjustingEndedSec: 0.045,
                lensPositionDelta: 0.001,
                minStartupSettleSec: grace60
            ),
            .lockCurrentLensPosition
        )

        // 4. Target already in focus: fast-locks once AVFoundation flips focusMode to .locked (>= 120ms),
        //    or after 0.75s stationary fallback if focusMode stayed unconfirmed.
        XCTAssertEqual(
            evaluatePointFocusConvergence(
                isAdjustingNow: false,
                sawAdjusting: false,
                deviceFocusLocked: true,
                elapsedSec: 0.180,
                sinceAdjustingEndedSec: nil,
                lensPositionDelta: 0.001,
                minStartupSettleSec: grace60
            ),
            .lockCurrentLensPosition
        )
        XCTAssertEqual(
            evaluatePointFocusConvergence(
                isAdjustingNow: false,
                sawAdjusting: false,
                deviceFocusLocked: false,
                elapsedSec: 0.76,
                sinceAdjustingEndedSec: nil,
                lensPositionDelta: 0.006,
                minStartupSettleSec: grace60
            ),
            .keepWaiting
        )
        XCTAssertEqual(
            evaluatePointFocusConvergence(
                isAdjustingNow: false,
                sawAdjusting: false,
                deviceFocusLocked: false,
                elapsedSec: 0.80,
                sinceAdjustingEndedSec: nil,
                lensPositionDelta: 0.001,
                minStartupSettleSec: grace60
            ),
            .lockCurrentLensPosition
        )

        // 5. Hunting past 2.00s timeout falls back to continuous autofocus (full-stroke sweeps at
        //    1.05..1.80s are allowed to complete cleanly).
        XCTAssertEqual(
            evaluatePointFocusConvergence(
                isAdjustingNow: true,
                sawAdjusting: true,
                deviceFocusLocked: false,
                elapsedSec: 1.60,
                sinceAdjustingEndedSec: nil,
                lensPositionDelta: 0.01,
                minStartupSettleSec: grace60
            ),
            .keepWaiting
        )
        XCTAssertEqual(
            evaluatePointFocusConvergence(
                isAdjustingNow: true,
                sawAdjusting: true,
                deviceFocusLocked: false,
                elapsedSec: 2.00,
                sinceAdjustingEndedSec: nil,
                lensPositionDelta: 0.01,
                minStartupSettleSec: grace60
            ),
            .fallbackContinuousAutoFocus
        )
    }

    func testResolveScannerPreviewAspect() {
        XCTAssertEqual(
            resolveScannerPreviewAspect(displayWidth: 1080, displayHeight: 1440, rotation90: 1),
            0.75,
            accuracy: 1e-6
        )
        XCTAssertEqual(
            resolveScannerPreviewAspect(displayWidth: 1920, displayHeight: 1080, rotation90: 0),
            16.0 / 9.0,
            accuracy: 1e-6
        )
        // Clamps extreme ratios to [0.35, 2.8]
        XCTAssertEqual(
            resolveScannerPreviewAspect(displayWidth: 100, displayHeight: 1000, rotation90: 1),
            0.35,
            accuracy: 1e-6
        )
        XCTAssertEqual(
            resolveScannerPreviewAspect(displayWidth: 4000, displayHeight: 500, rotation90: 0),
            2.8,
            accuracy: 1e-6
        )
        // Fallback when display dimensions are not yet resolved
        XCTAssertEqual(
            resolveScannerPreviewAspect(displayWidth: 0, displayHeight: 0, rotation90: 1),
            9.0 / 16.0,
            accuracy: 1e-6
        )
        XCTAssertEqual(
            resolveScannerPreviewAspect(displayWidth: 0, displayHeight: 0, rotation90: 3),
            9.0 / 16.0,
            accuracy: 1e-6
        )
        XCTAssertEqual(
            resolveScannerPreviewAspect(displayWidth: 0, displayHeight: 0, rotation90: 0),
            16.0 / 9.0,
            accuracy: 1e-6
        )
        XCTAssertEqual(
            resolveScannerPreviewAspect(displayWidth: 0, displayHeight: 0, rotation90: 2),
            16.0 / 9.0,
            accuracy: 1e-6
        )
    }

    func testComputeScannerViewfinderLayout() {
        let pro = computeScannerViewfinderLayout(containerSize: CGSize(width: 393, height: 852))
        XCTAssertEqual(pro.boxRect.width, 244.0, accuracy: 1e-6)
        XCTAssertEqual(pro.boxRect.height, 244.0, accuracy: 1e-6)
        XCTAssertEqual(pro.boxRect.minX, (393.0 - 244.0) * 0.5, accuracy: 1e-6)
        XCTAssertEqual(pro.boxRect.minY, (852.0 - 244.0) * 0.5 - 24.0, accuracy: 1e-6)
        XCTAssertEqual(pro.cornerArmLength, 20.0, accuracy: 1e-6)
        XCTAssertEqual(pro.captionTopY, pro.boxRect.maxY + 22.0, accuracy: 1e-6)

        // Narrower width scales down below 244pt cap (375 * 0.64 = 240)
        let compact = computeScannerViewfinderLayout(containerSize: CGSize(width: 375, height: 667))
        XCTAssertEqual(compact.boxRect.width, 240.0, accuracy: 1e-6)
        XCTAssertEqual(compact.cornerArmLength, 20.0, accuracy: 1e-6)

        // Degenerate zero size stays finite and non-negative
        let zero = computeScannerViewfinderLayout(containerSize: .zero)
        XCTAssertEqual(zero.boxRect, .zero)
        XCTAssertEqual(zero.cornerArmLength, 0.0, accuracy: 1e-6)
    }

    func testShouldTriggerScannerEdgeSwipeBack() {
        // Left-edge steady drag succeeds (including sub-pixel negative startX on curved glass)
        XCTAssertTrue(shouldTriggerScannerEdgeSwipeBack(
            startX: 10, translationWidth: 64, translationHeight: 12, predictedEndWidth: 70
        ))
        XCTAssertTrue(shouldTriggerScannerEdgeSwipeBack(
            startX: -2, translationWidth: 80, translationHeight: -10, predictedEndWidth: 90
        ))
        // Left-edge quick flick succeeds
        XCTAssertTrue(shouldTriggerScannerEdgeSwipeBack(
            startX: 36, translationWidth: 32, translationHeight: 5, predictedEndWidth: 110
        ))
        // Short tap / jitter rejected
        XCTAssertFalse(shouldTriggerScannerEdgeSwipeBack(
            startX: 12, translationWidth: 20, translationHeight: 0, predictedEndWidth: 40
        ))
        // Starting past the 36pt left edge rejected (prevents accidental mid-screen exits)
        XCTAssertFalse(shouldTriggerScannerEdgeSwipeBack(
            startX: 36.1, translationWidth: 120, translationHeight: 0, predictedEndWidth: 180
        ))
        // Vertical or diagonal drag rejected
        XCTAssertFalse(shouldTriggerScannerEdgeSwipeBack(
            startX: 8, translationWidth: 70, translationHeight: 50, predictedEndWidth: 120
        ))
        // Leftward drag rejected
        XCTAssertFalse(shouldTriggerScannerEdgeSwipeBack(
            startX: 10, translationWidth: -80, translationHeight: 0, predictedEndWidth: -120
        ))
        // Non-finite inputs rejected safely
        XCTAssertFalse(shouldTriggerScannerEdgeSwipeBack(
            startX: .nan, translationWidth: 80, translationHeight: 0, predictedEndWidth: 120
        ))
    }

    func testComputeScannerPreviewTransformAndBoundsMatchSensorMapping() {
        // Cross-check all 8 (rotation90, mirrorH) combinations against mapNormalizedTapToSensorPoint:
        // mapping display point (u, v) -> raw sensor (s, t) -> centered transform must recover (u, v).
        let sampleDisplayPoints: [(UInt16, UInt16)] = [
            (2000, 3000),
            (8000, 1500),
            (5000, 5000),
            (1000, 9000),
        ]
        for rot90 in [0, 1, 2, 3] {
            for mirrorH in [false, true] {
                let transform = computeScannerPreviewTransform(rotation90: rot90, mirrorH: mirrorH)
                for (u10000, v10000) in sampleDisplayPoints {
                    let sensor = mapNormalizedTapToSensorPoint(
                        normXX10000: u10000,
                        normYX10000: v10000,
                        basePortraitRotation90: rot90,
                        rotationAdjustmentDegrees: 0,
                        mirrorHorizontal: mirrorH
                    )
                    let centeredRaw = CGPoint(x: sensor.x - 0.5, y: sensor.y - 0.5)
                    let centeredDisplay = centeredRaw.applying(transform)
                    XCTAssertEqual(centeredDisplay.x + 0.5, CGFloat(u10000) / 10_000.0, accuracy: 1e-6)
                    XCTAssertEqual(centeredDisplay.y + 0.5, CGFloat(v10000) / 10_000.0, accuracy: 1e-6)
                }
            }
        }

        // Negative and >3 rotations normalize identically
        XCTAssertEqual(
            computeScannerPreviewTransform(rotation90: -1, mirrorH: false),
            computeScannerPreviewTransform(rotation90: 3, mirrorH: false)
        )
        XCTAssertEqual(
            computeScannerPreviewTransform(rotation90: 5, mirrorH: true),
            computeScannerPreviewTransform(rotation90: 1, mirrorH: true)
        )

        // Odd quarter-turns swap container width/height so resizeAspect matches rotated bounds
        XCTAssertEqual(
            computeScannerPreviewLayerBounds(containerSize: CGSize(width: 393, height: 699), rotation90: 1),
            CGRect(x: 0, y: 0, width: 699, height: 393)
        )
        XCTAssertEqual(
            computeScannerPreviewLayerBounds(containerSize: CGSize(width: 393, height: 699), rotation90: 3),
            CGRect(x: 0, y: 0, width: 699, height: 393)
        )
        XCTAssertEqual(
            computeScannerPreviewLayerBounds(containerSize: CGSize(width: 393, height: 699), rotation90: 0),
            CGRect(x: 0, y: 0, width: 393, height: 699)
        )
        XCTAssertEqual(
            computeScannerPreviewLayerBounds(containerSize: CGSize(width: 393, height: 699), rotation90: 2),
            CGRect(x: 0, y: 0, width: 393, height: 699)
        )
        XCTAssertEqual(
            computeScannerPreviewLayerBounds(containerSize: CGSize(width: -10, height: -5), rotation90: 1),
            .zero
        )
    }

    func testShouldSkipCapturePipelineApply() {
        // Opening/closing local scanner while desktop .live is already healthy skips redundant reconfigure.
        XCTAssertTrue(shouldSkipCapturePipelineApply(
            previousMode: .live, previousEpoch: 7, previousEmitTrack: true,
            nextMode: .live, nextEpoch: 7, nextEmitTrack: true,
            sessionRunning: true, hasInput: true, hasEncoder: true, hasActiveTrack: true
        ))
        // Unchanged local preview without host track skips only when session & input are live
        // AND no stale hardware encoder or client track remains open.
        XCTAssertTrue(shouldSkipCapturePipelineApply(
            previousMode: .live, previousEpoch: 7, previousEmitTrack: false,
            nextMode: .live, nextEpoch: 7, nextEmitTrack: false,
            sessionRunning: true, hasInput: true, hasEncoder: false, hasActiveTrack: false
        ))
        XCTAssertFalse(shouldSkipCapturePipelineApply(
            previousMode: .live, previousEpoch: 7, previousEmitTrack: false,
            nextMode: .live, nextEpoch: 7, nextEmitTrack: false,
            sessionRunning: true, hasInput: true, hasEncoder: true, hasActiveTrack: false
        ))
        XCTAssertFalse(shouldSkipCapturePipelineApply(
            previousMode: .live, previousEpoch: 7, previousEmitTrack: false,
            nextMode: .live, nextEpoch: 7, nextEmitTrack: false,
            sessionRunning: true, hasInput: true, hasEncoder: false, hasActiveTrack: true
        ))
        // Unchanged standby skips only when session, encoder, and track are all stopped.
        XCTAssertTrue(shouldSkipCapturePipelineApply(
            previousMode: .standby, previousEpoch: 7, previousEmitTrack: false,
            nextMode: .standby, nextEpoch: 7, nextEmitTrack: false,
            sessionRunning: false, hasInput: false, hasEncoder: false, hasActiveTrack: false
        ))
        XCTAssertFalse(shouldSkipCapturePipelineApply(
            previousMode: .standby, previousEpoch: 7, previousEmitTrack: false,
            nextMode: .standby, nextEpoch: 7, nextEmitTrack: false,
            sessionRunning: true, hasInput: true, hasEncoder: false, hasActiveTrack: false
        ))
        // Any change in mode, epoch, or emitTrack must reconfigure.
        XCTAssertFalse(shouldSkipCapturePipelineApply(
            previousMode: .live, previousEpoch: 7, previousEmitTrack: false,
            nextMode: .standby, nextEpoch: 7, nextEmitTrack: false,
            sessionRunning: true, hasInput: true, hasEncoder: false, hasActiveTrack: false
        ))
        XCTAssertFalse(shouldSkipCapturePipelineApply(
            previousMode: .live, previousEpoch: 7, previousEmitTrack: true,
            nextMode: .live, nextEpoch: 8, nextEmitTrack: true,
            sessionRunning: true, hasInput: true, hasEncoder: true, hasActiveTrack: true
        ))
        XCTAssertFalse(shouldSkipCapturePipelineApply(
            previousMode: .live, previousEpoch: 7, previousEmitTrack: false,
            nextMode: .live, nextEpoch: 7, nextEmitTrack: true,
            sessionRunning: true, hasInput: true, hasEncoder: false, hasActiveTrack: false
        ))
        // Interrupted session or invalidated track/encoder must never skip recovery.
        XCTAssertFalse(shouldSkipCapturePipelineApply(
            previousMode: .live, previousEpoch: 7, previousEmitTrack: true,
            nextMode: .live, nextEpoch: 7, nextEmitTrack: true,
            sessionRunning: false, hasInput: true, hasEncoder: true, hasActiveTrack: true
        ))
        XCTAssertFalse(shouldSkipCapturePipelineApply(
            previousMode: .live, previousEpoch: 7, previousEmitTrack: true,
            nextMode: .live, nextEpoch: 7, nextEmitTrack: true,
            sessionRunning: true, hasInput: true, hasEncoder: true, hasActiveTrack: false
        ))
    }

    func testMakeImmediatePreviewSampleBufferSetsDisplayImmediatelyWithoutMutatingSource() throws {
        var pixelBufferOut: CVPixelBuffer?
        XCTAssertEqual(
            CVPixelBufferCreate(
                kCFAllocatorDefault,
                16,
                16,
                kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                nil,
                &pixelBufferOut
            ),
            kCVReturnSuccess
        )
        let pixelBuffer = try XCTUnwrap(pixelBufferOut)

        var formatDescOut: CMVideoFormatDescription?
        XCTAssertEqual(
            CMVideoFormatDescriptionCreateForImageBuffer(
                allocator: kCFAllocatorDefault,
                imageBuffer: pixelBuffer,
                formatDescriptionOut: &formatDescOut
            ),
            noErr
        )
        let formatDesc = try XCTUnwrap(formatDescOut)

        var timing = CMSampleTimingInfo(
            duration: CMTime(value: 1, timescale: 60),
            presentationTimeStamp: CMTime(value: 100, timescale: 60),
            decodeTimeStamp: .invalid
        )
        var sampleBufferOut: CMSampleBuffer?
        XCTAssertEqual(
            CMSampleBufferCreateReadyWithImageBuffer(
                allocator: kCFAllocatorDefault,
                imageBuffer: pixelBuffer,
                formatDescription: formatDesc,
                sampleTiming: &timing,
                sampleBufferOut: &sampleBufferOut
            ),
            noErr
        )
        let sourceBuffer = try XCTUnwrap(sampleBufferOut)
        XCTAssertFalse(isSampleBufferMarkedDisplayImmediately(sourceBuffer))

        // Case 1: Source buffer starts without a sample-attachments array.
        let copyWithoutPreexistingAttachments = try XCTUnwrap(
            makeImmediatePreviewSampleBuffer(sourceBuffer)
        )
        XCTAssertTrue(isSampleBufferMarkedDisplayImmediately(copyWithoutPreexistingAttachments))
        XCTAssertFalse(isSampleBufferMarkedDisplayImmediately(sourceBuffer))
        XCTAssertTrue(CMSampleBufferGetImageBuffer(copyWithoutPreexistingAttachments) === pixelBuffer)

        // Case 2: Source buffer already carries a sample-attachments dictionary (like AVCaptureVideoDataOutput).
        _ = CMSampleBufferGetSampleAttachmentsArray(sourceBuffer, createIfNecessary: true)
        let copyWithPreexistingAttachments = try XCTUnwrap(
            makeImmediatePreviewSampleBuffer(sourceBuffer)
        )
        XCTAssertTrue(isSampleBufferMarkedDisplayImmediately(copyWithPreexistingAttachments))
        XCTAssertFalse(isSampleBufferMarkedDisplayImmediately(sourceBuffer))
        XCTAssertTrue(CMSampleBufferGetImageBuffer(copyWithPreexistingAttachments) === pixelBuffer)

        // Case 3: Zero-allocation HEVC sync-frame attachment check (`isHevcSampleBufferKeyframe`)
        XCTAssertTrue(isHevcSampleBufferKeyframe(sourceBuffer))
        if let attachments = CMSampleBufferGetSampleAttachmentsArray(sourceBuffer, createIfNecessary: true),
           CFArrayGetCount(attachments) > 0,
           let rawDict = CFArrayGetValueAtIndex(attachments, 0)
        {
            let dict = unsafeBitCast(rawDict, to: CFMutableDictionary.self)
            let notSyncKey: CFString = kCMSampleAttachmentKey_NotSync
            CFDictionarySetValue(
                dict,
                Unmanaged.passUnretained(notSyncKey).toOpaque(),
                Unmanaged.passUnretained(kCFBooleanTrue).toOpaque()
            )
            XCTAssertFalse(isHevcSampleBufferKeyframe(sourceBuffer))
            CFDictionarySetValue(
                dict,
                Unmanaged.passUnretained(notSyncKey).toOpaque(),
                Unmanaged.passUnretained(kCFBooleanFalse).toOpaque()
            )
            XCTAssertTrue(isHevcSampleBufferKeyframe(sourceBuffer))
        }
    }

    func testReduceIosControllerEventStorageFullZeroUnackedStartsHysteresisImmediately() {
        let initial = IosControllerEventState(
            hostRequestedMode: .record,
            activeCaptureMode: .record,
            epoch: 7,
            isPaired: true,
            postStopDraining: true,
            statusMessage: ""
        )

        let transition = reduceIosControllerEvent(
            state: initial,
            event: .storageFull(epoch: 7, unackedFrames: 0)
        )
        XCTAssertTrue(transition.handled)
        XCTAssertEqual(transition.state.hostRequestedMode, .standby)
        XCTAssertEqual(transition.state.activeCaptureMode, .standby)
        XCTAssertFalse(transition.state.postStopDraining)
        XCTAssertEqual(transition.state.statusMessage, iosStorageFullStatusMessage)
        XCTAssertTrue(transition.invalidateClientTrack)
        XCTAssertEqual(transition.postStopDrainFallbackAction, .cancel)
        XCTAssertEqual(transition.cellularHysteresisAction, .start)
        XCTAssertTrue(transition.endDrainBackgroundTask)
        XCTAssertTrue(transition.syncCapturePipeline)
        XCTAssertTrue(transition.syncCellularStandby)

        // 5G hot-standby stays on during post-stop hysteresis, then disables cleanly once expired.
        XCTAssertTrue(shouldEnableCellularHotStandby(
            mode: transition.state.activeCaptureMode,
            isPaired: transition.state.isPaired,
            postStopDraining: transition.state.postStopDraining,
            holdHysteresisActive: true
        ))
        XCTAssertFalse(shouldEnableCellularHotStandby(
            mode: transition.state.activeCaptureMode,
            isPaired: transition.state.isPaired,
            postStopDraining: transition.state.postStopDraining,
            holdHysteresisActive: false
        ))

        // Unpaired storage-full cancels fallback and hysteresis and never enables 5G standby.
        let unpaired = IosControllerEventState(
            hostRequestedMode: .record,
            activeCaptureMode: .record,
            epoch: 7,
            isPaired: false,
            postStopDraining: true,
            statusMessage: ""
        )
        let unpairedTx = reduceIosControllerEvent(
            state: unpaired,
            event: .storageFull(epoch: 0, unackedFrames: 10)
        )
        XCTAssertTrue(unpairedTx.handled)
        XCTAssertFalse(unpairedTx.state.postStopDraining)
        XCTAssertEqual(unpairedTx.postStopDrainFallbackAction, .cancel)
        XCTAssertEqual(unpairedTx.cellularHysteresisAction, .cancel)
        XCTAssertTrue(unpairedTx.endDrainBackgroundTask)
        XCTAssertFalse(shouldEnableCellularHotStandby(
            mode: unpairedTx.state.activeCaptureMode,
            isPaired: unpairedTx.state.isPaired,
            postStopDraining: unpairedTx.state.postStopDraining,
            holdHysteresisActive: false
        ))

        // Mismatched epoch or non-record mode is ignored without mutating state.
        let wrongEpochTx = reduceIosControllerEvent(
            state: initial,
            event: .storageFull(epoch: 99, unackedFrames: 0)
        )
        XCTAssertFalse(wrongEpochTx.handled)
        XCTAssertEqual(wrongEpochTx.state, initial)

        let liveState = IosControllerEventState(
            hostRequestedMode: .live,
            activeCaptureMode: .live,
            epoch: 7,
            isPaired: true,
            postStopDraining: false,
            statusMessage: ""
        )
        let liveTx = reduceIosControllerEvent(
            state: liveState,
            event: .storageFull(epoch: 7, unackedFrames: 0)
        )
        XCTAssertFalse(liveTx.handled)
        XCTAssertEqual(liveTx.state, liveState)
    }

    func testReduceIosControllerEventStorageFullWithUnackedDefersHysteresisUntilDrainCompletes() {
        let initial = IosControllerEventState(
            hostRequestedMode: .record,
            activeCaptureMode: .record,
            epoch: 12,
            isPaired: true,
            postStopDraining: false,
            statusMessage: ""
        )

        // When unacked frames remain on storageFull, hysteresis MUST NOT start prematurely;
        // postStopDraining holds 5G open and arms the 5s fallback guard.
        let fullTx = reduceIosControllerEvent(
            state: initial,
            event: .storageFull(epoch: 12, unackedFrames: 24)
        )
        XCTAssertTrue(fullTx.handled)
        XCTAssertEqual(fullTx.state.hostRequestedMode, .standby)
        XCTAssertEqual(fullTx.state.activeCaptureMode, .standby)
        XCTAssertTrue(fullTx.state.postStopDraining)
        XCTAssertEqual(fullTx.state.statusMessage, iosStorageFullStatusMessage)
        XCTAssertTrue(fullTx.invalidateClientTrack)
        XCTAssertEqual(fullTx.postStopDrainFallbackAction, .start)
        XCTAssertEqual(fullTx.cellularHysteresisAction, .cancel)
        XCTAssertFalse(fullTx.endDrainBackgroundTask)

        // 5G standby stays active strictly via postStopDraining while unacked frames drain.
        XCTAssertTrue(shouldEnableCellularHotStandby(
            mode: fullTx.state.activeCaptureMode,
            isPaired: fullTx.state.isPaired,
            postStopDraining: fullTx.state.postStopDraining,
            holdHysteresisActive: false
        ))

        // Partial drain progress keeps postStopDraining active, keeps 5s fallback armed, and defers 45s hysteresis.
        let progressTx = reduceIosControllerEvent(
            state: fullTx.state,
            event: .backfillDrainStateChanged(active: true, remainingFrames: 5)
        )
        XCTAssertTrue(progressTx.handled)
        XCTAssertTrue(progressTx.state.postStopDraining)
        XCTAssertEqual(progressTx.postStopDrainFallbackAction, .start)
        XCTAssertEqual(progressTx.cellularHysteresisAction, .keep)
        XCTAssertFalse(progressTx.endDrainBackgroundTask)
        XCTAssertTrue(progressTx.syncCellularStandby)

        // Final backfill completion (postStopDraining: true -> false) starts the 45s hysteresis window.
        let doneTx = reduceIosControllerEvent(
            state: progressTx.state,
            event: .backfillDrainStateChanged(active: false, remainingFrames: 0)
        )
        XCTAssertTrue(doneTx.handled)
        XCTAssertFalse(doneTx.state.postStopDraining)
        XCTAssertEqual(doneTx.postStopDrainFallbackAction, .cancel)
        XCTAssertEqual(doneTx.cellularHysteresisAction, .start)
        XCTAssertTrue(doneTx.endDrainBackgroundTask)
        XCTAssertFalse(doneTx.syncCapturePipeline)
        XCTAssertTrue(doneTx.syncCellularStandby)
        XCTAssertTrue(shouldEnableCellularHotStandby(
            mode: doneTx.state.activeCaptureMode,
            isPaired: doneTx.state.isPaired,
            postStopDraining: doneTx.state.postStopDraining,
            holdHysteresisActive: true
        ))
        XCTAssertFalse(shouldEnableCellularHotStandby(
            mode: doneTx.state.activeCaptureMode,
            isPaired: doneTx.state.isPaired,
            postStopDraining: doneTx.state.postStopDraining,
            holdHysteresisActive: false
        ))

        // Repeated backfillDrainStateChanged(active: false, 0) when already false must NOT restart hysteresis.
        let dupDoneTx = reduceIosControllerEvent(
            state: doneTx.state,
            event: .backfillDrainStateChanged(active: false, remainingFrames: 0)
        )
        XCTAssertFalse(dupDoneTx.state.postStopDraining)
        XCTAssertEqual(dupDoneTx.cellularHysteresisAction, .keep)

        // Zero remaining frames clears drain (true -> false) and starts 45s hysteresis even if active flag is still true.
        let zeroRemTx = reduceIosControllerEvent(
            state: progressTx.state,
            event: .backfillDrainStateChanged(active: true, remainingFrames: 0)
        )
        XCTAssertFalse(zeroRemTx.state.postStopDraining)
        XCTAssertEqual(zeroRemTx.cellularHysteresisAction, .start)
        XCTAssertTrue(zeroRemTx.endDrainBackgroundTask)

        var unpairedProgress = doneTx.state
        unpairedProgress.isPaired = false
        let staleUnpairedTx = reduceIosControllerEvent(
            state: unpairedProgress,
            event: .backfillDrainStateChanged(active: true, remainingFrames: 12)
        )
        XCTAssertFalse(staleUnpairedTx.state.postStopDraining)
        XCTAssertEqual(staleUnpairedTx.cellularHysteresisAction, .cancel)
    }

    func testReduceIosControllerEventStopRecordNormalDrainAndDeferredHysteresis() {
        let recording = IosControllerEventState(
            hostRequestedMode: .record,
            activeCaptureMode: .record,
            epoch: 21,
            isPaired: true,
            postStopDraining: false,
            statusMessage: ""
        )

        // 1. Leaving .record -> .live arms postStopDraining + 5s fallback, NEVER starts 45s hysteresis early.
        let stopToLive = reduceIosControllerEvent(
            state: recording,
            event: .setCaptureState(mode: .live, epoch: 22)
        )
        XCTAssertTrue(stopToLive.handled)
        XCTAssertEqual(stopToLive.state.hostRequestedMode, .live)
        XCTAssertEqual(stopToLive.state.epoch, 22)
        XCTAssertTrue(stopToLive.state.postStopDraining)
        XCTAssertEqual(stopToLive.postStopDrainFallbackAction, .start)
        XCTAssertEqual(stopToLive.cellularHysteresisAction, .cancel)
        XCTAssertFalse(stopToLive.endDrainBackgroundTask)
        XCTAssertTrue(stopToLive.syncCapturePipeline)
        XCTAssertTrue(stopToLive.syncCellularStandby)

        // Simulate syncEffectiveCapturePipeline updating activeCaptureMode -> .live.
        var drainingLive = stopToLive.state
        drainingLive.activeCaptureMode = .live

        // 2. Encoder flushes while spool still has unacked frames -> stay draining, keep 5s fallback armed, keep hysteresis off.
        let trackEndedWithBacklog = reduceIosControllerEvent(
            state: drainingLive,
            event: .recordTrackEnded(unackedFrames: 42)
        )
        XCTAssertTrue(trackEndedWithBacklog.handled)
        XCTAssertTrue(trackEndedWithBacklog.state.postStopDraining)
        XCTAssertEqual(trackEndedWithBacklog.postStopDrainFallbackAction, .start)
        XCTAssertEqual(trackEndedWithBacklog.cellularHysteresisAction, .keep)
        XCTAssertFalse(trackEndedWithBacklog.endDrainBackgroundTask)

        // 3. Long-tail backfill finishes (>45s later) -> postStopDraining: true -> false starts full 45s hysteresis now.
        let backfillDone = reduceIosControllerEvent(
            state: trackEndedWithBacklog.state,
            event: .backfillDrainStateChanged(active: false, remainingFrames: 0)
        )
        XCTAssertTrue(backfillDone.handled)
        XCTAssertFalse(backfillDone.state.postStopDraining)
        XCTAssertEqual(backfillDone.postStopDrainFallbackAction, .cancel)
        XCTAssertEqual(backfillDone.cellularHysteresisAction, .start)
        XCTAssertTrue(backfillDone.endDrainBackgroundTask)

        // 4. Re-entering .record clears storage-full banner, closes alignment preview, and cancels both timers.
        var withBanner = backfillDone.state
        withBanner.statusMessage = iosStorageFullStatusMessage
        let reRecord = reduceIosControllerEvent(
            state: withBanner,
            event: .setCaptureState(mode: .record, epoch: 23)
        )
        XCTAssertTrue(reRecord.handled)
        XCTAssertEqual(reRecord.state.hostRequestedMode, .record)
        XCTAssertEqual(reRecord.state.epoch, 23)
        XCTAssertFalse(reRecord.state.postStopDraining)
        XCTAssertEqual(reRecord.state.statusMessage, "")
        XCTAssertTrue(reRecord.closeAlignmentPreview)
        XCTAssertEqual(reRecord.postStopDrainFallbackAction, .cancel)
        XCTAssertEqual(reRecord.cellularHysteresisAction, .cancel)

        // 5. Leaving .record -> .standby when already unpaired never arms drain or hysteresis.
        let unpairedRec = IosControllerEventState(
            hostRequestedMode: .record,
            activeCaptureMode: .record,
            epoch: 23,
            isPaired: false,
            postStopDraining: false,
            statusMessage: ""
        )
        let unpairedStop = reduceIosControllerEvent(
            state: unpairedRec,
            event: .setCaptureState(mode: .standby, epoch: 24)
        )
        XCTAssertFalse(unpairedStop.state.postStopDraining)
        XCTAssertEqual(unpairedStop.postStopDrainFallbackAction, .cancel)
        XCTAssertEqual(unpairedStop.cellularHysteresisAction, .cancel)
        XCTAssertTrue(unpairedStop.endDrainBackgroundTask)
    }

    func testReduceIosControllerEventZeroTrackRecordExitAnd5sFallbackRelease5g() {
        let recording = IosControllerEventState(
            hostRequestedMode: .record,
            activeCaptureMode: .record,
            epoch: 30,
            isPaired: true,
            postStopDraining: false,
            statusMessage: ""
        )

        // Scenario A: Track never opened (e.g. permission denied / encoder init failed / invalidated),
        // pipeline still fires recordTrackEnded(unackedFrames: 0) -> clears drain and starts 45s hysteresis.
        let stopTx = reduceIosControllerEvent(
            state: recording,
            event: .setCaptureState(mode: .standby, epoch: 31)
        )
        var stoppedState = stopTx.state
        stoppedState.activeCaptureMode = .standby

        let zeroTrackEnded = reduceIosControllerEvent(
            state: stoppedState,
            event: .recordTrackEnded(unackedFrames: 0)
        )
        XCTAssertTrue(zeroTrackEnded.handled)
        XCTAssertFalse(zeroTrackEnded.state.postStopDraining)
        XCTAssertEqual(zeroTrackEnded.postStopDrainFallbackAction, .cancel)
        XCTAssertEqual(zeroTrackEnded.cellularHysteresisAction, .start)
        XCTAssertTrue(zeroTrackEnded.endDrainBackgroundTask)
        XCTAssertTrue(zeroTrackEnded.syncCellularStandby)
        XCTAssertFalse(shouldEnableCellularHotStandby(
            mode: zeroTrackEnded.state.activeCaptureMode,
            isPaired: zeroTrackEnded.state.isPaired,
            postStopDraining: zeroTrackEnded.state.postStopDraining,
            holdHysteresisActive: false
        ))

        // Scenario B: Even if onRecordTrackEnded never arrived, 5s fallback timeout with 0 unacked frames
        // guarantees postStopDraining clears and 5G releases after hysteresis (never stuck forever).
        let fallbackZero = reduceIosControllerEvent(
            state: stoppedState,
            event: .postStopDrainFallbackTimeout(unackedFrames: 0)
        )
        XCTAssertTrue(fallbackZero.handled)
        XCTAssertFalse(fallbackZero.state.postStopDraining)
        XCTAssertEqual(fallbackZero.postStopDrainFallbackAction, .cancel)
        XCTAssertEqual(fallbackZero.cellularHysteresisAction, .start)
        XCTAssertTrue(fallbackZero.endDrainBackgroundTask)
        XCTAssertTrue(fallbackZero.syncCellularStandby)

        // Scenario C: 5s fallback timeout while real unacked frames are still draining keeps postStopDraining true,
        // re-arms the 5s periodic fallback check, and defers 45s hysteresis; a subsequent timeout observing 0 unacked
        // frames (even if backfillDrainStateChanged was missed/reordered) releases drain and starts 45s hysteresis.
        let fallbackUnacked = reduceIosControllerEvent(
            state: stoppedState,
            event: .postStopDrainFallbackTimeout(unackedFrames: 7)
        )
        XCTAssertTrue(fallbackUnacked.handled)
        XCTAssertTrue(fallbackUnacked.state.postStopDraining)
        XCTAssertEqual(fallbackUnacked.postStopDrainFallbackAction, .start)
        XCTAssertEqual(fallbackUnacked.cellularHysteresisAction, .keep)
        XCTAssertFalse(fallbackUnacked.endDrainBackgroundTask)

        let fallbackRecovered = reduceIosControllerEvent(
            state: fallbackUnacked.state,
            event: .postStopDrainFallbackTimeout(unackedFrames: 0)
        )
        XCTAssertTrue(fallbackRecovered.handled)
        XCTAssertFalse(fallbackRecovered.state.postStopDraining)
        XCTAssertEqual(fallbackRecovered.postStopDrainFallbackAction, .cancel)
        XCTAssertEqual(fallbackRecovered.cellularHysteresisAction, .start)
        XCTAssertTrue(fallbackRecovered.endDrainBackgroundTask)
        XCTAssertTrue(fallbackRecovered.syncCellularStandby)

        // Scenario D: Stale callback while already re-recording is ignored.
        let staleDuringRecord = reduceIosControllerEvent(
            state: recording,
            event: .recordTrackEnded(unackedFrames: 0)
        )
        XCTAssertFalse(staleDuringRecord.handled)
    }

    func testReduceIosControllerEventExclusiveDrainSequencesA_B_CAndGuards() {
        let recording = IosControllerEventState(
            hostRequestedMode: .record,
            activeCaptureMode: .record,
            epoch: 40,
            isPaired: true,
            postStopDraining: false,
            statusMessage: ""
        )

        // Sequence A: RECORD -> SetCaptureState(STANDBY, next_epoch) -> encoder drains + spool drains
        // -> BackfillDrainStateChanged(false) -> SetCaptureState(LIVE, next_epoch).
        let stopToStandby = reduceIosControllerEvent(
            state: recording,
            event: .setCaptureState(mode: .standby, epoch: 41)
        )
        XCTAssertTrue(stopToStandby.handled)
        XCTAssertEqual(stopToStandby.state.hostRequestedMode, .standby)
        XCTAssertEqual(stopToStandby.state.epoch, 41)
        XCTAssertTrue(stopToStandby.state.postStopDraining)
        XCTAssertEqual(stopToStandby.postStopDrainFallbackAction, .start)
        XCTAssertEqual(stopToStandby.cellularHysteresisAction, .cancel)
        XCTAssertFalse(stopToStandby.endDrainBackgroundTask)
        XCTAssertTrue(stopToStandby.syncCapturePipeline)
        XCTAssertTrue(stopToStandby.syncCellularStandby)

        // Simulate syncEffectiveCapturePipeline resolving STANDBY (0% encode load while draining).
        let standbyPipeline = resolveEffectivePipelineTarget(
            isConnected: true,
            isPaired: true,
            isUnpaired: false,
            hostRequestedMode: stopToStandby.state.hostRequestedMode,
            isAlignmentPreviewActive: false
        )
        XCTAssertEqual(standbyPipeline.activeCaptureMode, .standby)
        var standbyDraining = stopToStandby.state
        standbyDraining.activeCaptureMode = standbyPipeline.activeCaptureMode

        // 5G cellular hot-standby stays ON during STANDBY exclusive drain.
        XCTAssertTrue(shouldEnableCellularHotStandby(
            mode: standbyDraining.activeCaptureMode,
            isPaired: standbyDraining.isPaired,
            postStopDraining: standbyDraining.postStopDraining,
            holdHysteresisActive: false
        ))

        // Encoder drains & TrackEnded reports 36 unacked frames -> stays draining, re-arms 5s guard.
        let trackEndedPending = reduceIosControllerEvent(
            state: standbyDraining,
            event: .recordTrackEnded(unackedFrames: 36)
        )
        XCTAssertTrue(trackEndedPending.handled)
        XCTAssertTrue(trackEndedPending.state.postStopDraining)
        XCTAssertEqual(trackEndedPending.postStopDrainFallbackAction, .start)
        XCTAssertEqual(trackEndedPending.cellularHysteresisAction, .keep)
        XCTAssertFalse(trackEndedPending.endDrainBackgroundTask)

        // Mid-drain reconnect in STANDBY preserves pairing, STANDBY mode, and postStopDraining.
        let midDrainDrop = reduceIosConnectionChanged(
            phase: .reconnecting,
            previousHostId: "host-a",
            nextHostId: "",
            clientReportsPaired: true,
            currentRequestedMode: trackEndedPending.state.hostRequestedMode
        )
        XCTAssertTrue(midDrainDrop.isPaired)
        XCTAssertEqual(midDrainDrop.nextRequestedMode, .standby)
        let reassertStandby = reduceIosControllerEvent(
            state: trackEndedPending.state,
            event: .setCaptureState(mode: .standby, epoch: 41)
        )
        XCTAssertTrue(reassertStandby.state.postStopDraining)
        XCTAssertEqual(reassertStandby.postStopDrainFallbackAction, .keep)
        XCTAssertEqual(reassertStandby.cellularHysteresisAction, .keep)

        // Spool finishes draining -> BackfillDrainStateChanged(false, 0) releases drain & bg task, starts 45s hysteresis.
        let drainComplete = reduceIosControllerEvent(
            state: reassertStandby.state,
            event: .backfillDrainStateChanged(active: false, remainingFrames: 0)
        )
        XCTAssertFalse(drainComplete.state.postStopDraining)
        XCTAssertEqual(drainComplete.postStopDrainFallbackAction, .cancel)
        XCTAssertEqual(drainComplete.cellularHysteresisAction, .start)
        XCTAssertTrue(drainComplete.endDrainBackgroundTask)
        XCTAssertTrue(drainComplete.syncCellularStandby)

        // Host releases camera to LIVE -> pipeline reopens LIVE, hysteresis keeps counting down cleanly.
        let releasedLive = reduceIosControllerEvent(
            state: drainComplete.state,
            event: .setCaptureState(mode: .live, epoch: 41)
        )
        XCTAssertEqual(releasedLive.state.hostRequestedMode, .live)
        XCTAssertFalse(releasedLive.state.postStopDraining)
        XCTAssertEqual(releasedLive.postStopDrainFallbackAction, .keep)
        XCTAssertEqual(releasedLive.cellularHysteresisAction, .keep)
        XCTAssertTrue(releasedLive.syncCapturePipeline)
        let livePipeline = resolveEffectivePipelineTarget(
            isConnected: true,
            isPaired: true,
            isUnpaired: false,
            hostRequestedMode: releasedLive.state.hostRequestedMode,
            isAlignmentPreviewActive: false
        )
        XCTAssertEqual(livePipeline.activeCaptureMode, .live)
        XCTAssertTrue(livePipeline.emitTrack)
        XCTAssertFalse(shouldEnableCellularHotStandby(
            mode: livePipeline.activeCaptureMode,
            isPaired: true,
            postStopDraining: releasedLive.state.postStopDraining,
            holdHysteresisActive: false
        ))

        // Sequence B (60s timeout or manual abandon): SetCaptureState(LIVE) arriving BEFORE BackfillDrainStateChanged(false).
        let liveBeforeAbandon = reduceIosControllerEvent(
            state: trackEndedPending.state,
            event: .setCaptureState(mode: .live, epoch: 41)
        )
        XCTAssertEqual(liveBeforeAbandon.state.hostRequestedMode, .live)
        XCTAssertTrue(liveBeforeAbandon.state.postStopDraining)
        var liveStillDraining = liveBeforeAbandon.state
        liveStillDraining.activeCaptureMode = .live
        let abandonAfterLive = reduceIosControllerEvent(
            state: liveStillDraining,
            event: .backfillDrainStateChanged(active: false, remainingFrames: 0)
        )
        XCTAssertFalse(abandonAfterLive.state.postStopDraining)
        XCTAssertEqual(abandonAfterLive.postStopDrainFallbackAction, .cancel)
        XCTAssertEqual(abandonAfterLive.cellularHysteresisAction, .start)
        XCTAssertTrue(abandonAfterLive.endDrainBackgroundTask)

        // Sequence C (timeout == 0 immediate abandon): ArchiveDrained(40) + SetCaptureState(LIVE, 41).
        let immediateLive = reduceIosControllerEvent(
            state: recording,
            event: .setCaptureState(mode: .live, epoch: 41)
        )
        XCTAssertTrue(immediateLive.state.postStopDraining)
        var immediateLiveActive = immediateLive.state
        immediateLiveActive.activeCaptureMode = .live
        let immediateTrackEnded = reduceIosControllerEvent(
            state: immediateLiveActive,
            event: .recordTrackEnded(unackedFrames: 0)
        )
        XCTAssertFalse(immediateTrackEnded.state.postStopDraining)
        XCTAssertEqual(immediateTrackEnded.postStopDrainFallbackAction, .cancel)
        XCTAssertEqual(immediateTrackEnded.cellularHysteresisAction, .start)
        XCTAssertTrue(immediateTrackEnded.endDrainBackgroundTask)

        // Guard 1: Resuming backfill (postStopDraining: false -> true) during 45s hysteresis cancels stale hysteresis.
        let resumedBackfill = reduceIosControllerEvent(
            state: drainComplete.state,
            event: .backfillDrainStateChanged(active: true, remainingFrames: 12)
        )
        XCTAssertTrue(resumedBackfill.state.postStopDraining)
        XCTAssertEqual(resumedBackfill.cellularHysteresisAction, .cancel)
        XCTAssertEqual(resumedBackfill.postStopDrainFallbackAction, .start)
        XCTAssertFalse(resumedBackfill.endDrainBackgroundTask)

        // Guard 2: Late BackfillDrainStateChanged(active: true) while already in .record MUST NOT latch postStopDraining.
        let lateBackfillDuringRecord = reduceIosControllerEvent(
            state: recording,
            event: .backfillDrainStateChanged(active: true, remainingFrames: 15)
        )
        XCTAssertFalse(lateBackfillDuringRecord.state.postStopDraining)
        XCTAssertEqual(lateBackfillDuringRecord.postStopDrainFallbackAction, .keep)
        XCTAssertEqual(lateBackfillDuringRecord.cellularHysteresisAction, .keep)
        XCTAssertFalse(lateBackfillDuringRecord.endDrainBackgroundTask)
    }

    func testReduceIosControllerEventProtocolVersionMismatchResetsStandbyAndPreservesReason() {
        let initial = IosControllerEventState(
            hostRequestedMode: .record,
            activeCaptureMode: .record,
            epoch: 3,
            isPaired: true,
            postStopDraining: true,
            statusMessage: "old status"
        )
        let mismatchReason = "协议版本不兼容 (桌面端 v4 / 移动端 v3)，请升级客户端"

        let tx = reduceIosControllerEvent(
            state: initial,
            event: .protocolVersionMismatch(reason: mismatchReason)
        )
        XCTAssertTrue(tx.handled)
        XCTAssertEqual(tx.state.hostRequestedMode, .standby)
        XCTAssertEqual(tx.state.activeCaptureMode, .standby)
        XCTAssertFalse(tx.state.postStopDraining)
        XCTAssertEqual(tx.state.statusMessage, mismatchReason)
        XCTAssertFalse(tx.invalidateClientTrack)
        XCTAssertEqual(tx.postStopDrainFallbackAction, .cancel)
        XCTAssertEqual(tx.cellularHysteresisAction, .cancel)
        XCTAssertTrue(tx.endDrainBackgroundTask)
        XCTAssertTrue(tx.syncCapturePipeline)
        XCTAssertTrue(tx.syncCellularStandby)
        XCTAssertFalse(shouldEnableCellularHotStandby(
            mode: tx.state.activeCaptureMode,
            isPaired: tx.state.isPaired,
            postStopDraining: tx.state.postStopDraining,
            holdHysteresisActive: false
        ))
    }

    func testLanDiscoveryPolicyDebounceAndBonjourProbeTimeout() {
        var policy = LanDiscoveryPolicyState(debounceMs: 150)

        // Cold start reconciles immediately without debounce delay.
        XCTAssertEqual(policy.onPathUpdate(nowMs: 1_000), .reconcileImmediately)
        let wifiSnap = LanPathSnapshot(
            defaultPathSatisfied: true,
            usesWiredEthernet: false,
            usesWifi: true,
            usesCellular: false,
            defaultInterfaces: ["en0"],
            defaultLanInterfaces: ["en0"],
            defaultGateways: ["192.168.1.1"],
            wifiLanUp: true,
            wifiLanInterfaces: ["en0"]
        )
        let initialDecision = policy.reconcile(
            snapshot: wifiSnap,
            isStarted: true,
            isConnected: false,
            isLanPath: false
        )
        XCTAssertTrue(initialDecision.forceReportNetworkKind)
        XCTAssertTrue(initialDecision.fingerprintChanged)
        XCTAssertNil(initialDecision.notifyNetworkChangeClearLanAddrs)
        XCTAssertEqual(initialDecision.browserAction, .restart)
        XCTAssertTrue(policy.hasLanPath)

        // Subsequent updates arm 150ms debounce and coalesce until deadline passes.
        XCTAssertEqual(policy.onPathUpdate(nowMs: 1_050), .scheduleDebounce(delayMs: 150))
        XCTAssertFalse(policy.isDebounceDue(nowMs: 1_199))
        XCTAssertTrue(policy.isDebounceDue(nowMs: 1_200))

        // Identical fingerprint produces no network-change notification or browser churn.
        let noopDecision = policy.reconcile(
            snapshot: wifiSnap,
            isStarted: true,
            isConnected: false,
            isLanPath: false
        )
        XCTAssertFalse(noopDecision.forceReportNetworkKind)
        XCTAssertFalse(noopDecision.fingerprintChanged)
        XCTAssertNil(noopDecision.notifyNetworkChangeClearLanAddrs)
        XCTAssertEqual(noopDecision.browserAction, .keep)

        // Cellular-only change while LAN gateway/interfaces stay identical preserves LAN addrs and browser.
        let wifiPlusCell = LanPathSnapshot(
            defaultPathSatisfied: true,
            usesWiredEthernet: false,
            usesWifi: true,
            usesCellular: true,
            defaultInterfaces: ["en0", "pdp_ip0"],
            defaultLanInterfaces: ["en0"],
            defaultGateways: ["192.168.1.1"],
            wifiLanUp: true,
            wifiLanInterfaces: ["en0"]
        )
        let cellChange = policy.reconcile(
            snapshot: wifiPlusCell,
            isStarted: true,
            isConnected: true,
            isLanPath: false
        )
        XCTAssertTrue(cellChange.fingerprintChanged)
        XCTAssertEqual(cellChange.notifyNetworkChangeClearLanAddrs, false)
        XCTAssertEqual(cellChange.browserAction, .keep)

        // Gateway change clears cached LAN addrs and restarts Bonjour when not already on LAN.
        let newRouterSnap = LanPathSnapshot(
            defaultPathSatisfied: true,
            usesWiredEthernet: false,
            usesWifi: true,
            usesCellular: true,
            defaultInterfaces: ["en0", "pdp_ip0"],
            defaultLanInterfaces: ["en0"],
            defaultGateways: ["10.0.0.1"],
            wifiLanUp: true,
            wifiLanInterfaces: ["en0"]
        )
        let routeChanged = policy.reconcile(
            snapshot: newRouterSnap,
            isStarted: true,
            isConnected: true,
            isLanPath: false
        )
        XCTAssertEqual(routeChanged.notifyNetworkChangeClearLanAddrs, true)
        XCTAssertEqual(routeChanged.browserAction, .restart)

        // Losing LAN stops Bonjour and clears cached LAN addrs.
        let cellOnlySnap = LanPathSnapshot(
            defaultPathSatisfied: true,
            usesWiredEthernet: false,
            usesWifi: false,
            usesCellular: true,
            defaultInterfaces: ["pdp_ip0"],
            defaultLanInterfaces: [],
            defaultGateways: [],
            wifiLanUp: false,
            wifiLanInterfaces: []
        )
        let lanLost = policy.reconcile(
            snapshot: cellOnlySnap,
            isStarted: true,
            isConnected: false,
            isLanPath: false
        )
        XCTAssertEqual(lanLost.notifyNetworkChangeClearLanAddrs, true)
        XCTAssertEqual(lanLost.browserAction, .stop)
        XCTAssertFalse(policy.hasLanPath)

        // Bonjour dual-stack probe timeout tracker: bounds probes to 3.0s and rejects stale callbacks.
        var tracker = LanBonjourProbeTracker(timeoutSec: 3.0)
        let keyV4 = LanBonjourProbeKey(serviceId: "host-a", isIPv6: false)
        let keyV6 = LanBonjourProbeKey(serviceId: "host-a", isIPv6: true)
        let pV4 = tracker.beginProbe(for: keyV4, nowSec: 10.0)
        let pV6 = tracker.beginProbe(for: keyV6, nowSec: 10.5)
        XCTAssertNil(pV4.replacedToken)
        XCTAssertEqual(pV4.deadlineSec, 13.0, accuracy: 1e-6)
        XCTAssertEqual(tracker.activeCount, 2)

        // Re-starting IPv4 probe supersedes previous token cleanly.
        let pV4Retry = tracker.beginProbe(for: keyV4, nowSec: 11.0)
        XCTAssertEqual(pV4Retry.replacedToken, pV4.token)
        XCTAssertFalse(tracker.completeProbe(for: keyV4, token: pV4.token))
        XCTAssertFalse(tracker.expireProbe(for: keyV4, token: pV4.token))

        // At t = 13.5, IPv6 probe expires while retried IPv4 (deadline 14.0) stays active.
        let expired = tracker.collectExpiredProbes(nowSec: 13.5)
        XCTAssertEqual(expired, [LanBonjourExpiredProbe(key: keyV6, token: pV6.token)])
        XCTAssertEqual(tracker.activeCount, 1)
        XCTAssertFalse(tracker.completeProbe(for: keyV6, token: pV6.token))

        // Active IPv4 probe completes before deadline; duplicate completion rejected.
        XCTAssertTrue(tracker.completeProbe(for: keyV4, token: pV4Retry.token))
        XCTAssertFalse(tracker.completeProbe(for: keyV4, token: pV4Retry.token))
        XCTAssertEqual(tracker.activeCount, 0)
    }

    func testVideoToolboxRecoveryPolicyDrainAndErrorRecovery() {
        // 1. Encoder lifecycle: first frame forces IDR, PLI cooldown gates rapid duplicates, force bypasses cooldown.
        var lifecycle = VideoToolboxEncoderLifecycleState()
        XCTAssertTrue(lifecycle.canAcceptInputFrame)
        XCTAssertTrue(lifecycle.canDeliverEncodedOutput)
        XCTAssertEqual(
            lifecycle.consumeInputEncodeDecision(),
            VideoToolboxInputEncodeDecision(shouldEncode: true, forceKeyFrame: true)
        )
        XCTAssertEqual(
            lifecycle.consumeInputEncodeDecision(),
            VideoToolboxInputEncodeDecision(shouldEncode: true, forceKeyFrame: false)
        )
        XCTAssertTrue(lifecycle.requestKeyFrame(force: false, nowSec: 10.0))
        XCTAssertFalse(lifecycle.requestKeyFrame(force: false, nowSec: 10.05))
        XCTAssertTrue(lifecycle.requestKeyFrame(force: true, nowSec: 10.06))
        XCTAssertEqual(
            lifecycle.consumeInputEncodeDecision(),
            VideoToolboxInputEncodeDecision(shouldEncode: true, forceKeyFrame: true)
        )

        // 2. Drain stop rejects new camera inputs immediately while keeping output delivery open until finishDrain().
        XCTAssertEqual(lifecycle.beginStop(drain: true), .drainThenInvalidate)
        XCTAssertFalse(lifecycle.canAcceptInputFrame)
        XCTAssertTrue(lifecycle.canDeliverEncodedOutput)
        XCTAssertEqual(
            lifecycle.consumeInputEncodeDecision(),
            VideoToolboxInputEncodeDecision(shouldEncode: false, forceKeyFrame: false)
        )
        // Errors emitted during teardown drain are suppressed.
        XCTAssertEqual(lifecycle.recordEncodeStatus(vtInvalidSessionStatus), .ignore)
        lifecycle.finishDrain()
        XCTAssertFalse(lifecycle.canDeliverEncodedOutput)
        XCTAssertEqual(lifecycle.beginStop(drain: false), .alreadyStopped)

        // 3. Running encoder reports session-invalidated error exactly once (suppresses callback storm).
        var failing = VideoToolboxEncoderLifecycleState()
        XCTAssertEqual(
            failing.recordEncodeStatus(vtInvalidSessionStatus),
            .report(status: vtInvalidSessionStatus, isSessionInvalidated: true)
        )
        XCTAssertEqual(failing.recordEncodeStatus(vtEncoderMalfunctionStatus), .ignore)
        XCTAssertEqual(failing.beginStop(drain: false), .invalidateImmediately)
        XCTAssertFalse(failing.canDeliverEncodedOutput)
        XCTAssertTrue(isVideoToolboxSessionInvalidatedStatus(vtInvalidSessionStatus))
        XCTAssertTrue(isVideoToolboxSessionInvalidatedStatus(vtEncoderMalfunctionStatus))
        XCTAssertTrue(isVideoToolboxSessionInvalidatedStatus(vtEncoderNotAvailableNowStatus))
        XCTAssertTrue(isVideoToolboxSessionInvalidatedStatus(vtEncoderRemovedStatus))
        XCTAssertFalse(isVideoToolboxSessionInvalidatedStatus(0))
        XCTAssertFalse(isVideoToolboxSessionInvalidatedStatus(-12900))

        // 4. Recovery cooldown policy: first active error recovers immediately, rapid repeat backs off to 1.0s ceiling.
        var recovery = VideoToolboxRecoveryPolicy(cooldownSec: 1.0, minDelaySec: 0.1)
        XCTAssertEqual(
            recovery.evaluateError(
                status: vtInvalidSessionStatus,
                isActiveEncoder: false,
                isStandby: false,
                emitTrack: true,
                nowSec: 100.0
            ),
            .ignore
        )
        XCTAssertEqual(
            recovery.evaluateError(
                status: vtInvalidSessionStatus,
                isActiveEncoder: true,
                isStandby: true,
                emitTrack: true,
                nowSec: 100.0
            ),
            .ignore
        )
        XCTAssertEqual(
            recovery.evaluateError(
                status: vtInvalidSessionStatus,
                isActiveEncoder: true,
                isStandby: false,
                emitTrack: true,
                nowSec: 100.0
            ),
            .recoverImmediately(healthCode: "vt_encode_error_-12903")
        )
        // Wait until cooldown has elapsed; delay matches exact remaining cooldown.
        if case let .recoverAfterDelay(delaySec, healthCode) = recovery.evaluateError(
            status: vtEncoderMalfunctionStatus,
            isActiveEncoder: true,
            isStandby: false,
            emitTrack: true,
            nowSec: 100.3
        ) {
            XCTAssertEqual(delaySec, 0.7, accuracy: 1e-6)
            XCTAssertEqual(healthCode, "vt_encode_error_-12911")
        } else {
            XCTFail("expected recoverAfterDelay")
        }
        // Near-boundary retry clamps to minimum delay 0.1s.
        if case let .recoverAfterDelay(delaySec, healthCode) = recovery.evaluateError(
            status: vtEncoderMalfunctionStatus,
            isActiveEncoder: true,
            isStandby: false,
            emitTrack: true,
            nowSec: 100.96
        ) {
            XCTAssertEqual(delaySec, 0.1, accuracy: 1e-6)
            XCTAssertEqual(healthCode, "vt_encode_error_-12911")
        } else {
            XCTFail("expected recoverAfterDelay")
        }
        // Once cooldown elapses, immediate recovery is allowed again.
        XCTAssertEqual(
            recovery.evaluateError(
                status: vtEncoderNotAvailableNowStatus,
                isActiveEncoder: true,
                isStandby: false,
                emitTrack: true,
                nowSec: 101.2
            ),
            .recoverImmediately(healthCode: "vt_encode_error_-12915")
        )
    }
}
