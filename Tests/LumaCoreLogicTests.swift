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

    func testSolveMatchedExposureParams() {
        let bright = solveMatchedExposureParams(
            minExpNs: 100_000, maxExpNs: 33_333_333, minIso: 50, maxIso: 3200,
            aeExposureNs: 1_000_000, aeIso: 100, targetExposureTimeNs: 4_000_000, antibanding: .hz50
        )
        XCTAssertEqual(bright.0, 2_000_000)
        XCTAssertEqual(bright.1, 50, accuracy: 0.01)

        let short = solveMatchedExposureParams(
            minExpNs: 100_000, maxExpNs: 33_333_333, minIso: 50, maxIso: 3200,
            aeExposureNs: 2_000_000, aeIso: 1000, targetExposureTimeNs: 1_000_000, antibanding: .hz50
        )
        XCTAssertEqual(short.0, 1_000_000)
        XCTAssertEqual(short.1, 2000, accuracy: 0.01)

        let dc = solveMatchedExposureParams(
            minExpNs: 100_000, maxExpNs: 33_333_333, minIso: 50, maxIso: 3200,
            aeExposureNs: 10_000_000, aeIso: 3000, targetExposureTimeNs: 3_333_333, antibanding: .off
        )
        XCTAssertEqual(dc.0, 9_375_000)
        XCTAssertEqual(dc.1, 3200, accuracy: 0.5)

        let hz50 = solveMatchedExposureParams(
            minExpNs: 100_000, maxExpNs: 33_333_333, minIso: 50, maxIso: 3200,
            aeExposureNs: 5_000_000, aeIso: 3000, targetExposureTimeNs: 3_333_333, antibanding: .hz50
        )
        XCTAssertEqual(hz50.0, 10_000_000)
        XCTAssertEqual(hz50.1, 1500, accuracy: 0.5)

        let hz60 = solveMatchedExposureParams(
            minExpNs: 100_000, maxExpNs: 33_333_333, minIso: 50, maxIso: 3200,
            aeExposureNs: 5_000_000, aeIso: 3000, targetExposureTimeNs: 3_333_333, antibanding: .hz60
        )
        XCTAssertEqual(hz60.0, 8_333_333)
        XCTAssertEqual(hz60.1, 1800, accuracy: 1.0)

        let dark = solveMatchedExposureParams(
            minExpNs: 100_000, maxExpNs: 33_333_333, minIso: 50, maxIso: 3200,
            aeExposureNs: 20_000_000, aeIso: 10_000, targetExposureTimeNs: 3_333_333, antibanding: .hz50
        )
        XCTAssertEqual(dark.0, 33_333_333)
        XCTAssertEqual(dark.1, 3200, accuracy: 0.01)

        let nonFinite = solveMatchedExposureParams(
            minExpNs: 0, maxExpNs: 33_333_333, minIso: .nan, maxIso: .infinity,
            aeExposureNs: .nan, aeIso: .infinity, targetExposureTimeNs: 3_333_333, antibanding: .hz50
        )
        XCTAssertGreaterThanOrEqual(nonFinite.0, 1)
        XCTAssertLessThanOrEqual(nonFinite.0, 33_333_333)
        XCTAssertTrue(nonFinite.1.isFinite && nonFinite.1 >= 1.0)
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

    func testLiveAndRecordProfilePriorityOrdering() {
        let full12Mp30 = ProfilePriorityKey(
            isFullFrame: true, width: 4032, height: 3024, framesPerSecond: 30,
            constrainedHighSpeed: false, bitrateBps: 25_000_000
        )
        let cropped4k60 = ProfilePriorityKey(
            isFullFrame: false, width: 3840, height: 2160, framesPerSecond: 60,
            constrainedHighSpeed: false, bitrateBps: 20_000_000
        )
        let full4x3_1440_120 = ProfilePriorityKey(
            isFullFrame: true, width: 1920, height: 1440, framesPerSecond: 120,
            constrainedHighSpeed: false, bitrateBps: 24_000_000
        )
        let full4x3_1080_120 = ProfilePriorityKey(
            isFullFrame: true, width: 1440, height: 1080, framesPerSecond: 120,
            constrainedHighSpeed: false, bitrateBps: 18_000_000
        )
        let full4x3_1440_60 = ProfilePriorityKey(
            isFullFrame: true, width: 1920, height: 1440, framesPerSecond: 60,
            constrainedHighSpeed: false, bitrateBps: 12_000_000
        )
        let full4x3_1080_60 = ProfilePriorityKey(
            isFullFrame: true, width: 1440, height: 1080, framesPerSecond: 60,
            constrainedHighSpeed: false, bitrateBps: 10_000_000
        )
        let full4x3_1080_30 = ProfilePriorityKey(
            isFullFrame: true, width: 1440, height: 1080, framesPerSecond: 30,
            constrainedHighSpeed: false, bitrateBps: 6_000_000
        )
        let cropped1080p240 = ProfilePriorityKey(
            isFullFrame: false, width: 1920, height: 1080, framesPerSecond: 240,
            constrainedHighSpeed: false, bitrateBps: 30_000_000
        )

        let liveSorted = [
            full12Mp30,
            cropped4k60,
            full4x3_1440_120,
            full4x3_1080_60,
            full4x3_1440_60,
            full4x3_1080_30,
            cropped1080p240,
        ].sorted(by: ProfilePriorityKey.isHigherLivePriority)

        XCTAssertEqual(liveSorted, [
            full4x3_1080_60,
            full4x3_1440_60,
            full4x3_1080_30,
            full12Mp30,
            cropped4k60,
            full4x3_1440_120,
            cropped1080p240,
        ])

        let recordSorted = [
            full12Mp30,
            cropped4k60,
            full4x3_1440_120,
            full4x3_1080_120,
            full4x3_1440_60,
            full4x3_1080_30,
            cropped1080p240,
        ].sorted(by: ProfilePriorityKey.isHigherRecordPriority)

        XCTAssertEqual(recordSorted, [
            full4x3_1080_120,
            full4x3_1440_120,
            full4x3_1440_60,
            full4x3_1080_30,
            cropped1080p240,
            full12Mp30,
            cropped4k60,
        ])
    }

    func testShouldEnableCellularHotStandby() {
        XCTAssertFalse(shouldEnableCellularHotStandby(
            mode: .standby, isPaired: true, postStopDraining: false
        ))
        XCTAssertFalse(shouldEnableCellularHotStandby(
            mode: .live, isPaired: true, postStopDraining: false
        ))
        XCTAssertTrue(shouldEnableCellularHotStandby(
            mode: .record, isPaired: true, postStopDraining: false
        ))
        XCTAssertTrue(shouldEnableCellularHotStandby(
            mode: .standby, isPaired: true, postStopDraining: true
        ))
        XCTAssertTrue(shouldEnableCellularHotStandby(
            mode: .live, isPaired: true, postStopDraining: true
        ))
        XCTAssertFalse(shouldEnableCellularHotStandby(
            mode: .record, isPaired: false, postStopDraining: true
        ))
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

    func testNormalizedRotation90() {
        XCTAssertEqual(normalizedRotation90(adjustmentDegrees: 0), 1)
        XCTAssertEqual(normalizedRotation90(adjustmentDegrees: 90), 2)
        XCTAssertEqual(normalizedRotation90(adjustmentDegrees: 180), 3)
        XCTAssertEqual(normalizedRotation90(adjustmentDegrees: 270), 0)
        XCTAssertEqual(normalizedRotation90(adjustmentDegrees: -90), 0)
        XCTAssertEqual(normalizedRotation90(adjustmentDegrees: -180), 3)
        XCTAssertEqual(normalizedRotation90(adjustmentDegrees: 360), 1)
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
        // Center stays (0.5, 0.5) across all 4 rotations and both mirror settings.
        for deg: Int32 in [0, 90, 180, 270] {
            for mirror in [false, true] {
                let pt = mapNormalizedTapToSensorPoint(
                    normXX10000: 5000,
                    normYX10000: 5000,
                    rotationAdjustmentDegrees: deg,
                    mirrorHorizontal: mirror
                )
                XCTAssertEqual(pt.x, 0.5, accuracy: 1e-6)
                XCTAssertEqual(pt.y, 0.5, accuracy: 1e-6)
            }
        }

        // Asymmetric tap (u = 0.2, v = 0.3) without horizontal mirror across all 4 rotations.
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
                rotationAdjustmentDegrees: deg,
                mirrorHorizontal: false
            )
            XCTAssertEqual(pt.x, expectedX, accuracy: 1e-6)
            XCTAssertEqual(pt.y, expectedY, accuracy: 1e-6)
        }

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
            rotationAdjustmentDegrees: 270,
            mirrorHorizontal: false
        )
        XCTAssertEqual(clampedNoMirror.x, 1.0, accuracy: 1e-6)
        XCTAssertEqual(clampedNoMirror.y, 0.0, accuracy: 1e-6)

        let clampedMirrored = mapNormalizedTapToSensorPoint(
            normXX10000: 15_000,
            normYX10000: 12_000,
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

    func testSelectBestLensId() {
        let full1080p60 = ProfilePriorityKey(
            isFullFrame: true, width: 1920, height: 1440, framesPerSecond: 60,
            constrainedHighSpeed: false, bitrateBps: 12_000_000
        )
        let full1080p120 = ProfilePriorityKey(
            isFullFrame: true, width: 1440, height: 1080, framesPerSecond: 120,
            constrainedHighSpeed: false, bitrateBps: 18_000_000
        )
        let cropped1080p240 = ProfilePriorityKey(
            isFullFrame: false, width: 1920, height: 1080, framesPerSecond: 240,
            constrainedHighSpeed: false, bitrateBps: 25_000_000
        )

        // 1. Full-frame non-wide beats cropped wide.
        XCTAssertEqual(
            selectBestLensId(
                candidates: [
                    LensCandidateRankInput(lensId: "wide", bestRecordProfile: cropped1080p240),
                    LensCandidateRankInput(lensId: "ultra", bestRecordProfile: full1080p120),
                ],
                preferredWideLensId: "wide"
            ),
            "ultra"
        )

        // 2. Wide wins full-frame tie even when another lens has higher-fps full-frame profile.
        XCTAssertEqual(
            selectBestLensId(
                candidates: [
                    LensCandidateRankInput(lensId: "ultra", bestRecordProfile: full1080p120),
                    LensCandidateRankInput(lensId: "wide", bestRecordProfile: full1080p60),
                ],
                preferredWideLensId: "wide"
            ),
            "wide"
        )

        // 3. ProfilePriorityKey.isHigherRecordPriority breaks ties when neither candidate is preferredWideLensId.
        XCTAssertEqual(
            selectBestLensId(
                candidates: [
                    LensCandidateRankInput(lensId: "tele", bestRecordProfile: full1080p60),
                    LensCandidateRankInput(lensId: "ultra", bestRecordProfile: full1080p120),
                ],
                preferredWideLensId: "wide"
            ),
            "ultra"
        )

        // 4. Non-nil bestRecordProfile beats nil profile.
        XCTAssertEqual(
            selectBestLensId(
                candidates: [
                    LensCandidateRankInput(lensId: "tele", bestRecordProfile: nil),
                    LensCandidateRankInput(lensId: "ultra", bestRecordProfile: cropped1080p240),
                ],
                preferredWideLensId: "wide"
            ),
            "ultra"
        )

        // 5. Empty candidates falls back to preferredWideLensId or "".
        XCTAssertEqual(selectBestLensId(candidates: [], preferredWideLensId: "wide"), "wide")
        XCTAssertEqual(selectBestLensId(candidates: [], preferredWideLensId: nil), "")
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
                clearPostStopDraining: false,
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
                clearPostStopDraining: false,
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

        // 4. Unpaired resets all pairing/drain/track state cleanly.
        let unpaired = reduceIosConnectionChanged(
            phase: .unpaired,
            previousHostId: "host-endpoint-b",
            nextHostId: "",
            clientReportsPaired: false,
            currentRequestedMode: .record
        )
        XCTAssertEqual(
            unpaired,
            IosConnectionTransition(
                boundHostId: "",
                isPaired: false,
                clearPostStopDraining: true,
                nextRequestedMode: .standby,
                invalidateClientTrack: true,
                clearNormalStatusMessage: false
            )
        )
    }

    func testIosZeroPollingTelemetryPolicyAndDisplayFormatters() {
        // Collapsed & no preview -> zero UI polling
        XCTAssertFalse(shouldPollIosUiTelemetry(
            isInBackground: false, isBlackoutActive: false,
            isDetailsExpanded: false, isAlignmentPreviewActive: false
        ))
        // Expanded details or active preview -> UI polling active
        XCTAssertTrue(shouldPollIosUiTelemetry(
            isInBackground: false, isBlackoutActive: false,
            isDetailsExpanded: true, isAlignmentPreviewActive: false
        ))
        XCTAssertTrue(shouldPollIosUiTelemetry(
            isInBackground: false, isBlackoutActive: false,
            isDetailsExpanded: false, isAlignmentPreviewActive: true
        ))
        // Blackout or background stops UI polling even if details expanded
        XCTAssertFalse(shouldPollIosUiTelemetry(
            isInBackground: false, isBlackoutActive: true,
            isDetailsExpanded: true, isAlignmentPreviewActive: true
        ))
        XCTAssertFalse(shouldPollIosUiTelemetry(
            isInBackground: true, isBlackoutActive: false,
            isDetailsExpanded: true, isAlignmentPreviewActive: true
        ))
        // Telemetry task still runs in background while draining post-stop buffer
        XCTAssertTrue(shouldRunIosTelemetryTask(
            isInBackground: true, isBlackoutActive: false,
            isDetailsExpanded: false, isAlignmentPreviewActive: false,
            postStopDraining: true, hasDrainBackgroundTask: false
        ))
        XCTAssertFalse(shouldRunIosTelemetryTask(
            isInBackground: false, isBlackoutActive: false,
            isDetailsExpanded: false, isAlignmentPreviewActive: false,
            postStopDraining: false, hasDrainBackgroundTask: false
        ))

        // Display formatters match Carbon Slate specification
        XCTAssertEqual(formatIosLatencyText(isDisconnected: true, srttUs: 2_800), "--")
        XCTAssertEqual(formatIosLatencyText(isDisconnected: false, srttUs: 0), "--")
        XCTAssertEqual(formatIosLatencyText(isDisconnected: false, srttUs: 2_800), "2.8 ms")

        XCTAssertEqual(
            formatIosSpecText(
                activeResolutionLabel: "", activeCaptureMode: .standby,
                isAlignmentPreviewActive: false, actualFpsX10: 0, nominalFps: 0, bitrateBps: 0
            ),
            "休眠中"
        )
        XCTAssertEqual(
            formatIosSpecText(
                activeResolutionLabel: "720×960", activeCaptureMode: .live,
                isAlignmentPreviewActive: false, actualFpsX10: 300, nominalFps: 30, bitrateBps: 2_400_000
            ),
            "720×960 · 30fps · 2.4M"
        )
        XCTAssertEqual(
            formatIosSpecText(
                activeResolutionLabel: "1080×1440", activeCaptureMode: .record,
                isAlignmentPreviewActive: false, actualFpsX10: 1200, nominalFps: 120, bitrateBps: 12_000_000
            ),
            "1080×1440 · 120fps · 12.0M"
        )
        XCTAssertEqual(
            formatIosSpecText(
                activeResolutionLabel: "960×1280", activeCaptureMode: .standby,
                isAlignmentPreviewActive: true, actualFpsX10: 0, nominalFps: 30, bitrateBps: 0
            ),
            "960×1280 · 30fps"
        )

        XCTAssertEqual(
            formatIosQueueText(activeCaptureMode: .standby, unackedFrames: 0, ramBufferBytes: 0),
            "空闲 · 0 / 4 MB"
        )
        XCTAssertEqual(
            formatIosQueueText(activeCaptureMode: .live, unackedFrames: 0, ramBufferBytes: 0),
            "0 帧 · 0 / 4 MB"
        )
        XCTAssertEqual(
            formatIosQueueText(activeCaptureMode: .record, unackedFrames: 2, ramBufferBytes: 2 * 1024 * 1024),
            "2 帧 · 2 / 16 MB"
        )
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
}
