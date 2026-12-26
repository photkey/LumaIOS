import AVFoundation
import LumaCore
import SwiftUI
import UIKit

enum LumaPalette {
    // Pure OLED Void (Proposal B)
    static let bgRoot = Color.black
    static let bgCodePill = Color(red: 0x0D / 255.0, green: 0x0D / 255.0, blue: 0x11 / 255.0)
    static let bgCopy = Color(red: 0x16 / 255.0, green: 0x16 / 255.0, blue: 0x1C / 255.0)
    static let bgCopied = Color(red: 0x13 / 255.0, green: 0x25 / 255.0, blue: 0x1B / 255.0)
    static let bgDockScan = Color(red: 0x12 / 255.0, green: 0x12 / 255.0, blue: 0x17 / 255.0)
    static let bgDockSleep = Color(red: 0x19 / 255.0, green: 0x1B / 255.0, blue: 0x2B / 255.0)
    static let bgModal = Color(red: 0x12 / 255.0, green: 0x12 / 255.0, blue: 0x17 / 255.0)
    static let bgModalKv = Color(red: 0x0B / 255.0, green: 0x0B / 255.0, blue: 0x0E / 255.0)
    static let bgReject = Color(red: 0x18 / 255.0, green: 0x18 / 255.0, blue: 0x1F / 255.0)
    static let bgErrorSurface = Color(red: 0x1F / 255.0, green: 0x12 / 255.0, blue: 0x16 / 255.0)

    static let borderCodePill = Color(red: 0x1B / 255.0, green: 0x1B / 255.0, blue: 0x22 / 255.0)
    static let borderCopy = Color(red: 0x27 / 255.0, green: 0x27 / 255.0, blue: 0x34 / 255.0)
    static let borderCopied = Color(red: 0x22 / 255.0, green: 0x54 / 255.0, blue: 0x3D / 255.0)
    static let borderDockScan = Color(red: 0x23 / 255.0, green: 0x23 / 255.0, blue: 0x2E / 255.0)
    static let borderDockSleep = Color(red: 0x30 / 255.0, green: 0x34 / 255.0, blue: 0x52 / 255.0)
    static let borderModal = Color(red: 0x2A / 255.0, green: 0x2A / 255.0, blue: 0x36 / 255.0)
    static let borderModalKv = Color(red: 0x20 / 255.0, green: 0x20 / 255.0, blue: 0x2A / 255.0)
    static let borderError = Color(red: 0x5C / 255.0, green: 0x24 / 255.0, blue: 0x30 / 255.0)

    static let hairline = Color(red: 0x15 / 255.0, green: 0x15 / 255.0, blue: 0x1A / 255.0)

    static let textHeading = Color(red: 0xE4 / 255.0, green: 0xE4 / 255.0, blue: 0xEC / 255.0)
    static let textPrimary = Color(red: 0xF4 / 255.0, green: 0xF4 / 255.0, blue: 0xF8 / 255.0)
    static let textCodeValue = Color(red: 0xCB / 255.0, green: 0xCC / 255.0, blue: 0xD6 / 255.0)
    static let textCodeLabel = Color(red: 0x6C / 255.0, green: 0x6C / 255.0, blue: 0x78 / 255.0)
    static let textSectionLabel = Color(red: 0x5E / 255.0, green: 0x5E / 255.0, blue: 0x6B / 255.0)
    static let textMuted = Color(red: 0x8B / 255.0, green: 0x8B / 255.0, blue: 0x97 / 255.0)
    static let textSubtle = Color(red: 0x71 / 255.0, green: 0x71 / 255.0, blue: 0x7A / 255.0)
    static let textPermSub = Color(red: 0x7E / 255.0, green: 0x7F / 255.0, blue: 0x8E / 255.0)
    static let textReject = Color(red: 0xA1 / 255.0, green: 0xA1 / 255.0, blue: 0xB0 / 255.0)
    static let iconPerm = Color(red: 0x7C / 255.0, green: 0x7D / 255.0, blue: 0x8C / 255.0)

    static let accentIndigo = Color(red: 0xA5 / 255.0, green: 0xB4 / 255.0, blue: 0xFC / 255.0)
    static let accentSleepFg = Color(red: 0xE0 / 255.0, green: 0xE7 / 255.0, blue: 0xFF / 255.0)

    static let allowBg = Color(red: 0x4F / 255.0, green: 0x46 / 255.0, blue: 0xE5 / 255.0)
    static let allowBorder = Color(red: 0x63 / 255.0, green: 0x66 / 255.0, blue: 0xF1 / 255.0)

    static let statusGreen = Color(red: 0x4A / 255.0, green: 0xDE / 255.0, blue: 0x80 / 255.0)
    static let statusAmber = Color(red: 0xFB / 255.0, green: 0xBF / 255.0, blue: 0x24 / 255.0)
    static let statusRed = Color(red: 0xFB / 255.0, green: 0x71 / 255.0, blue: 0x85 / 255.0)

    // Breathing LED hardware presets (highlight / core / edge / outer halo)
    static let ledOffHi = Color(red: 0x64 / 255.0, green: 0x64 / 255.0, blue: 0x72 / 255.0)
    static let ledOffCore = Color(red: 0x42 / 255.0, green: 0x42 / 255.0, blue: 0x4D / 255.0)
    static let ledOffEdge = Color(red: 0x2B / 255.0, green: 0x2B / 255.0, blue: 0x34 / 255.0)

    static let ledAmberHi = Color(red: 0xFD / 255.0, green: 0xE6 / 255.0, blue: 0x8A / 255.0)
    static let ledAmberCore = Color(red: 0xF5 / 255.0, green: 0x9E / 255.0, blue: 0x0B / 255.0)
    static let ledAmberEdge = Color(red: 0xB4 / 255.0, green: 0x53 / 255.0, blue: 0x09 / 255.0)

    static let ledGreenHi = Color(red: 0xA7 / 255.0, green: 0xF3 / 255.0, blue: 0xD0 / 255.0)
    static let ledGreenCore = Color(red: 0x34 / 255.0, green: 0xD3 / 255.0, blue: 0x99 / 255.0)
    static let ledGreenEdge = Color(red: 0x05 / 255.0, green: 0x96 / 255.0, blue: 0x69 / 255.0)

    static let ledRedHi = Color(red: 0xFE / 255.0, green: 0xCD / 255.0, blue: 0xD3 / 255.0)
    static let ledRedCore = Color(red: 0xFB / 255.0, green: 0x71 / 255.0, blue: 0x85 / 255.0)
    static let ledRedEdge = Color(red: 0xE1 / 255.0, green: 0x1D / 255.0, blue: 0x48 / 255.0)

    // Scanner overlay (low-interference sharp square frame)
    static let scannerScrim = Color.black.opacity(0.22)
    static let scannerFrameLine = Color.white.opacity(0.16)
    static let scannerCorner = Color(red: 0x34 / 255.0, green: 0xD3 / 255.0, blue: 0x99 / 255.0).opacity(0.88)
    static let scannerBtnBg = Color(red: 0x0C / 255.0, green: 0x0C / 255.0, blue: 0x10 / 255.0).opacity(0.52)
    static let scannerBtnBorder = Color.white.opacity(0.12)
    static let scannerStealthBg = Color(red: 0x0C / 255.0, green: 0x0C / 255.0, blue: 0x10 / 255.0).opacity(0.36)
    static let scannerStealthBorder = Color.white.opacity(0.08)
    static let scannerStealthIcon = Color.white.opacity(0.62)
    static let scannerHintText = Color.white.opacity(0.78)

    static let blackoutHint = Color(red: 0x30 / 255.0, green: 0x32 / 255.0, blue: 0x3B / 255.0)
    static let blackoutHintTapped = Color(red: 0x54 / 255.0, green: 0x58 / 255.0, blue: 0x66 / 255.0)

    static let radiusPill: CGFloat = 8
    static let radiusMini: CGFloat = 4
    static let radiusBtn: CGFloat = 6
    static let radiusModal: CGFloat = 8
}

struct LumaDashboardView: View {
    let controller: LumaController
    @State private var lensMenuExpanded = false

    private var isRecording: Bool {
        controller.activeCaptureMode == .record
    }

    private var showScanner: Bool {
        controller.isAlignmentPreviewActive
            && controller.cameraAuthStatus == .authorized
            && !isRecording
    }

    private var connLedMode: IosBreathingLedMode {
        let phase: IosConnectionPhase
        switch controller.connState {
        case .connected: phase = .connected
        case .connecting: phase = .connecting
        case .reconnecting: phase = .reconnecting
        case .idle, .unpaired: phase = .idle
        }
        return resolveIosConnectionLedMode(
            phase: phase,
            isUnpaired: controller.connState == .unpaired
        )
    }

    private var runLedMode: IosBreathingLedMode {
        resolveIosRunLedMode(captureMode: controller.activeCaptureMode)
    }

    private var reconnectEnabled: Bool {
        canIosTapReconnect(
            isPaired: controller.isPaired,
            isConnected: controller.connState == .connected
        )
    }

    var body: some View {
        ZStack {
            LumaPalette.bgRoot.ignoresSafeArea()

            if showScanner {
                qrScannerOverlay
            } else {
                mainDashboardContent
            }

            if let req = controller.pendingBindRequest {
                bindConfirmOverlay(req)
            }
        }
        .preferredColorScheme(.dark)
        .onChange(of: showScanner) { _, active in
            if !active {
                lensMenuExpanded = false
            }
        }
    }

    // MARK: - Main Pure-OLED Dashboard

    private var mainDashboardContent: some View {
        VStack(spacing: 0) {
            ScrollView(showsIndicators: false) {
                VStack(alignment: .leading, spacing: 18) {
                    topBar
                    deviceCodePill

                    if !controller.statusMessage.isEmpty {
                        errorBanner(controller.statusMessage)
                    }

                    permissionChecklistSection
                    deviceStatusSection
                }
                .padding(.horizontal, 18)
                .padding(.top, 14)
                .padding(.bottom, 10)
            }

            bottomDock
        }
    }

    private var topBar: some View {
        HStack {
            Text("设备检测")
                .font(.system(size: 18, weight: .semibold))
                .tracking(-0.36)
                .foregroundStyle(LumaPalette.textHeading)

            Spacer()

            Button {
                if reconnectEnabled {
                    controller.connectSavedHost()
                }
            } label: {
                HStack(spacing: 8) {
                    BreathingLedView(mode: connLedMode, stagger: false)
                    BreathingLedView(mode: runLedMode, stagger: true)
                }
                .padding(.horizontal, 2)
                .frame(minHeight: 36)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(!reconnectEnabled)
        }
    }

    private var deviceCodePill: some View {
        let hasCode = !controller.deviceCode.isEmpty
        let copyFg: Color = if controller.copiedFeedback {
            LumaPalette.statusGreen
        } else if hasCode {
            LumaPalette.accentIndigo
        } else {
            LumaPalette.textSubtle
        }

        return Button {
            controller.copyDeviceCodeToClipboard()
        } label: {
            HStack(spacing: 8) {
                HStack(spacing: 8) {
                    Text("设备码")
                        .font(.system(size: 12))
                        .foregroundStyle(LumaPalette.textCodeLabel)
                        .fixedSize()

                    Text(hasCode ? controller.deviceCodeFormatted : "---- ---- ----")
                        .font(.system(size: 17, weight: .regular))
                        .monospacedDigit()
                        .tracking(0.6)
                        .foregroundStyle(hasCode ? LumaPalette.textCodeValue : LumaPalette.textSubtle)
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)
                }

                Spacer(minLength: 8)

                HStack(spacing: 4) {
                    Image(systemName: controller.copiedFeedback ? "checkmark" : "doc.on.doc")
                        .font(.system(size: 10.5, weight: .semibold))
                    Text(controller.copiedFeedback ? "已复制" : "复制")
                        .font(.system(size: 12, weight: .medium))
                }
                .foregroundStyle(copyFg)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(controller.copiedFeedback ? LumaPalette.bgCopied : LumaPalette.bgCopy)
                .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusMini))
                .overlay(
                    RoundedRectangle(cornerRadius: LumaPalette.radiusMini)
                        .stroke(
                            controller.copiedFeedback ? LumaPalette.borderCopied : LumaPalette.borderCopy,
                            lineWidth: 1
                        )
                )
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(LumaPalette.bgCodePill)
            .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusPill))
            .overlay(
                RoundedRectangle(cornerRadius: LumaPalette.radiusPill)
                    .stroke(LumaPalette.borderCodePill, lineWidth: 1)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!hasCode)
    }

    private func errorBanner(_ message: String) -> some View {
        Text(message)
            .font(.system(size: 13))
            .lineSpacing(3)
            .foregroundStyle(LumaPalette.statusRed)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(LumaPalette.bgErrorSurface)
            .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusPill))
            .overlay(
                RoundedRectangle(cornerRadius: LumaPalette.radiusPill)
                    .stroke(LumaPalette.borderError, lineWidth: 1)
            )
    }

    // MARK: - System Permissions Section

    private var permissionChecklistSection: some View {
        let camMeta = cameraPermissionMeta
        let lnMeta = localNetworkPermissionMeta

        return VStack(alignment: .leading, spacing: 0) {
            Text("系统权限")
                .font(.system(size: 12))
                .foregroundStyle(LumaPalette.textSectionLabel)
                .padding(.bottom, 6)

            permissionItemRow(
                iconName: "camera",
                title: "相机权限",
                subText: camMeta.subText,
                statusText: camMeta.statusText,
                statusColor: camMeta.color,
                isGranted: camMeta.isGranted,
                showDivider: true
            ) {
                controller.requestOrOpenCameraPermission(openScannerAfterGrant: false)
            }

            permissionItemRow(
                iconName: "wifi",
                title: "本地网络",
                subText: lnMeta.subText,
                statusText: lnMeta.statusText,
                statusColor: lnMeta.color,
                isGranted: lnMeta.isGranted,
                showDivider: false
            ) {
                controller.openSystemSettings()
            }
        }
    }

    private var cameraPermissionMeta: (statusText: String, color: Color, subText: String?, isGranted: Bool) {
        switch controller.cameraAuthStatus {
        case .authorized:
            return ("已授权", LumaPalette.statusGreen, nil, true)
        case .notDetermined:
            return ("去授权", LumaPalette.statusAmber, "点击授予相机权限，用于扫码对位与画面采集", false)
        case .denied:
            return ("去设置", LumaPalette.statusAmber, "系统相机权限已关闭，请前往设置开启以进行扫码对位与画面采集", false)
        }
    }

    private var localNetworkPermissionMeta: (statusText: String, color: Color, subText: String?, isGranted: Bool) {
        switch controller.localNetworkStatus {
        case .authorized:
            return ("正常", LumaPalette.statusGreen, nil, true)
        case .denied:
            return ("去设置", LumaPalette.statusAmber, "前往系统设置 → 开启「本地网络」，用于局域网自动发现与低延迟直连", false)
        case .pending:
            return ("待检测", LumaPalette.textSubtle, "接入局域网 Wi-Fi 时自动校验，点击可直接打开系统设置查看", false)
        }
    }

    @ViewBuilder
    private func permissionItemRow(
        iconName: String,
        title: String,
        subText: String?,
        statusText: String,
        statusColor: Color,
        isGranted: Bool,
        showDivider: Bool,
        action: @escaping () -> Void
    ) -> some View {
        VStack(spacing: 0) {
            Button {
                if !isGranted {
                    action()
                }
            } label: {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 10) {
                        HStack(spacing: 10) {
                            Image(systemName: iconName)
                                .font(.system(size: 13.5, weight: .regular))
                                .foregroundStyle(LumaPalette.iconPerm)
                                .frame(width: 16, height: 16)

                            Text(title)
                                .font(.system(size: 14, weight: .regular))
                                .foregroundStyle(LumaPalette.textHeading)
                                .lineLimit(1)
                        }

                        Spacer(minLength: 10)

                        HStack(spacing: 3) {
                            if isGranted {
                                Image(systemName: "checkmark")
                                    .font(.system(size: 11, weight: .semibold))
                            }
                            Text(statusText)
                                .font(.system(size: 13, weight: .medium))
                                .lineLimit(1)
                            if !isGranted {
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 10.5, weight: .semibold))
                            }
                        }
                        .foregroundStyle(statusColor)
                    }

                    if let subText, !subText.isEmpty {
                        Text(subText)
                            .font(.system(size: 12))
                            .lineSpacing(4)
                            .foregroundStyle(LumaPalette.textPermSub)
                            .multilineTextAlignment(.leading)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.leading, 26)
                    }
                }
                .frame(minHeight: 48, alignment: .center)
                .padding(.horizontal, 2)
                .padding(.vertical, 12)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(isGranted)

            if showDivider {
                Rectangle()
                    .fill(LumaPalette.hairline)
                    .frame(height: 1)
            }
        }
    }

    // MARK: - Device Status Section (Temperature + Bluetooth Audio Only)

    private var deviceStatusSection: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text("设备状态")
                .font(.system(size: 12))
                .foregroundStyle(LumaPalette.textSectionLabel)
                .padding(.bottom, 6)

            deviceStatusKvRow(
                label: "设备温度",
                value: thermalText,
                valueColor: thermalColor,
                showDivider: true
            )

            deviceStatusKvRow(
                label: "蓝牙音频",
                value: controller.bluetoothAudio ? "已连接" : "未连接",
                valueColor: controller.bluetoothAudio ? LumaPalette.textHeading : LumaPalette.textSubtle,
                showDivider: false
            )
        }
    }

    private func deviceStatusKvRow(
        label: String,
        value: String,
        valueColor: Color,
        showDivider: Bool
    ) -> some View {
        VStack(spacing: 0) {
            HStack {
                Text(label)
                    .font(.system(size: 14))
                    .foregroundStyle(LumaPalette.textMuted)
                Spacer()
                Text(value)
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(valueColor)
                    .lineLimit(1)
            }
            .frame(minHeight: 44)
            .padding(.horizontal, 2)
            .padding(.vertical, 6)

            if showDivider {
                Rectangle()
                    .fill(LumaPalette.hairline)
                    .frame(height: 1)
            }
        }
    }

    // MARK: - Pinned Capsule Bottom Dock (扫码 / 息屏)

    private var bottomDock: some View {
        HStack(spacing: 10) {
            Button {
                controller.toggleAlignmentPreview()
            } label: {
                HStack(spacing: 7) {
                    Image(systemName: "qrcode.viewfinder")
                        .font(.system(size: 14, weight: .medium))
                    Text("扫码")
                        .font(.system(size: 14, weight: .semibold))
                }
                .foregroundStyle(LumaPalette.textHeading)
                .frame(maxWidth: .infinity)
                .frame(height: 44)
                .background(LumaPalette.bgDockScan)
                .clipShape(Capsule())
                .overlay(
                    Capsule()
                        .stroke(LumaPalette.borderDockScan, lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
            .opacity(isRecording ? 0.34 : 1.0)
            .disabled(isRecording)

            Button {
                controller.enterBlackout()
            } label: {
                HStack(spacing: 7) {
                    Image(systemName: "moon")
                        .font(.system(size: 14, weight: .medium))
                    Text("息屏")
                        .font(.system(size: 14, weight: .semibold))
                }
                .foregroundStyle(LumaPalette.accentSleepFg)
                .frame(maxWidth: .infinity)
                .frame(height: 44)
                .background(LumaPalette.bgDockSleep)
                .clipShape(Capsule())
                .overlay(
                    Capsule()
                        .stroke(LumaPalette.borderDockSleep, lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 18)
        .padding(.top, 8)
        .padding(.bottom, 14)
    }

    // MARK: - Immersive Full-Screen Disguised QR Scanner Overlay

    private var qrScannerOverlay: some View {
        let isPortrait = (controller.activeRotation90 % 2) == 1
        let targetAspect: CGFloat = if controller.activeDisplayWidth > 0 && controller.activeDisplayHeight > 0 {
            min(2.8, max(0.35, CGFloat(controller.activeDisplayWidth) / CGFloat(controller.activeDisplayHeight)))
        } else {
            isPortrait ? (9.0 / 16.0) : (16.0 / 9.0)
        }

        return ZStack(alignment: .top) {
            // Layers 1-3: Full-bleed edge-to-edge camera preview, 22% scrim, sharp square & caption
            GeometryReader { geo in
                let fullWidth = geo.size.width
                let fullHeight = geo.size.height
                let containerAspect = fullHeight > 0 ? (fullWidth / fullHeight) : 1.0
                let fittedSize: CGSize = if targetAspect > containerAspect {
                    CGSize(width: fullWidth, height: fullWidth / targetAspect)
                } else {
                    CGSize(width: fullHeight * targetAspect, height: fullHeight)
                }

                let boxSide = min(fullWidth * 0.64, 244.0)
                let boxTop = max(0, (fullHeight - boxSide) * 0.5 - 24.0)
                let boxBottom = boxTop + boxSide

                ZStack(alignment: .top) {
                    Color.black

                    // Layer 1: Full-FOV aspect-fitted live alignment preview (zero crop, zero HUD)
                    Group {
                        if let session = controller.previewSession {
                            CameraPreviewRepresentable(
                                session: session,
                                rotation90: controller.activeRotation90,
                                mirrorH: controller.activeMirrorH,
                                pipelineRevision: controller.previewPipelineRevision
                            )
                        } else {
                            Color.black
                        }
                    }
                    .frame(width: fittedSize.width, height: fittedSize.height)
                    .position(x: fullWidth * 0.5, y: fullHeight * 0.5)

                    // Layer 2: Ultra-light 22% outer dim scrim + sharp right-angle square frame
                    Canvas { ctx, size in
                        let left = (size.width - boxSide) * 0.5
                        let top = boxTop
                        let right = left + boxSide
                        let bottom = top + boxSide

                        // 4 outer scrim rectangles
                        ctx.fill(Path(CGRect(x: 0, y: 0, width: size.width, height: top)), with: .color(LumaPalette.scannerScrim))
                        ctx.fill(
                            Path(CGRect(x: 0, y: bottom, width: size.width, height: max(0, size.height - bottom))),
                            with: .color(LumaPalette.scannerScrim)
                        )
                        ctx.fill(
                            Path(CGRect(x: 0, y: top, width: max(0, left), height: boxSide)),
                            with: .color(LumaPalette.scannerScrim)
                        )
                        ctx.fill(
                            Path(CGRect(x: right, y: top, width: max(0, size.width - right), height: boxSide)),
                            with: .color(LumaPalette.scannerScrim)
                        )

                        // Subtle 1pt square outline (sharp right angle)
                        ctx.stroke(
                            Path(CGRect(x: left, y: top, width: boxSide, height: boxSide)),
                            with: .color(LumaPalette.scannerFrameLine),
                            lineWidth: 1
                        )

                        // 4 crisp emerald right-angle corner brackets (20pt arms, 2pt stroke)
                        let arm: CGFloat = 20
                        var corners = Path()
                        // Top-left
                        corners.move(to: CGPoint(x: left, y: top + arm))
                        corners.addLine(to: CGPoint(x: left, y: top))
                        corners.addLine(to: CGPoint(x: left + arm, y: top))
                        // Top-right
                        corners.move(to: CGPoint(x: right - arm, y: top))
                        corners.addLine(to: CGPoint(x: right, y: top))
                        corners.addLine(to: CGPoint(x: right, y: top + arm))
                        // Bottom-left
                        corners.move(to: CGPoint(x: left, y: bottom - arm))
                        corners.addLine(to: CGPoint(x: left, y: bottom))
                        corners.addLine(to: CGPoint(x: left + arm, y: bottom))
                        // Bottom-right
                        corners.move(to: CGPoint(x: right - arm, y: bottom))
                        corners.addLine(to: CGPoint(x: right, y: bottom))
                        corners.addLine(to: CGPoint(x: right, y: bottom - arm))

                        ctx.stroke(
                            corners,
                            with: .color(LumaPalette.scannerCorner),
                            style: StrokeStyle(lineWidth: 2, lineCap: .square, lineJoin: .miter)
                        )
                    }
                    .allowsHitTesting(false)

                    // Layer 3: Centered caption 22pt below square cutout
                    Text("请对准二维码")
                        .font(.system(size: 13))
                        .tracking(0.25)
                        .foregroundStyle(LumaPalette.scannerHintText)
                        .shadow(color: Color.black.opacity(0.85), radius: 3, x: 0, y: 1)
                        .offset(y: boxBottom + 22)
                        .allowsHitTesting(false)
                }
                .contentShape(Rectangle())
                .onTapGesture {
                    controller.resetAlignmentTimer()
                }
            }
            .ignoresSafeArea()

            // Layer 3.5: Tap-outside dismiss catcher when lens popover is open
            if lensMenuExpanded {
                Color.clear
                    .contentShape(Rectangle())
                    .ignoresSafeArea()
                    .onTapGesture {
                        lensMenuExpanded = false
                        controller.resetAlignmentTimer()
                    }
            }

            // Layer 4: Safe-area top bar (strictly below status bar / Dynamic Island; 36pt circles with 44pt hit targets)
            HStack {
                Button {
                    lensMenuExpanded = false
                    controller.closeAlignmentPreview()
                } label: {
                    Image(systemName: "chevron.left")
                        .font(.system(size: 19, weight: .semibold))
                        .foregroundStyle(Color.white.opacity(0.86))
                        .frame(width: 36, height: 36)
                        .background(LumaPalette.scannerBtnBg)
                        .clipShape(Circle())
                        .overlay(
                            Circle()
                                .stroke(LumaPalette.scannerBtnBorder, lineWidth: 1)
                        )
                        .frame(width: 44, height: 44)
                        .contentShape(Circle())
                }
                .buttonStyle(.plain)

                Spacer()

                if controller.availableLenses.count > 1 {
                    stealthLensMenuButton
                }
            }
            .padding(.horizontal, 12)
            .padding(.top, 28)

            // Layer 5: Compact text-hugging lens selector anchored below the top-right switch button
            if lensMenuExpanded && controller.availableLenses.count > 1 {
                HStack {
                    Spacer()
                    stealthLensMenuPopover
                }
                .padding(.trailing, 16)
                .padding(.top, 74)
            }
        }
    }

    private var stealthLensMenuButton: some View {
        Button {
            controller.resetAlignmentTimer()
            lensMenuExpanded.toggle()
        } label: {
            Image(systemName: "camera.rotate")
                .font(.system(size: 18, weight: .medium))
                .foregroundStyle(LumaPalette.scannerStealthIcon)
                .frame(width: 36, height: 36)
                .background(LumaPalette.scannerStealthBg)
                .clipShape(Circle())
                .overlay(
                    Circle()
                        .stroke(LumaPalette.scannerStealthBorder, lineWidth: 1)
                )
                .frame(width: 44, height: 44)
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
    }

    private var stealthLensMenuPopover: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(controller.availableLenses, id: \.lensId) { lens in
                let selected = lens.lensId == controller.activeLensId
                Button {
                    lensMenuExpanded = false
                    controller.resetAlignmentTimer()
                    controller.selectLocalLens(lensId: lens.lensId)
                } label: {
                    HStack(spacing: 0) {
                        Text(lens.label)
                            .font(.system(size: 14, weight: selected ? .medium : .regular))
                            .foregroundStyle(selected ? LumaPalette.textPrimary : LumaPalette.textMuted)
                            .lineLimit(1)

                        Spacer(minLength: 10)

                        Image(systemName: "checkmark")
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(LumaPalette.accentIndigo)
                            .frame(width: 13, height: 13)
                            .opacity(selected ? 1 : 0)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.leading, 12)
                    .padding(.trailing, 10)
                    .padding(.vertical, 9)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.vertical, 4)
        .fixedSize(horizontal: true, vertical: false)
        .background(LumaPalette.bgModal.opacity(0.96))
        .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusModal, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: LumaPalette.radiusModal, style: .continuous)
                .stroke(LumaPalette.borderModal, lineWidth: 1)
        )
        .shadow(color: Color.black.opacity(0.45), radius: 12, x: 0, y: 6)
    }

    // MARK: - Bind Confirmation Modal

    private func bindConfirmOverlay(_ req: PendingBindRequestUi) -> some View {
        ZStack {
            Color.black.opacity(0.78).ignoresSafeArea()
            VStack(alignment: .leading, spacing: 14) {
                Text("请求绑定")
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(.white)

                VStack(spacing: 8) {
                    bindKvRow(label: "请求终端", value: req.hostName, valueColor: LumaPalette.textPrimary)
                    bindKvRow(label: "剩余时间", value: "\(req.remainingSec) 秒", valueColor: LumaPalette.statusAmber)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 10)
                .background(LumaPalette.bgModalKv)
                .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusBtn))
                .overlay(
                    RoundedRectangle(cornerRadius: LumaPalette.radiusBtn)
                        .stroke(LumaPalette.borderModalKv, lineWidth: 1)
                )

                HStack(spacing: 10) {
                    Button {
                        controller.respondToBindRequest(requestId: req.requestId, accept: false)
                    } label: {
                        Text("拒绝")
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(LumaPalette.textReject)
                            .frame(maxWidth: .infinity)
                            .frame(height: 42)
                            .background(LumaPalette.bgReject)
                            .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusBtn))
                            .overlay(
                                RoundedRectangle(cornerRadius: LumaPalette.radiusBtn)
                                    .stroke(LumaPalette.borderModal, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)

                    Button {
                        controller.respondToBindRequest(requestId: req.requestId, accept: true)
                    } label: {
                        Text("允许")
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(.white)
                            .frame(maxWidth: .infinity)
                            .frame(height: 42)
                            .background(LumaPalette.allowBg)
                            .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusBtn))
                            .overlay(
                                RoundedRectangle(cornerRadius: LumaPalette.radiusBtn)
                                    .stroke(LumaPalette.allowBorder, lineWidth: 1)
                            )
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(18)
            .background(LumaPalette.bgModal)
            .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusModal))
            .overlay(
                RoundedRectangle(cornerRadius: LumaPalette.radiusModal)
                    .stroke(LumaPalette.borderModal, lineWidth: 1)
            )
            .padding(.horizontal, 22)
        }
    }

    private func bindKvRow(label: String, value: String, valueColor: Color) -> some View {
        HStack {
            Text(label)
                .font(.system(size: 14))
                .foregroundStyle(LumaPalette.textMuted)
            Spacer()
            Text(value)
                .font(.system(size: 14, weight: .medium))
                .monospacedDigit()
                .foregroundStyle(valueColor)
                .lineLimit(1)
        }
    }

    // MARK: - Hardware Metric Display

    private var thermalText: String {
        switch controller.thermalState {
        case .nominal: return "正常"
        case .warm: return "温热"
        case .hot: return "过热"
        }
    }

    private var thermalColor: Color {
        switch controller.thermalState {
        case .nominal: return LumaPalette.textHeading
        case .warm: return LumaPalette.statusAmber
        case .hot: return LumaPalette.statusRed
        }
    }
}

// MARK: - Hardware-Style Breathing LED View

private struct BreathingLedView: View {
    let mode: IosBreathingLedMode
    let stagger: Bool

    var body: some View {
        if mode == .off {
            ZStack {
                Circle()
                    .fill(
                        RadialGradient(
                            stops: [
                                .init(color: LumaPalette.ledOffHi, location: 0.0),
                                .init(color: LumaPalette.ledOffCore, location: 0.64),
                                .init(color: LumaPalette.ledOffEdge, location: 1.0),
                            ],
                            center: UnitPoint(x: 0.34, y: 0.32),
                            startRadius: 0,
                            endRadius: 5.5
                        )
                    )
                    .overlay(
                        Circle()
                            .strokeBorder(Color.white.opacity(0.09), lineWidth: 0.75)
                    )
                    .frame(width: 8, height: 8)
            }
            .frame(width: 18, height: 18)
        } else {
            let spec = ledSpec(for: mode)
            TimelineView(.animation(minimumInterval: 1.0 / 30.0)) { context in
                let elapsed = context.date.timeIntervalSinceReferenceDate + (stagger ? 0.9 : 0.0)
                let norm = (elapsed.truncatingRemainder(dividingBy: spec.period) + spec.period)
                    .truncatingRemainder(dividingBy: spec.period) / spec.period
                let phase = 0.5 - 0.5 * cos(norm * 2.0 * .pi)

                let haloAlpha = spec.minHaloAlpha + (spec.maxHaloAlpha - spec.minHaloAlpha) * phase
                let haloScale = spec.minHaloScale + (spec.maxHaloScale - spec.minHaloScale) * phase
                let coreAlpha = spec.minCoreAlpha + (1.0 - spec.minCoreAlpha) * phase

                ZStack {
                    Circle()
                        .fill(
                            RadialGradient(
                                stops: [
                                    .init(color: spec.glowColor.opacity(spec.glowBaseAlpha * haloAlpha), location: 0.0),
                                    .init(color: .clear, location: 0.72),
                                ],
                                center: .center,
                                startRadius: 0,
                                endRadius: 9
                            )
                        )
                        .frame(width: 18, height: 18)
                        .scaleEffect(haloScale)

                    Circle()
                        .fill(
                            RadialGradient(
                                stops: [
                                    .init(color: spec.hiColor, location: 0.0),
                                    .init(color: spec.coreColor, location: 0.64),
                                    .init(color: spec.edgeColor, location: 1.0),
                                ],
                                center: UnitPoint(x: 0.34, y: 0.32),
                                startRadius: 0,
                                endRadius: 5.5
                            )
                        )
                        .frame(width: 8, height: 8)
                        .opacity(coreAlpha)
                }
                .frame(width: 18, height: 18)
            }
        }
    }

    private struct ActiveLedSpec {
        let period: Double
        let hiColor: Color
        let coreColor: Color
        let edgeColor: Color
        let glowColor: Color
        let glowBaseAlpha: Double
        let minHaloAlpha: Double
        let maxHaloAlpha: Double
        let minHaloScale: CGFloat
        let maxHaloScale: CGFloat
        let minCoreAlpha: Double
    }

    private func ledSpec(for mode: IosBreathingLedMode) -> ActiveLedSpec {
        switch mode {
        case .amberFast:
            return ActiveLedSpec(
                period: 1.25,
                hiColor: LumaPalette.ledAmberHi,
                coreColor: LumaPalette.ledAmberCore,
                edgeColor: LumaPalette.ledAmberEdge,
                glowColor: LumaPalette.ledAmberCore,
                glowBaseAlpha: 0.58,
                minHaloAlpha: 0.14,
                maxHaloAlpha: 0.96,
                minHaloScale: 0.76,
                maxHaloScale: 1.34,
                minCoreAlpha: 0.44
            )
        case .redMid:
            return ActiveLedSpec(
                period: 1.9,
                hiColor: LumaPalette.ledRedHi,
                coreColor: LumaPalette.ledRedCore,
                edgeColor: LumaPalette.ledRedEdge,
                glowColor: LumaPalette.ledRedCore,
                glowBaseAlpha: 0.58,
                minHaloAlpha: 0.22,
                maxHaloAlpha: 0.90,
                minHaloScale: 0.84,
                maxHaloScale: 1.26,
                minCoreAlpha: 0.72
            )
        default:
            return ActiveLedSpec(
                period: 3.0,
                hiColor: LumaPalette.ledGreenHi,
                coreColor: LumaPalette.ledGreenCore,
                edgeColor: LumaPalette.ledGreenEdge,
                glowColor: LumaPalette.ledGreenCore,
                glowBaseAlpha: 0.54,
                minHaloAlpha: 0.22,
                maxHaloAlpha: 0.90,
                minHaloScale: 0.84,
                maxHaloScale: 1.26,
                minCoreAlpha: 0.72
            )
        }
    }
}

// MARK: - Zero-Blackout Camera Preview Bridge

struct CameraPreviewRepresentable: UIViewRepresentable {
    let session: AVCaptureSession
    let rotation90: Int
    let mirrorH: Bool
    let pipelineRevision: UInt64

    func makeUIView(context: Context) -> PreviewLayerHostView {
        let view = PreviewLayerHostView()
        view.setSession(session)
        view.previewLayer.videoGravity = .resizeAspect
        view.applyOrientation(rotation90: rotation90, mirrorH: mirrorH)
        return view
    }

    func updateUIView(_ uiView: PreviewLayerHostView, context: Context) {
        let _ = pipelineRevision
        uiView.setSession(session)
        uiView.applyOrientation(rotation90: rotation90, mirrorH: mirrorH)
    }

    static func dismantleUIView(_ uiView: PreviewLayerHostView, coordinator: ()) {
        uiView.setSession(nil)
    }
}

final class PreviewLayerHostView: UIView {
    private var desiredRotation90: Int = 1
    private var desiredMirrorH: Bool = false
    private nonisolated(unsafe) var startRunningToken: NSObjectProtocol?
    private var connectionObservation: NSKeyValueObservation?

    deinit {
        if let token = startRunningToken {
            NotificationCenter.default.removeObserver(token)
        }
    }

    override class var layerClass: AnyClass {
        AVCaptureVideoPreviewLayer.self
    }

    var previewLayer: AVCaptureVideoPreviewLayer {
        layer as! AVCaptureVideoPreviewLayer
    }

    func setSession(_ session: AVCaptureSession?) {
        let sessionChanged = (previewLayer.session !== session)
        if sessionChanged {
            previewLayer.session = session
        }

        guard let session else {
            connectionObservation?.invalidate()
            connectionObservation = nil
            if let token = startRunningToken {
                NotificationCenter.default.removeObserver(token)
                startRunningToken = nil
            }
            return
        }

        if connectionObservation == nil {
            connectionObservation = previewLayer.observe(\.connection, options: []) { [weak self] _, _ in
                Task { @MainActor [weak self] in
                    self?.syncConnectionOrientation()
                }
            }
        }

        if sessionChanged || startRunningToken == nil {
            if let token = startRunningToken {
                NotificationCenter.default.removeObserver(token)
            }
            startRunningToken = NotificationCenter.default.addObserver(
                forName: AVCaptureSession.didStartRunningNotification,
                object: session,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.syncConnectionOrientation()
                }
            }
        }
    }

    func applyOrientation(rotation90: Int, mirrorH: Bool) {
        desiredRotation90 = ((rotation90 % 4) + 4) % 4
        desiredMirrorH = mirrorH
        syncConnectionOrientation()
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        syncConnectionOrientation()
    }

    private func syncConnectionOrientation() {
        guard let conn = previewLayer.connection else { return }
        let angle = CGFloat(desiredRotation90 * 90)
        if conn.isVideoRotationAngleSupported(angle) {
            conn.videoRotationAngle = angle
        }
        if conn.isVideoMirroringSupported {
            conn.automaticallyAdjustsVideoMirroring = false
            conn.isVideoMirrored = desiredMirrorH
        }
    }
}
