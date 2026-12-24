import AVFoundation
import LumaCore
import SwiftUI
import UIKit

enum LumaPalette {
    static let bgRoot = Color(red: 0x09 / 255.0, green: 0x09 / 255.0, blue: 0x0B / 255.0)
    static let bgSurface = Color(red: 0x11 / 255.0, green: 0x11 / 255.0, blue: 0x15 / 255.0)
    static let bgElevated = Color(red: 0x14 / 255.0, green: 0x14 / 255.0, blue: 0x1A / 255.0)
    static let bgCopy = Color(red: 0x16 / 255.0, green: 0x16 / 255.0, blue: 0x1C / 255.0)
    static let bgPreview = Color(red: 0x05 / 255.0, green: 0x05 / 255.0, blue: 0x07 / 255.0)
    static let bgModal = Color(red: 0x12 / 255.0, green: 0x12 / 255.0, blue: 0x17 / 255.0)
    static let bgModalKv = Color(red: 0x0B / 255.0, green: 0x0B / 255.0, blue: 0x0E / 255.0)
    static let bgReject = Color(red: 0x18 / 255.0, green: 0x18 / 255.0, blue: 0x1F / 255.0)
    static let bgCopied = Color(red: 0x13 / 255.0, green: 0x25 / 255.0, blue: 0x1B / 255.0)
    static let bgPreviewActive = Color(red: 0x1A / 255.0, green: 0x1B / 255.0, blue: 0x26 / 255.0)
    static let bgErrorSurface = Color(red: 0x1F / 255.0, green: 0x12 / 255.0, blue: 0x16 / 255.0)

    static let borderSubtle = Color(red: 0x20 / 255.0, green: 0x20 / 255.0, blue: 0x28 / 255.0)
    static let borderControl = Color(red: 0x26 / 255.0, green: 0x26 / 255.0, blue: 0x32 / 255.0)
    static let borderCopy = Color(red: 0x27 / 255.0, green: 0x27 / 255.0, blue: 0x34 / 255.0)
    static let borderCopied = Color(red: 0x22 / 255.0, green: 0x54 / 255.0, blue: 0x3D / 255.0)
    static let borderPreview = Color(red: 0x26 / 255.0, green: 0x26 / 255.0, blue: 0x34 / 255.0)
    static let borderPreviewActive = Color(red: 0x3A / 255.0, green: 0x3D / 255.0, blue: 0x5A / 255.0)
    static let borderModal = Color(red: 0x2A / 255.0, green: 0x2A / 255.0, blue: 0x36 / 255.0)
    static let borderModalKv = Color(red: 0x20 / 255.0, green: 0x20 / 255.0, blue: 0x2A / 255.0)
    static let borderError = Color(red: 0x5C / 255.0, green: 0x24 / 255.0, blue: 0x30 / 255.0)

    static let dividerMain = Color(red: 0x1C / 255.0, green: 0x1C / 255.0, blue: 0x23 / 255.0)
    static let dividerSub = Color(red: 0x18 / 255.0, green: 0x18 / 255.0, blue: 0x1F / 255.0)
    static let dividerDashed = Color(red: 0x28 / 255.0, green: 0x28 / 255.0, blue: 0x36 / 255.0)

    static let textPrimary = Color(red: 0xF4 / 255.0, green: 0xF4 / 255.0, blue: 0xF8 / 255.0)
    static let textSecondary = Color(red: 0xC7 / 255.0, green: 0xC9 / 255.0, blue: 0xD4 / 255.0)
    static let textMuted = Color(red: 0x8B / 255.0, green: 0x8B / 255.0, blue: 0x97 / 255.0)
    static let textLabelCode = Color(red: 0x7A / 255.0, green: 0x7A / 255.0, blue: 0x86 / 255.0)
    static let textSubtle = Color(red: 0x71 / 255.0, green: 0x71 / 255.0, blue: 0x7A / 255.0)
    static let textExpandHint = Color(red: 0x71 / 255.0, green: 0x71 / 255.0, blue: 0x7E / 255.0)
    static let textBtnSecondary = Color(red: 0xE4 / 255.0, green: 0xE4 / 255.0, blue: 0xEC / 255.0)
    static let textReject = Color(red: 0xA1 / 255.0, green: 0xA1 / 255.0, blue: 0xB0 / 255.0)

    static let accentIndigo = Color(red: 0xA5 / 255.0, green: 0xB4 / 255.0, blue: 0xFC / 255.0)
    static let accentBtnBg = Color(red: 0x1F / 255.0, green: 0x21 / 255.0, blue: 0x33 / 255.0)
    static let accentBtnBorder = Color(red: 0x39 / 255.0, green: 0x3D / 255.0, blue: 0x5E / 255.0)
    static let accentBtnFg = Color(red: 0xE0 / 255.0, green: 0xE7 / 255.0, blue: 0xFF / 255.0)

    static let allowBg = Color(red: 0x4F / 255.0, green: 0x46 / 255.0, blue: 0xE5 / 255.0)
    static let allowBorder = Color(red: 0x63 / 255.0, green: 0x66 / 255.0, blue: 0xF1 / 255.0)

    static let statusGreen = Color(red: 0x4A / 255.0, green: 0xDE / 255.0, blue: 0x80 / 255.0)
    static let dotGreen = Color(red: 0x34 / 255.0, green: 0xD3 / 255.0, blue: 0x99 / 255.0)
    static let statusAmber = Color(red: 0xFB / 255.0, green: 0xBF / 255.0, blue: 0x24 / 255.0)
    static let dotAmber = Color(red: 0xF5 / 255.0, green: 0x9E / 255.0, blue: 0x0B / 255.0)
    static let dotMuted = Color(red: 0x52 / 255.0, green: 0x52 / 255.0, blue: 0x5B / 255.0)
    static let statusRed = Color(red: 0xFB / 255.0, green: 0x71 / 255.0, blue: 0x85 / 255.0)

    static let blackoutHint = Color(red: 0x30 / 255.0, green: 0x32 / 255.0, blue: 0x3B / 255.0)
    static let blackoutHintTapped = Color(red: 0x54 / 255.0, green: 0x58 / 255.0, blue: 0x66 / 255.0)

    static let radiusCard: CGFloat = 6
    static let radiusBtn: CGFloat = 5
    static let radiusMini: CGFloat = 4
    static let radiusModal: CGFloat = 7
}

struct LumaDashboardView: View {
    let controller: LumaController

    private var isSyncing: Bool {
        controller.activeCaptureMode == .record
    }

    private var showPreview: Bool {
        controller.isAlignmentPreviewActive && !isSyncing
    }

    private var latencyText: String {
        formatIosLatencyText(
            isDisconnected: controller.pathKind == .disconnected,
            srttUs: controller.srttUs
        )
    }

    private var specText: String {
        formatIosSpecText(
            activeResolutionLabel: controller.activeResolutionLabel,
            activeCaptureMode: controller.activeCaptureMode,
            isAlignmentPreviewActive: controller.isAlignmentPreviewActive,
            actualFpsX10: controller.actualFpsX10,
            nominalFps: controller.nominalFps,
            bitrateBps: controller.bitrateBps
        )
    }

    private var queueText: String {
        formatIosQueueText(
            activeCaptureMode: controller.activeCaptureMode,
            unackedFrames: controller.unackedFrames,
            ramBufferBytes: controller.ramBufferBytes
        )
    }

    var body: some View {
        ZStack {
            LumaPalette.bgRoot.ignoresSafeArea()

            VStack(spacing: 0) {
                if showPreview {
                    previewStage
                        .padding(.horizontal, 14)
                        .padding(.top, 8)
                        .padding(.bottom, 4)
                } else {
                    ScrollView(showsIndicators: false) {
                        VStack(spacing: 14) {
                            headerView
                            statusListCard

                            if !controller.statusMessage.isEmpty {
                                Text(controller.statusMessage)
                                    .font(.system(size: 13))
                                    .foregroundStyle(LumaPalette.statusRed)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .padding(.horizontal, 14)
                                    .padding(.vertical, 10)
                                    .background(LumaPalette.bgErrorSurface)
                                    .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusCard))
                                    .overlay(
                                        RoundedRectangle(cornerRadius: LumaPalette.radiusCard)
                                            .stroke(LumaPalette.borderError, lineWidth: 1)
                                    )
                            }
                        }
                        .padding(.horizontal, 18)
                        .padding(.top, 14)
                        .padding(.bottom, 8)
                    }
                    .frame(maxHeight: .infinity)
                }

                bottomDock
            }

            if let pending = controller.pendingBindRequest {
                bindConfirmOverlay(pending)
            }
        }
    }

    // MARK: - Header (Luma + Top-Right Connection + Inline Device Code)

    private var headerView: some View {
        let canReconnect = controller.isPaired && controller.connState != .connected
        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center) {
                Text("Luma")
                    .font(.system(size: 30, weight: .semibold))
                    .tracking(-0.9)
                    .foregroundStyle(.white)

                Spacer()

                Button {
                    if canReconnect {
                        controller.connectSavedHost()
                    }
                } label: {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(connDotColor)
                            .frame(width: 7, height: 7)
                        Text(connTopText)
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(connTextColor)
                    }
                    .padding(.horizontal, 4)
                    .padding(.vertical, 4)
                }
                .buttonStyle(.plain)
                .disabled(!canReconnect)
            }

            HStack(spacing: 8) {
                Text("设备码")
                    .font(.system(size: 13))
                    .foregroundStyle(LumaPalette.textLabelCode)

                Text(controller.deviceCodeFormatted.isEmpty ? "获取中..." : controller.deviceCodeFormatted)
                    .font(.system(size: 13, weight: .medium))
                    .monospacedDigit()
                    .tracking(0.4)
                    .foregroundStyle(
                        controller.deviceCodeFormatted.isEmpty
                            ? LumaPalette.textSubtle
                            : LumaPalette.textSecondary
                    )
                    .lineLimit(1)

                Button {
                    controller.copyDeviceCodeToClipboard()
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: controller.copiedFeedback ? "checkmark" : "doc.on.doc")
                            .font(.system(size: 11, weight: .medium))
                        Text(controller.copiedFeedback ? "已复制" : "复制")
                            .font(.system(size: 13, weight: .medium))
                    }
                    .foregroundStyle(copyFgColor)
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
                .buttonStyle(.plain)
                .disabled(controller.deviceCode.isEmpty)

                Spacer(minLength: 0)
            }
        }
        .padding(.bottom, 4)
    }

    // MARK: - Unified Status List (5 Static Zero-Polling Rows + Collapsible Live Details)

    private var statusListCard: some View {
        VStack(spacing: 0) {
            statusRow(
                label: "运行状态",
                value: runLabelText,
                valueColor: runTextColor,
                leadingDot: runDotColor
            )
            statusRow(
                label: "网络通道",
                value: neutralChannelText,
                valueColor: LumaPalette.textPrimary
            )
            statusRow(
                label: "电池电量",
                value: "\(controller.batteryPercent)%",
                valueColor: LumaPalette.textPrimary
            )
            statusRow(
                label: "设备温度",
                value: thermalText,
                valueColor: thermalColor
            )
            statusRow(
                label: "蓝牙音频",
                value: controller.bluetoothAudio ? "已连接" : "未连接",
                valueColor: controller.bluetoothAudio ? LumaPalette.textPrimary : LumaPalette.textSubtle
            )

            Button {
                controller.toggleDetailsExpanded()
            } label: {
                HStack {
                    Text("实时明细")
                        .font(.system(size: 14, weight: .medium))
                        .foregroundStyle(LumaPalette.accentIndigo)
                    Spacer()
                    HStack(spacing: 6) {
                        Text(controller.isDetailsExpanded ? "收起" : "点击展开")
                            .font(.system(size: 13))
                            .foregroundStyle(LumaPalette.textExpandHint)
                        Image(systemName: "chevron.down")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(LumaPalette.textExpandHint)
                            .rotationEffect(.degrees(controller.isDetailsExpanded ? 180 : 0))
                    }
                }
                .frame(minHeight: 46)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            if controller.isDetailsExpanded {
                dashedDivider
                statusRow(
                    label: "网络延迟",
                    value: latencyText,
                    valueColor: LumaPalette.textPrimary,
                    minHeight: 41,
                    dividerColor: LumaPalette.dividerSub
                )
                statusRow(
                    label: "实测规格",
                    value: specText,
                    valueColor: LumaPalette.textPrimary,
                    minHeight: 41,
                    dividerColor: LumaPalette.dividerSub
                )
                statusRow(
                    label: "缓冲队列",
                    value: queueText,
                    valueColor: LumaPalette.textPrimary,
                    minHeight: 41,
                    showDivider: false
                )
            }
        }
        .padding(.horizontal, 15)
        .padding(.vertical, 2)
        .background(LumaPalette.bgSurface)
        .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusCard))
        .overlay(
            RoundedRectangle(cornerRadius: LumaPalette.radiusCard)
                .stroke(LumaPalette.borderSubtle, lineWidth: 1)
        )
    }

    private func statusRow(
        label: String,
        value: String,
        valueColor: Color,
        leadingDot: Color? = nil,
        minHeight: CGFloat = 46,
        dividerColor: Color = LumaPalette.dividerMain,
        showDivider: Bool = true
    ) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 14) {
                Text(label)
                    .font(.system(size: 14))
                    .foregroundStyle(LumaPalette.textMuted)
                Spacer()
                HStack(spacing: 7) {
                    if let leadingDot {
                        Circle()
                            .fill(leadingDot)
                            .frame(width: 7, height: 7)
                    }
                    Text(value)
                        .font(.system(size: 14, weight: .medium))
                        .monospacedDigit()
                        .foregroundStyle(valueColor)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
            }
            .frame(minHeight: minHeight)

            if showDivider {
                Rectangle()
                    .fill(dividerColor)
                    .frame(height: 1)
            }
        }
    }

    private var dashedDivider: some View {
        GeometryReader { geo in
            Path { path in
                path.move(to: CGPoint(x: 0, y: 0.5))
                path.addLine(to: CGPoint(x: geo.size.width, y: 0.5))
            }
            .stroke(
                LumaPalette.dividerDashed,
                style: StrokeStyle(lineWidth: 1, dash: [4, 4])
            )
        }
        .frame(height: 1)
    }

    // MARK: - Near-Full-Screen Preview Stage with Borderless 70% Bottom HUD

    private var previewStage: some View {
        let isPortrait = (controller.activeRotation90 % 2) == 1
        let targetAspect: CGFloat = if controller.activeDisplayWidth > 0 && controller.activeDisplayHeight > 0 {
            min(2.8, max(0.35, CGFloat(controller.activeDisplayWidth) / CGFloat(controller.activeDisplayHeight)))
        } else {
            isPortrait ? (9.0 / 16.0) : (16.0 / 9.0)
        }

        return GeometryReader { geo in
            let containerAspect = geo.size.height > 0 ? (geo.size.width / geo.size.height) : 1.0
            let fittedSize: CGSize = if targetAspect > containerAspect {
                CGSize(width: geo.size.width, height: geo.size.width / targetAspect)
            } else {
                CGSize(width: geo.size.height * targetAspect, height: geo.size.height)
            }

            ZStack {
                LumaPalette.bgPreview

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
                .background(Color.black)

                // Subtle rule-of-thirds guides + centered crosshair
                Canvas { ctx, size in
                    let x1 = size.width / 3
                    let x2 = size.width * 2 / 3
                    let y1 = size.height / 3
                    let y2 = size.height * 2 / 3
                    var guides = Path()
                    guides.move(to: CGPoint(x: x1, y: 0))
                    guides.addLine(to: CGPoint(x: x1, y: size.height))
                    guides.move(to: CGPoint(x: x2, y: 0))
                    guides.addLine(to: CGPoint(x: x2, y: size.height))
                    guides.move(to: CGPoint(x: 0, y: y1))
                    guides.addLine(to: CGPoint(x: size.width, y: y1))
                    guides.move(to: CGPoint(x: 0, y: y2))
                    guides.addLine(to: CGPoint(x: size.width, y: y2))
                    ctx.stroke(guides, with: .color(Color.white.opacity(0.05)), lineWidth: 1)

                    let cx = size.width * 0.5
                    let cy = size.height * 0.5
                    var cross = Path()
                    cross.move(to: CGPoint(x: cx - 24, y: cy))
                    cross.addLine(to: CGPoint(x: cx + 24, y: cy))
                    cross.move(to: CGPoint(x: cx, y: cy - 24))
                    cross.addLine(to: CGPoint(x: cx, y: cy + 24))
                    ctx.stroke(cross, with: .color(LumaPalette.accentIndigo.opacity(0.65)), lineWidth: 1)
                }
                .frame(width: fittedSize.width, height: fittedSize.height)
                .allowsHitTesting(false)

                // Borderless translucent 70% white real-time rows at bottom (space-between)
                VStack {
                    Spacer()
                    VStack(spacing: 5) {
                        previewOverlayRow(label: "网络延迟", value: latencyText)
                        previewOverlayRow(label: "实测规格", value: specText)
                        previewOverlayRow(label: "缓冲队列", value: queueText)
                    }
                    .padding(.horizontal, 15)
                    .padding(.bottom, 12)
                }
                .allowsHitTesting(false)

                if !controller.availableLenses.isEmpty {
                    VStack {
                        HStack {
                            previewLensPill
                            Spacer()
                        }
                        .padding(.horizontal, 12)
                        .padding(.top, 12)
                        Spacer()
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusCard))
        .overlay(
            RoundedRectangle(cornerRadius: LumaPalette.radiusCard)
                .stroke(LumaPalette.borderPreview, lineWidth: 1)
        )
        .contentShape(Rectangle())
        .onTapGesture {
            controller.resetAlignmentTimer()
        }
    }

    @ViewBuilder
    private var previewLensPill: some View {
        let currentLabel = controller.activeLensLabel.isEmpty
            ? (controller.availableLenses.first?.label ?? "镜头")
            : controller.activeLensLabel

        if controller.availableLenses.count > 1 {
            Menu {
                ForEach(controller.availableLenses, id: \.lensId) { lens in
                    Button {
                        controller.selectLocalLens(lensId: lens.lensId)
                    } label: {
                        if lens.lensId == controller.activeLensId {
                            Label(lens.label, systemImage: "checkmark")
                        } else {
                            Text(lens.label)
                        }
                    }
                }
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: "camera.rotate")
                        .font(.system(size: 12, weight: .medium))
                    Text(currentLabel)
                        .font(.system(size: 13, weight: .medium))
                        .lineLimit(1)
                    Image(systemName: "chevron.up.chevron.down")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(Color.white.opacity(0.65))
                }
                .foregroundStyle(Color.white.opacity(0.92))
                .padding(.horizontal, 11)
                .padding(.vertical, 7)
                .background(Color.black.opacity(0.56))
                .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusBtn))
                .overlay(
                    RoundedRectangle(cornerRadius: LumaPalette.radiusBtn)
                        .stroke(Color.white.opacity(0.16), lineWidth: 1)
                )
            }
            .simultaneousGesture(
                TapGesture().onEnded {
                    controller.resetAlignmentTimer()
                }
            )
        } else {
            HStack(spacing: 6) {
                Image(systemName: "camera")
                    .font(.system(size: 12, weight: .medium))
                Text(currentLabel)
                    .font(.system(size: 13, weight: .medium))
                    .lineLimit(1)
            }
            .foregroundStyle(Color.white.opacity(0.84))
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(Color.black.opacity(0.48))
            .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusBtn))
            .overlay(
                RoundedRectangle(cornerRadius: LumaPalette.radiusBtn)
                    .stroke(Color.white.opacity(0.14), lineWidth: 1)
            )
        }
    }

    private func previewOverlayRow(label: String, value: String) -> some View {
        HStack(spacing: 14) {
            Text(label)
                .font(.system(size: 13, weight: .regular))
                .foregroundStyle(Color.white.opacity(0.70))
                .shadow(color: Color.black.opacity(0.92), radius: 3, x: 0, y: 1)
            Spacer()
            Text(value)
                .font(.system(size: 13, weight: .medium))
                .monospacedDigit()
                .foregroundStyle(Color.white.opacity(0.70))
                .shadow(color: Color.black.opacity(0.92), radius: 3, x: 0, y: 1)
                .lineLimit(1)
        }
    }

    // MARK: - Pinned Bottom 2-Button Dock (预览 / 息屏)

    private var bottomDock: some View {
        let hPad: CGFloat = showPreview ? 14 : 18
        return HStack(spacing: 10) {
            Button {
                controller.toggleAlignmentPreview()
            } label: {
                HStack(spacing: 7) {
                    Image(systemName: "eye")
                        .font(.system(size: 14, weight: .medium))
                    Text(showPreview ? "关闭预览" : "预览")
                        .font(.system(size: 15, weight: .semibold))
                }
                .foregroundStyle(showPreview ? LumaPalette.accentBtnFg : LumaPalette.textBtnSecondary)
                .frame(maxWidth: .infinity)
                .frame(height: 46)
                .background(showPreview ? LumaPalette.bgPreviewActive : LumaPalette.bgElevated)
                .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusBtn))
                .overlay(
                    RoundedRectangle(cornerRadius: LumaPalette.radiusBtn)
                        .stroke(
                            showPreview ? LumaPalette.borderPreviewActive : LumaPalette.borderControl,
                            lineWidth: 1
                        )
                )
            }
            .buttonStyle(.plain)
            .opacity(isSyncing ? 0.36 : 1.0)
            .disabled(isSyncing)

            Button {
                controller.enterBlackout()
            } label: {
                HStack(spacing: 7) {
                    Image(systemName: "moon")
                        .font(.system(size: 14, weight: .medium))
                    Text("息屏")
                        .font(.system(size: 15, weight: .semibold))
                }
                .foregroundStyle(LumaPalette.accentBtnFg)
                .frame(maxWidth: .infinity)
                .frame(height: 46)
                .background(LumaPalette.accentBtnBg)
                .clipShape(RoundedRectangle(cornerRadius: LumaPalette.radiusBtn))
                .overlay(
                    RoundedRectangle(cornerRadius: LumaPalette.radiusBtn)
                        .stroke(LumaPalette.accentBtnBorder, lineWidth: 1)
                )
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, hPad)
        .padding(.top, 8)
        .padding(.bottom, 16)
    }

    // MARK: - Simplified Bind Confirmation Modal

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

    // MARK: - Display Mapping

    private var connTopText: String {
        switch controller.connState {
        case .connected: return "已连接"
        case .connecting: return "连接中"
        case .reconnecting: return "重连中"
        case .idle, .unpaired: return controller.isPaired ? "未连接 · 重连" : "未连接"
        }
    }

    private var connDotColor: Color {
        switch controller.connState {
        case .connected: return LumaPalette.dotGreen
        case .connecting, .reconnecting: return LumaPalette.dotAmber
        case .idle, .unpaired: return LumaPalette.dotMuted
        }
    }

    private var connTextColor: Color {
        switch controller.connState {
        case .connected: return LumaPalette.statusGreen
        case .connecting, .reconnecting: return LumaPalette.statusAmber
        case .idle, .unpaired: return LumaPalette.textSubtle
        }
    }

    private var copyFgColor: Color {
        if controller.copiedFeedback { return LumaPalette.statusGreen }
        return controller.deviceCode.isEmpty ? LumaPalette.textSubtle : LumaPalette.accentIndigo
    }

    private var runLabelText: String {
        switch controller.activeCaptureMode {
        case .record: return "同步中"
        case .live: return "运行中"
        case .standby: return "待命"
        }
    }

    private var runDotColor: Color {
        switch controller.activeCaptureMode {
        case .record: return LumaPalette.dotAmber
        case .live: return LumaPalette.dotGreen
        case .standby: return LumaPalette.dotMuted
        }
    }

    private var runTextColor: Color {
        switch controller.activeCaptureMode {
        case .record: return LumaPalette.statusAmber
        case .live: return LumaPalette.statusGreen
        case .standby: return LumaPalette.textSubtle
        }
    }

    private var thermalText: String {
        switch controller.thermalState {
        case .nominal: return "正常"
        case .warm: return "温热"
        case .hot: return "过热"
        }
    }

    private var thermalColor: Color {
        switch controller.thermalState {
        case .nominal: return LumaPalette.textPrimary
        case .warm: return LumaPalette.statusAmber
        case .hot: return LumaPalette.statusRed
        }
    }

    private var neutralChannelText: String {
        let suffix: String
        switch controller.pathKind {
        case .disconnected: return "未接入"
        case .lan: suffix = "局域网"
        case .directP2p: suffix = "直连"
        case .irohRelay, .udpRelay: suffix = "中继"
        }
        let effectiveNet: MobileNetworkKind
        if controller.pathKind == .lan,
           controller.networkKind == .cellular5g || controller.networkKind == .cellular4g || controller.networkKind == .cellular3g {
            effectiveNet = .wifi
        } else {
            effectiveNet = controller.networkKind
        }
        let netLabel: String
        switch effectiveNet {
        case .wifi: netLabel = "Wi-Fi"
        case .ethernet: netLabel = "有线"
        case .cellular5g: netLabel = "5G"
        case .cellular4g: netLabel = "4G"
        case .cellular3g: netLabel = "3G"
        case .unknown: netLabel = ""
        }
        if netLabel.isEmpty { return "\(suffix)通道" }
        if netLabel == "Wi-Fi" { return "\(netLabel) \(suffix)" }
        return "\(netLabel)\(suffix)"
    }
}

struct CameraPreviewRepresentable: UIViewRepresentable {
    let session: AVCaptureSession
    let rotation90: Int
    let mirrorH: Bool
    let pipelineRevision: UInt64

    func makeUIView(context: Context) -> PreviewLayerHostView {
        let view = PreviewLayerHostView()
        view.setSession(session)
        view.previewLayer.videoGravity = .resizeAspect
        view.applyOrientation(rotation90: rotation90, mirrorH: mirrorH, pipelineRevision: pipelineRevision)
        return view
    }

    func updateUIView(_ uiView: PreviewLayerHostView, context: Context) {
        uiView.setSession(session)
        uiView.applyOrientation(rotation90: rotation90, mirrorH: mirrorH, pipelineRevision: pipelineRevision)
    }

    static func dismantleUIView(_ uiView: PreviewLayerHostView, coordinator: ()) {
        uiView.setSession(nil)
    }
}

final class PreviewLayerHostView: UIView {
    private var desiredRotation90: Int = 1
    private var desiredMirrorH: Bool = false
    private var lastPipelineRevision: UInt64 = 0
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

    func applyOrientation(rotation90: Int, mirrorH: Bool, pipelineRevision: UInt64) {
        desiredRotation90 = ((rotation90 % 4) + 4) % 4
        desiredMirrorH = mirrorH
        lastPipelineRevision = pipelineRevision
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
