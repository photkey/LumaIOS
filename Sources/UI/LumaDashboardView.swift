import AVFoundation
import LumaCore
import SwiftUI
import UIKit

enum LumaPalette {
    static let background = Color(red: 0x0B / 255.0, green: 0x11 / 255.0, blue: 0x18 / 255.0)
    static let card = Color(red: 0x10 / 255.0, green: 0x18 / 255.0, blue: 0x21 / 255.0)
    static let input = Color(red: 0x0F / 255.0, green: 0x17 / 255.0, blue: 0x21 / 255.0)
    static let border = Color(red: 0x2A / 255.0, green: 0x39 / 255.0, blue: 0x4B / 255.0)
    static let primaryBtn = Color(red: 0x1C / 255.0, green: 0x5F / 255.0, blue: 0x96 / 255.0)
    static let primaryBorder = Color(red: 0x4B / 255.0, green: 0x8F / 255.0, blue: 0xBE / 255.0)
    static let secondaryBtn = Color(red: 0x13 / 255.0, green: 0x22 / 255.0, blue: 0x35 / 255.0)
    static let activeBtn = Color(red: 0x17 / 255.0, green: 0x33 / 255.0, blue: 0x52 / 255.0)
    static let secondaryBorder = Color(red: 0x2F / 255.0, green: 0x4C / 255.0, blue: 0x69 / 255.0)
    static let idleBg = Color(red: 0x1B / 255.0, green: 0x26 / 255.0, blue: 0x34 / 255.0)
    static let textPrimary = Color(red: 0xEE / 255.0, green: 0xF3 / 255.0, blue: 0xFB / 255.0)
    static let textMuted = Color(red: 0x8E / 255.0, green: 0xA1 / 255.0, blue: 0xB6 / 255.0)
    static let greenText = Color(red: 0x55 / 255.0, green: 0xD9 / 255.0, blue: 0x87 / 255.0)
    static let greenBg = Color(red: 0x10 / 255.0, green: 0x25 / 255.0, blue: 0x1C / 255.0)
    static let greenBorder = Color(red: 0x26 / 255.0, green: 0x59 / 255.0, blue: 0x3E / 255.0)
    static let redText = Color(red: 0xF0 / 255.0, green: 0x77 / 255.0, blue: 0x88 / 255.0)
    static let unpairBg = Color(red: 0x16 / 255.0, green: 0x1B / 255.0, blue: 0x22 / 255.0)
    static let unpairBorder = Color(red: 0x4A / 255.0, green: 0x25 / 255.0, blue: 0x2C / 255.0)
    static let unpairLockedBorder = Color(red: 0x22 / 255.0, green: 0x2B / 255.0, blue: 0x36 / 255.0)
    static let amberBtn = Color(red: 0x9A / 255.0, green: 0x6A / 255.0, blue: 0x17 / 255.0)
    static let amberBorder = Color(red: 0xD9 / 255.0, green: 0xAD / 255.0, blue: 0x3F / 255.0)
    static let accentCyan = Color(red: 0x38 / 255.0, green: 0xBD / 255.0, blue: 0xF8 / 255.0)
    static let cyanText = Color(red: 0xBF / 255.0, green: 0xE9 / 255.0, blue: 0xFF / 255.0)
    static let blackoutHintFg = Color(red: 0x2E / 255.0, green: 0x34 / 255.0, blue: 0x3D / 255.0)
    static let blackoutHintBorder = Color(red: 0x16 / 255.0, green: 0x1A / 255.0, blue: 0x20 / 255.0)
}

struct LumaDashboardView: View {
    @Bindable var controller: LumaController

    private var isRecordMode: Bool {
        controller.activeCaptureMode == .record
    }

    private var isConnectedOrPaired: Bool {
        controller.connState == .connected || controller.isPaired
    }

    var body: some View {
        ZStack {
            LumaPalette.background.ignoresSafeArea()

            ScrollView {
                VStack(spacing: 14) {
                    headerView

                    if controller.isAlignmentPreviewActive && !isRecordMode {
                        alignmentPreviewCard
                    }

                    telemetryCard
                    deviceCodeCard

                    if !controller.statusMessage.isEmpty {
                        Text(controller.statusMessage)
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(
                                controller.statusMessage.contains("存储空间不足")
                                    ? LumaPalette.redText
                                    : LumaPalette.amberBorder
                            )
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    Spacer(minLength: 12)
                    bottomControls
                }
                .padding(18)
            }

            if let pending = controller.pendingBindRequest {
                bindConfirmOverlay(pending)
            }
        }
    }

    private var headerView: some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Luma")
                    .font(.system(size: 22, weight: .bold))
                    .foregroundStyle(LumaPalette.textPrimary)

                Text(subtitleText)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(LumaPalette.textMuted)
            }

            Spacer()

            Button {
                if controller.isPaired && controller.connState != .connected {
                    controller.connectSavedHost()
                }
            } label: {
                Text(connectionBadgeText)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(controller.connState == .connected ? LumaPalette.greenText : LumaPalette.textMuted)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 5)
                    .background(controller.connState == .connected ? LumaPalette.greenBg : LumaPalette.idleBg)
                    .overlay(
                        Rectangle()
                            .stroke(
                                controller.connState == .connected ? LumaPalette.greenBorder : LumaPalette.secondaryBorder,
                                lineWidth: 1
                            )
                    )
            }
            .buttonStyle(.plain)
            .disabled(!controller.isPaired || controller.connState == .connected)
        }
        .padding(.top, 4)
    }

    private var alignmentPreviewCard: some View {
        let isPortrait = (controller.activeRotation90 % 2) == 1
        let targetAspect: CGFloat = if controller.activeDisplayWidth > 0 && controller.activeDisplayHeight > 0 {
            min(2.8, max(0.35, CGFloat(controller.activeDisplayWidth) / CGFloat(controller.activeDisplayHeight)))
        } else {
            isPortrait ? (9.0 / 16.0) : (16.0 / 9.0)
        }
        return ZStack {
            LumaPalette.card

            ZStack {
                if let session = controller.previewSession {
                    CameraPreviewRepresentable(
                        session: session,
                        videoGravity: .resizeAspect,
                        rotation90: controller.activeRotation90,
                        mirrorH: controller.activeMirrorH
                    )
                } else {
                    Color.black
                }

                GeometryReader { geo in
                    let cx = geo.size.width * 0.5
                    let cy = geo.size.height * 0.5
                    Path { p in
                        p.move(to: CGPoint(x: cx - 22, y: cy))
                        p.addLine(to: CGPoint(x: cx + 22, y: cy))
                        p.move(to: CGPoint(x: cx, y: cy - 22))
                        p.addLine(to: CGPoint(x: cx, y: cy + 22))
                    }
                    .stroke(LumaPalette.accentCyan.opacity(0.7), lineWidth: 1.5)
                }
            }
            .aspectRatio(targetAspect, contentMode: .fit)
            .frame(maxHeight: 276)
            .background(Color.black)
            .overlay(Rectangle().stroke(LumaPalette.secondaryBorder, lineWidth: 1))
            .padding(.vertical, 8)

            VStack {
                HStack {
                    Spacer()
                    Button("关闭") {
                        controller.closeAlignmentPreview()
                    }
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(LumaPalette.textPrimary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(Color.black.opacity(0.75))
                    .overlay(Rectangle().stroke(LumaPalette.secondaryBorder, lineWidth: 1))
                    .padding(8)
                }
                Spacer()
                HStack {
                    Text("真实画幅对位 · 30s 自动关闭")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(LumaPalette.accentCyan)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(Color.black.opacity(0.75))
                        .padding(8)
                    Spacer()
                }
            }
        }
        .frame(maxWidth: .infinity)
        .overlay(Rectangle().stroke(LumaPalette.accentCyan, lineWidth: 1))
        .contentShape(Rectangle())
        .onTapGesture {
            controller.resetAlignmentTimer()
        }
    }

    private var telemetryCard: some View {
        VStack(spacing: 10) {
            telemetryRow(
                label: "工作模式",
                value: modeLabelText,
                valueColor: modeLabelColor
            )
            telemetryRow(
                label: "传输链路",
                value: linkLabelText,
                valueColor: LumaPalette.textPrimary
            )
            telemetryRow(
                label: "实测编码",
                value: encoderLabelText,
                valueColor: LumaPalette.textPrimary
            )
            telemetryRow(
                label: "设备健康",
                value: healthLabelText,
                valueColor: (controller.thermalState == .hot || controller.cameraHealthCode != "ok")
                    ? LumaPalette.amberBorder
                    : LumaPalette.textPrimary
            )
            telemetryRow(
                label: "断点续传缓存",
                value: {
                    let ramMb = controller.ramBufferBytes / (1024 * 1024)
                    let isRecordOrDrain = isRecordMode || controller.unackedFrames > 0
                    let capMb: UInt64 = isRecordOrDrain ? 16 : 4
                    if controller.unackedFrames == 0 && ramMb == 0 {
                        return isRecordMode
                            ? "0 帧待传 (0 / 16 MB · 磁盘续传)"
                            : "空闲 (0 / \(capMb) MB · 0 闪存写)"
                    }
                    if isRecordOrDrain {
                        return "待传 \(controller.unackedFrames) 帧 (\(ramMb) / 16 MB · 磁盘续传)"
                    }
                    return "实时队列 (\(ramMb) / 4 MB · 0 闪存写)"
                }(),
                valueColor: LumaPalette.textMuted
            )
        }
        .padding(14)
        .background(LumaPalette.card)
        .overlay(Rectangle().stroke(LumaPalette.border, lineWidth: 1))
    }

    private func telemetryRow(label: String, value: String, valueColor: Color) -> some View {
        HStack {
            Text(label)
                .font(.system(size: 12))
                .foregroundStyle(LumaPalette.textMuted)
            Spacer()
            Text(value)
                .font(.system(size: 12, weight: .semibold, design: .monospaced))
                .foregroundStyle(valueColor)
                .multilineTextAlignment(.trailing)
        }
    }

    private var deviceCodeCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("本机设备码")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(LumaPalette.textPrimary)
                Spacer()
                Text(controller.isPaired ? "已锁定当前绑定电脑" : "国内加速中继待命中")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(controller.isPaired ? LumaPalette.greenText : LumaPalette.cyanText)
            }

            HStack(spacing: 8) {
                Group {
                    if !controller.deviceCodeFormatted.isEmpty {
                        Text(controller.deviceCodeFormatted)
                            .font(.system(size: 18, weight: .bold, design: .monospaced))
                            .foregroundStyle(LumaPalette.accentCyan)
                            .lineLimit(1)
                            .minimumScaleFactor(0.85)
                    } else {
                        Text("正在获取设备码...")
                            .font(.system(size: 13, design: .monospaced))
                            .foregroundStyle(LumaPalette.textMuted)
                            .lineLimit(1)
                    }
                }
                .frame(maxWidth: .infinity, minHeight: 42, maxHeight: 42, alignment: .leading)
                .padding(.horizontal, 12)
                .background(LumaPalette.input)
                .overlay(Rectangle().stroke(LumaPalette.border, lineWidth: 1))

                Button {
                    controller.copyDeviceCodeToClipboard()
                } label: {
                    Text(controller.copiedFeedback ? "已复制" : "复制")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(
                            controller.copiedFeedback
                                ? LumaPalette.greenText
                                : (controller.deviceCode.isEmpty ? LumaPalette.textMuted.opacity(0.6) : .white)
                        )
                        .frame(width: 78, height: 42)
                        .background(
                            controller.copiedFeedback
                                ? LumaPalette.greenBg
                                : (controller.deviceCode.isEmpty ? LumaPalette.secondaryBtn : LumaPalette.primaryBtn)
                        )
                        .overlay(
                            Rectangle().stroke(
                                controller.copiedFeedback
                                    ? LumaPalette.greenBorder
                                    : (controller.deviceCode.isEmpty ? LumaPalette.secondaryBorder : LumaPalette.primaryBorder),
                                lineWidth: 1
                            )
                        )
                }
                .disabled(controller.deviceCode.isEmpty)
            }

            Button {
                controller.toggleAlignmentPreview()
            } label: {
                Text(isRecordMode ? "录制中已关预览" : "辅助对位预览")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(isRecordMode ? LumaPalette.textMuted.opacity(0.6) : LumaPalette.textPrimary)
                    .frame(maxWidth: .infinity)
                    .frame(height: 40)
                    .background(controller.isAlignmentPreviewActive ? LumaPalette.activeBtn : LumaPalette.secondaryBtn)
                    .overlay(Rectangle().stroke(LumaPalette.secondaryBorder, lineWidth: 1))
            }
            .disabled(isRecordMode)
        }
        .padding(14)
        .background(LumaPalette.card)
        .overlay(Rectangle().stroke(LumaPalette.border, lineWidth: 1))
    }

    private func bindConfirmOverlay(_ req: PendingBindRequestUi) -> some View {
        ZStack {
            Color.black.opacity(0.72).ignoresSafeArea()
            VStack(alignment: .leading, spacing: 12) {
                Text("电脑请求绑定此手机")
                    .font(.system(size: 17, weight: .bold))
                    .foregroundStyle(LumaPalette.textPrimary)

                VStack(spacing: 6) {
                    telemetryRow(label: "请求电脑", value: req.hostName, valueColor: LumaPalette.textPrimary)
                    telemetryRow(label: "确认剩余", value: "\(req.remainingSec) 秒", valueColor: LumaPalette.amberBorder)
                }
                .padding(12)
                .background(LumaPalette.input)
                .overlay(Rectangle().stroke(LumaPalette.border, lineWidth: 1))

                Text("允许绑定后，该电脑将可连接并控制此手机的相机采集；后续重连将自动静默完成。")
                    .font(.system(size: 12))
                    .foregroundStyle(LumaPalette.textMuted)

                HStack(spacing: 10) {
                    Button {
                        controller.respondToBindRequest(requestId: req.requestId, accept: false)
                    } label: {
                        Text("拒绝")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(LumaPalette.redText)
                            .frame(maxWidth: .infinity)
                            .frame(height: 40)
                            .background(LumaPalette.unpairBg)
                            .overlay(Rectangle().stroke(LumaPalette.unpairBorder, lineWidth: 1))
                    }

                    Button {
                        controller.respondToBindRequest(requestId: req.requestId, accept: true)
                    } label: {
                        Text("允许绑定")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(.white)
                            .frame(maxWidth: .infinity)
                            .frame(height: 40)
                            .background(LumaPalette.primaryBtn)
                            .overlay(Rectangle().stroke(LumaPalette.primaryBorder, lineWidth: 1))
                    }
                }
            }
            .padding(18)
            .background(LumaPalette.card)
            .overlay(Rectangle().stroke(LumaPalette.primaryBorder, lineWidth: 1))
            .padding(.horizontal, 24)
        }
    }

    private var bottomControls: some View {
        VStack(spacing: 8) {
            Button {
                controller.enterBlackout()
            } label: {
                Label("进入纯黑省电待命 (0mW 防烧屏)", systemImage: "moon.fill")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(LumaPalette.cyanText)
                    .frame(maxWidth: .infinity)
                    .frame(height: 40)
                    .background(LumaPalette.secondaryBtn)
                    .overlay(Rectangle().stroke(LumaPalette.secondaryBorder, lineWidth: 1))
            }

            Button {
                controller.handleUnpairTap()
            } label: {
                Text(unpairButtonTitle)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(unpairForegroundColor)
                    .frame(maxWidth: .infinity)
                    .frame(height: 36)
                    .background(controller.unpairConfirmPending ? LumaPalette.amberBtn : LumaPalette.unpairBg)
                    .overlay(Rectangle().stroke(unpairBorderColor, lineWidth: 1))
            }
            .disabled(isRecordMode || !isConnectedOrPaired)
        }
    }

    // MARK: - Formatted Display Strings

    private var subtitleText: String {
        if controller.isPaired {
            return "已绑定电脑 · 自动重连待命"
        }
        return "未绑定 · 复制设备码在电脑端发起绑定"
    }

    private var connectionBadgeText: String {
        switch controller.connState {
        case .connected: return "● 已连接"
        case .connecting: return "● 连接中"
        case .reconnecting: return "● 重连中"
        case .idle, .unpaired: return "○ 待命"
        }
    }

    private var modeLabelText: String {
        switch controller.activeCaptureMode {
        case .record:
            return "● RECORD 录制中 (E#\(controller.epoch))"
        case .live:
            return "● LIVE 省电预览"
        case .standby:
            return "IDLE 待命"
        }
    }

    private var modeLabelColor: Color {
        switch controller.activeCaptureMode {
        case .record: return LumaPalette.redText
        case .live: return LumaPalette.greenText
        case .standby: return LumaPalette.textMuted
        }
    }

    private var linkLabelText: String {
        if controller.pathKind == .disconnected {
            return "未连接"
        }
        let rttPart = controller.srttUs > 0
            ? String(format: " · %.1f ms", Double(controller.srttUs) / 1000.0)
            : ""
        let label = formatLinkLabel(networkKind: controller.networkKind, pathKind: controller.pathKind)
        return "\(label)\(rttPart)"
    }

    private var encoderLabelText: String {
        if controller.activeCaptureMode == .standby || controller.activeResolutionLabel.isEmpty {
            return "编码器休眠"
        }
        let fpsVal = controller.actualFpsX10 > 0
            ? Double(controller.actualFpsX10) / 10.0
            : Double(controller.nominalFps)
        let mbps = String(format: "%.1fM", Double(controller.bitrateBps) / 1_000_000.0)
        return String(format: "%@ @ %.1f fps (%@)", controller.activeResolutionLabel, fpsVal, mbps)
    }

    private var healthLabelText: String {
        let thermalStr: String
        switch controller.thermalState {
        case .nominal: thermalStr = "正常"
        case .warm: thermalStr = "温热"
        case .hot: thermalStr = "过热"
        }
        let btStr = controller.bluetoothAudio ? "已连" : "未连"
        let camSuffix = controller.cameraHealthCode == "ok" ? "" : " · \(controller.cameraHealthCode)"
        return "电量 \(controller.batteryPercent)% · 温度 \(thermalStr) · 蓝牙 \(btStr)\(camSuffix)"
    }

    private var unpairButtonTitle: String {
        if isRecordMode {
            return "录制进行中已锁定解绑"
        }
        if controller.unpairConfirmPending {
            return "再次点击确认解除配对 (3s)"
        }
        return "解除配对"
    }

    private var unpairForegroundColor: Color {
        if isRecordMode || !isConnectedOrPaired {
            return LumaPalette.textMuted.opacity(0.6)
        }
        return controller.unpairConfirmPending ? .white : LumaPalette.redText
    }

    private var unpairBorderColor: Color {
        if isRecordMode || !isConnectedOrPaired {
            return LumaPalette.unpairLockedBorder
        }
        return controller.unpairConfirmPending ? LumaPalette.amberBorder : LumaPalette.unpairBorder
    }
}

struct CameraPreviewRepresentable: UIViewRepresentable {
    let session: AVCaptureSession
    let videoGravity: AVLayerVideoGravity
    let rotation90: Int
    let mirrorH: Bool

    func makeUIView(context: Context) -> PreviewLayerHostView {
        let view = PreviewLayerHostView()
        view.setSession(session)
        view.previewLayer.videoGravity = videoGravity
        view.applyOrientation(rotation90: rotation90, mirrorH: mirrorH)
        return view
    }

    func updateUIView(_ uiView: PreviewLayerHostView, context: Context) {
        uiView.setSession(session)
        if uiView.previewLayer.videoGravity != videoGravity {
            uiView.previewLayer.videoGravity = videoGravity
        }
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
