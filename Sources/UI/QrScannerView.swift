import AVFoundation
import LumaCore
import SwiftUI
import UIKit

/// Full-screen disguised QR alignment scanner rebuilt with strict hit-test and safe-area isolation:
/// - Visual preview & viewfinder stage are completely non-interactive in both UIKit and SwiftUI.
/// - Safe-area top bar & layout-anchored lens menu sit in a dedicated top overlay with zero gesture competition.
/// - Exits strictly via top-left back button, left-edge swipe right, or system/recording lifecycle transitions.
struct QrScannerView: View {
    let controller: LumaController
    @State private var lensMenuExpanded = false

    private var targetAspect: CGFloat {
        resolveScannerPreviewAspect(
            displayWidth: controller.activeDisplayWidth,
            displayHeight: controller.activeDisplayHeight,
            rotation90: controller.activeRotation90
        )
    }

    private var showLensMenu: Bool {
        lensMenuExpanded && controller.availableLenses.count > 1
    }

    private func dismissScanner() {
        lensMenuExpanded = false
        controller.closeAlignmentPreview()
    }

    var body: some View {
        ZStack {
            // Layer 0: Full-bleed black base (receptive to left-edge swipe; zero tap gesture)
            Color.black
                .ignoresSafeArea()
                .contentShape(Rectangle())
                .zIndex(0)

            // Layer 1: Purely non-interactive live camera stage + sharp square viewfinder & caption
            scannerVisualStage
                .ignoresSafeArea()
                .allowsHitTesting(false)
                .zIndex(1)

            // Layer 2: Outside-tap dismiss catcher strictly while the lens popover is open
            if showLensMenu {
                Color.clear
                    .ignoresSafeArea()
                    .contentShape(Rectangle())
                    .onTapGesture {
                        lensMenuExpanded = false
                    }
                    .zIndex(2)
            }
        }
        .overlay(alignment: .top) {
            scannerTopChrome
        }
        .simultaneousGesture(
            DragGesture(minimumDistance: 24, coordinateSpace: .global)
                .onEnded { value in
                    if shouldTriggerScannerEdgeSwipeBack(
                        startX: value.startLocation.x,
                        translationWidth: value.translation.width,
                        translationHeight: value.translation.height,
                        predictedEndWidth: value.predictedEndTranslation.width
                    ) {
                        dismissScanner()
                    }
                }
        )
        .onChange(of: controller.availableLenses.count) { _, count in
            if count <= 1 {
                lensMenuExpanded = false
            }
        }
    }

    // MARK: - Passive Visual Stage (Zero Hit-Testing)

    private var scannerVisualStage: some View {
        ZStack {
            SampleBufferPreviewView(
                controller: controller,
                rotation90: controller.activeRotation90,
                mirrorH: controller.activeMirrorH,
                pipelineRevision: controller.previewPipelineRevision
            )
            .aspectRatio(targetAspect, contentMode: .fit)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .allowsHitTesting(false)

            ScannerViewfinderCanvas()
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .allowsHitTesting(false)
        }
    }

    // MARK: - Safe-Area Interactive Top Chrome

    private var scannerTopChrome: some View {
        VStack(alignment: .trailing, spacing: 6) {
            HStack {
                Button(action: dismissScanner) {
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
                }
                .buttonStyle(SilentScannerCircleButtonStyle())
                .accessibilityLabel("返回")

                Spacer()

                if controller.availableLenses.count > 1 {
                    Button {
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
                    }
                    .buttonStyle(SilentScannerCircleButtonStyle())
                    .accessibilityLabel("切换镜头")
                }
            }

            if showLensMenu {
                lensPickerPopover
                    .padding(.trailing, 6)
            }
        }
        .padding(.horizontal, 10)
        .padding(.top, 26)
    }

    private var lensPickerPopover: some View {
        VStack(alignment: .leading, spacing: 0) {
            ForEach(controller.availableLenses, id: \.lensId) { lens in
                let selected = lens.lensId == controller.activeLensId
                Button {
                    lensMenuExpanded = false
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
}

// MARK: - Silent 48x48 Rectangular Hit-Target Button Style

private struct SilentScannerCircleButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .frame(width: 48, height: 48)
            .contentShape(Rectangle())
    }
}

// MARK: - Pure Canvas Viewfinder (Scrim + Sharp Square + Shadowed Caption)

private struct ScannerViewfinderCanvas: View {
    var body: some View {
        Canvas { ctx, size in
            let layout = computeScannerViewfinderLayout(containerSize: size)
            let box = layout.boxRect
            guard box.width > 0, box.height > 0 else { return }

            // 4 outer scrim rectangles (22% ultra-light dim)
            ctx.fill(
                Path(CGRect(x: 0, y: 0, width: size.width, height: box.minY)),
                with: .color(LumaPalette.scannerScrim)
            )
            ctx.fill(
                Path(CGRect(x: 0, y: box.maxY, width: size.width, height: max(0, size.height - box.maxY))),
                with: .color(LumaPalette.scannerScrim)
            )
            ctx.fill(
                Path(CGRect(x: 0, y: box.minY, width: max(0, box.minX), height: box.height)),
                with: .color(LumaPalette.scannerScrim)
            )
            ctx.fill(
                Path(CGRect(x: box.maxX, y: box.minY, width: max(0, size.width - box.maxX), height: box.height)),
                with: .color(LumaPalette.scannerScrim)
            )

            // Subtle 1pt square outline (sharp right angle)
            ctx.stroke(Path(box), with: .color(LumaPalette.scannerFrameLine), lineWidth: 1)

            // 4 crisp emerald right-angle corner brackets (20pt arms, 2pt stroke)
            let arm = layout.cornerArmLength
            var corners = Path()
            corners.move(to: CGPoint(x: box.minX, y: box.minY + arm))
            corners.addLine(to: CGPoint(x: box.minX, y: box.minY))
            corners.addLine(to: CGPoint(x: box.minX + arm, y: box.minY))

            corners.move(to: CGPoint(x: box.maxX - arm, y: box.minY))
            corners.addLine(to: CGPoint(x: box.maxX, y: box.minY))
            corners.addLine(to: CGPoint(x: box.maxX, y: box.minY + arm))

            corners.move(to: CGPoint(x: box.minX, y: box.maxY - arm))
            corners.addLine(to: CGPoint(x: box.minX, y: box.maxY))
            corners.addLine(to: CGPoint(x: box.minX + arm, y: box.maxY))

            corners.move(to: CGPoint(x: box.maxX - arm, y: box.maxY))
            corners.addLine(to: CGPoint(x: box.maxX, y: box.maxY))
            corners.addLine(to: CGPoint(x: box.maxX, y: box.maxY - arm))

            ctx.stroke(
                corners,
                with: .color(LumaPalette.scannerCorner),
                style: StrokeStyle(lineWidth: 2, lineCap: .square, lineJoin: .miter)
            )

            // Centered caption 22pt below square cutout
            ctx.drawLayer { textCtx in
                textCtx.addFilter(.shadow(color: Color.black.opacity(0.85), radius: 3, x: 0, y: 1))
                let caption = textCtx.resolve(
                    Text("请对准二维码")
                        .font(.system(size: 13))
                        .tracking(0.25)
                        .foregroundStyle(LumaPalette.scannerHintText)
                )
                textCtx.draw(caption, at: CGPoint(x: size.width * 0.5, y: layout.captionTopY), anchor: .top)
            }
        }
    }
}

// MARK: - Non-Interactive Decoupled Sample-Buffer Preview Host

private struct SampleBufferPreviewView: UIViewRepresentable {
    let controller: LumaController
    let rotation90: Int
    let mirrorH: Bool
    let pipelineRevision: UInt64

    func makeUIView(context: Context) -> SampleBufferPreviewHostView {
        let view = SampleBufferPreviewHostView()
        view.applyPresentation(
            rotation90: rotation90,
            mirrorH: mirrorH,
            pipelineRevision: pipelineRevision
        )
        let sink = view.sink
        let controller = controller
        view.onDetach = { [weak controller] in
            controller?.detachAlignmentPreviewSink(sink)
        }
        controller.attachAlignmentPreviewSink(sink)
        return view
    }

    func updateUIView(_ uiView: SampleBufferPreviewHostView, context: Context) {
        uiView.applyPresentation(
            rotation90: rotation90,
            mirrorH: mirrorH,
            pipelineRevision: pipelineRevision
        )
    }

    static func dismantleUIView(_ uiView: SampleBufferPreviewHostView, coordinator: ()) {
        uiView.teardown()
    }
}

private final class SampleBufferPreviewHostView: UIView {
    private let displayLayer: AVSampleBufferDisplayLayer
    let sink: PreviewVideoSink
    var onDetach: (@MainActor () -> Void)?

    private var desiredRotation90: Int = 1
    private var desiredMirrorH: Bool = false
    private var lastPipelineRevision: UInt64?

    override init(frame: CGRect) {
        let previewLayer = AVSampleBufferDisplayLayer()
        self.displayLayer = previewLayer
        self.sink = PreviewVideoSink(renderer: previewLayer.sampleBufferRenderer)
        super.init(frame: frame)
        isUserInteractionEnabled = false
        clipsToBounds = true
        backgroundColor = .black
        previewLayer.videoGravity = .resizeAspect
        previewLayer.backgroundColor = UIColor.black.cgColor
        layer.addSublayer(previewLayer)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    override func point(inside point: CGPoint, with event: UIEvent?) -> Bool {
        false
    }

    override func hitTest(_ point: CGPoint, with event: UIEvent?) -> UIView? {
        nil
    }

    func applyPresentation(rotation90: Int, mirrorH: Bool, pipelineRevision: UInt64) {
        let normalizedRot = ((rotation90 % 4) + 4) % 4
        let revisionChanged = lastPipelineRevision.map { $0 != pipelineRevision } ?? false
        lastPipelineRevision = pipelineRevision

        if revisionChanged {
            sink.flushAndRemoveImage()
        }

        let orientationChanged = (desiredRotation90 != normalizedRot) || (desiredMirrorH != mirrorH)
        desiredRotation90 = normalizedRot
        desiredMirrorH = mirrorH
        if orientationChanged || revisionChanged {
            syncDisplayLayerGeometry()
        }
    }

    func teardown() {
        onDetach?()
        onDetach = nil
        sink.detach()
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        syncDisplayLayerGeometry()
    }

    private func syncDisplayLayerGeometry() {
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        displayLayer.bounds = computeScannerPreviewLayerBounds(
            containerSize: bounds.size,
            rotation90: desiredRotation90
        )
        displayLayer.position = CGPoint(x: bounds.midX, y: bounds.midY)
        displayLayer.setAffineTransform(
            computeScannerPreviewTransform(
                rotation90: desiredRotation90,
                mirrorH: desiredMirrorH
            )
        )
        CATransaction.commit()
    }
}
