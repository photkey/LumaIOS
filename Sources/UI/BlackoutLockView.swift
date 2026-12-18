import SwiftUI

struct BlackoutLockView: View {
    let controller: LumaController

    @State private var showHint: Bool = true
    @State private var hintOffset: CGSize = .zero
    @State private var hideTask: Task<Void, Never>?

    var body: some View {
        ZStack {
            Color.black.ignoresSafeArea()

            if showHint {
                Text("● \(modeSummary) · 双击唤醒")
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(LumaPalette.blackoutHintFg)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .overlay(
                        RoundedRectangle(cornerRadius: 4)
                            .stroke(LumaPalette.blackoutHintBorder, lineWidth: 1)
                    )
                    .offset(hintOffset)
                    .transition(.opacity)
            }
        }
        .statusBarHidden(true)
        .contentShape(Rectangle())
        .onTapGesture(count: 2) {
            hideTask?.cancel()
            controller.exitBlackout()
        }
        .onTapGesture(count: 1) {
            triggerPeekHint()
        }
        .onAppear {
            hintOffset = .zero
            scheduleHideHint(afterSeconds: 3.0)
        }
        .onDisappear {
            hideTask?.cancel()
        }
    }

    private var modeSummary: String {
        let fpsVal = controller.actualFpsX10 > 0
            ? Int((Double(controller.actualFpsX10) / 10.0).rounded())
            : Int(controller.nominalFps)
        switch controller.activeCaptureMode {
        case .record:
            return "RECORD \(controller.activeResolutionLabel)@\(fpsVal)"
        case .live:
            return "LIVE \(controller.activeResolutionLabel)@\(fpsVal)"
        case .standby:
            return "STANDBY"
        }
    }

    private func triggerPeekHint() {
        controller.refreshTelemetryOnce()
        hintOffset = CGSize(
            width: CGFloat.random(in: -48.0...48.0),
            height: CGFloat.random(in: -48.0...48.0)
        )
        withAnimation(.easeIn(duration: 0.12)) {
            showHint = true
        }
        scheduleHideHint(afterSeconds: 2.5)
    }

    private func scheduleHideHint(afterSeconds seconds: Double) {
        hideTask?.cancel()
        hideTask = Task {
            try? await Task.sleep(for: .seconds(seconds))
            guard !Task.isCancelled else { return }
            withAnimation(.easeOut(duration: 0.35)) {
                showHint = false
            }
        }
    }
}
