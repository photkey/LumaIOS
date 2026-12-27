import SwiftUI

struct BlackoutLockView: View {
    let controller: LumaController

    @State private var hintVisible: Bool = true
    @State private var tapped: Bool = false
    @State private var lastTapUptime: TimeInterval = 0
    @State private var fadeTask: Task<Void, Never>?

    var body: some View {
        ZStack(alignment: .bottom) {
            Color.black.ignoresSafeArea()

            Text("0mW 纯黑 · 双击唤醒")
                .font(.system(size: 13))
                .tracking(0.25)
                .foregroundStyle(tapped ? LumaPalette.blackoutHintTapped : LumaPalette.blackoutHint)
                .opacity(hintVisible ? 1.0 : 0.0)
                .padding(.bottom, 26)
                .allowsHitTesting(false)
        }
        .statusBarHidden(true)
        .persistentSystemOverlays(.hidden)
        .contentShape(Rectangle())
        .gesture(
            SpatialTapGesture(count: 1)
                .onEnded { _ in
                    handleTap()
                }
        )
        .onAppear {
            hintVisible = true
            tapped = false
            scheduleFadeToPureBlack(afterMs: 2000)
        }
        .onDisappear {
            fadeTask?.cancel()
            fadeTask = nil
        }
    }

    private func handleTap() {
        let now = ProcessInfo.processInfo.systemUptime
        if lastTapUptime > 0 && (now - lastTapUptime) <= 0.32 {
            lastTapUptime = 0
            fadeTask?.cancel()
            fadeTask = nil
            controller.exitBlackout()
            return
        }
        lastTapUptime = now
        withAnimation(.easeOut(duration: 0.14)) {
            hintVisible = true
            tapped = true
        }
        scheduleFadeToPureBlack(afterMs: 2000)
    }

    private func scheduleFadeToPureBlack(afterMs: Int) {
        fadeTask?.cancel()
        fadeTask = Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(afterMs))
            guard !Task.isCancelled else { return }
            withAnimation(.easeOut(duration: 0.35)) {
                tapped = false
                hintVisible = false
            }
        }
    }
}
