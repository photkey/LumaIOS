import SwiftUI

struct BlackoutLockView: View {
    let controller: LumaController

    @State private var tapped: Bool = false
    @State private var fadeTask: Task<Void, Never>?

    var body: some View {
        ZStack(alignment: .bottom) {
            Color.black.ignoresSafeArea()

            Text("0mW 纯黑 · 双击唤醒")
                .font(.system(size: 13))
                .tracking(0.25)
                .foregroundStyle(tapped ? LumaPalette.blackoutHintTapped : LumaPalette.blackoutHint)
                .padding(.bottom, 26)
        }
        .statusBarHidden(true)
        .contentShape(Rectangle())
        .onTapGesture(count: 2) {
            fadeTask?.cancel()
            controller.exitBlackout()
        }
        .onTapGesture(count: 1) {
            triggerTapFeedback()
        }
        .onDisappear {
            fadeTask?.cancel()
        }
    }

    private func triggerTapFeedback() {
        withAnimation(.easeOut(duration: 0.16)) {
            tapped = true
        }
        fadeTask?.cancel()
        fadeTask = Task {
            try? await Task.sleep(for: .milliseconds(1200))
            guard !Task.isCancelled else { return }
            withAnimation(.easeOut(duration: 0.2)) {
                tapped = false
            }
        }
    }
}
