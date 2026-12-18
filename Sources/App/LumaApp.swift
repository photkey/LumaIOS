import SwiftUI

@main
struct LumaApp: App {
    @State private var controller = LumaController()

    var body: some Scene {
        WindowGroup {
            Group {
                if controller.isBlackoutActive {
                    BlackoutLockView(controller: controller)
                } else {
                    LumaDashboardView(controller: controller)
                }
            }
            .preferredColorScheme(.dark)
            .onAppear {
                controller.start()
            }
        }
    }
}
