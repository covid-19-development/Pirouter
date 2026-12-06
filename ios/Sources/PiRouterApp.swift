import SwiftUI

@main
struct PiRouterApp: App {
    @StateObject private var model = RouterModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(model)
                .onAppear { model.scene(active: true) }
        }
        .onChange(of: scenePhase) { phase in
            model.scene(active: phase == .active)
        }
    }
}
