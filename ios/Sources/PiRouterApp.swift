import SwiftUI

@main
struct PiRouterApp: App {
    @StateObject private var model = RouterModel()
    @StateObject private var updater = Updater()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(model)
                .environmentObject(updater)
                .onAppear { model.scene(active: true); updater.check() }
        }
        .onChange(of: scenePhase) { phase in
            model.scene(active: phase == .active)
            if phase == .active { updater.check() }
        }
    }
}
