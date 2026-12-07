import SwiftUI

/// Two tabs: the router (the Pi's own pages, so new features come with Pi updates) and this iPhone
/// (the parts that must run on the phone: 5G sharing and staying awake).
struct ContentView: View {
    @EnvironmentObject var model: RouterModel
    @EnvironmentObject var updater: Updater

    var body: some View {
        TabView {
            RouterTab()
                .tabItem { Label("Router", systemImage: "wifi.router") }
            PhoneTab()
                .tabItem { Label("This iPhone", systemImage: "iphone") }
                .badge(updater.updateAvailable ? 1 : 0)
        }
    }
}

struct RouterTab: View {
    @EnvironmentObject var model: RouterModel

    var body: some View {
        NavigationStack {
            RouterWebView(url: model.pages.url, token: model.pages.token, reloadTick: model.reloadTick)
                .ignoresSafeArea(edges: .bottom)
                .navigationTitle("Pi Router")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .navigationBarLeading) {
                        Circle()
                            .fill(model.bridgeConnected ? Color.green : Color.orange)
                            .frame(width: 10, height: 10)
                            .accessibilityLabel(model.bridgeConnected ? "Connected to the Pi" : "Not connected")
                    }
                    ToolbarItem(placement: .navigationBarTrailing) {
                        Button { model.reloadPages() } label: { Image(systemName: "arrow.clockwise") }
                    }
                }
        }
    }
}

struct PhoneTab: View {
    @EnvironmentObject var model: RouterModel
    @EnvironmentObject var updater: Updater

    var body: some View {
        NavigationStack {
            Form {
                statusSection
                sharingSection
                Section {
                    Toggle("Keep screen on while open", isOn: $model.keepAwake)
                } header: {
                    Text("Screen")
                }
                updateSection
            }
            .navigationTitle("This iPhone")
        }
    }

    private var statusSection: some View {
        Section {
            row(ok: model.connected || model.bridgeConnected,
                title: (model.connected || model.bridgeConnected)
                    ? (model.link == "wifi" ? "Connected to the Pi over Wi-Fi" : "Connected to the Pi by cable")
                    : "Waiting for the Pi",
                detail: (model.connected || model.bridgeConnected) ? nil :
                    (model.paired ? "Join the Pi's Wi-Fi network, or plug the Pi into this iPhone with a data cable."
                                  : "Plug the Pi into this iPhone with a data cable once. After that it also works over the Pi's Wi-Fi, no cable."))
            if model.wifiUnpaired != nil && !model.paired {
                Text("The Pi found this iPhone on its Wi-Fi, but they aren't paired yet. Plug in the cable once to pair.")
                    .foregroundStyle(.orange).font(.footnote)
            }
            if let s = model.status, model.connected {
                row(ok: s.proxy_ok == true,
                    title: s.proxy_ok == true ? "Sharing your 5G" : "The Pi can't reach the 5G proxy",
                    detail: s.proxy_ok == true ? nil :
                        (model.builtInProxy ? "Check 5G sharing below." : "Open Hiddify and tap connect."))
                if let m = s.message, !m.isEmpty {
                    Text(m).foregroundStyle(.orange).font(.footnote)
                }
            }
        } header: {
            Text("Status")
        }
    }

    private var updateSection: some View {
        Section {
            if let l = updater.latest, updater.updateAvailable {
                row(ok: false, title: "Update available: \(l.version)", detail: l.notes.isEmpty ? nil : l.notes)
                Button("Update with SideStore") { updater.install() }
            } else if updater.latest != nil {
                row(ok: true, title: "Up to date", detail: nil)
            } else if let e = updater.error {
                Text(e).font(.footnote).foregroundStyle(.secondary)
            }
            Button(updater.checking ? "Checking..." : "Check for updates") { updater.check(force: true) }
                .disabled(updater.checking)
        } header: {
            Text("App")
        } footer: {
            Text("This is version \(updater.currentVersion). Updates install through SideStore, which also renews the app every 7 days.")
        }
    }

    private var sharingSection: some View {
        Section {
            Toggle("Share 5G from this app", isOn: $model.builtInProxy)
            if model.builtInProxy {
                switch model.proxyState {
                case "ready":
                    row(ok: true, title: "Ready on port \(model.hiddifyPort)", detail: nil)
                case "busy":
                    row(ok: false, title: "Port \(model.hiddifyPort) is taken",
                        detail: "Another app (probably Hiddify) is using it. Turn Hiddify off, or turn this off to use Hiddify instead.")
                case "off":
                    row(ok: false, title: "Starting...", detail: nil)
                default:
                    row(ok: false, title: "Couldn't start", detail: model.proxyState)
                }
            }
            Toggle("Keep running in the background", isOn: $model.runInBackground)
        } header: {
            Text("5G sharing")
        } footer: {
            Text(model.builtInProxy
                 ? "No Hiddify needed. Works by cable, or over the Pi's Wi-Fi once paired (the iPhone will say that Wi-Fi has no internet; that's expected, the phone itself stays on 5G). With background on, the Pi stays online after you leave this app or lock the phone (it plays silence to stay awake, which uses a little battery). If you swipe the app away, sharing stops."
                 : "Using Hiddify: keep Hiddify connected with its mixed port set to the phone proxy port (change it on the Router tab).")
        }
    }

    private func row(ok: Bool, title: String, detail: String?) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Circle().fill(ok ? Color.green : Color.orange).frame(width: 10, height: 10).padding(.top, 6)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                if let d = detail { Text(d).font(.footnote).foregroundStyle(.secondary) }
            }
        }
    }
}
