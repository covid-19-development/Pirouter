import SwiftUI

struct ContentView: View {
    @EnvironmentObject var model: RouterModel
    @State private var showWifiPassword = false

    var body: some View {
        NavigationStack {
            Form {
                statusSection
                devicesSection
                sharingSection
                wifiSection
                portalSection
                adminSection
                advancedSection
                applySection
            }
            .navigationTitle("Pi Router")
        }
    }

    // MARK: Status

    private var statusSection: some View {
        Section {
            row(ok: model.connected,
                title: model.connected ? "Connected to the Pi" : "Waiting for the Pi",
                detail: model.connected ? nil : "Plug the Pi into this iPhone and keep this app open.")
            if model.connected, let s = model.status {
                row(ok: s.proxy_ok == true,
                    title: s.proxy_ok == true ? "Sharing your 5G" : "The Pi can't reach the 5G proxy",
                    detail: s.proxy_ok == true ? nil :
                        (model.builtInProxy ? "Check the built-in sharing below." : "Open Hiddify and tap connect."))
                if let up = s.uptime {
                    HStack {
                        Text("Pi running for")
                        Spacer()
                        Text(duration(up)).foregroundStyle(.secondary)
                    }
                }
                if let m = s.message, !m.isEmpty {
                    Text(m).foregroundStyle(.orange).font(.footnote)
                }
            }
        } header: {
            Text("Status")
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

    private func duration(_ s: Int) -> String {
        let h = s / 3600, m = (s % 3600) / 60
        return h > 0 ? "\(h) h \(m) min" : "\(m) min"
    }

    // MARK: Devices

    @ViewBuilder private var devicesSection: some View {
        if model.connected, let devices = model.status?.devices {
            Section {
                if devices.isEmpty {
                    Text("No devices have joined yet.").foregroundStyle(.secondary)
                }
                ForEach(devices) { d in
                    NavigationLink {
                        DeviceDetailView(mac: d.mac)
                    } label: {
                        DeviceRow(device: d)
                    }
                }
            } header: {
                Text("Devices (\(devices.filter { $0.online == true }.count) online)")
            } footer: {
                Text("Tap a device to see its data use, pause it, set a data limit or block it. Amounts shown are today's.")
            }
        }
    }

    // MARK: 5G sharing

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
                 ? "No Hiddify needed. With background on, the Pi stays online after you leave this app or lock the phone (it plays silence to stay awake, which uses a little battery). If you swipe the app away, sharing stops."
                 : "Using Hiddify: keep Hiddify connected with its mixed port set to the proxy port in Advanced.")
        }
    }

    // MARK: Settings

    private var wifiSection: some View {
        Section {
            TextField("Network name", text: $model.ssid)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
            HStack {
                if showWifiPassword {
                    TextField("Wi-Fi password", text: $model.wifiPassword)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } else {
                    SecureField("Wi-Fi password", text: $model.wifiPassword)
                }
                Button {
                    showWifiPassword.toggle()
                } label: {
                    Image(systemName: showWifiPassword ? "eye.slash" : "eye")
                }
                .buttonStyle(.borderless)
            }
            Picker("Band", selection: $model.band) {
                Text("2.4 GHz").tag("bg")
                Text("5 GHz").tag("a")
            }
            .pickerStyle(.segmented)
            Toggle("Hide the network name", isOn: $model.hidden)
        } header: {
            Text("Wi-Fi")
        } footer: {
            Text("2.4 GHz reaches further; 5 GHz is faster up close. Changing the name or password disconnects everyone until they rejoin.")
        }
    }

    private var portalSection: some View {
        Section {
            Toggle("Show the welcome page", isOn: $model.portalEnabled)
            HStack {
                Text("Let devices online for")
                Spacer()
                TextField("12", text: $model.portalHours)
                    .keyboardType(.numberPad)
                    .multilineTextAlignment(.trailing)
                    .frame(width: 60)
                Text("hours").foregroundStyle(.secondary)
            }
        } header: {
            Text("Welcome page")
        } footer: {
            Text("New devices see the welcome page (the game, or your uploaded site) and tap Continue to get online. Upload your own site from the admin page.")
        }
    }

    private var adminSection: some View {
        Section {
            SecureField("New admin password", text: $model.newAdmin)
                .textContentType(.newPassword)
            SecureField("New admin password again", text: $model.newAdmin2)
                .textContentType(.newPassword)
        } header: {
            Text("Admin page password")
        } footer: {
            Text("For logging in at https://10.42.0.1 from a laptop or another phone. Leave empty to keep the current one. Changing it logs everyone out.")
        }
    }

    private var advancedSection: some View {
        Section {
            HStack {
                Text("Proxy port")
                Spacer()
                TextField("12334", text: $model.hiddifyPort)
                    .keyboardType(.numberPad)
                    .multilineTextAlignment(.trailing)
                    .frame(width: 80)
            }
            Toggle("Keep screen on while open", isOn: $model.keepAwake)
        } header: {
            Text("Advanced")
        }
    }

    private var applySection: some View {
        Section {
            Button {
                hideKeyboard()
                model.apply()
            } label: {
                HStack {
                    Spacer()
                    Text(model.sending ? "Sending..." : "Save to Pi").bold()
                    Spacer()
                }
            }
            .disabled(model.sending)
            if model.dirty && !model.sending {
                Button("Discard changes", role: .destructive) { model.discardEdits() }
            }
            if !model.note.isEmpty {
                Text(model.note)
                    .font(.footnote)
                    .foregroundStyle(model.noteIsError ? Color.red : Color.green)
            }
        } footer: {
            Text("The Pi picks up changes within a few seconds while this app is running.")
        }
    }

    private func hideKeyboard() {
        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
    }
}
