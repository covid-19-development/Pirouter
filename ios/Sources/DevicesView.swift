import SwiftUI

enum Bytes {
    static func text(_ n: Int?) -> String {
        ByteCountFormatter.string(fromByteCount: Int64(n ?? 0), countStyle: .decimal)
    }
    static func rate(_ n: Int?) -> String { text(n) + "/s" }
}

/// Row in the main list.
struct DeviceRow: View {
    @EnvironmentObject var model: RouterModel
    let device: PiDevice

    var body: some View {
        HStack(spacing: 12) {
            Circle()
                .fill(device.online == true ? Color.green : Color.gray.opacity(0.5))
                .frame(width: 10, height: 10)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(device.displayName).lineLimit(1)
                    tags
                }
                Text(subtitle).font(.footnote).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer()
            if model.isPending(device) {
                ProgressView()
            } else {
                Text(Bytes.text(device.today)).font(.footnote.monospacedDigit()).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder private var tags: some View {
        if device.blocked == true {
            Tag(text: "Blocked", color: .red)
        } else if device.paused == true {
            Tag(text: "Paused", color: .orange)
        }
        if device.over_limit == true {
            Tag(text: "Limit", color: .orange)
        }
    }

    private var subtitle: String {
        if device.online == true {
            return "\u{2193} \(Bytes.rate(device.down_rate))  \u{2191} \(Bytes.rate(device.up_rate))"
        }
        return "Offline"
    }
}

struct Tag: View {
    let text: String
    let color: Color
    var body: some View {
        Text(text)
            .font(.caption2.bold())
            .padding(.horizontal, 6).padding(.vertical, 2)
            .background(color.opacity(0.2), in: RoundedRectangle(cornerRadius: 5))
            .foregroundStyle(color)
    }
}

/// Detail page: usage, pause, disconnect, block, data limit, rename, reset, forget.
struct DeviceDetailView: View {
    @EnvironmentObject var model: RouterModel
    @Environment(\.dismiss) private var dismiss
    let mac: String

    @State private var limitText = ""
    @State private var period = "day"
    @State private var newName = ""
    @State private var loaded = false
    @State private var confirmBlock = false

    private var device: PiDevice? {
        model.status?.devices?.first { $0.mac == mac }
    }

    var body: some View {
        Form {
            if let d = device {
                usageSection(d)
                controlSection(d)
                limitSection(d)
                nameSection(d)
                otherSection(d)
            } else {
                Text("This device is no longer listed.").foregroundStyle(.secondary)
            }
        }
        .navigationTitle(device?.displayName ?? "Device")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear(perform: loadFields)
        .confirmationDialog("Block this device?", isPresented: $confirmBlock, titleVisibility: .visible) {
            Button("Block", role: .destructive) { if let d = device { model.device(d, "block") } }
        } message: {
            Text("It gets kicked off the Wi-Fi and can't use it again until you unblock it.")
        }
    }

    private func loadFields() {
        guard !loaded, let d = device else { return }
        loaded = true
        limitText = (d.limit_mb ?? 0) > 0 ? String(d.limit_mb!) : ""
        period = d.period ?? "day"
        newName = d.name ?? ""
    }

    private func usageSection(_ d: PiDevice) -> some View {
        Section {
            if model.isPending(d) {
                HStack { ProgressView(); Text("Sending to the Pi...").foregroundStyle(.secondary) }
            }
            HStack {
                Text(d.online == true ? "Online" : "Offline")
                Spacer()
                Text(d.ip ?? "").foregroundStyle(.secondary).font(.footnote.monospaced())
            }
            if d.online == true {
                value("Download now", Bytes.rate(d.down_rate))
                value("Upload now", Bytes.rate(d.up_rate))
            } else if let seen = d.seen, seen > 0 {
                value("Last seen", Date(timeIntervalSince1970: TimeInterval(seen)).formatted(date: .abbreviated, time: .shortened))
            }
            value("Today", Bytes.text(d.today))
            value("This month", Bytes.text(d.month))
            value("Total", Bytes.text(d.total))
        } header: {
            Text("Data used")
        }
    }

    private func controlSection(_ d: PiDevice) -> some View {
        Section {
            if d.paused == true {
                Button("Resume internet") { model.device(d, "resume") }
            } else {
                Button("Pause internet") { model.device(d, "pause") }
            }
            if d.online == true {
                Button("Disconnect from Wi-Fi") { model.device(d, "kick") }
            }
            if d.blocked == true {
                Button("Unblock") { model.device(d, "unblock") }
            } else {
                Button("Block", role: .destructive) { confirmBlock = true }
            }
        } footer: {
            Text("Pause keeps it on the Wi-Fi with no internet. Disconnect kicks it off once (it can rejoin). Block keeps it off.")
        }
    }

    private func limitSection(_ d: PiDevice) -> some View {
        Section {
            HStack {
                Text("Limit")
                Spacer()
                TextField("None", text: $limitText)
                    .keyboardType(.numberPad)
                    .multilineTextAlignment(.trailing)
                    .frame(width: 90)
                Text("MB").foregroundStyle(.secondary)
            }
            Picker("Resets", selection: $period) {
                Text("Daily").tag("day")
                Text("Monthly").tag("month")
                Text("Never").tag("total")
            }
            Button("Save limit") {
                hideKeyboard()
                let mb = Int(limitText.trimmingCharacters(in: .whitespaces)) ?? 0
                model.device(d, "limit", limitMB: max(0, mb), period: period)
            }
            if (d.limit_mb ?? 0) > 0 {
                value("Used toward limit", "\(Bytes.text(d.used)) of \(Bytes.text((d.limit_mb ?? 0) * 1_000_000))")
            }
        } header: {
            Text("Data limit")
        } footer: {
            Text("When it reaches the limit its internet stops until the limit resets, you raise it, or you reset its usage. Leave empty for no limit. 1000 MB = 1 GB.")
        }
    }

    private func nameSection(_ d: PiDevice) -> some View {
        Section {
            TextField("Name", text: $newName)
            Button("Save name") {
                hideKeyboard()
                model.device(d, "rename", name: newName)
            }
        } header: {
            Text("Name")
        } footer: {
            if let h = d.host, !h.isEmpty {
                Text("It calls itself \"\(h)\". \(d.mac)")
            } else {
                Text(d.mac)
            }
        }
    }

    private func otherSection(_ d: PiDevice) -> some View {
        Section {
            Button("Reset data usage") { model.device(d, "reset") }
            if d.online != true {
                Button("Forget this device", role: .destructive) {
                    model.device(d, "forget")
                    dismiss()
                }
            }
        }
    }

    private func value(_ label: String, _ v: String) -> some View {
        HStack {
            Text(label)
            Spacer()
            Text(v).foregroundStyle(.secondary).monospacedDigit()
        }
    }

    private func hideKeyboard() {
        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
    }
}
