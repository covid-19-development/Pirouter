import Foundation
import SwiftUI
import UIKit

struct PiClient: Codable, Hashable {
    var mac: String
    var ip: String
    var name: String
}

/// One device that has used the Pi's Wi-Fi (see Devices.listing in router.py).
struct PiDevice: Codable, Hashable, Identifiable {
    var mac: String
    var ip: String?
    var host: String?
    var name: String?
    var online: Bool?
    var seen: Int?
    var up_rate: Int?
    var down_rate: Int?
    var today: Int?
    var month: Int?
    var total: Int?
    var limit_mb: Int?
    var period: String?
    var used: Int?
    var paused: Bool?
    var blocked: Bool?
    var over_limit: Bool?

    var id: String { mac }
    var displayName: String {
        if let n = name, !n.isEmpty { return n }
        return "Unknown device"
    }
}

/// A device command for the Pi (pause, block, limit...). `id` only ever grows; the Pi reports
/// the last one it applied as `action_id`.
struct DeviceAction: Codable, Hashable {
    var id: Int
    var mac: String
    var action: String
    var name: String?
    var limit_mb: Int?
    var period: String?
}

/// What the Pi reports (see app_status_payload in router.py).
struct PiStatus: Codable {
    var devices: [PiDevice]?
    var action_id: Int?
    var ssid: String?
    var password: String?
    var band: String?
    var hidden: Bool?
    var version: Int?
    var phone: String?
    var proxy_ok: Bool?
    var clients: [PiClient]?
    var uptime: Int?
    var portal_enabled: Bool?
    var portal_hours: Int?
    var hiddify_port: Int?
    var link: String?
    var app_key: String?
    var admin_set: Bool?
    var admin_version: Int?
    var message: String?
}

/// What the app asks the Pi to use (served at GET /wanted).
struct Wanted: Codable {
    var version: Int
    var ssid: String
    var password: String
    var band: String
    var hidden: Bool
    var hiddify_port: Int
    var portal_enabled: Bool
    var portal_hours: Int
    var admin_password: String?
    var admin_version: Int?
    var actions: [DeviceAction]?
}

@MainActor
final class RouterModel: ObservableObject {
    // Editable settings
    @Published var ssid = "" { didSet { edited() } }
    @Published var wifiPassword = "" { didSet { edited() } }
    @Published var band = "bg" { didSet { edited() } }
    @Published var hidden = false { didSet { edited() } }
    @Published var portalEnabled = false { didSet { edited() } }
    @Published var portalHours = "12" { didSet { edited() } }
    @Published var hiddifyPort = "12334" { didSet { edited() } }
    @Published var newAdmin = ""
    @Published var newAdmin2 = ""
    @Published var keepAwake = true { didSet { applyIdleTimer() } }
    /// Share 5G from this app (built-in proxy) instead of needing Hiddify.
    @Published var builtInProxy = RouterModel.flag("builtInProxy", true) {
        didSet { UserDefaults.standard.set(builtInProxy, forKey: "builtInProxy"); updateProxy() }
    }
    /// Keep running after you leave the app (silent audio).
    @Published var runInBackground = RouterModel.flag("runInBackground", true) {
        didSet { UserDefaults.standard.set(runInBackground, forKey: "runInBackground"); updateBackground() }
    }
    @Published private(set) var proxyState = "off"
    /// Last time the Pi tried to reach us over Wi-Fi before we were paired.
    @Published private(set) var wifiUnpaired: Date?
    @Published private(set) var paired = PiAuth.paired
    /// How the Pi last reached us: "usb" or "wifi".
    @Published private(set) var link: String?
    @Published private(set) var bridgeConnected = false
    @Published private(set) var reloadTick = 0
    let pages = PageServer()

    // State
    @Published private(set) var status: PiStatus?
    @Published private(set) var lastSeen: Date?
    @Published private(set) var serverState = "starting"
    @Published private(set) var note = ""
    @Published private(set) var noteIsError = false
    @Published private(set) var dirty = false
    @Published private(set) var sending = false
    @Published var now = Date()

    private let server = LocalServer()
    private let proxy = ProxyServer()
    private let keepAlive = KeepAlive()
    private var serverRunning = false
    private var loading = false
    private var active = false
    private var pendingVersion = 0
    private var adminPendingVersion = 0
    private var lastWanted: Wanted?
    @Published private(set) var pendingActions: [DeviceAction] = []
    private var lastActionId = 0
    private var ticker: Timer?

    init() {
        server.onStatus = { [weak self] data, usb in
            Task { @MainActor in self?.received(data, usb: usb) }
        }
        server.onUnpaired = { [weak self] in
            Task { @MainActor in self?.wifiUnpaired = Date() }
        }
        server.onState = { [weak self] s in
            Task { @MainActor in self?.serverState = s }
        }
        Bridge.shared.onChange = { [weak self] up in
            Task { @MainActor in
                guard let self = self else { return }
                let was = self.bridgeConnected
                self.bridgeConnected = up
                if up && !was { self.reloadTick += 1 }   // show the Pi's pages as soon as it connects
            }
        }
        pages.start()
        proxy.onState = { [weak self] s in
            Task { @MainActor in self?.proxyState = s }
        }
        ticker = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.now = Date() }
        }
        updateProxy()
        updateBackground()
    }

    nonisolated private static func flag(_ key: String, _ fallback: Bool) -> Bool {
        UserDefaults.standard.object(forKey: key) as? Bool ?? fallback
    }

    /// Port the built-in proxy listens on; follows the Pi's "phone proxy port" setting.
    private var proxyPort: UInt16 {
        let v = UserDefaults.standard.integer(forKey: "proxyPort")
        return (1...65535).contains(v) ? UInt16(v) : 12334
    }

    private func setProxyPort(_ port: Int) {
        guard (1...65535).contains(port), port != Int(proxyPort) else { return }
        UserDefaults.standard.set(port, forKey: "proxyPort")
        updateProxy()
    }

    var connected: Bool {
        guard let t = lastSeen else { return false }
        return now.timeIntervalSince(t) < 12
    }

    func scene(active isActive: Bool) {
        active = isActive
        if isActive {
            startServer()
            pages.start()
            updateProxy()
            keepAlive.resume()
        } else if !(runInBackground && keepAlive.running) {
            server.stop()
            serverRunning = false
        }
        applyIdleTimer()
    }

    private func startServer() {
        if !serverRunning || serverState != "ready" {
            server.start()
            serverRunning = true
        }
    }

    private func updateProxy() {
        if builtInProxy { proxy.ensure(port: proxyPort) } else { proxy.stop() }
    }

    private func updateBackground() {
        if runInBackground { keepAlive.start() } else { keepAlive.stop() }
    }

    private func applyIdleTimer() {
        UIApplication.shared.isIdleTimerDisabled = keepAwake && active
    }

    private func edited() {
        if !loading { dirty = true }
    }

    // MARK: - From the Pi

    private func received(_ data: Data, usb: Bool) {
        guard let s = try? JSONDecoder().decode(PiStatus.self, from: data) else { return }
        if usb, let k = s.app_key {
            PiAuth.store(k)       // the cable is the trusted way to pair for Wi-Fi
            paired = PiAuth.paired
        }
        link = usb ? "usb" : "wifi"
        wifiUnpaired = nil
        status = s
        lastSeen = Date()
        now = Date()

        if let done = s.action_id, !pendingActions.isEmpty {
            let before = pendingActions.count
            pendingActions.removeAll { $0.id <= done }
            if pendingActions.count != before { republish() }
        }

        if adminPendingVersion > 0, let v = s.admin_version, v >= adminPendingVersion {
            adminPendingVersion = 0
            if var w = lastWanted {           // stop serving the password once it's applied
                w.admin_password = nil
                publish(w)
            }
            setNote("Admin password changed.", error: false)
        }
        if pendingVersion > 0, let v = s.version, v >= pendingVersion {
            pendingVersion = 0
            sending = false
            if let m = s.message, !m.isEmpty {
                setNote(m, error: true)
            } else if adminPendingVersion == 0 {
                setNote("Saved on the Pi.", error: false)
            }
            dirty = false
        }
        if !dirty && pendingVersion == 0 {
            load(from: s)
        }
    }

    private func load(from s: PiStatus) {
        loading = true
        if let v = s.ssid { ssid = v }
        if let v = s.password { wifiPassword = v }
        if let v = s.band { band = v }
        if let v = s.hidden { hidden = v }
        if let v = s.portal_enabled { portalEnabled = v }
        if let v = s.portal_hours { portalHours = String(v) }
        if let v = s.hiddify_port { hiddifyPort = String(v); setProxyPort(v) }
        loading = false
    }

    // MARK: - To the Pi

    func apply() {
        let name = ssid.trimmingCharacters(in: .whitespaces)
        guard (1...32).contains(name.utf8.count) else { return setNote("Network name must be 1-32 characters.", error: true) }
        guard (8...63).contains(wifiPassword.count) else { return setNote("Wi-Fi password must be 8-63 characters.", error: true) }
        guard let port = Int(hiddifyPort), (1...65535).contains(port) else { return setNote("Proxy port must be a number from 1 to 65535.", error: true) }
        guard let hours = Int(portalHours), (1...720).contains(hours) else { return setNote("Welcome page hours must be 1-720.", error: true) }
        if !newAdmin.isEmpty || !newAdmin2.isEmpty {
            guard newAdmin == newAdmin2 else { return setNote("The two admin passwords don't match.", error: true) }
            guard newAdmin.count >= 8 else { return setNote("Admin password must be at least 8 characters.", error: true) }
            guard link != "wifi" || !connected else {
                return setNote("The admin password only changes over the cable (Wi-Fi can be overheard). Plug in, or use https://10.42.0.1.", error: true)
            }
        }

        let version = max(Int(Date().timeIntervalSince1970), (status?.version ?? 0) + 1)
        var w = Wanted(version: version, ssid: name, password: wifiPassword, band: band, hidden: hidden,
                       hiddify_port: port, portal_enabled: portalEnabled, portal_hours: hours,
                       admin_password: nil, admin_version: nil)
        if !newAdmin.isEmpty {
            w.admin_password = newAdmin
            w.admin_version = version
            adminPendingVersion = version
        }
        pendingVersion = version
        publish(w)
        setProxyPort(port)
        newAdmin = ""
        newAdmin2 = ""
        sending = true
        setNote(connected ? "Sending to the Pi..." : "Waiting for the Pi. Keep this app open, on the Pi's Wi-Fi or plugged in.", error: false)
    }

    func reloadPages() {
        reloadTick += 1
    }

    // MARK: - Devices

    func device(_ d: PiDevice, _ action: String, name: String? = nil, limitMB: Int? = nil, period: String? = nil) {
        let id = max(Int(Date().timeIntervalSince1970 * 1000), lastActionId + 1, (status?.action_id ?? 0) + 1)
        lastActionId = id
        pendingActions.append(DeviceAction(id: id, mac: d.mac, action: action, name: name, limit_mb: limitMB, period: period))
        republish()
    }

    func isPending(_ d: PiDevice) -> Bool {
        pendingActions.contains { $0.mac == d.mac }
    }

    private func republish() {
        var w = lastWanted ?? Wanted(version: 0, ssid: "", password: "", band: "bg", hidden: false,
                                      hiddify_port: Int(proxyPort), portal_enabled: false, portal_hours: 12,
                                      admin_password: nil, admin_version: nil, actions: nil)
        w.actions = pendingActions.isEmpty ? nil : pendingActions
        publish(w)
    }

    func discardEdits() {
        dirty = false
        if let s = status { load(from: s) }
        setNote("", error: false)
    }

    private func publish(_ w: Wanted) {
        var w = w
        w.actions = pendingActions.isEmpty ? nil : pendingActions
        lastWanted = w
        if let data = try? JSONEncoder().encode(w) {
            server.setWanted(data)
        }
    }

    private func setNote(_ text: String, error: Bool) {
        note = text
        noteIsError = error
    }
}
