import CryptoKit
import Foundation
import Network

/// Lets the Pi and this app trust each other over the Pi's Wi-Fi, where (unlike USB) anyone who
/// knows the Wi-Fi password could pretend to be either side.
///
/// Pairing: over USB the Pi includes `app_key` in its status. We keep it. Over Wi-Fi every
/// request from the Pi carries X-Pi-Nonce + X-Pi-Sig, and every answer carries X-Pi-Sig:
///   request:  HMAC-SHA256(key, "pirouter-req\n<nonce>\n<METHOD> <path>\n<sha256 hex of body>")
///   response: HMAC-SHA256(key, "pirouter-resp\n<nonce>\n<status code>\n<sha256 hex of body>")
/// (router.py does the same.) Only connections from the Pi's address are accepted at all.
enum PiAuth {
    static let piAddress = IPv4Address("10.42.0.1")!
    private static let keyName = "piKey"

    static var key: String? {
        let k = UserDefaults.standard.string(forKey: keyName)
        return (k?.isEmpty ?? true) ? nil : k
    }

    static var paired: Bool { key != nil }

    static func store(_ k: String) {
        guard k.count >= 32, k != key else { return }
        UserDefaults.standard.set(k, forKey: keyName)
    }

    /// Where a connection came from: through the USB cable (usbmuxd shows up as loopback),
    /// from the Pi over Wi-Fi, or from something else (refused).
    enum Origin { case usb, piWifi, other }

    static func origin(of conn: NWConnection) -> Origin {
        guard case .hostPort(let host, _) = conn.endpoint else { return .other }
        switch host {
        case .ipv4(let a):
            if a.isLoopback { return .usb }
            if a == piAddress { return .piWifi }
            return .other
        case .ipv6(let a):
            if a.isLoopback { return .usb }
            if let v4 = a.asIPv4, v4 == piAddress { return .piWifi }
            return .other
        default:
            return .other
        }
    }

    private static func hex(_ d: some Sequence<UInt8>) -> String {
        d.map { String(format: "%02x", $0) }.joined()
    }

    private static func mac(_ text: String) -> String? {
        guard let k = key else { return nil }
        let m = HMAC<SHA256>.authenticationCode(for: Data(text.utf8), using: SymmetricKey(data: Data(k.utf8)))
        return hex(m)
    }

    static func requestOK(method: String, path: String, body: Data, nonce: String?, sig: String?) -> Bool {
        guard let n = nonce, n.count >= 16, n.count <= 128, let s = sig,
              let want = mac("pirouter-req\n\(n)\n\(method) \(path)\n\(hex(SHA256.hash(data: body)))") else { return false }
        return constantTimeEqual(want, s.lowercased())
    }

    static func responseSig(nonce: String, status: Int, body: Data) -> String? {
        mac("pirouter-resp\n\(nonce)\n\(status)\n\(hex(SHA256.hash(data: body)))")
    }

    private static func constantTimeEqual(_ a: String, _ b: String) -> Bool {
        let x = Array(a.utf8), y = Array(b.utf8)
        guard x.count == y.count else { return false }
        var d: UInt8 = 0
        for i in 0..<x.count { d |= x[i] ^ y[i] }
        return d == 0
    }
}
