import Foundation
import Network

/// Tiny HTTP server on port 12450. The Pi polls GET /wanted for new settings and posts its
/// status to POST /status, either through the USB cable (usbmuxd/iproxy; arrives as loopback)
/// or over its own Wi-Fi from 10.42.0.1. Wi-Fi requests must be signed with the key the Pi
/// gave us over USB (PiAuth); anything else on the Wi-Fi is refused.
final class LocalServer {
    static let port: UInt16 = 12450

    /// Status from the Pi; the Bool is true when it came over USB.
    var onStatus: ((Data, Bool) -> Void)?
    /// The Pi tried Wi-Fi but we have no key yet (plug in once to pair).
    var onUnpaired: (() -> Void)?
    var onState: ((String) -> Void)?

    private var listener: NWListener?
    private let queue = DispatchQueue(label: "pirouter.server")
    private let lock = NSLock()
    private var wanted = Data("{\"version\":0}".utf8)

    func setWanted(_ data: Data) {
        lock.lock(); wanted = data; lock.unlock()
    }

    private func currentWanted() -> Data {
        lock.lock(); defer { lock.unlock() }
        return wanted
    }

    func start() {
        stop()
        let params = NWParameters.tcp       // all interfaces: USB (loopback) and the Pi's Wi-Fi
        params.allowLocalEndpointReuse = true
        guard let port = NWEndpoint.Port(rawValue: LocalServer.port) else { return }
        do {
            let l = try NWListener(using: params, on: port)
            l.stateUpdateHandler = { [weak self] state in
                switch state {
                case .ready: self?.onState?("ready")
                case .failed(let error): self?.onState?("failed: \(error)")
                case .cancelled: self?.onState?("stopped")
                default: break
                }
            }
            l.newConnectionHandler = { [weak self] conn in self?.handle(conn) }
            l.start(queue: queue)
            listener = l
        } catch {
            onState?("failed: \(error)")
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
    }

    // MARK: - HTTP

    struct Request {
        let method: String
        let path: String
        let headers: [String: String]   // lower-case names
        let body: Data
        let consumed: Int               // bytes of the buffer this request used
    }

    private func handle(_ conn: NWConnection) {
        let origin = PiAuth.origin(of: conn)
        if origin == .other {
            conn.cancel()
            return
        }
        conn.start(queue: queue)
        receive(conn, buffer: Data(), usb: origin == .usb)
    }

    private func receive(_ conn: NWConnection, buffer: Data, usb: Bool) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self = self else { conn.cancel(); return }
            var buf = buffer
            if let data = data { buf.append(data) }
            if let req = LocalServer.parse(buf) {
                var nonce: String? = nil
                if !usb {
                    guard PiAuth.paired else {
                        self.onUnpaired?()
                        return self.send(conn, "403 Forbidden", Data("{\"error\":\"not paired\"}".utf8), nonce: nil)
                    }
                    guard PiAuth.requestOK(method: req.method, path: req.path, body: req.body,
                                           nonce: req.headers["x-pi-nonce"], sig: req.headers["x-pi-sig"]) else {
                        return self.send(conn, "403 Forbidden", Data("{}".utf8), nonce: nil)
                    }
                    nonce = req.headers["x-pi-nonce"]
                }
                if req.method == "GET" && req.path == "/bridge" {
                    // The Pi keeps this one open and fetches the app's pages through it.
                    let rest = Data(buf)
                    var extra = ""
                    if let n = nonce, let sig = PiAuth.responseSig(nonce: n, status: 200, body: Data()) {
                        extra = "X-Pi-Sig: \(sig)\r\n"
                    }
                    Bridge.shared.attach(conn, leftover: rest.count > req.consumed ? rest.subdata(in: req.consumed..<rest.count) : Data(),
                                         extraHeaders: extra)
                    return
                }
                self.respond(conn, req, usb: usb, nonce: nonce)
            } else if isComplete || error != nil || buf.count > 1_000_000 {
                conn.cancel()
            } else {
                self.receive(conn, buffer: buf, usb: usb)
            }
        }
    }

    static func parse(_ raw: Data) -> Request? {
        let buf = Data(raw)   // re-based so indices start at 0
        guard let end = buf.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        let head = String(decoding: buf.subdata(in: 0..<end.lowerBound), as: UTF8.self)
        let lines = head.components(separatedBy: "\r\n")
        let first = lines.first?.split(separator: " ") ?? []
        guard first.count >= 2 else {
            return Request(method: "", path: "", headers: [:], body: Data(), consumed: end.upperBound)
        }
        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            let kv = line.split(separator: ":", maxSplits: 1)
            if kv.count == 2 {
                headers[kv[0].trimmingCharacters(in: .whitespaces).lowercased()] = kv[1].trimmingCharacters(in: .whitespaces)
            }
        }
        let length = max(0, Int(headers["content-length"] ?? "0") ?? 0)
        let bodyStart = end.upperBound
        guard buf.count - bodyStart >= length else { return nil }
        return Request(method: String(first[0]), path: String(first[1]), headers: headers,
                       body: buf.subdata(in: bodyStart..<(bodyStart + length)), consumed: bodyStart + length)
    }

    private func respond(_ conn: NWConnection, _ req: Request, usb: Bool, nonce: String?) {
        var code = "200 OK"
        var body = Data("{}".utf8)
        if req.method == "GET" && req.path == "/hello" {
            body = Data("{\"app\":\"pirouter\"}".utf8)
        } else if req.method == "GET" && req.path == "/wanted" {
            body = currentWanted()
            if !usb { body = LocalServer.withoutAdminPassword(body) }
        } else if req.method == "POST" && req.path == "/status" {
            onStatus?(req.body, usb)
        } else {
            code = "404 Not Found"
        }
        send(conn, code, body, nonce: nonce)
    }

    private func send(_ conn: NWConnection, _ code: String, _ body: Data, nonce: String?) {
        var head = "HTTP/1.1 \(code)\r\nContent-Type: application/json\r\nContent-Length: \(body.count)\r\nConnection: close\r\n"
        if let n = nonce, let status = Int(code.prefix(3)), let sig = PiAuth.responseSig(nonce: n, status: status, body: body) {
            head += "X-Pi-Sig: \(sig)\r\n"
        }
        var out = Data((head + "\r\n").utf8)
        out.append(body)
        conn.send(content: out, completion: .contentProcessed { _ in conn.cancel() })
    }

    /// Wi-Fi traffic can be sniffed by anyone with the Wi-Fi password, so the admin password
    /// only ever travels over the cable.
    static func withoutAdminPassword(_ data: Data) -> Data {
        guard var obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return data }
        obj.removeValue(forKey: "admin_password")
        obj.removeValue(forKey: "admin_version")
        return (try? JSONSerialization.data(withJSONObject: obj)) ?? data
    }
}
