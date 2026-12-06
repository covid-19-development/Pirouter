import Foundation
import Network

/// Serves the Pi's pages to this app's web view at http://127.0.0.1:12460, fetching each one from
/// the Pi through the Bridge. Loopback only, and every request must carry this launch's random
/// token cookie, so other apps on the phone can't use it to control the router.
final class PageServer {
    static let port: UInt16 = 12460
    static let maxRequest = 27 * 1024 * 1024

    let token: String = {
        var bytes = [UInt8](repeating: 0, count: 24)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }()

    private var listener: NWListener?
    private let queue = DispatchQueue(label: "pirouter.pages")

    var url: URL { URL(string: "http://127.0.0.1:\(PageServer.port)/")! }

    func start() {
        queue.async {
            if self.listener != nil { return }
            let params = NWParameters.tcp
            params.requiredInterfaceType = .loopback
            params.allowLocalEndpointReuse = true
            guard let port = NWEndpoint.Port(rawValue: PageServer.port),
                  let l = try? NWListener(using: params, on: port) else { return }
            l.stateUpdateHandler = { [weak self, weak l] state in
                switch state {
                case .failed, .cancelled:
                    self?.queue.async { if self?.listener === l { self?.listener = nil } }
                default: break
                }
            }
            l.newConnectionHandler = { [weak self] c in
                guard let self = self else { c.cancel(); return }
                c.start(queue: self.queue)
                self.receive(c, Data())
            }
            l.start(queue: self.queue)
            self.listener = l
        }
    }

    private func receive(_ c: NWConnection, _ buffer: Data) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 262144) { [weak self] data, _, isComplete, error in
            guard let self = self else { c.cancel(); return }
            var buf = buffer
            if let data = data { buf.append(data) }
            if let req = LocalServer.parse(buf) {
                self.respond(c, req)
            } else if isComplete || error != nil || buf.count > PageServer.maxRequest {
                c.cancel()
            } else {
                self.receive(c, buf)
            }
        }
    }

    private func hasToken(_ req: LocalServer.Request) -> Bool {
        for part in (req.headers["cookie"] ?? "").split(separator: ";") {
            let kv = part.trimmingCharacters(in: .whitespaces).split(separator: "=", maxSplits: 1)
            if kv.count == 2, kv[0] == "prt", kv[1] == Substring(token) { return true }
        }
        return false
    }

    private func respond(_ c: NWConnection, _ req: LocalServer.Request) {
        guard hasToken(req) else {
            return send(c, status: 403, headers: ["Content-Type": "text/plain"], body: Data("Forbidden".utf8))
        }
        var fwd: [String: String] = [:]
        if let ct = req.headers["content-type"] { fwd["Content-Type"] = ct }
        Bridge.shared.request(method: req.method, path: req.path, headers: fwd, body: req.body) { [weak self] resp in
            guard let self = self else { return }
            if let r = resp {
                self.send(c, status: r.status, headers: r.headers, body: r.body)
            } else {
                self.send(c, status: 200, headers: ["Content-Type": "text/html; charset=utf-8"], body: PageServer.waitingPage)
            }
        }
    }

    private func send(_ c: NWConnection, status: Int, headers: [String: String], body: Data) {
        var head = "HTTP/1.1 \(status) \(PageServer.reason(status))\r\n"
        for (k, v) in headers where k.lowercased() != "content-length" && k.lowercased() != "connection" {
            head += "\(k): \(v)\r\n"
        }
        head += "Content-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        var out = Data(head.utf8)
        out.append(body)
        c.send(content: out, completion: .contentProcessed { _ in c.cancel() })
    }

    private static func reason(_ s: Int) -> String {
        switch s {
        case 200: return "OK"
        case 303: return "See Other"
        case 302: return "Found"
        case 403: return "Forbidden"
        case 404: return "Not Found"
        default: return "Status"
        }
    }

    static let waitingPage = Data("""
    <!doctype html><html><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
    <meta http-equiv=refresh content=3>
    <style>body{font-family:-apple-system,sans-serif;background:#0f1115;color:#eceef1;text-align:center;padding:60px 24px}
    p{color:#9ba1ab}</style></head><body>
    <h2>Waiting for the Pi</h2>
    <p>Plug the Pi into this iPhone with a data cable and keep this app running.<br>This page loads by itself once it's connected.</p>
    </body></html>
    """.utf8)
}
