import Foundation
import Network

/// Tiny HTTP server on the phone's loopback interface (port 12450).
/// The Pi reaches it through the USB cable (usbmuxd/iproxy), polls GET /wanted for new settings,
/// and posts its status to POST /status. Loopback-only: nothing on Wi-Fi can reach it, and iOS
/// doesn't ask for Local Network permission.
final class LocalServer {
    static let port: UInt16 = 12450

    var onStatus: ((Data) -> Void)?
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
        let params = NWParameters.tcp
        params.requiredInterfaceType = .loopback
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

    private struct Request {
        let method: String
        let path: String
        let body: Data
    }

    private func handle(_ conn: NWConnection) {
        conn.start(queue: queue)
        receive(conn, buffer: Data())
    }

    private func receive(_ conn: NWConnection, buffer: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self = self else { conn.cancel(); return }
            var buf = buffer
            if let data = data { buf.append(data) }
            if let req = LocalServer.parse(buf) {
                self.respond(conn, req)
            } else if isComplete || error != nil || buf.count > 1_000_000 {
                conn.cancel()
            } else {
                self.receive(conn, buffer: buf)
            }
        }
    }

    private static func parse(_ raw: Data) -> Request? {
        let buf = Data(raw)   // re-based so indices start at 0
        guard let end = buf.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        let head = String(decoding: buf.subdata(in: 0..<end.lowerBound), as: UTF8.self)
        let lines = head.components(separatedBy: "\r\n")
        let first = lines.first?.split(separator: " ") ?? []
        guard first.count >= 2 else { return Request(method: "", path: "", body: Data()) }
        var length = 0
        for line in lines.dropFirst() {
            let kv = line.split(separator: ":", maxSplits: 1)
            if kv.count == 2, kv[0].trimmingCharacters(in: .whitespaces).lowercased() == "content-length" {
                length = Int(kv[1].trimmingCharacters(in: .whitespaces)) ?? 0
            }
        }
        let bodyStart = end.upperBound
        guard buf.count - bodyStart >= length else { return nil }
        return Request(method: String(first[0]), path: String(first[1]),
                       body: buf.subdata(in: bodyStart..<(bodyStart + length)))
    }

    private func respond(_ conn: NWConnection, _ req: Request) {
        var code = "200 OK"
        var body = Data("{}".utf8)
        if req.method == "GET" && req.path == "/wanted" {
            body = currentWanted()
        } else if req.method == "POST" && req.path == "/status" {
            onStatus?(req.body)
        } else {
            code = "404 Not Found"
        }
        var out = Data("HTTP/1.1 \(code)\r\nContent-Type: application/json\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n".utf8)
        out.append(body)
        conn.send(content: out, completion: .contentProcessed { _ in conn.cancel() })
    }
}
