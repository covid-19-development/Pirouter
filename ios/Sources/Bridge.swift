import Foundation
import Network

/// The Pi's connection into this app, used to fetch the Pi's pages.
///
/// The phone can't open connections to the Pi over USB (usbmux only goes computer -> phone), so the
/// Pi dials our server (LocalServer, port 12450; over USB or, signed, over its Wi-Fi) with
/// "GET /bridge" and keeps it open.
/// After that each line is JSON:
///   app -> Pi: {"id": n, "method", "path", "headers", "body": base64}   and {"pong": 1}
///   Pi -> app: {"id": n, "status", "headers", "body": base64}            and {"ping": 1}
final class Bridge {
    static let shared = Bridge()

    struct Response {
        let status: Int
        let headers: [String: String]
        let body: Data
    }

    /// Called on the bridge queue when the Pi connects or goes away.
    var onChange: ((Bool) -> Void)?

    private let queue = DispatchQueue(label: "pirouter.bridge")
    private var conn: NWConnection?
    private var buffer = Data()
    private var nextId = 1
    private var pending: [Int: (Response?) -> Void] = [:]

    var connected: Bool { queue.sync { conn != nil } }

    /// LocalServer hands over a connection that asked for /bridge.
    func attach(_ c: NWConnection, leftover: Data, extraHeaders: String = "") {
        queue.async {
            self.drop()
            self.conn = c
            self.buffer = leftover
            let head = Data("HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\n\(extraHeaders)\r\n".utf8)
            c.send(content: head, completion: .contentProcessed { _ in })
            self.processLines()
            self.receive(c)
            self.onChange?(true)
        }
    }

    func request(method: String, path: String, headers: [String: String], body: Data,
                 completion: @escaping (Response?) -> Void) {
        queue.async {
            guard let c = self.conn else { return completion(nil) }
            let id = self.nextId
            self.nextId += 1
            self.pending[id] = completion
            let msg: [String: Any] = ["id": id, "method": method, "path": path, "headers": headers,
                                      "body": body.base64EncodedString()]
            guard var line = try? JSONSerialization.data(withJSONObject: msg) else {
                self.pending[id] = nil
                return completion(nil)
            }
            line.append(0x0A)
            c.send(content: line, completion: .contentProcessed { [weak self] error in
                if error != nil { self?.queue.async { self?.drop() } }
            })
            self.queue.asyncAfter(deadline: .now() + 60) {
                if let cb = self.pending.removeValue(forKey: id) { cb(nil) }
            }
        }
    }

    private func receive(_ c: NWConnection) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 262144) { [weak self] data, _, isComplete, error in
            guard let self = self else { return }
            self.queue.async {
                guard c === self.conn else { return }
                if let data = data, !data.isEmpty {
                    self.buffer.append(data)
                    self.processLines()
                }
                if isComplete || error != nil {
                    self.drop()
                } else {
                    self.receive(c)
                }
            }
        }
    }

    private func processLines() {
        while let nl = buffer.firstIndex(of: 0x0A) {
            let line = buffer.subdata(in: buffer.startIndex..<nl)
            buffer = Data(buffer[buffer.index(after: nl)...])
            guard !line.isEmpty,
                  let obj = try? JSONSerialization.jsonObject(with: line) as? [String: Any] else { continue }
            if obj["ping"] != nil {
                conn?.send(content: Data("{\"pong\":1}\n".utf8), completion: .contentProcessed { _ in })
                continue
            }
            guard let id = (obj["id"] as? NSNumber)?.intValue, let cb = pending.removeValue(forKey: id) else { continue }
            let status = (obj["status"] as? NSNumber)?.intValue ?? 502
            var headers: [String: String] = [:]
            for (k, v) in (obj["headers"] as? [String: Any]) ?? [:] { headers[k] = "\(v)" }
            let body = Data(base64Encoded: (obj["body"] as? String) ?? "") ?? Data()
            cb(Response(status: status, headers: headers, body: body))
        }
        if buffer.count > 64 * 1024 * 1024 { drop() }
    }

    /// Must run on `queue`.
    private func drop() {
        guard let c = conn else { return }
        conn = nil
        c.cancel()
        buffer = Data()
        let waiting = pending
        pending.removeAll()
        for cb in waiting.values { cb(nil) }
        onChange?(false)
    }
}
