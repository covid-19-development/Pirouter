import Foundation
import Network

/// Built-in replacement for Hiddify: a SOCKS5 server for the Pi.
/// The Pi reaches it over USB (usbmuxd/iproxy, arrives as loopback) or over its own Wi-Fi
/// (from 10.42.0.1 only; nobody else on that Wi-Fi gets in), and the phone opens the real
/// connections over its own internet. Connections that came over the Pi's Wi-Fi go out over
/// cellular, never back into that Wi-Fi.
///
/// Speaks plain SOCKS5 CONNECT for TCP, plus sing-box's UDP-over-TCP (the Pi's sing-box
/// sends UDP that way because the USB link only carries TCP):
///   v2: CONNECT to "sp.v2.udp-over-tcp.arpa", then a request
///       [isConnect: 1 byte][destination: SOCKS address]
///       then packets [len: u16][payload] (connect mode) or
///       [address][len: u16][payload] (non-connect mode), both directions.
///   v1: CONNECT to "sp.udp-over-tcp.arpa", then non-connect packets with no request.
///   Packet addresses use 0x00 IPv4, 0x01 IPv6, 0x02 domain, then the port.
final class ProxyServer {
    var onState: ((String) -> Void)?

    private(set) var port: UInt16 = 0
    private(set) var ready = false
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "pirouter.proxy")
    private var sessions: [ObjectIdentifier: ProxySession] = [:]

    /// Starts the server, or restarts it if it isn't healthy or the port changed.
    func ensure(port newPort: UInt16) {
        queue.async {
            if self.listener != nil && self.ready && self.port == newPort { return }
            self.startLocked(newPort)
        }
    }

    func stop() {
        queue.async {
            self.listener?.cancel()
            self.listener = nil
            self.ready = false
            for s in self.sessions.values { s.close() }
            self.sessions.removeAll()
            self.onState?("off")
        }
    }

    private func startLocked(_ newPort: UInt16) {
        listener?.cancel()
        listener = nil
        ready = false
        port = newPort
        let params = NWParameters.tcp       // all interfaces: USB (loopback) and the Pi's Wi-Fi
        params.allowLocalEndpointReuse = true
        guard let p = NWEndpoint.Port(rawValue: newPort), newPort > 0 else {
            onState?("bad port")
            return
        }
        do {
            let l = try NWListener(using: params, on: p)
            l.stateUpdateHandler = { [weak self, weak l] state in
                guard let self = self, let l = l, l === self.listener else { return }
                switch state {
                case .ready:
                    self.ready = true
                    self.onState?("ready")
                case .failed(let error), .waiting(let error):
                    self.ready = false
                    if case .posix(let code) = error, code == .EADDRINUSE {
                        self.onState?("busy")
                    } else {
                        self.onState?("failed: \(error)")
                    }
                    l.cancel()
                    self.listener = nil
                default:
                    break
                }
            }
            l.newConnectionHandler = { [weak self] conn in
                guard let self = self else { conn.cancel(); return }
                let origin = PiAuth.origin(of: conn)
                guard origin != .other else { conn.cancel(); return }
                let s = ProxySession(client: conn, queue: self.queue, viaWifi: origin == .piWifi)
                let id = ObjectIdentifier(s)
                self.sessions[id] = s
                s.onClose = { [weak self] in self?.sessions[id] = nil }
                s.start()
            }
            listener = l
            l.start(queue: queue)
        } catch {
            if let e = error as? NWError, case .posix(let code) = e, code == .EADDRINUSE {
                onState?("busy")
            } else {
                onState?("failed: \(error)")
            }
        }
    }
}

/// One SOCKS client connection. Everything runs on the proxy's serial queue.
final class ProxySession {
    static let uotV2 = "sp.v2.udp-over-tcp.arpa"
    static let uotV1 = "sp.udp-over-tcp.arpa"
    static let maxUDPTargets = 512

    var onClose: (() -> Void)?

    private let client: NWConnection
    private let queue: DispatchQueue
    private var buffer: [UInt8] = []
    private var closed = false

    private var upstream: NWConnection?
    private var halfClosed = 0

    private var uotConnect = false
    private var udpTargets: [String: NWConnection] = [:]

    /// The Pi reached us over its Wi-Fi: send everything out over cellular so it can't loop
    /// back into that Wi-Fi.
    private let viaWifi: Bool

    init(client: NWConnection, queue: DispatchQueue, viaWifi: Bool) {
        self.client = client
        self.queue = queue
        self.viaWifi = viaWifi
    }

    func start() {
        client.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed, .cancelled: self?.close()
            default: break
            }
        }
        client.start(queue: queue)
        readGreeting()
    }

    func close() {
        guard !closed else { return }
        closed = true
        client.cancel()
        upstream?.cancel()
        upstream = nil
        for c in udpTargets.values { c.cancel() }
        udpTargets.removeAll()
        let done = onClose
        onClose = nil
        done?()
    }

    // MARK: Reading from the client

    /// Calls `then` with exactly `n` bytes from the client, buffering as needed.
    private func need(_ n: Int, _ then: @escaping ([UInt8]) -> Void) {
        if closed { return }
        if buffer.count >= n {
            let out = Array(buffer[0..<n])
            buffer.removeFirst(n)
            then(out)
            return
        }
        client.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self = self, !self.closed else { return }
            if let data = data, !data.isEmpty { self.buffer.append(contentsOf: data) }
            if self.buffer.count < n && (isComplete || error != nil) {
                self.close()
                return
            }
            self.need(n, then)
        }
    }

    private func send(_ bytes: [UInt8], then: (() -> Void)? = nil) {
        client.send(content: Data(bytes), completion: .contentProcessed { [weak self] error in
            guard let self = self, !self.closed else { return }
            if error != nil { self.close(); return }
            then?()
        })
    }

    // MARK: SOCKS5 handshake

    private func readGreeting() {
        need(2) { [weak self] head in
            guard let self = self else { return }
            guard head[0] == 5 else { return self.close() }
            self.need(Int(head[1])) { [weak self] _ in
                self?.send([5, 0]) { self?.readRequest() }   // no authentication
            }
        }
    }

    private func readRequest() {
        need(3) { [weak self] head in
            guard let self = self else { return }
            guard head[0] == 5 else { return self.close() }
            let cmd = head[1]
            self.readAddress(socks: true) { [weak self] host, port, _ in
                guard let self = self else { return }
                guard cmd == 1 else {          // only CONNECT
                    self.send([5, 7, 0, 1, 0, 0, 0, 0, 0, 0]) { self.close() }
                    return
                }
                if case .name(let name, _) = host, name == ProxySession.uotV2 {
                    self.send(ProxySession.okReply) { self.readUoTRequest() }
                } else if case .name(let name, _) = host, name == ProxySession.uotV1 {
                    self.send(ProxySession.okReply) { self.uotConnect = false; self.readUoTPacket(fixed: nil) }
                } else {
                    self.connectTCP(host: host, port: port)
                }
            }
        }
    }

    static let okReply: [UInt8] = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]

    /// Reads an address + port. `socks` = SOCKS5 atyp (1/3/4); otherwise UoT family byte (0/1/2).
    /// Also hands back the raw bytes so UoT replies can echo the address.
    private func readAddress(socks: Bool, _ then: @escaping (NWEndpoint.Host, NWEndpoint.Port, [UInt8]) -> Void) {
        need(1) { [weak self] t in
            guard let self = self else { return }
            let kind: Int
            switch (socks, t[0]) {
            case (true, 1), (false, 0): kind = 4
            case (true, 4), (false, 1): kind = 6
            case (true, 3), (false, 2): kind = 0
            default: return self.close()
            }
            let finish: ([UInt8], NWEndpoint.Host) -> Void = { [weak self] addrBytes, host in
                self?.need(2) { [weak self] pb in
                    guard let self = self else { return }
                    let value = UInt16(pb[0]) << 8 | UInt16(pb[1])
                    guard value > 0, let port = NWEndpoint.Port(rawValue: value) else { return self.close() }
                    then(host, port, t + addrBytes + pb)
                }
            }
            if kind == 4 {
                self.need(4) { [weak self] b in
                    guard let a = IPv4Address(Data(b)) else { self?.close(); return }
                    finish(b, .ipv4(a))
                }
            } else if kind == 6 {
                self.need(16) { [weak self] b in
                    guard let a = IPv6Address(Data(b)) else { self?.close(); return }
                    finish(b, .ipv6(a))
                }
            } else {
                self.need(1) { [weak self] lb in
                    self?.need(Int(lb[0])) { nb in
                        let name = String(decoding: nb, as: UTF8.self)
                        finish(lb + nb, NWEndpoint.Host(name))
                    }
                }
            }
        }
    }

    private func outboundParams(_ base: NWParameters) -> NWParameters {
        base.prohibitedInterfaceTypes = [.loopback]   // never let clients reach this phone's own ports
        if viaWifi { base.requiredInterfaceType = .cellular }
        return base
    }

    // MARK: TCP

    private func connectTCP(host: NWEndpoint.Host, port: NWEndpoint.Port) {
        let tcp = NWProtocolTCP.Options()
        tcp.connectionTimeout = 15
        tcp.noDelay = true
        let params = outboundParams(NWParameters(tls: nil, tcp: tcp))
        let up = NWConnection(host: host, port: port, using: params)
        upstream = up
        var answered = false
        up.stateUpdateHandler = { [weak self] state in
            guard let self = self, !self.closed else { return }
            switch state {
            case .ready:
                guard !answered else { return }
                answered = true
                self.send(ProxySession.okReply) {
                    if !self.buffer.isEmpty {       // data the client sent early
                        let early = Data(self.buffer)
                        self.buffer.removeAll()
                        up.send(content: early, completion: .contentProcessed { _ in })
                    }
                    self.pipe(from: self.client, to: up)
                    self.pipe(from: up, to: self.client)
                }
            case .waiting, .failed:
                if !answered {
                    answered = true
                    self.send([5, 4, 0, 1, 0, 0, 0, 0, 0, 0]) { self.close() }   // host unreachable
                } else {
                    self.close()
                }
            case .cancelled:
                self.close()
            default:
                break
            }
        }
        up.start(queue: queue)
    }

    private func pipe(from a: NWConnection, to b: NWConnection) {
        a.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self = self, !self.closed else { return }
            let finish = {
                b.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .idempotent)
                self.halfClosed += 1
                if self.halfClosed >= 2 { self.close() }
            }
            if let data = data, !data.isEmpty {
                b.send(content: data, completion: .contentProcessed { [weak self] err in
                    guard let self = self, !self.closed else { return }
                    if err != nil { return self.close() }
                    if isComplete { finish() } else { self.pipe(from: a, to: b) }
                })
            } else if isComplete {
                finish()
            } else if error != nil {
                self.close()
            } else {
                self.pipe(from: a, to: b)
            }
        }
    }

    // MARK: UDP over TCP

    private func readUoTRequest() {
        need(1) { [weak self] flag in
            guard let self = self else { return }
            self.readAddress(socks: true) { [weak self] host, port, _ in
                guard let self = self else { return }
                if flag[0] != 0 {
                    self.uotConnect = true
                    let key = "connect"
                    _ = self.udpTarget(key: key, host: host, port: port, replyAddress: [])
                    self.readUoTPacket(fixed: key)
                } else {
                    self.uotConnect = false
                    self.readUoTPacket(fixed: nil)
                }
            }
        }
    }

    private func readUoTPacket(fixed: String?) {
        if let key = fixed {
            readPayload { [weak self] payload in
                self?.udpTargets[key]?.send(content: Data(payload), completion: .idempotent)
                self?.readUoTPacket(fixed: key)
            }
        } else {
            readAddress(socks: false) { [weak self] host, port, raw in
                self?.readPayload { [weak self] payload in
                    guard let self = self else { return }
                    let key = raw.map { String($0) }.joined(separator: ".")
                    if let c = self.udpTarget(key: key, host: host, port: port, replyAddress: raw) {
                        c.send(content: Data(payload), completion: .idempotent)
                    }
                    self.readUoTPacket(fixed: nil)
                }
            }
        }
    }

    private func readPayload(_ then: @escaping ([UInt8]) -> Void) {
        need(2) { [weak self] lb in
            let len = Int(lb[0]) << 8 | Int(lb[1])
            if len == 0 { then([]); return }
            self?.need(len, then)
        }
    }

    private func udpTarget(key: String, host: NWEndpoint.Host, port: NWEndpoint.Port, replyAddress: [UInt8]) -> NWConnection? {
        if let c = udpTargets[key] { return c }
        if udpTargets.count >= ProxySession.maxUDPTargets {
            if let oldest = udpTargets.first { oldest.value.cancel(); udpTargets[oldest.key] = nil }
        }
        let c = NWConnection(host: host, port: port, using: outboundParams(.udp))
        udpTargets[key] = c
        c.stateUpdateHandler = { [weak self, weak c] state in
            guard let self = self, let c = c else { return }
            switch state {
            case .failed, .cancelled:
                if self.udpTargets[key] === c { self.udpTargets[key] = nil }
            default: break
            }
        }
        c.start(queue: queue)
        receiveUDP(c, replyAddress: replyAddress)
        return c
    }

    private func receiveUDP(_ c: NWConnection, replyAddress: [UInt8]) {
        c.receiveMessage { [weak self, weak c] data, _, _, error in
            guard let self = self, let c = c, !self.closed else { return }
            if let data = data, !data.isEmpty, data.count <= 65535 {
                var frame = self.uotConnect ? [UInt8]() : replyAddress
                frame.append(UInt8(data.count >> 8))
                frame.append(UInt8(data.count & 0xff))
                frame.append(contentsOf: data)
                self.client.send(content: Data(frame), completion: .contentProcessed { [weak self] err in
                    if err != nil { self?.close() }
                })
            }
            if error == nil { self.receiveUDP(c, replyAddress: replyAddress) }
        }
    }
}
