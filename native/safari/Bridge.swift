import AppKit
import Foundation

// Bridge asks the espcrypt app one question, the way the program that other
// browsers start does (internal/app/bridge_host.go): a line of JSON to a port on
// this computer, with the token the app keeps in its own folder.
enum Bridge {
    static let origin = "safari:espcrypt"
    static let slow = "The espcrypt app is not running and could not be started"

    // The home folder of somebody, also inside the sandbox of an extension.
    static var home: String {
        guard let user = getpwuid(getuid()), let dir = user.pointee.pw_dir else { return NSHomeDirectory() }
        return String(cString: dir)
    }

    static func ask(_ message: Any?, file: String? = nil, start: () -> Void = startApp) -> [String: Any] {
        guard let request = message as? [String: Any], let rid = request["rid"] else { return ["ok": false, "error": "invalid request"] }
        func fail(_ text: String) -> [String: Any] { ["rid": rid, "ok": false, "error": text] }

        let place = file ?? home + "/Library/Application Support/espcrypt/bridge.json"
        var started = false
        for _ in 0..<40 {
            if let (port, token) = read(place), let socket = connect(port) {
                defer { close(socket) }
                guard let body = try? JSONSerialization.data(withJSONObject: ["token": token, "origin": origin, "req": request]) else { return fail("invalid request") }
                guard send(socket, body + [10]), let line = receive(socket),
                      let reply = try? JSONSerialization.jsonObject(with: line) as? [String: Any] else { return fail("The espcrypt app closed the connection") }
                return reply
            }
            if !started { started = true; start() }
            usleep(500_000)
        }
        return fail(slow)
    }

    private static func read(_ place: String) -> (UInt16, String)? {
        guard let data = FileManager.default.contents(atPath: place),
              let file = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let port = file["port"] as? Int, let short = UInt16(exactly: port), let token = file["token"] as? String else { return nil }
        return (short, token)
    }

    private static func connect(_ port: UInt16) -> Int32? {
        let s = socket(AF_INET, SOCK_STREAM, 0)
        guard s >= 0 else { return nil }
        // Somebody has two minutes to unlock the espvault and answer the app.
        var patience = timeval(tv_sec: 300, tv_usec: 0)
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &patience, socklen_t(MemoryLayout<timeval>.size))
        var quiet: Int32 = 1
        setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &quiet, socklen_t(MemoryLayout<Int32>.size))
        var to = sockaddr_in()
        to.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        to.sin_family = sa_family_t(AF_INET)
        to.sin_port = port.bigEndian
        to.sin_addr.s_addr = UInt32(0x7f00_0001).bigEndian
        let ok = withUnsafePointer(to: &to) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if ok != 0 { close(s); return nil }
        return s
    }

    private static func send(_ s: Int32, _ data: Data) -> Bool {
        data.withUnsafeBytes { raw in
            var at = 0
            while at < raw.count {
                let n = Darwin.send(s, raw.baseAddress! + at, raw.count - at, 0)
                if n <= 0 { return false }
                at += n
            }
            return true
        }
    }

    private static func receive(_ s: Int32) -> Data? {
        var line = Data()
        var part = [UInt8](repeating: 0, count: 64 << 10)
        while line.count < 32 << 20 {
            let n = recv(s, &part, part.count, 0)
            if n <= 0 { return nil }
            line.append(contentsOf: part[0..<n])
            if part[n - 1] == 10 { return line }
        }
        return nil
    }

    // The extension is inside the app: espcrypt.app/Contents/PlugIns/….appex
    static func startApp() {
        let app = Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        guard app.pathExtension == "app" else { return }
        let how = NSWorkspace.OpenConfiguration()
        how.activates = false
        NSWorkspace.shared.openApplication(at: app, configuration: how)
    }
}
