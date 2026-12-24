import AppKit
import Foundation
import WebKit

// check stands in for the app and for Safari: it answers the part for Safari at a
// port of its own, and runs the extension in the engine of Safari.
// scripts/safari-test.sh starts it with the folder of the extension.
func fail(_ text: String) -> Never { print("FAIL: \(text)"); exit(1) }

final class Box: @unchecked Sendable { var heard: [String: Any] = [:] }

@main struct Check {
    static func main() async {
        bridge()
        guard #available(macOS 15.4, *) else { print("This macOS cannot run the extension by itself"); return }
        await Browser().run(URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true))
    }

    static func bridge() {
        let server = socket(AF_INET, SOCK_STREAM, 0)
        var at = sockaddr_in()
        at.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        at.sin_family = sa_family_t(AF_INET)
        at.sin_addr.s_addr = UInt32(0x7f00_0001).bigEndian
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafeMutablePointer(to: &at) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(server, $0, size) == 0 && listen(server, 4) == 0 && getsockname(server, $0, &size) == 0 }
        }
        if !bound { fail("no port") }
        let port = Int(UInt16(bigEndian: at.sin_port))

        let file = NSTemporaryDirectory() + "bridge-check.json"
        try? FileManager.default.removeItem(atPath: file)
        let box = Box()
        let long = String(repeating: "é", count: 200_000)
        Thread.detachNewThread {
            let s = accept(server, nil, nil)
            var line = Data()
            var part = [UInt8](repeating: 0, count: 4096)
            while line.last != 10 { let n = recv(s, &part, part.count, 0); if n <= 0 { return }; line.append(contentsOf: part[0..<n]) }
            box.heard = (try? JSONSerialization.jsonObject(with: line) as? [String: Any]) ?? [:]
            var reply = try! JSONSerialization.data(withJSONObject: ["rid": 7, "ok": true, "result": ["text": long]] as [String: Any])
            reply.append(10)
            reply.withUnsafeBytes { raw in var n = 0; while n < raw.count { n += Darwin.send(s, raw.baseAddress! + n, raw.count - n, 0) } }
            close(s)
        }
        // The app does not run yet: it is started once, and then it is there.
        var starts = 0
        let reply = Bridge.ask(["rid": 7, "op": "state"] as [String: Any], file: file) {
            starts += 1
            let body = try! JSONSerialization.data(withJSONObject: ["port": port, "token": "secret"] as [String: Any])
            FileManager.default.createFile(atPath: file, contents: body)
        }
        if starts != 1 { fail("started \(starts) times") }
        if reply["ok"] as? Bool != true || (reply["result"] as? [String: Any])?["text"] as? String != long { fail("the answer") }
        if box.heard["token"] as? String != "secret" || box.heard["origin"] as? String != "safari:espcrypt" || (box.heard["req"] as? [String: Any])?["op"] as? String != "state" { fail("the question: \(box.heard)") }
        if Bridge.ask("text")["ok"] as? Bool != false { fail("a question that is none") }
        print("ok   the part for Safari asks and answers")
    }
}

@available(macOS 15.4, *)
@MainActor final class Browser: NSObject, WKWebExtensionControllerDelegate {
    var asked: [String] = []

    func run(_ folder: URL) async {
        WKWebExtension.MatchPattern.registerCustomURLScheme("safari-web-extension")
        let controller = WKWebExtensionController(configuration: .nonPersistent())
        controller.delegate = self
        do {
            let ext = try await WKWebExtension(resourceBaseURL: folder)
            if !ext.errors.isEmpty { fail("the manifest: \(ext.errors)") }
            print("ok   the manifest")
            let context = WKWebExtensionContext(for: ext)
            context.baseURL = URL(string: "safari-web-extension://\(UUID().uuidString)/")!
            for p in ext.requestedPermissions { context.setPermissionStatus(.grantedExplicitly, for: p) }
            for m in ext.allRequestedMatchPatterns { context.setPermissionStatus(.grantedExplicitly, for: m) }
            try controller.load(context)
            try await context.loadBackgroundContent()
            print("ok   the background runs")

            for (page, want) in [("app.html", "GitHub"), ("app.html#settings", "With the espcrypt app")] {
                guard let how = context.webViewConfiguration else { fail("no pages") }
                let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 1000, height: 700), configuration: how)
                view.load(URLRequest(url: URL(string: page, relativeTo: context.baseURL)!))
                var text = ""
                for _ in 0..<40 where !text.contains(want) {
                    try await Task.sleep(nanoseconds: 250_000_000)
                    text = (try? await view.evaluateJavaScript("document.body.innerText")) as? String ?? text
                }
                if !text.contains(want) { fail("\(page) shows: \(text)\nasked: \(asked)\nerrors: \(context.errors)") }
                print("ok   \(page)")
            }
            if !context.errors.isEmpty { fail("\(context.errors)") }
        } catch { fail("\(error)") }
    }

    func webExtensionController(_ controller: WKWebExtensionController, sendMessage message: Any, toApplicationWithIdentifier id: String?, for context: WKWebExtensionContext, replyHandler: @escaping (Any?, (any Error)?) -> Void) {
        let request = message as? [String: Any] ?? [:]
        let op = request["op"] as? String ?? ""
        asked.append(op)
        let account: [String: Any] = ["id": 1, "title": "GitHub", "username": "jeff", "email": "", "folder": "", "urls": ["github.com"], "hasPassword": true, "hasNotes": false, "hasTotp": false, "fields": 0, "updated": 1]
        let result: Any = op == "state" ? ["state": "unlocked", "name": "espvault"] : op == "list" ? [account] : op == "passkeys" ? [Any]() : ["app": "espcrypt"]
        replyHandler(["rid": request["rid"] ?? 0, "ok": true, "result": result] as [String: Any], nil)
    }
}
