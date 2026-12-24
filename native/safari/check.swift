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
        let browser = Browser()
        await browser.run(URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true))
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

// A website with a login, on this computer.
func website() -> Int {
    let server = socket(AF_INET, SOCK_STREAM, 0)
    var at = sockaddr_in()
    at.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    at.sin_family = sa_family_t(AF_INET)
    at.sin_addr.s_addr = UInt32(0x7f00_0001).bigEndian
    var size = socklen_t(MemoryLayout<sockaddr_in>.size)
    let bound = withUnsafeMutablePointer(to: &at) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(server, $0, size) == 0 && listen(server, 8) == 0 && getsockname(server, $0, &size) == 0 }
    }
    if !bound { fail("no port for the website") }
    Thread.detachNewThread {
        let html = "<!doctype html><title>Shop</title><form><input id=u name=username autocomplete=username><input id=p type=password autocomplete=current-password><button>Log in</button></form>"
        let answer = Array("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: \(html.utf8.count)\r\nConnection: close\r\n\r\n\(html)".utf8)
        var part = [UInt8](repeating: 0, count: 8192)
        while true {
            let s = accept(server, nil, nil)
            if s < 0 { return }
            if recv(s, &part, part.count, 0) > 0 { _ = Darwin.send(s, answer, answer.count, 0) }
            close(s)
        }
    }
    return Int(UInt16(bigEndian: at.sin_port))
}

@available(macOS 15.4, *)
@MainActor final class Tab: NSObject, WKWebExtensionTab {
    let view: WKWebView
    weak var home: Window?
    init(_ view: WKWebView) { self.view = view }
    func webView(for context: WKWebExtensionContext) -> WKWebView? { view }
    func window(for context: WKWebExtensionContext) -> (any WKWebExtensionWindow)? { home }
}

@available(macOS 15.4, *)
@MainActor final class Window: NSObject, WKWebExtensionWindow {
    let tab: Tab
    init(_ tab: Tab) { self.tab = tab; super.init(); tab.home = self }
    func tabs(for context: WKWebExtensionContext) -> [any WKWebExtensionTab] { [tab] }
    func activeTab(for context: WKWebExtensionContext) -> (any WKWebExtensionTab)? { tab }
}

// In front as far as the page knows, also where nobody sits at the screen.
final class Screen: NSWindow {
    override var isKeyWindow: Bool { true }
    override var isMainWindow: Bool { true }
    override var canBecomeKey: Bool { true }
}

@available(macOS 15.4, *)
@MainActor final class Browser: NSObject, WKWebExtensionControllerDelegate {
    var asked: [String] = []
    var front: Window?
    let screen = Screen(contentRect: NSRect(x: 0, y: 0, width: 1000, height: 700), styleMask: [.titled], backing: .buffered, defer: false)

    func show(_ how: WKWebViewConfiguration, _ url: URL) -> WKWebView {
        let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 1000, height: 700), configuration: how)
        screen.contentView = view
        screen.makeKeyAndOrderFront(nil)
        screen.makeFirstResponder(view)
        view.load(URLRequest(url: url))
        return view
    }

    // until asks the page again and again, for ten seconds.
    func until(_ view: WKWebView, _ script: String, _ ok: (String) -> Bool) async -> String {
        var last = ""
        for _ in 0..<40 {
            last = (try? await view.evaluateJavaScript(script)).map { "\($0)" } ?? last
            if ok(last) { break }
            try? await Task.sleep(nanoseconds: 250_000_000)
        }
        return last
    }

    // Straight to the view: the window only passes a click on when the program is
    // in front, and on a test computer nothing is.
    func click(_ view: WKWebView, _ x: Double, _ y: Double) async {
        func event(_ type: NSEvent.EventType) -> NSEvent {
            NSEvent.mouseEvent(with: type, location: NSPoint(x: x, y: 700 - y), modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: screen.windowNumber, context: nil, eventNumber: 0, clickCount: type == .mouseMoved ? 0 : 1, pressure: 1)!
        }
        view.mouseMoved(with: event(.mouseMoved))
        try? await Task.sleep(nanoseconds: 100_000_000)
        view.mouseDown(with: event(.leftMouseDown))
        try? await Task.sleep(nanoseconds: 100_000_000)
        view.mouseUp(with: event(.leftMouseUp))
    }

    func press(_ view: WKWebView, _ characters: String, _ code: UInt16) async {
        for type in [NSEvent.EventType.keyDown, .keyUp] {
            let event = NSEvent.keyEvent(with: type, location: .zero, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: screen.windowNumber, context: nil, characters: characters, charactersIgnoringModifiers: characters, isARepeat: false, keyCode: code)!
            if type == .keyDown { view.keyDown(with: event) } else { view.keyUp(with: event) }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
    }

    func run(_ folder: URL) async {
        NSApplication.shared.setActivationPolicy(.regular)
        NSApplication.shared.finishLaunching()
        NSApplication.shared.activate(ignoringOtherApps: true)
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

            for (page, want) in [("app.html", "GitHub"), ("app.html#settings", "With the espcrypt app"), ("popup.html", "Unlocked")] {
                guard let how = context.webViewConfiguration else { fail("no pages") }
                let view = show(how, URL(string: page, relativeTo: context.baseURL)!)
                let text = await until(view, "document.body.textContent") { $0.contains(want) }
                if !text.contains(want) || text.contains("Something went wrong") { fail("\(page) shows: \(text)\nasked: \(asked)\nerrors: \(context.errors)") }
                print("ok   \(page)")
            }

            let how = WKWebViewConfiguration()
            how.webExtensionController = controller
            let view = show(how, URL(string: "http://127.0.0.1:\(website())/login")!)
            let here = Window(Tab(view))
            front = here
            controller.didOpenWindow(here)
            controller.didFocusWindow(here)
            _ = await until(view, "document.readyState + !!document.querySelector('#u')") { $0 == "completetrue" }
            try await Task.sleep(nanoseconds: 1_000_000_000)
            let field = await until(view, "(() => { const r = document.querySelector('#u').getBoundingClientRect(); return [r.x + 40, r.y + r.height / 2].join() })()") { $0.contains(",") }
            let spot = field.split(separator: ",").compactMap { Double($0) }
            await click(view, spot[0], spot[1])
            if await until(view, "document.activeElement.id", { $0 == "u" }) != "u" {
                print("     the click did not reach the page, so the script of it sets the cursor")
                _ = try? await view.evaluateJavaScript("u.focus()")
            }
            let box = await until(view, "(() => { const d = [...document.documentElement.children].find((e) => e.popover === 'manual'); if (!d) return ''; const r = d.getBoundingClientRect(); return r.width < 200 ? '' : [r.x + 80, r.y + 28].join() })()") { $0.contains(",") }
            let row = box.split(separator: ",").compactMap { Double($0) }
            if row.count != 2 { fail("no menu under the field\nasked: \(asked)\nfocus: \(await until(view, "document.hasFocus() + ' ' + document.activeElement?.id") { _ in true })\nerrors: \(context.errors)") }
            print("ok   a menu under the field")
            try await Task.sleep(nanoseconds: 400_000_000)
            await click(view, row[0], row[1])
            var filled = await until(view, "u.value + ' ' + p.value") { $0 == "worker shop-Secret-1" }
            if filled != "worker shop-Secret-1" {
                print("     the click did not reach the menu, so the keyboard chooses")
                await press(view, "\u{F701}", 125)
                await press(view, "\r", 36)
                filled = await until(view, "u.value + ' ' + p.value") { $0 == "worker shop-Secret-1" }
            }
            if filled != "worker shop-Secret-1" { fail("filled: \(filled)\nasked: \(asked)") }
            print("ok   filled")
            if !context.errors.isEmpty { fail("\(context.errors)") }
        } catch { fail("\(error)") }
    }

    func webExtensionController(_ controller: WKWebExtensionController, openWindowsFor context: WKWebExtensionContext) -> [any WKWebExtensionWindow] { front.map { [$0] } ?? [] }
    func webExtensionController(_ controller: WKWebExtensionController, focusedWindowFor context: WKWebExtensionContext) -> (any WKWebExtensionWindow)? { front }

    func webExtensionController(_ controller: WKWebExtensionController, sendMessage message: Any, toApplicationWithIdentifier id: String?, for context: WKWebExtensionContext, replyHandler: @escaping (Any?, (any Error)?) -> Void) {
        let request = message as? [String: Any] ?? [:]
        let op = request["op"] as? String ?? ""
        asked.append(op)
        func account(_ id: Int, _ title: String, _ name: String, _ url: String) -> [String: Any] {
            ["id": id, "title": title, "username": name, "email": "", "folder": "", "urls": [url], "hasPassword": true, "hasNotes": false, "hasTotp": false, "updated": 1]
        }
        var shop = account(2, "Shop", "worker", "http://127.0.0.1")
        let result: Any
        switch op {
        case "state": result = ["state": "unlocked", "name": "espvault"]
        case "list": result = [account(1, "GitHub", "jeff", "github.com"), shop]
        case "passkeys": result = [Any]()
        case "reveal":
            shop["password"] = "shop-Secret-1"
            shop["fields"] = [Any]()
            result = shop
        default: result = ["app": "espcrypt"]
        }
        replyHandler(["rid": request["rid"] ?? 0, "ok": true, "result": result] as [String: Any], nil)
    }
}
