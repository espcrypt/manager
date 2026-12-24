import SafariServices

// Safari gives every question of the extension to this one.
@objc(EspcryptSafari)
final class EspcryptSafari: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        let message = (context.inputItems.first as? NSExtensionItem)?.userInfo?[SFExtensionMessageKey]
        // The question whether the browser may use it waits for somebody.
        DispatchQueue.global(qos: .userInitiated).async {
            let answer = NSExtensionItem()
            answer.userInfo = [SFExtensionMessageKey: Bridge.ask(message)]
            context.completeRequest(returningItems: [answer], completionHandler: nil)
        }
    }
}
