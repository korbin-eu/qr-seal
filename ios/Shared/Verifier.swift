import Foundation
import WebKit

/// The answer for one scanned code, exactly as the QR Seal reference verifier gives it.
struct Verdict: Decodable, Equatable {
    enum Status: String, Decodable {
        case verified = "VERIFIED", signed = "SIGNED", unsealed = "UNSEALED", invalid = "INVALID"
        case expired = "EXPIRED", noKey = "NO_KEY", unavailable = "UNAVAILABLE", notAURL = "NOT_A_URL"
    }
    let status: Status
    let url, host, signer, brand, label, seal, headline, spoken: String
    let postQuantum, safeToOpen: Bool
    let warnings: [String]
    let expires: Double?
}

/// Runs the same JavaScript verifier as the website (site/qrseal.min.js) in a hidden web view, so
/// there is one implementation of the security rules, not two. Network requests go through native
/// code: HTTPS only, no cookies, size and time limits.
@MainActor
final class Verifier: NSObject {
    static let shared = Verifier()
    static let registryURL = URL(string: "https://korbin-eu.github.io/qr-seal/brands.json")!

    let webView: WKWebView
    private let net = NetBridge()
    private var ready = false
    private var waiting: [CheckedContinuation<Void, Never>] = []

    private static let glue = """
    var korbinBrands = {}, korbinRegistryOK = false;
    var korbinNet = async (url, opts) => {
      const r = await window.webkit.messageHandlers.net.postMessage({ url: String(url), accept: (opts && opts.headers && opts.headers.accept) || '*/*' });
      return { ok: r.status >= 200 && r.status < 300, status: r.status, headers: new Map(), text: async () => r.body, json: async () => JSON.parse(r.body) };
    };
    var korbinResolver = new QRSeal.Resolver({ fetchImpl: korbinNet });
    // Scanned text crosses over as UTF-16 hex: WebKit drops a leading byte-order mark from plain strings.
    var korbinText = (hex) => (hex.match(/.{4}/g) || []).map((h) => String.fromCharCode(parseInt(h, 16))).join('');
    async function korbinLoadRegistry(url) {
      // Only a signed, unexpired registry can turn an answer green. Without one: no brands at all.
      try { korbinBrands = QRSeal.verifyRegistry(await (await korbinNet(url)).json()); korbinRegistryOK = true; }
      catch (e) { korbinBrands = {}; korbinRegistryOK = false; }
      return korbinRegistryOK;
    }
    """

    override init() {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.addScriptMessageHandler(net, contentWorld: .page, name: "net")
        let source = Bundle.main.url(forResource: "qrseal.min", withExtension: "js").flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""
        for script in [source, Self.glue] {
            config.userContentController.addUserScript(WKUserScript(source: script, injectionTime: .atDocumentStart, forMainFrameOnly: true))
        }
        webView = WKWebView(frame: CGRect(x: 0, y: 0, width: 1, height: 1), configuration: config)
        super.init()
        webView.navigationDelegate = self
        webView.isAccessibilityElement = false
        webView.accessibilityElementsHidden = true
        webView.loadHTMLString("<!doctype html><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'\"><title>-</title>", baseURL: nil)
    }

    private static func hex(_ text: String) -> String { text.utf16.map { String(format: "%04x", $0) }.joined() }

    private func waitUntilReady() async {
        if ready { return }
        await withCheckedContinuation { waiting.append($0) }
    }

    /// Check a scanned code against live DNS keys and the signed brand registry.
    func check(_ text: String) async -> Verdict? {
        await run("""
        if (!korbinRegistryOK) await korbinLoadRegistry(registry);
        return JSON.stringify(await QRSeal.verify(korbinText(text), { resolver: korbinResolver, brands: korbinBrands }));
        """, ["text": Self.hex(text), "registry": Self.registryURL.absoluteString])
    }

    /// Check against fixed keys, batches, brands and time: used by the shared conformance vectors.
    func checkOffline(_ text: String, vectorsJSON: String) async -> Verdict? {
        await run("""
        if (typeof korbinDoc === 'undefined') globalThis.korbinDoc = JSON.parse(doc);
        const resolver = new QRSeal.Resolver({ local: korbinDoc.trust, manifests: korbinDoc.manifests, useNetwork: false });
        return JSON.stringify(await QRSeal.verify(korbinText(text), { resolver, brands: korbinDoc.brands, now: korbinDoc.now }));
        """, ["text": Self.hex(text), "doc": vectorsJSON])
    }

    /// Runs verifier JavaScript that returns a string.
    func evaluate(_ body: String, _ arguments: [String: Any]) async throws -> String? {
        await waitUntilReady()
        return try await webView.callAsyncJavaScript(body, arguments: arguments, in: nil, contentWorld: .page) as? String
    }

    private func run(_ body: String, _ arguments: [String: Any]) async -> Verdict? {
        guard let json = try? await evaluate(body, arguments) else { return nil }
        return try? JSONDecoder().decode(Verdict.self, from: Data(json.utf8))
    }
}

extension Verifier: WKNavigationDelegate {
    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        ready = true
        waiting.forEach { $0.resume() }
        waiting = []
    }
    /// iOS may end the hidden web process while the app is in the background: start it again.
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        ready = false
        webView.reload()
    }
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction) async -> WKNavigationActionPolicy {
        action.request.url?.scheme == "about" ? .allow : .cancel
    }
}

/// Native fetch for the verifier.
final class NetBridge: NSObject, WKScriptMessageHandlerWithReply, URLSessionTaskDelegate {
    static let maxBytes = 4_000_000
    private lazy var session: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.httpCookieStorage = nil
        c.httpShouldSetCookies = false
        c.timeoutIntervalForRequest = 8
        c.timeoutIntervalForResource = 15
        return URLSession(configuration: c, delegate: self, delegateQueue: nil)
    }()

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        guard let body = message.body as? [String: String], let text = body["url"], let url = URL(string: text), url.scheme == "https" else {
            return (nil, "blocked")
        }
        var request = URLRequest(url: url)
        request.setValue(body["accept"], forHTTPHeaderField: "Accept")
        do {
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse, http.url?.scheme == "https", http.expectedContentLength <= Int64(Self.maxBytes) else { return (nil, "blocked") }
            var data = Data()
            for try await byte in bytes {
                data.append(byte)
                if data.count > Self.maxBytes { return (nil, "too large") }
            }
            return (["status": http.statusCode, "body": String(decoding: data, as: UTF8.self)] as [String: Any], nil)
        } catch { return (nil, "network error") }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest) async -> URLRequest? {
        request.url?.scheme == "https" ? request : nil
    }
}
