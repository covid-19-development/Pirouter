import SwiftUI
import WebKit

/// Shows the Pi's pages (served through PageServer -> Bridge -> Pi). New router features arrive with
/// Pi updates; this view never needs to change for them.
struct RouterWebView: UIViewRepresentable {
    let url: URL
    let token: String
    let reloadTick: Int

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        let web = WKWebView(frame: .zero, configuration: config)
        web.isOpaque = false
        web.backgroundColor = UIColor(red: 0.06, green: 0.07, blue: 0.08, alpha: 1)
        web.scrollView.backgroundColor = web.backgroundColor
        web.navigationDelegate = context.coordinator
        web.allowsBackForwardNavigationGestures = true

        let refresh = UIRefreshControl()
        refresh.tintColor = .lightGray
        refresh.addTarget(context.coordinator, action: #selector(Coordinator.pulled(_:)), for: .valueChanged)
        web.scrollView.refreshControl = refresh
        context.coordinator.web = web
        context.coordinator.lastTick = reloadTick

        let cookie = HTTPCookie(properties: [.domain: "127.0.0.1", .path: "/", .name: "prt", .value: token])
        if let cookie = cookie {
            config.websiteDataStore.httpCookieStore.setCookie(cookie) { web.load(URLRequest(url: url)) }
        } else {
            web.load(URLRequest(url: url))
        }
        return web
    }

    func updateUIView(_ web: WKWebView, context: Context) {
        if context.coordinator.lastTick != reloadTick {
            context.coordinator.lastTick = reloadTick
            if web.url == nil { web.load(URLRequest(url: url)) } else { web.reload() }
        }
    }

    final class Coordinator: NSObject, WKNavigationDelegate {
        weak var web: WKWebView?
        var lastTick = 0

        @objc func pulled(_ sender: UIRefreshControl) {
            web?.reload()
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            webView.scrollView.refreshControl?.endRefreshing()
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            webView.scrollView.refreshControl?.endRefreshing()
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            webView.scrollView.refreshControl?.endRefreshing()
        }

        /// Only the Pi's pages load in here; anything else opens in Safari.
        func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                     decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            guard let u = action.request.url else { return decisionHandler(.cancel) }
            if u.host == "127.0.0.1" && u.port == Int(PageServer.port) {
                return decisionHandler(.allow)
            }
            if u.scheme == "http" || u.scheme == "https" {
                UIApplication.shared.open(u)
            }
            decisionHandler(.cancel)
        }
    }
}
