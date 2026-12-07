import Foundation
import SwiftUI
import UIKit

/// Checks the SideStore source that every GitHub build publishes and offers the update.
/// iOS won't let an app replace itself, so "Update" hands the new .ipa to SideStore, which
/// signs it with your Apple ID and installs it over this one (settings are kept).
@MainActor
final class Updater: ObservableObject {
    static let repo = "covid-19-development/Pirouter"
    static let sourceURL = URL(string: "https://github.com/\(repo)/releases/latest/download/source.json")!
    static let releasesURL = URL(string: "https://github.com/\(repo)/releases")!

    struct Latest: Equatable {
        let version: String
        let build: Int
        let notes: String
        let ipa: URL
    }

    @Published private(set) var latest: Latest?
    @Published private(set) var checking = false
    @Published private(set) var error: String?
    @Published private(set) var lastCheck: Date?

    let currentVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
    let currentBuild = Int(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "") ?? 0

    var updateAvailable: Bool { (latest?.build ?? 0) > currentBuild }

    /// On app open: at most once an hour unless `force`.
    func check(force: Bool = false) {
        if checking { return }
        if !force, let t = lastCheck, Date().timeIntervalSince(t) < 3600 { return }
        checking = true
        error = nil
        var req = URLRequest(url: Updater.sourceURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 20)
        req.setValue("PiRouter-iOS", forHTTPHeaderField: "User-Agent")
        URLSession.shared.dataTask(with: req) { data, resp, err in
            let parsed = data.flatMap(Updater.parse)
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            Task { @MainActor in
                self.checking = false
                self.lastCheck = Date()
                if let p = parsed {
                    self.latest = p
                } else if err != nil {
                    self.error = "Couldn't check for updates (no internet?)."
                } else {
                    self.error = "Couldn't read the update info (HTTP \(code))."
                }
            }
        }.resume()
    }

    nonisolated static func parse(_ data: Data) -> Latest? {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let app = (obj["apps"] as? [[String: Any]])?.first,
              let v = (app["versions"] as? [[String: Any]])?.first,
              let version = v["version"] as? String,
              let build = Int("\(v["buildVersion"] ?? "")"),
              let url = (v["downloadURL"] as? String).flatMap(URL.init(string:)) else { return nil }
        return Latest(version: version, build: build, notes: v["localizedDescription"] as? String ?? "", ipa: url)
    }

    /// Opens SideStore on the new build; falls back to the releases page if SideStore isn't installed.
    func install() {
        guard let l = latest else { return }
        var c = URLComponents()
        c.scheme = "sidestore"
        c.host = "install"
        c.queryItems = [URLQueryItem(name: "url", value: l.ipa.absoluteString)]
        guard let link = c.url else { return }
        UIApplication.shared.open(link) { opened in
            if !opened { UIApplication.shared.open(Updater.releasesURL) }
        }
    }
}
