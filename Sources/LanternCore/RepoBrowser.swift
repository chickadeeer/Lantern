import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Parses and fetches app repos (AltStore source JSON and TrollStore-style JSON).
public enum RepoBrowser {

    /// No built-in repo URLs yet. The user adds repos in settings.
    public static func builtInSources() -> [RepoSource] {
        []
    }

    /// Fetches a repo over HTTP(S) and returns its apps.
    public static func fetch(source: RepoSource, session: URLSession = .shared) async throws -> [RepoApp] {
        var request = URLRequest(url: source.url)
        request.setValue("Lantern iOS", forHTTPHeaderField: "User-Agent")
        request.timeoutInterval = 30
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw LanternError.inspect("Repo \(source.name): no HTTP response")
        }
        guard http.statusCode == 200 else {
            throw LanternError.inspect("Repo \(source.name): HTTP \(http.statusCode)")
        }
        return try parse(data: data, sourceName: source.name, kind: source.kind)
    }

    /// Auto-detects the repo format and returns its apps.
    public static func parse(data: Data, sourceName: String, kind: RepoKind = .auto) throws -> [RepoApp] {
        let json: Any
        do {
            json = try JSONSerialization.jsonObject(with: data, options: [])
        } catch {
            throw LanternError.inspect("Repo \(sourceName): response is not valid JSON (\(error.localizedDescription))")
        }

        var apps: [RepoApp] = []
        var matchedFormat = false

        if let object = json as? [String: Any] {
            if let list = object["apps"] as? [[String: Any]] {
                matchedFormat = true
                apps = parseAppList(list, sourceName: sourceName, altStoreShape: kind != .trollstore)
            }
        } else if let list = json as? [[String: Any]] {
            matchedFormat = true
            apps = parseAppList(list, sourceName: sourceName, altStoreShape: false)
        }

        guard matchedFormat else {
            throw LanternError.inspect("Repo \(sourceName): unrecognized JSON format (expected an apps array or a top-level app list)")
        }
        return apps
    }

    // MARK: App list parsing

    private static func parseAppList(_ list: [[String: Any]], sourceName: String, altStoreShape: Bool) -> [RepoApp] {
        var out: [RepoApp] = []
        for entry in list {
            // AltStore apps put download info in versions[]. TrollStore entries keep it at top level.
            let versions = entry["versions"] as? [[String: Any]]
            let primary: [String: Any]
            if let versions, !versions.isEmpty {
                primary = versions[0]
            } else {
                primary = entry
            }
            // Some repos keep a nested app object.
            let app = entry
            _ = altStoreShape
            guard let downloadString = (primary["downloadURL"] as? String) ?? (entry["downloadURL"] as? String),
                  let downloadURL = validURL(downloadString) else {
                continue
            }
            let name = (app["name"] as? String) ?? (app["displayName"] as? String) ?? sourceName
            let bundleID = (app["bundleIdentifier"] as? String) ?? (app["identifier"] as? String)
            let version = primary["version"] as? String
            let iconString = (app["iconURL"] as? String) ?? (entry["iconURL"] as? String)
            let iconURL = iconString.flatMap { validURL($0) }
            let size = intValue(primary["size"]) ?? intValue(entry["size"])
            let description = (app["localizedDescription"] as? String)
                ?? (app["subtitle"] as? String)
                ?? (app["description"] as? String)
                ?? (primary["localizedDescription"] as? String)
            let developer = (app["developerName"] as? String) ?? (app["developer"] as? String)
            let minOS = (primary["minOSVersion"] as? String) ?? (app["minOSVersion"] as? String)
            let screenshots = ((app["screenshotURLs"] as? [String]) ?? []).compactMap { validURL($0) }
            out.append(RepoApp(
                name: name,
                bundleIdentifier: bundleID,
                version: version,
                versionDescription: primary["localizedDescription"] as? String,
                iconURL: iconURL,
                downloadURL: downloadURL,
                sizeBytes: size,
                repoName: sourceName,
                localizedDescription: description,
                developerName: developer,
                minimumOSVersion: minOS,
                screenshotURLs: screenshots
            ))
        }
        return out
    }

    private static func validURL(_ s: String) -> URL? {
        guard let url = URL(string: s.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              url.host != nil else { return nil }
        return url
    }

    private static func intValue(_ any: Any?) -> Int? {
        if let n = any as? Int { return n }
        if let n = any as? NSNumber { return n.intValue }
        if let s = any as? String { return Int(s) }
        return nil
    }
}
