import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// MARK: - Models

public struct ReleaseAsset: Codable, Hashable, Sendable {
    public var name: String
    public var downloadURL: URL
    public var sizeBytes: Int?
    public var contentType: String?

    public init(name: String, downloadURL: URL, sizeBytes: Int? = nil, contentType: String? = nil) {
        self.name = name
        self.downloadURL = downloadURL
        self.sizeBytes = sizeBytes
        self.contentType = contentType
    }
}

public struct ReleaseManifestApp: Codable, Hashable, Sendable {
    public var name: String
    public var asset: String
    public var sha256: String
    public var bundleID: String?
    public var version: String?
    public var targetBundleID: String?

    public init(name: String, asset: String, sha256: String, bundleID: String? = nil,
                version: String? = nil, targetBundleID: String? = nil) {
        self.name = name
        self.asset = asset
        self.sha256 = sha256
        self.bundleID = bundleID
        self.version = version
        self.targetBundleID = targetBundleID
    }
}

public struct ReleaseManifest: Codable, Hashable, Sendable {
    public var version: Int
    public var apps: [ReleaseManifestApp]

    public init(version: Int = 1, apps: [ReleaseManifestApp]) {
        self.version = version
        self.apps = apps
    }

    /// Accepts either `{"apps": [...]}` or a bare array of app entries.
    public static func parse(data: Data) throws -> ReleaseManifest {
        let object: Any
        do {
            object = try JSONSerialization.jsonObject(with: data, options: [])
        } catch {
            throw ReleaseVerificationError.invalidRelease("Manifest is not valid JSON: \(error.localizedDescription)")
        }

        var version = 1
        let rawApps: [[String: Any]]
        if let array = object as? [[String: Any]] {
            rawApps = array
        } else if let dict = object as? [String: Any] {
            if let v = dict["version"] as? Int { version = v }
            if let v = dict["version"] as? NSNumber { version = v.intValue }
            guard let apps = dict["apps"] as? [[String: Any]] else {
                throw ReleaseVerificationError.invalidRelease("Manifest has no apps array.")
            }
            rawApps = apps
        } else {
            throw ReleaseVerificationError.invalidRelease("Manifest root is not an object or array.")
        }

        var apps: [ReleaseManifestApp] = []
        for (index, raw) in rawApps.enumerated() {
            let name = (raw["name"] as? String) ?? ""
            let asset = (raw["asset"] as? String) ?? ""
            let rawHash = (raw["sha256"] as? String) ?? ""
            guard !name.isEmpty else {
                throw ReleaseVerificationError.invalidRelease("Manifest app \(index) has no name.")
            }
            guard !asset.isEmpty else {
                throw ReleaseVerificationError.invalidRelease("Manifest app \(name) has no asset.")
            }
            guard let sha = ReleaseClient.normalizeSHA256(rawHash) else {
                throw ReleaseVerificationError.invalidRelease("Manifest app \(name) has an invalid sha256.")
            }
            let bundleID = (raw["bundleID"] as? String) ?? (raw["bundle_id"] as? String)
            let version = (raw["version"] as? String) ?? ((raw["version"] as? NSNumber)?.stringValue)
            let target = (raw["targetBundleID"] as? String) ?? (raw["target_bundle_id"] as? String)
            apps.append(ReleaseManifestApp(name: name, asset: asset, sha256: sha,
                                           bundleID: bundleID, version: version, targetBundleID: target))
        }
        return ReleaseManifest(version: version, apps: apps)
    }
}

public struct GitHubRelease: Codable, Hashable, Sendable {
    public var tagName: String
    public var name: String?
    public var body: String?
    public var htmlURL: URL?
    public var assets: [ReleaseAsset]
    public var publishedAt: Date?

    public init(tagName: String, name: String? = nil, body: String? = nil,
                htmlURL: URL? = nil, assets: [ReleaseAsset] = [], publishedAt: Date? = nil) {
        self.tagName = tagName
        self.name = name
        self.body = body
        self.htmlURL = htmlURL
        self.assets = assets
        self.publishedAt = publishedAt
    }

    public static func parse(data: Data) throws -> GitHubRelease {
        let object: Any
        do {
            object = try JSONSerialization.jsonObject(with: data, options: [])
        } catch {
            throw ReleaseVerificationError.invalidRelease("Release is not valid JSON: \(error.localizedDescription)")
        }
        guard let dict = object as? [String: Any] else {
            throw ReleaseVerificationError.invalidRelease("Release JSON root is not an object.")
        }
        guard let tag = dict["tag_name"] as? String, !tag.isEmpty else {
            throw ReleaseVerificationError.invalidRelease("Release JSON has no tag_name.")
        }
        var assets: [ReleaseAsset] = []
        if let rawAssets = dict["assets"] as? [[String: Any]] {
            for raw in rawAssets {
                guard let name = raw["name"] as? String, !name.isEmpty,
                      let urlString = raw["browser_download_url"] as? String,
                      let url = URL(string: urlString) else { continue }
                var size: Int?
                if let n = raw["size"] as? NSNumber { size = n.intValue }
                let contentType = raw["content_type"] as? String
                assets.append(ReleaseAsset(name: name, downloadURL: url, sizeBytes: size, contentType: contentType))
            }
        }
        var published: Date?
        if let raw = dict["published_at"] as? String {
            published = ReleaseClient.parseISO8601(raw)
        }
        let html = (dict["html_url"] as? String).flatMap { URL(string: $0) }
        return GitHubRelease(tagName: tag,
                             name: dict["name"] as? String,
                             body: dict["body"] as? String,
                             htmlURL: html,
                             assets: assets,
                             publishedAt: published)
    }
}

public struct VerifiedDownload: Hashable, Sendable {
    public var asset: ReleaseAsset
    public var fileURL: URL
    public var sha256: String
    public var expectedSHA256: String
    public var byteSize: Int
    public var fromManifest: ReleaseManifestApp?

    public init(asset: ReleaseAsset, fileURL: URL, sha256: String, expectedSHA256: String,
                byteSize: Int, fromManifest: ReleaseManifestApp? = nil) {
        self.asset = asset
        self.fileURL = fileURL
        self.sha256 = sha256
        self.expectedSHA256 = expectedSHA256
        self.byteSize = byteSize
        self.fromManifest = fromManifest
    }
}

public enum ReleaseVerificationError: Error, LocalizedError, Equatable, Sendable {
    case missingExpectedHash(String)
    case hashMismatch(expected: String, actual: String)
    case downloadFailed(String)
    case httpStatus(Int)
    case manifestMissing
    case assetNotFound(String)
    case invalidRelease(String)

    public var errorDescription: String? {
        switch self {
        case .missingExpectedHash(let name):
            return "No expected SHA-256 is published for \(name). Refusing to download."
        case .hashMismatch(let expected, let actual):
            return "SHA-256 mismatch. Expected \(expected), got \(actual)."
        case .downloadFailed(let message):
            return "Download failed: \(message)"
        case .httpStatus(let code):
            return "Server returned HTTP \(code)."
        case .manifestMissing:
            return "The release has no manifest."
        case .assetNotFound(let name):
            return "Asset not found in release: \(name)"
        case .invalidRelease(let message):
            return "Invalid release: \(message)"
        }
    }
}

// MARK: - Client

/// Fetches release metadata and assets from GitHub, and verifies SHA-256
/// before an IPA is handed to the inspector or the swap flow.
///
/// The HTTP transport is injected so tests never touch the network.
public final class ReleaseClient {
    /// Synchronous HTTP transport. The request carries the URL and headers.
    public typealias Fetch = (URLRequest) throws -> (Data, HTTPURLResponse)

    public static let defaultRepo = "chickadeeer/LanternIPAs"
    public static let manifestAssetNames = ["lantern-manifest.json", "manifest.json"]
    public static let shaSuffix = ".sha256"
    public static let defaultAssetName = "Lantern.ipa"
    public static let userAgent = "Lantern"

    private let fetcher: Fetch

    public init(fetcher: @escaping Fetch) {
        self.fetcher = fetcher
    }

    /// Default transport backed by URLSession.
    public convenience init() {
        self.init(fetcher: ReleaseClient.urlSessionFetch)
    }

    // MARK: URLs

    public static func latestReleaseURL(repo: String = defaultRepo) -> URL {
        URL(string: "https://api.github.com/repos/\(repo)/releases/latest")!
    }

    public static func releaseURL(tag: String, repo: String = defaultRepo) -> URL {
        let encoded = tag.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? tag
        return URL(string: "https://api.github.com/repos/\(repo)/releases/tags/\(encoded)")!
    }

    // MARK: Release metadata

    public func fetchLatestRelease(repo: String = ReleaseClient.defaultRepo) throws -> GitHubRelease {
        let data = try apiGet(url: ReleaseClient.latestReleaseURL(repo: repo))
        return try GitHubRelease.parse(data: data)
    }

    public func fetchRelease(tag: String, repo: String = ReleaseClient.defaultRepo) throws -> GitHubRelease {
        let data = try apiGet(url: ReleaseClient.releaseURL(tag: tag, repo: repo))
        return try GitHubRelease.parse(data: data)
    }

    private func apiGet(url: URL) throws -> Data {
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue(ReleaseClient.userAgent, forHTTPHeaderField: "User-Agent")
        let data: Data
        let response: HTTPURLResponse
        do {
            (data, response) = try fetcher(request)
        } catch {
            throw ReleaseVerificationError.downloadFailed(error.localizedDescription)
        }
        guard (200..<300).contains(response.statusCode) else {
            throw ReleaseVerificationError.httpStatus(response.statusCode)
        }
        return data
    }

    // MARK: Assets and manifest

    /// IPA assets in a release, sorted by name.
    public func ipaAssets(in release: GitHubRelease) -> [ReleaseAsset] {
        release.assets
            .filter { $0.name.lowercased().hasSuffix(".ipa") }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// Downloads and parses the release manifest, when the release has one.
    public func fetchManifest(from release: GitHubRelease) throws -> ReleaseManifest? {
        let names = Set(ReleaseClient.manifestAssetNames.map { $0.lowercased() })
        guard let asset = release.assets.first(where: { names.contains($0.name.lowercased()) }) else {
            return nil
        }
        var request = URLRequest(url: asset.downloadURL)
        request.httpMethod = "GET"
        request.setValue("application/octet-stream", forHTTPHeaderField: "Accept")
        request.setValue(ReleaseClient.userAgent, forHTTPHeaderField: "User-Agent")
        let data: Data
        let response: HTTPURLResponse
        do {
            (data, response) = try fetcher(request)
        } catch {
            throw ReleaseVerificationError.downloadFailed(error.localizedDescription)
        }
        guard (200..<300).contains(response.statusCode) else {
            throw ReleaseVerificationError.httpStatus(response.statusCode)
        }
        return try ReleaseManifest.parse(data: data)
    }

    public func manifestApp(for asset: ReleaseAsset, in manifest: ReleaseManifest?) -> ReleaseManifestApp? {
        manifest?.apps.first { $0.asset.caseInsensitiveCompare(asset.name) == .orderedSame }
    }

    /// Expected hash priority: `<asset>.sha256` asset, then manifest entry.
    public func expectedSHA256(for asset: ReleaseAsset, in release: GitHubRelease,
                               manifest: ReleaseManifest?) throws -> String? {
        let candidates = [
            "\(asset.name)\(ReleaseClient.shaSuffix)",
            "\(asset.name)\(ReleaseClient.shaSuffix).txt",
        ].map { $0.lowercased() }
        if let hashAsset = release.assets.first(where: { candidates.contains($0.name.lowercased()) }) {
            var request = URLRequest(url: hashAsset.downloadURL)
            request.httpMethod = "GET"
            request.setValue("application/octet-stream", forHTTPHeaderField: "Accept")
            request.setValue(ReleaseClient.userAgent, forHTTPHeaderField: "User-Agent")
            let data: Data
            let response: HTTPURLResponse
            do {
                (data, response) = try fetcher(request)
            } catch {
                throw ReleaseVerificationError.downloadFailed(error.localizedDescription)
            }
            guard (200..<300).contains(response.statusCode) else {
                throw ReleaseVerificationError.httpStatus(response.statusCode)
            }
            guard let text = String(data: data, encoding: .utf8),
                  let token = text.split(whereSeparator: { $0.isWhitespace }).first.map(String.init),
                  let hash = ReleaseClient.normalizeSHA256(token) else {
                throw ReleaseVerificationError.invalidRelease("Bad SHA-256 file for \(asset.name).")
            }
            return hash
        }
        if let app = manifestApp(for: asset, in: manifest) {
            return app.sha256
        }
        return nil
    }

    // MARK: Download and verify

    /// Downloads an asset, verifies SHA-256, and only then moves it into
    /// `destinationDirectory`. Fails closed when no expected hash exists.
    public func downloadAndVerify(asset: ReleaseAsset, expectedSHA256: String?,
                                  to destinationDirectory: URL) throws -> VerifiedDownload {
        guard let rawExpected = expectedSHA256,
              let expected = ReleaseClient.normalizeSHA256(rawExpected) else {
            throw ReleaseVerificationError.missingExpectedHash(asset.name)
        }

        let fm = FileManager.default
        do {
            try fm.createDirectory(at: destinationDirectory, withIntermediateDirectories: true)
        } catch {
            throw ReleaseVerificationError.downloadFailed("Cannot create destination folder: \(error.localizedDescription)")
        }

        var request = URLRequest(url: asset.downloadURL)
        request.httpMethod = "GET"
        request.setValue("application/octet-stream", forHTTPHeaderField: "Accept")
        request.setValue(ReleaseClient.userAgent, forHTTPHeaderField: "User-Agent")

        let data: Data
        let response: HTTPURLResponse
        do {
            (data, response) = try fetcher(request)
        } catch {
            throw ReleaseVerificationError.downloadFailed(error.localizedDescription)
        }
        guard response.statusCode == 200 else {
            throw ReleaseVerificationError.httpStatus(response.statusCode)
        }

        let tempURL = destinationDirectory.appendingPathComponent(".download-\(UUID().uuidString).tmp")
        do {
            try data.write(to: tempURL, options: .atomic)
        } catch {
            throw ReleaseVerificationError.downloadFailed("Cannot save download: \(error.localizedDescription)")
        }

        let actual: String
        do {
            actual = try SHA256.hex(ofFileAt: tempURL)
        } catch {
            try? fm.removeItem(at: tempURL)
            throw ReleaseVerificationError.downloadFailed("Cannot hash download: \(error.localizedDescription)")
        }

        guard actual == expected else {
            try? fm.removeItem(at: tempURL)
            throw ReleaseVerificationError.hashMismatch(expected: expected, actual: actual)
        }

        let safeName = ReleaseClient.sanitizedFileName(asset.name)
        let destination = destinationDirectory.appendingPathComponent(safeName)
        do {
            if fm.fileExists(atPath: destination.path) {
                try fm.removeItem(at: destination)
            }
            try fm.moveItem(at: tempURL, to: destination)
        } catch {
            try? fm.removeItem(at: tempURL)
            throw ReleaseVerificationError.downloadFailed("Cannot move verified download: \(error.localizedDescription)")
        }

        let size = (try? destination.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? data.count
        return VerifiedDownload(asset: asset, fileURL: destination, sha256: actual,
                                expectedSHA256: expected, byteSize: size,
                                fromManifest: nil)
    }

    // MARK: Helpers

    /// Lowercases and validates a 64-character hex SHA-256 string.
    public static func normalizeSHA256(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard trimmed.count == 64 else { return nil }
        let hex = Set("0123456789abcdef")
        guard trimmed.allSatisfy({ hex.contains($0) }) else { return nil }
        return trimmed
    }

    /// Keeps only a safe file name (no path separators or traversal).
    public static func sanitizedFileName(_ name: String) -> String {
        let base = (name as NSString).lastPathComponent
            .replacingOccurrences(of: "\\", with: "_")
            .replacingOccurrences(of: "/", with: "_")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if base.isEmpty || base == "." || base == ".." { return "download.ipa" }
        return base
    }

    public static func parseISO8601(_ string: String) -> Date? {
        let withFraction = ISO8601DateFormatter()
        withFraction.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = withFraction.date(from: string) { return date }
        let plain = ISO8601DateFormatter()
        plain.formatOptions = [.withInternetDateTime]
        return plain.date(from: string)
    }

    private static func urlSessionFetch(_ request: URLRequest) throws -> (Data, HTTPURLResponse) {
        let semaphore = DispatchSemaphore(value: 0)
        var resultData: Data?
        var resultResponse: HTTPURLResponse?
        var resultError: Error?
        let task = URLSession.shared.dataTask(with: request) { data, response, error in
            resultData = data
            resultResponse = response as? HTTPURLResponse
            resultError = error
            semaphore.signal()
        }
        task.resume()
        semaphore.wait()
        if let resultError {
            throw ReleaseVerificationError.downloadFailed(resultError.localizedDescription)
        }
        guard let data = resultData, let response = resultResponse else {
            throw ReleaseVerificationError.downloadFailed("No response from server.")
        }
        return (data, response)
    }
}
