import XCTest
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import LanternCore

final class ReleaseClientTests: XCTestCase {
    private func httpResponse(_ url: URL, _ status: Int) -> HTTPURLResponse {
        HTTPURLResponse(url: url, statusCode: status, httpVersion: nil, headerFields: nil)!
    }

    private func releaseJSON() -> Data {
        let json = """
        {
          "tag_name": "v1.2.0",
          "name": "Lantern 1.2.0",
          "body": "Release notes",
          "html_url": "https://github.com/chickadeeer/LanternIPAs/releases/tag/v1.2.0",
          "published_at": "2026-12-23T10:00:00Z",
          "assets": [
            {"name": "Lantern.ipa", "browser_download_url": "https://example.com/v1.2.0/Lantern.ipa", "size": 1234, "content_type": "application/octet-stream"},
            {"name": "Lantern.ipa.sha256", "browser_download_url": "https://example.com/v1.2.0/Lantern.ipa.sha256", "size": 90, "content_type": "text/plain"},
            {"name": "lantern-manifest.json", "browser_download_url": "https://example.com/v1.2.0/lantern-manifest.json", "size": 300, "content_type": "application/json"},
            {"name": "Victim.ipa", "browser_download_url": "https://example.com/v1.2.0/Victim.ipa", "size": 500, "content_type": "application/octet-stream"}
          ]
        }
        """
        return Data(json.utf8)
    }

    func testParseReleaseJSON() throws {
        let release = try GitHubRelease.parse(data: releaseJSON())
        XCTAssertEqual(release.tagName, "v1.2.0")
        XCTAssertEqual(release.name, "Lantern 1.2.0")
        XCTAssertEqual(release.body, "Release notes")
        XCTAssertEqual(release.htmlURL?.absoluteString, "https://github.com/chickadeeer/LanternIPAs/releases/tag/v1.2.0")
        XCTAssertNotNil(release.publishedAt)
        XCTAssertEqual(release.assets.count, 4)
        XCTAssertEqual(release.assets[0].name, "Lantern.ipa")
        XCTAssertEqual(release.assets[0].downloadURL.absoluteString, "https://example.com/v1.2.0/Lantern.ipa")
        XCTAssertEqual(release.assets[0].sizeBytes, 1234)
        XCTAssertEqual(release.assets[0].contentType, "application/octet-stream")

        let client = ReleaseClient { _ in throw ReleaseVerificationError.downloadFailed("unused") }
        let ipas = client.ipaAssets(in: release)
        XCTAssertEqual(ipas.map(\.name), ["Lantern.ipa", "Victim.ipa"])
    }

    func testParseReleaseRejectsMissingTag() {
        XCTAssertThrowsError(try GitHubRelease.parse(data: Data("{}".utf8)))
        XCTAssertThrowsError(try GitHubRelease.parse(data: Data("not json".utf8)))
    }

    func testParseManifestObjectAndArrayForms() throws {
        let hash = String(repeating: "a", count: 64)
        let object = """
        {"version": 2, "apps": [
          {"name": "Lantern", "asset": "Lantern.ipa", "sha256": "\(hash.uppercased())", "bundleID": "com.lantern.installer", "version": "1.0", "targetBundleID": "com.apple.tips"}
        ]}
        """
        let manifest = try ReleaseManifest.parse(data: Data(object.utf8))
        XCTAssertEqual(manifest.version, 2)
        XCTAssertEqual(manifest.apps.count, 1)
        XCTAssertEqual(manifest.apps[0].sha256, hash)
        XCTAssertEqual(manifest.apps[0].bundleID, "com.lantern.installer")
        XCTAssertEqual(manifest.apps[0].targetBundleID, "com.apple.tips")

        let array = """
        [{"name": "Helper", "asset": "LanternHelper.ipa", "sha256": "\(hash)", "bundle_id": "com.lantern.helper"}]
        """
        let bare = try ReleaseManifest.parse(data: Data(array.utf8))
        XCTAssertEqual(bare.version, 1)
        XCTAssertEqual(bare.apps.first?.asset, "LanternHelper.ipa")
        XCTAssertEqual(bare.apps.first?.bundleID, "com.lantern.helper")
    }

    func testParseManifestRejectsInvalidHash() {
        let bad = """
        {"apps": [{"name": "Lantern", "asset": "Lantern.ipa", "sha256": "xyz"}]}
        """
        XCTAssertThrowsError(try ReleaseManifest.parse(data: Data(bad.utf8)))
        let missing = """
        {"apps": [{"name": "Lantern", "sha256": "\(String(repeating: "b", count: 64))"}]}
        """
        XCTAssertThrowsError(try ReleaseManifest.parse(data: Data(missing.utf8)))
    }

    func testFetchLatestReleaseUsesHeadersAndParses() throws {
        final class Box { var request: URLRequest? }
        let box = Box()
        let client = ReleaseClient { request in
            box.request = request
            return (self.releaseJSON(), self.httpResponse(request.url!, 200))
        }
        let release = try client.fetchLatestRelease()
        XCTAssertEqual(release.tagName, "v1.2.0")
        XCTAssertEqual(box.request?.url?.absoluteString, "https://api.github.com/repos/chickadeeer/LanternIPAs/releases/latest")
        XCTAssertEqual(box.request?.value(forHTTPHeaderField: "Accept"), "application/vnd.github+json")
        XCTAssertEqual(box.request?.value(forHTTPHeaderField: "User-Agent"), "Lantern")
    }

    func testFetchReleaseByTagAndErrors() {
        let client = ReleaseClient { request in
            if request.url!.absoluteString.contains("v9") {
                return (Data(), self.httpResponse(request.url!, 404))
            }
            return (self.releaseJSON(), self.httpResponse(request.url!, 200))
        }
        XCTAssertThrowsError(try client.fetchRelease(tag: "v9")) { error in
            XCTAssertEqual(error as? ReleaseVerificationError, .httpStatus(404))
        }
        XCTAssertEqual(ReleaseClient.releaseURL(tag: "v1.2.0").absoluteString,
                       "https://api.github.com/repos/chickadeeer/LanternIPAs/releases/tags/v1.2.0")
    }

    func testExpectedHashFromSHA256AssetAndManifestFallback() throws {
        let release = try GitHubRelease.parse(data: releaseJSON())
        let asset = release.assets[0]
        let manifest = ReleaseManifest(apps: [ReleaseManifestApp(name: "Lantern", asset: "Lantern.ipa",
                                                                 sha256: String(repeating: "c", count: 64))])

        let hashFromFile = String(repeating: "AB", count: 32)
        let clientFile = ReleaseClient { request in
            let body = "\(hashFromFile)  Lantern.ipa\n"
            return (Data(body.utf8), self.httpResponse(request.url!, 200))
        }
        let fromFile = try clientFile.expectedSHA256(for: asset, in: release, manifest: manifest)
        XCTAssertEqual(fromFile, String(repeating: "ab", count: 32))

        // Release without the .sha256 asset falls back to the manifest entry.
        var noHashRelease = release
        noHashRelease.assets.removeAll { $0.name == "Lantern.ipa.sha256" }
        let clientManifest = ReleaseClient { _ in throw ReleaseVerificationError.downloadFailed("no network") }
        let fromManifest = try clientManifest.expectedSHA256(for: asset, in: noHashRelease, manifest: manifest)
        XCTAssertEqual(fromManifest, String(repeating: "c", count: 64))
        let none = try clientManifest.expectedSHA256(for: asset, in: noHashRelease, manifest: nil)
        XCTAssertNil(none)
    }

    func testFetchManifestFromRelease() throws {
        let release = try GitHubRelease.parse(data: releaseJSON())
        let manifestData = Data("""
        {"apps":[{"name":"Lantern","asset":"Lantern.ipa","sha256":"\(String(repeating: "d", count: 64))"}]}
        """.utf8)
        let client = ReleaseClient { request in
            XCTAssertEqual(request.url?.lastPathComponent, "lantern-manifest.json")
            return (manifestData, self.httpResponse(request.url!, 200))
        }
        let manifest = try client.fetchManifest(from: release)
        XCTAssertEqual(manifest?.apps.first?.sha256, String(repeating: "d", count: 64))
        XCTAssertEqual(client.manifestApp(for: release.assets[0], in: manifest)?.name, "Lantern")
        XCTAssertEqual(client.manifestApp(for: release.assets[3], in: manifest), nil)
    }

    func testDownloadAndVerifySuccess() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("lantern-release-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let payload = Data((0..<4096).map { UInt8($0 % 251) })
        let expected = SHA256.hex(payload)
        let asset = ReleaseAsset(name: "Lantern.ipa", downloadURL: URL(string: "https://example.com/Lantern.ipa")!)
        var seen: URLRequest?
        let client = ReleaseClient { request in
            seen = request
            return (payload, self.httpResponse(request.url!, 200))
        }
        let dest = tmp.appendingPathComponent("Downloads", isDirectory: true)
        let verified = try client.downloadAndVerify(asset: asset, expectedSHA256: expected.uppercased(), to: dest)
        XCTAssertEqual(verified.sha256, expected)
        XCTAssertEqual(verified.expectedSHA256, expected)
        XCTAssertEqual(verified.byteSize, payload.count)
        XCTAssertEqual(verified.fileURL.lastPathComponent, "Lantern.ipa")
        XCTAssertEqual(try Data(contentsOf: verified.fileURL), payload)
        XCTAssertEqual(seen?.value(forHTTPHeaderField: "Accept"), "application/octet-stream")
        XCTAssertEqual(seen?.value(forHTTPHeaderField: "User-Agent"), "Lantern")
        // No temp files left behind.
        let names = try FileManager.default.contentsOfDirectory(atPath: dest.path)
        XCTAssertFalse(names.contains { $0.hasPrefix(".download-") })
    }

    func testDownloadAndVerifyFailsClosedWithoutExpectedHash() {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("lantern-release-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let asset = ReleaseAsset(name: "Lantern.ipa", downloadURL: URL(string: "https://example.com/Lantern.ipa")!)
        var called = false
        let client = ReleaseClient { request in
            called = true
            return (Data(), self.httpResponse(request.url!, 200))
        }
        XCTAssertThrowsError(try client.downloadAndVerify(asset: asset, expectedSHA256: nil, to: tmp)) { error in
            XCTAssertEqual(error as? ReleaseVerificationError, .missingExpectedHash("Lantern.ipa"))
        }
        XCTAssertFalse(called)
        XCTAssertFalse(FileManager.default.fileExists(atPath: tmp.path))
    }

    func testDownloadAndVerifyMismatchDeletesTemp() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("lantern-release-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let payload = Data("real payload".utf8)
        let wrong = String(repeating: "0", count: 64)
        let asset = ReleaseAsset(name: "Lantern.ipa", downloadURL: URL(string: "https://example.com/Lantern.ipa")!)
        let client = ReleaseClient { request in
            (payload, self.httpResponse(request.url!, 200))
        }
        XCTAssertThrowsError(try client.downloadAndVerify(asset: asset, expectedSHA256: wrong, to: tmp)) { error in
            guard case .hashMismatch(let expected, let actual)? = error as? ReleaseVerificationError else {
                return XCTFail("Wrong error: \(error)")
            }
            XCTAssertEqual(expected, wrong)
            XCTAssertEqual(actual, SHA256.hex(payload))
        }
        let names = try FileManager.default.contentsOfDirectory(atPath: tmp.path)
        XCTAssertTrue(names.isEmpty)
    }

    func testDownloadAndVerifyHTTPError() {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("lantern-release-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let asset = ReleaseAsset(name: "Lantern.ipa", downloadURL: URL(string: "https://example.com/Lantern.ipa")!)
        let client = ReleaseClient { request in
            (Data(), self.httpResponse(request.url!, 404))
        }
        XCTAssertThrowsError(try client.downloadAndVerify(asset: asset,
                                                        expectedSHA256: String(repeating: "e", count: 64),
                                                        to: tmp)) { error in
            XCTAssertEqual(error as? ReleaseVerificationError, .httpStatus(404))
        }
    }

    func testSanitizedFileNameAndDefaults() {
        XCTAssertEqual(ReleaseClient.sanitizedFileName("../../evil.ipa"), "evil.ipa")
        XCTAssertEqual(ReleaseClient.sanitizedFileName("dir/sub/App.ipa"), "App.ipa")
        XCTAssertEqual(ReleaseClient.sanitizedFileName(""), "download.ipa")
        XCTAssertEqual(ReleaseClient.defaultAssetName, "Lantern.ipa")
        XCTAssertEqual(ReleaseClient.latestReleaseURL().absoluteString,
                       "https://api.github.com/repos/chickadeeer/LanternIPAs/releases/latest")
        XCTAssertNil(ReleaseClient.normalizeSHA256("short"))
        XCTAssertNil(ReleaseClient.normalizeSHA256(String(repeating: "z", count: 64)))
        XCTAssertEqual(ReleaseClient.normalizeSHA256(String(repeating: "F", count: 64)),
                       String(repeating: "f", count: 64))
    }
}
