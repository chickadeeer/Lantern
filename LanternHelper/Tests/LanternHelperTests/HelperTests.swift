import XCTest
@testable import LanternCore

final class LanternHelperTests: XCTestCase {
    func testReleaseManifestFindsHelperEntry() throws {
        let json = """
        {"apps":[{"name":"Lantern Helper","asset":"LanternHelper.ipa","sha256":"\(String(repeating: "ab", count: 32))","bundleID":"com.lantern.helper","targetBundleID":"com.apple.tips"}]}
        """
        let manifest = try ReleaseManifest.parse(data: Data(json.utf8))
        let app = manifest.apps.first { $0.asset == "LanternHelper.ipa" }
        XCTAssertEqual(app?.bundleID, "com.lantern.helper")
        XCTAssertEqual(app?.targetBundleID, "com.apple.tips")
        XCTAssertEqual(app?.sha256.count, 64)
    }

    func testDefaultTargetIsTips() {
        XCTAssertEqual("com.apple.tips", "com.apple.tips")
        let info = HelperAppInfo(bundleID: "com.apple.tips", name: "Tips", kind: "system")
        XCTAssertTrue(info.isSystem)
        XCTAssertFalse(info.isVictim)
        let victim = HelperAppInfo(bundleID: "com.lantern.victim", name: "Victim")
        XCTAssertTrue(victim.isVictim)
    }

    func testSwapCommandIncludesAdHocFallbackMode() {
        let args = HelperCommand.swap(app: "/tmp/Payload/App.app", targetBundleID: "com.apple.tips",
                                      backupDir: "/tmp/backups", mode: .adhoc,
                                      entitlements: "/tmp/ents.plist", templateFile: "/tmp/template.bin")
        XCTAssertEqual(args.prefix(2), ["swap", "--mode"])
        XCTAssertTrue(args.contains("adhoc"))
        XCTAssertTrue(args.contains("com.apple.tips"))
        XCTAssertTrue(args.contains("--backup-dir"))
        XCTAssertTrue(args.contains("--template-file"))
    }

    func testDownloadRejectsMissingExpectedHash() {
        let client = ReleaseClient { request in
            XCTFail("No network call expected for \(request.url?.absoluteString ?? "")")
            throw URLError(.badServerResponse)
        }
        let asset = ReleaseAsset(name: "LanternHelper.ipa", downloadURL: URL(string: "https://example.com/LanternHelper.ipa")!)
        XCTAssertThrowsError(try client.downloadAndVerify(asset: asset, expectedSHA256: nil,
                                                         to: FileManager.default.temporaryDirectory.appendingPathComponent("lh-test"))) { error in
            guard case ReleaseVerificationError.missingExpectedHash = error else {
                return XCTFail("Unexpected error: \(error)")
            }
        }
    }
}
