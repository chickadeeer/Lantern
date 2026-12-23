import XCTest
@testable import LanternCore

final class CoreLogicTests: XCTestCase {
    func testPathOrderCoreTrustFirst() {
        let result = InstallPolicy.pathOrder(configured: [.adhoc, .coretrust], firstInstall: false)
        XCTAssertEqual(result.paths, [.coretrust, .adhoc])
    }

    func testPathOrderFirstInstallIsAdHoc() {
        let result = InstallPolicy.pathOrder(configured: [.coretrust, .adhoc], firstInstall: true)
        XCTAssertEqual(result.paths.first, .adhoc)
        XCTAssertEqual(result.paths.last, .coretrust)
    }

    func testGrantedEntitlementsCoreTrustKeepsAll() {
        let requested: [String: PlistValue] = [
            "platform-application": .bool(true),
            "application-identifier": .string("TEAM.com.example.app"),
        ]
        let granted = InstallPolicy.grantedEntitlements(for: .coretrust, requested: requested, override: nil)
        XCTAssertEqual(granted, requested)
    }

    func testGrantedEntitlementsAdHocStripsRiskyKeys() {
        let requested: [String: PlistValue] = [
            "platform-application": .bool(true),
            "com.apple.private.security.no-container": .bool(true),
            "application-identifier": .string("TEAM.com.example.app"),
        ]
        let granted = InstallPolicy.grantedEntitlements(for: .adhoc, requested: requested, override: nil)
        XCTAssertNil(granted["platform-application"])
        XCTAssertNil(granted["com.apple.private.security.no-container"])
        XCTAssertEqual(granted["application-identifier"], .string("TEAM.com.example.app"))
    }

    func testOverrideReplacesRequested() {
        let requested: [String: PlistValue] = ["platform-application": .bool(true)]
        let override: [String: PlistValue] = ["application-identifier": .string("TEAM.com.example.app")]
        let granted = InstallPolicy.grantedEntitlements(for: .coretrust, requested: requested, override: override)
        XCTAssertEqual(granted, override)
    }

    func testQueueRunnerTransitions() {
        let item = QueueItem(ipaPath: "/tmp/a.ipa")
        let running = QueueRunner.markRunning(item)
        XCTAssertEqual(running.status, .running)
        XCTAssertEqual(running.attempts, 1)

        let report = InstallReport(outcome: .failed, usedPath: nil, reason: "CoreTrust first",
                                   steps: [], entitlements: nil, logFile: nil, crashReports: [],
                                   errorMessage: "boom", inspection: nil, sha256: "x", warnings: [])
        let failed = QueueRunner.finish(running, report: report)
        XCTAssertEqual(failed.status, .failed)
        XCTAssertEqual(failed.lastError, "boom")
        XCTAssertTrue(failed.canRetry)

        let retried = QueueRunner.retry(failed)
        XCTAssertEqual(retried.status, .queued)
        XCTAssertEqual(retried.attempts, 1)
        XCTAssertNil(retried.lastError)
        XCTAssertEqual(QueueRunner.nextQueued(in: [failed, retried])?.id, item.id)
    }

    func testInstallerFailsCleanlyOnMissingIPAAndLogs() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("lantern-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let store = LogStore(directory: tmp.appendingPathComponent("Logs", isDirectory: true))
        let config = InstallerConfiguration(bootstrapMarker: tmp.appendingPathComponent("bootstrap.done"))
        let engine = InstallerEngine(logStore: store, configuration: config,
                                     panicScanner: { [] })
        let report = engine.install(ipaURL: tmp.appendingPathComponent("missing.ipa"))
        XCTAssertEqual(report.outcome, .failed)
        XCTAssertNotNil(report.logFile)
        let events = store.events(inFileAt: report.logFile!)
        XCTAssertTrue(events.contains { $0.kind == LogKind.outcome })
        XCTAssertTrue(events.contains { $0.kind == LogKind.step && $0.fields["step"] == "checksum_sha256" })
    }

    func testSwapManagerDetectsAndRestoresBackup() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("lantern-swap-\(UUID().uuidString)", isDirectory: true)
        let appsRoot = tmp.appendingPathComponent("Applications", isDirectory: true)
        let appDir = appsRoot.appendingPathComponent("ABC-123/Tips.app", isDirectory: true)
        try FileManager.default.createDirectory(at: appDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let info: [String: Any] = [
            "CFBundleIdentifier": "com.apple.tips",
            "CFBundleDisplayName": "Tips",
            "CFBundleShortVersionString": "1.0",
            "CFBundleExecutable": "Tips",
        ]
        let plist = try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
        try plist.write(to: appDir.appendingPathComponent("Info.plist"))
        try Data("original".utf8).write(to: appDir.appendingPathComponent("Tips"))

        let manager = SwapManager(appsRoot: appsRoot, backupsDirectory: tmp.appendingPathComponent("Backups", isDirectory: true))
        let apps = manager.detectInstalledApps()
        XCTAssertEqual(apps.count, 1)
        XCTAssertEqual(apps.first?.bundleID, "com.apple.tips")
        XCTAssertEqual(apps.first?.name, "Tips")

        // Change the installed app, back it up by hand, restore it via SwapManager.restore.
        try Data("replaced".utf8).write(to: appDir.appendingPathComponent("Tips"))
        let backupDir = tmp.appendingPathComponent("Backups/com.apple.tips/Orig/Tips.app", isDirectory: true)
        try FileManager.default.createDirectory(at: backupDir, withIntermediateDirectories: true)
        try Data("original".utf8).write(to: backupDir.appendingPathComponent("Tips"))

        let record = SwapRecord(targetBundleID: "com.apple.tips", targetAppPath: appDir.path,
                                originalVersion: "1.0", backupPath: backupDir.path,
                                installedBundleID: "com.example.lantern", installedVersion: "0.1")
        let restored = try manager.restore(record: record)
        XCTAssertEqual(restored.state, .restored)
        let content = try String(contentsOf: appDir.appendingPathComponent("Tips"), encoding: .utf8)
        XCTAssertEqual(content, "original")
    }
}
