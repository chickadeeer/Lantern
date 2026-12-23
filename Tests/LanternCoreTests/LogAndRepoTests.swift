import XCTest
@testable import LanternCore

final class LogAndRepoTests: XCTestCase {

    // MARK: Helpers

    private func makeTempDir(_ name: String) throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("lantern-tests-\(name)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private func sampleEnvironment() -> EnvironmentInfo {
        EnvironmentInfo(appVersion: "0.1.0", systemName: "iOS", systemVersion: "16.6.1",
                        deviceModel: "iPhone SE (2nd generation)", machineIdentifier: "iPhone12,8",
                        jailbreakRootExists: true, jailbreakRoot: "/var/jb",
                        hostName: "iPhone", locale: "en_US", timeZone: "UTC")
    }

    private func sampleComparison() -> EntitlementComparison {
        EntitlementComparison(
            requested: ["get-task-allow": .bool(true), "platform-application": .bool(true), "com.apple.security.app-sandbox": .bool(true)],
            granted: ["get-task-allow": .bool(true), "com.apple.security.app-sandbox": .bool(true)]
        )
    }

    // MARK: LogStore

    func testAttemptLogWritesValidJSONLines() throws {
        let dir = try makeTempDir("logs")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = LogStore(directory: dir)

        let handle = try store.startAttempt(ipaPath: "/tmp/Foo.ipa", sha256: String(repeating: "a", count: 64),
                                            environment: sampleEnvironment(), appName: "Foo",
                                            bundleIdentifier: "com.example.foo")
        store.logPathChosen(handle, path: .coretrust, reason: "CoreTrust is the first path")
        store.logStep(handle, name: "sha256", exitCode: 0, errorText: nil, durationMs: 12)
        store.logStep(handle, name: "coretrust-install", exitCode: 1, errorText: "helper missing", durationMs: 40)
        store.logEntitlements(handle, comparison: sampleComparison())
        store.logCrashReports(handle, paths: ["/var/mobile/Library/Logs/CrashReporter/Panics/panic.ips"])
        store.logOutcome(handle, outcome: .success, summary: "Installed via ad-hoc")

        XCTAssertTrue(FileManager.default.fileExists(atPath: handle.fileURL.path))
        let raw = try String(contentsOf: handle.fileURL, encoding: .utf8)
        let lines = raw.split(separator: "\n")
        XCTAssertGreaterThanOrEqual(lines.count, 8)
        let decoder = LogStore.makeDecoder()
        var events: [LogEvent] = []
        for line in lines {
            let event = try decoder.decode(LogEvent.self, from: Data(line.utf8))
            events.append(event)
        }
        XCTAssertEqual(events.first?.kind, LogKind.attemptStarted)
        XCTAssertEqual(events.first?.fields["sha256"], String(repeating: "a", count: 64))
        XCTAssertTrue(events.contains { $0.kind == LogKind.environment && ($0.fields["systemVersion"] == "16.6.1") && ($0.fields["environment"]?.contains("iPhone12,8") ?? false) })
        let entitlements = events.first { $0.kind == LogKind.entitlements }
        XCTAssertEqual(entitlements?.fields["dropped"], "platform-application")
        XCTAssertNotNil(entitlements?.fields["requested"])
        XCTAssertNotNil(entitlements?.fields["granted"])
        let steps = events.filter { $0.kind == LogKind.step }
        XCTAssertEqual(steps.count, 2)
        XCTAssertEqual(steps.last?.fields["exitCode"], "1")
        XCTAssertEqual(steps.last?.fields["errorText"], "helper missing")
        XCTAssertEqual(events.last?.kind, LogKind.outcome)
        XCTAssertEqual(events.last?.fields["outcome"], "success")
    }

    func testAppendRespectsCapAndKeepsValidLines() throws {
        let dir = try makeTempDir("cap")
        defer { try? FileManager.default.removeItem(at: dir) }
        // Cap large enough for header + environment + a few events, small enough to trigger.
        let cap: Int64 = 1_400
        let store = LogStore(directory: dir, maxAttemptLogBytes: cap)
        let handle = try store.startAttempt(ipaPath: "/tmp/Big.ipa", sha256: "deadbeef",
                                            environment: sampleEnvironment())
        for i in 0..<200 {
            store.logStep(handle, name: "step-\(i)", exitCode: 0, errorText: "some padding text to grow the file \(i)", durationMs: i)
        }
        let size = (try FileManager.default.attributesOfItem(atPath: handle.fileURL.path)[.size] as? NSNumber)?.int64Value ?? 0
        XCTAssertLessThanOrEqual(size, cap)
        let raw = try String(contentsOf: handle.fileURL, encoding: .utf8)
        let decoder = LogStore.makeDecoder()
        for line in raw.split(separator: "\n") {
            XCTAssertNoThrow(try decoder.decode(LogEvent.self, from: Data(line.utf8)))
        }
        // After the cap is hit, the file must not grow.
        let before = size
        store.logStep(handle, name: "late", exitCode: 0, errorText: nil, durationMs: 1)
        let after = (try FileManager.default.attributesOfItem(atPath: handle.fileURL.path)[.size] as? NSNumber)?.int64Value ?? 0
        XCTAssertEqual(before, after)
    }

    func testListAttemptsNewestFirstAndExportAll() throws {
        let dir = try makeTempDir("list")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = LogStore(directory: dir)
        let h1 = try store.startAttempt(ipaPath: "/tmp/One.ipa", sha256: "1111", environment: sampleEnvironment(), appName: "One")
        store.logOutcome(h1, outcome: .failed, summary: "first failed")
        Thread.sleep(forTimeInterval: 0.05)
        let h2 = try store.startAttempt(ipaPath: "/tmp/Two.ipa", sha256: "2222", environment: sampleEnvironment(), appName: "Two")
        store.logPathChosen(h2, path: .adhoc, reason: "backup")
        store.logOutcome(h2, outcome: .success, summary: "second succeeded")

        let list = store.listAttempts()
        XCTAssertEqual(list.count, 2)
        XCTAssertNotEqual(list[0].id, list[1].id)
        XCTAssertEqual(list[0].appName, "Two")
        XCTAssertEqual(list[0].outcome, "success")
        XCTAssertEqual(list[0].usedPath, "adhoc")
        XCTAssertEqual(list[1].appName, "One")
        XCTAssertEqual(list[1].outcome, "failed")

        let outDir = try makeTempDir("export")
        defer { try? FileManager.default.removeItem(at: outDir) }
        let exported = try store.exportAll(to: outDir)
        XCTAssertTrue(FileManager.default.fileExists(atPath: exported.path))
        let text = try String(contentsOf: exported, encoding: .utf8)
        XCTAssertTrue(text.contains("\"One.ipa\"") || text.contains("One.ipa"))
        XCTAssertTrue(text.contains("Two.ipa"))
        XCTAssertTrue(text.contains(LogKind.attemptBoundary))
        // Every line must be valid JSON.
        for line in text.split(separator: "\n") {
            XCTAssertNoThrow(try JSONSerialization.jsonObject(with: Data(line.utf8), options: []))
        }
        XCTAssertTrue(exported.lastPathComponent.hasPrefix("lantern-logs-"))
        XCTAssertEqual(exported.pathExtension, "jsonl")
    }

    func testPruneDeletesOldest() throws {
        let dir = try makeTempDir("prune")
        defer { try? FileManager.default.removeItem(at: dir) }
        let big = LogStore(directory: dir, maxTotalBytes: 5_000_000, maxAttemptLogBytes: 5_000_000)
        let store = LogStore(directory: dir, maxTotalBytes: 1, maxAttemptLogBytes: 5_000_000)
        let h1 = try big.startAttempt(ipaPath: "/tmp/Old.ipa", sha256: "old", environment: sampleEnvironment())
        big.logStep(h1, name: "pad", exitCode: 0, errorText: nil, durationMs: 0)
        Thread.sleep(forTimeInterval: 0.05)
        let h2 = try big.startAttempt(ipaPath: "/tmp/New.ipa", sha256: "new", environment: sampleEnvironment())
        big.logStep(h2, name: "pad", exitCode: 0, errorText: nil, durationMs: 0)

        try store.prune()
        // With a 1-byte cap, all attempt files go; the newest goes last.
        let remaining = big.listAttempts()
        XCTAssertTrue(remaining.isEmpty)
        _ = h2
    }

    func testDeleteAttempt() throws {
        let dir = try makeTempDir("delete")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = LogStore(directory: dir)
        let h = try store.startAttempt(ipaPath: "/tmp/X.ipa", sha256: "x", environment: sampleEnvironment())
        let list = store.listAttempts()
        XCTAssertEqual(list.count, 1)
        try store.deleteAttempt(list[0])
        XCTAssertTrue(store.listAttempts().isEmpty)
        XCTAssertFalse(FileManager.default.fileExists(atPath: h.fileURL.path))
    }

    // MARK: Panic scanner

    func testPanicScannerClassifiesReports() throws {
        let dir = try makeTempDir("panics")
        defer { try? FileManager.default.removeItem(at: dir) }
        let panicURL = dir.appendingPathComponent("panic-full-2026-12-22-101010.ips")
        let panicText = """
        {"bug_type":"210","timestamp":"2026-12-22 10:10:10.00 +0000","os_version":"iPhone OS 16.6.1 (20G75)"}
        {"panicString":"panic(cpu 0 caller 0xfffffff0): userspace watchdog timeout: no successful checkins from SpringBoard","bug_type":"210"}
        """
        try panicText.write(to: panicURL, atomically: true, encoding: .utf8)

        let jetsamURL = dir.appendingPathComponent("JetsamEvent-2026-12-22-111111.ips")
        try "{\"bug_type\":\"298\",\"description\":\"JetsamEvent\"}".write(to: jetsamURL, atomically: true, encoding: .utf8)

        let crashURL = dir.appendingPathComponent("SpringBoard-2026-12-22.ips")
        try "{\"bug_type\":\"109\",\"exception\":{\"type\":\"EXC_CRASH\"}}".write(to: crashURL, atomically: true, encoding: .utf8)

        // A file that should be ignored.
        try "notes".write(to: dir.appendingPathComponent("readme.txt"), atomically: true, encoding: .utf8)

        let reports = PanicLogScanner.scan(directories: [dir])
        XCTAssertEqual(reports.count, 3)
        let panic = try XCTUnwrap(reports.first { $0.fileName == panicURL.lastPathComponent })
        XCTAssertEqual(panic.kind, .panic)
        XCTAssertTrue(panic.summary.contains("watchdog") || panic.summary.contains("panic"))
        XCTAssertFalse(panic.rawExcerpt.isEmpty)
        let jetsam = try XCTUnwrap(reports.first { $0.fileName == jetsamURL.lastPathComponent })
        XCTAssertEqual(jetsam.kind, .jetsam)
        let crash = try XCTUnwrap(reports.first { $0.fileName == crashURL.lastPathComponent })
        XCTAssertEqual(crash.kind, .crash)

        let date = try XCTUnwrap(panic.modifiedAt)
        let matched = PanicLogScanner.reports(around: date, window: 0.001, in: reports)
        XCTAssertTrue(matched.contains { $0.id == panic.id })
        XCTAssertTrue(matched.allSatisfy { abs(($0.modifiedAt ?? .distantPast).timeIntervalSince(date)) <= 0.001 })
        XCTAssertEqual(PanicLogScanner.reports(around: date.addingTimeInterval(3600), window: 10, in: reports).count, 0)
    }

    func testPanicScannerSkipsMissingDirectory() {
        let missing = URL(fileURLWithPath: "/nonexistent-lantern-dir-\(UUID().uuidString)")
        XCTAssertTrue(PanicLogScanner.scan(directories: [missing]).isEmpty)
    }

    // MARK: Repo browser

    func testParseAltStoreSource() throws {
        let json = """
        {
          "name": "Test Source",
          "identifier": "com.example.source",
          "apps": [
            {
              "name": "Example App",
              "bundleIdentifier": "com.example.app",
              "developerName": "Example Dev",
              "subtitle": "An example",
              "localizedDescription": "Long description",
              "iconURL": "https://example.com/icon.png",
              "versions": [
                {
                  "version": "1.2.3",
                  "downloadURL": "https://example.com/app-1.2.3.ipa",
                  "size": 12345678,
                  "minOSVersion": "15.0",
                  "localizedDescription": "First version"
                }
              ]
            },
            {
              "name": "No Download",
              "bundleIdentifier": "com.example.bad"
            }
          ]
        }
        """
        let apps = try RepoBrowser.parse(data: Data(json.utf8), sourceName: "Test Source")
        XCTAssertEqual(apps.count, 1)
        let app = apps[0]
        XCTAssertEqual(app.name, "Example App")
        XCTAssertEqual(app.bundleIdentifier, "com.example.app")
        XCTAssertEqual(app.version, "1.2.3")
        XCTAssertEqual(app.downloadURL.absoluteString, "https://example.com/app-1.2.3.ipa")
        XCTAssertEqual(app.sizeBytes, 12345678)
        XCTAssertEqual(app.minimumOSVersion, "15.0")
        XCTAssertEqual(app.repoName, "Test Source")
        XCTAssertEqual(app.iconURL?.absoluteString, "https://example.com/icon.png")
        XCTAssertEqual(app.developerName, "Example Dev")
    }

    func testParseTrollStoreStyleRepo() throws {
        let json = """
        [
          {
            "name": "Troll App",
            "identifier": "com.example.troll",
            "version": "2.0",
            "downloadURL": "https://example.com/troll.ipa",
            "iconURL": "https://example.com/troll.png",
            "size": 2048,
            "description": "A troll app"
          },
          {
            "name": "Bad URL",
            "identifier": "com.example.badurl",
            "version": "1.0",
            "downloadURL": "file:///etc/passwd"
          }
        ]
        """
        let apps = try RepoBrowser.parse(data: Data(json.utf8), sourceName: "Troll Repo")
        XCTAssertEqual(apps.count, 1)
        XCTAssertEqual(apps[0].name, "Troll App")
        XCTAssertEqual(apps[0].bundleIdentifier, "com.example.troll")
        XCTAssertEqual(apps[0].version, "2.0")
        XCTAssertEqual(apps[0].downloadURL.absoluteString, "https://example.com/troll.ipa")
        XCTAssertEqual(apps[0].localizedDescription, "A troll app")
        XCTAssertEqual(apps[0].repoName, "Troll Repo")

        // Object-wrapped TrollStore shape.
        let wrapped = """
        {"apps": [{"name": "Wrapped", "identifier": "com.example.wrapped", "version": "1.0", "downloadURL": "https://example.com/w.ipa"}]}
        """
        let wrappedApps = try RepoBrowser.parse(data: Data(wrapped.utf8), sourceName: "Wrapped")
        XCTAssertEqual(wrappedApps.count, 1)
        XCTAssertEqual(wrappedApps[0].bundleIdentifier, "com.example.wrapped")
    }

    func testParseRejectsBadJSON() {
        XCTAssertThrowsError(try RepoBrowser.parse(data: Data("not json".utf8), sourceName: "Bad"))
        XCTAssertThrowsError(try RepoBrowser.parse(data: Data("{\"hello\": 1}".utf8), sourceName: "Bad"))
    }

    func testBuiltInSourcesEmptyForNow() {
        XCTAssertTrue(RepoBrowser.builtInSources().isEmpty)
    }
}
