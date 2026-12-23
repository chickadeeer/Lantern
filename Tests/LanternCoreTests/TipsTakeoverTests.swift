import XCTest
@testable import LanternCore

/// Fake runner for takeover tests.
private final class TakeoverFakeRunner: CommandRunning, @unchecked Sendable {
    typealias Handler = @Sendable (_ executable: String, _ arguments: [String]) -> CommandResult
    private let lock = NSLock()
    private var _calls: [[String]] = []
    private let handler: Handler

    init(handler: @escaping Handler) { self.handler = handler }

    var calls: [[String]] {
        lock.lock(); defer { lock.unlock() }
        return _calls
    }

    func run(executable: String, arguments: [String], timeout: TimeInterval) -> CommandResult {
        lock.lock(); _calls.append(arguments); lock.unlock()
        return handler(executable, arguments)
    }
}

private func takeoverArgValue(_ args: [String], after flag: String) -> String? {
    guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
    return args[idx + 1]
}

final class TipsTakeoverTests: XCTestCase {

    private func makeTempDir(_ name: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("lantern-\(name)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func sampleEnvironment() -> EnvironmentInfo {
        EnvironmentInfo(appVersion: "test", systemName: "iOS", systemVersion: "16.6.1",
                        deviceModel: "iPhone", machineIdentifier: "iPhone12,8",
                        jailbreakRootExists: false, jailbreakRoot: "/var/jb",
                        hostName: "test", locale: "en_US", timeZone: "UTC")
    }

    private func config(tmp: URL, executable: String = "/tmp/lantern-takeover") -> TipsTakeoverConfiguration {
        TipsTakeoverConfiguration(
            takeoverExecutable: URL(fileURLWithPath: executable),
            backupDirectory: tmp.appendingPathComponent("TipsBackup", isDirectory: true),
            workDirectory: tmp.appendingPathComponent("TipsWork", isDirectory: true),
            kernelCache: tmp.appendingPathComponent("kernelcache"),
            recordFile: tmp.appendingPathComponent("tips-takeover.json"))
    }

    // MARK: - Command construction

    func testTakeoverCommandIncludesAllPaths() {
        let args = HelperCommand.takeover(targetBundleID: "com.apple.tips",
                                          helperApp: "/var/containers/Bundle/Application/X/LanternHelper.app",
                                          backupDir: "/docs/TipsBackup",
                                          workDir: "/docs/TipsWork",
                                          kernelCache: "/docs/kernelcache")
        XCTAssertEqual(args.first, "takeover")
        XCTAssertEqual(takeoverArgValue(args, after: "--target-bundle"), "com.apple.tips")
        XCTAssertEqual(takeoverArgValue(args, after: "--helper-app"),
                       "/var/containers/Bundle/Application/X/LanternHelper.app")
        XCTAssertEqual(takeoverArgValue(args, after: "--backup-dir"), "/docs/TipsBackup")
        XCTAssertEqual(takeoverArgValue(args, after: "--work-dir"), "/docs/TipsWork")
        XCTAssertEqual(takeoverArgValue(args, after: "--kernel-cache"), "/docs/kernelcache")
        XCTAssertFalse(args.contains("--target-path"))
    }

    func testRestoreCommandIncludesBackupAndBundle() {
        let args = HelperCommand.restoreTips(targetBundleID: "com.apple.tips",
                                             backup: "/docs/TipsBackup/com.apple.tips-1/Tips.app",
                                             workDir: "/docs/TipsWork",
                                             kernelCache: "/docs/kernelcache")
        XCTAssertEqual(args.first, "restore")
        XCTAssertEqual(takeoverArgValue(args, after: "--target-bundle"), "com.apple.tips")
        XCTAssertEqual(takeoverArgValue(args, after: "--backup"),
                       "/docs/TipsBackup/com.apple.tips-1/Tips.app")
        XCTAssertEqual(takeoverArgValue(args, after: "--work-dir"), "/docs/TipsWork")
        XCTAssertEqual(takeoverArgValue(args, after: "--kernel-cache"), "/docs/kernelcache")
    }

    // MARK: - Client

    func testClientParsesTakeoverResultAndKeepsStderr() throws {
        let runner = TakeoverFakeRunner { _, args in
            let json = """
            {"ok":true,"action":"takeover","mode":"kfd-landa-indirect","targetBundleID":"com.apple.tips","targetAppPath":"/var/containers/Bundle/Application/X/Tips.app","backupPath":"/docs/TipsBackup/com.apple.tips-1/Tips.app","installedExecutable":"Tips","helperBundleID":"com.lantern.helper","markerPath":"/var/containers/Bundle/Application/X/Tips.app/.LanternTips","kernelCache":"/docs/kernelcache"}
            """
            return CommandResult(executable: "/tmp/lantern-takeover", arguments: args, exitCode: 0,
                                 launched: true, stdout: json + "\n",
                                 stderr: "[step] kfd | ok=1 | kernel read/write ready\n")
        }
        let client = TipsTakeoverClient(executableURL: URL(fileURLWithPath: "/tmp/lantern-takeover"),
                                        runner: runner)
        let run = try client.takeover(helperAppURL: URL(fileURLWithPath: "/tmp/LanternHelper.app"),
                                      targetBundleID: "com.apple.tips",
                                      backupDirectory: URL(fileURLWithPath: "/docs/TipsBackup"),
                                      workDirectory: URL(fileURLWithPath: "/docs/TipsWork"),
                                      kernelCache: URL(fileURLWithPath: "/docs/kernelcache"))
        XCTAssertEqual(run.result.targetBundleID, "com.apple.tips")
        XCTAssertEqual(run.result.backupPath, "/docs/TipsBackup/com.apple.tips-1/Tips.app")
        XCTAssertEqual(run.result.installedExecutable, "Tips")
        XCTAssertEqual(run.result.helperBundleID, "com.lantern.helper")
        XCTAssertTrue(run.stderr.contains("[step] kfd"))
        let call = try XCTUnwrap(runner.calls.first)
        XCTAssertEqual(call.first, "takeover")
        XCTAssertEqual(takeoverArgValue(call, after: "--helper-app"), "/tmp/LanternHelper.app")
    }

    func testClientMapsUnsupportedDeviceExitCode40() {
        let runner = TakeoverFakeRunner { _, args in
            CommandResult(executable: "/tmp/lantern-takeover", arguments: args, exitCode: 40,
                          launched: true,
                          stdout: "{\"ok\":false,\"stage\":\"device\",\"error\":\"stage 1 needs an arm64e device\"}\n",
                          stderr: "")
        }
        let client = TipsTakeoverClient(executableURL: URL(fileURLWithPath: "/tmp/lantern-takeover"),
                                        runner: runner)
        XCTAssertThrowsError(try client.takeover(helperAppURL: URL(fileURLWithPath: "/tmp/LanternHelper.app"),
                                                 targetBundleID: "com.apple.tips",
                                                 backupDirectory: URL(fileURLWithPath: "/tmp/b"),
                                                 workDirectory: URL(fileURLWithPath: "/tmp/w"),
                                                 kernelCache: URL(fileURLWithPath: "/tmp/k"))) { error in
            let helperError = error as? HelperError
            XCTAssertEqual(helperError?.exitCode, 40)
            XCTAssertEqual(helperError?.message, "stage 1 needs an arm64e device")
        }
    }

    // MARK: - Engine: takeover

    func testTakeoverEngineSavesRecordLogsStepsAndOutcome() throws {
        let tmp = try makeTempDir("takeover-engine")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let store = LogStore(directory: tmp.appendingPathComponent("Logs", isDirectory: true))
        let runner = TakeoverFakeRunner { _, args in
            let json = """
            {"ok":true,"action":"takeover","targetBundleID":"com.apple.tips","targetAppPath":"/var/containers/Bundle/Application/X/Tips.app","backupPath":"/docs/TipsBackup/com.apple.tips-1/Tips.app","installedExecutable":"Tips","helperBundleID":"com.lantern.helper","markerPath":"/var/containers/Bundle/Application/X/Tips.app/.LanternTips","kernelCache":"/docs/kernelcache"}
            """
            let stderr = """
            [step] device_check | ok=1 | arm64e device in the supported iOS range
            [step] kernelcache | ok=1 | /docs/kernelcache
            [step] patchfind | ok=1 | offsets ready
            [step] kfd | ok=1 | kernel read/write ready
            [step] backup | ok=1 | /docs/TipsBackup/com.apple.tips-1/Tips.app
            [step] replace | ok=1 | Tips now runs the Lantern Helper binary
            """
            return CommandResult(executable: "/tmp/lantern-takeover", arguments: args, exitCode: 0,
                                 launched: true, stdout: json + "\n", stderr: stderr + "\n")
        }
        let cfg = config(tmp: tmp)
        let engine = TipsTakeoverEngine(logStore: store, configuration: cfg, runner: runner,
                                        environmentProvider: { self.sampleEnvironment() },
                                        panicScanner: { [] })
        let report = engine.takeover(helperAppURL: tmp.appendingPathComponent("LanternHelper.app"),
                                     targetBundleID: "com.apple.tips")
        XCTAssertEqual(report.outcome, .success)
        XCTAssertEqual(report.action, "takeover")
        XCTAssertEqual(report.record?.backupPath, "/docs/TipsBackup/com.apple.tips-1/Tips.app")
        let stepNames = report.steps.map(\.name)
        XCTAssertTrue(stepNames.contains("locate_takeover"))
        XCTAssertTrue(stepNames.contains("device_check"))
        XCTAssertTrue(stepNames.contains("kfd"))
        XCTAssertTrue(stepNames.contains("backup"))
        XCTAssertTrue(stepNames.contains("replace"))
        XCTAssertTrue(stepNames.contains("takeover_tips"))
        XCTAssertTrue(stepNames.contains("save_record"))

        // Record is on disk and loads back as active.
        let loaded = TipsTakeoverRecord.load(from: cfg.recordFile)
        XCTAssertEqual(loaded?.targetBundleID, "com.apple.tips")
        XCTAssertEqual(loaded?.isActive, true)

        // Log file holds the steps and the outcome.
        let logText = try String(contentsOf: XCTUnwrap(report.logFile), encoding: .utf8)
        XCTAssertTrue(logText.contains("\"attempt_started\""))
        XCTAssertTrue(logText.contains("\"environment\""))
        XCTAssertTrue(logText.contains("\"step\""))
        XCTAssertTrue(logText.contains("takeover_tips"))
        XCTAssertTrue(logText.contains("\"outcome\""))
        XCTAssertTrue(logText.contains("\"success\""))
    }

    func testTakeoverEngineReportsExploitFailureWithoutRecord() throws {
        let tmp = try makeTempDir("takeover-fail")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let store = LogStore(directory: tmp.appendingPathComponent("Logs", isDirectory: true))
        let runner = TakeoverFakeRunner { _, args in
            CommandResult(executable: "/tmp/lantern-takeover", arguments: args, exitCode: 43,
                          launched: true,
                          stdout: "{\"ok\":false,\"stage\":\"kfd\",\"error\":\"The kfd kernel step failed. Reboot the phone and try again.\"}\n",
                          stderr: "")
        }
        let cfg = config(tmp: tmp)
        let engine = TipsTakeoverEngine(logStore: store, configuration: cfg, runner: runner,
                                        environmentProvider: { self.sampleEnvironment() },
                                        panicScanner: { [] })
        let report = engine.takeover(helperAppURL: tmp.appendingPathComponent("LanternHelper.app"))
        XCTAssertEqual(report.outcome, .failed)
        XCTAssertNil(report.record)
        XCTAssertEqual(report.errorMessage, "The kfd kernel step failed. Reboot the phone and try again.")
        XCTAssertFalse(FileManager.default.fileExists(atPath: cfg.recordFile.path))
        let failedStep = report.steps.last { $0.name == "takeover_tips" }
        XCTAssertEqual(failedStep?.ok, false)
        XCTAssertEqual(failedStep?.exitCode, 43)
        let logText = try String(contentsOf: XCTUnwrap(report.logFile), encoding: .utf8)
        XCTAssertTrue(logText.contains("\"failed\""))
    }

    // MARK: - Engine: restore

    func testRestoreEngineRemovesRecordAfterSuccess() throws {
        let tmp = try makeTempDir("restore-engine")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let store = LogStore(directory: tmp.appendingPathComponent("Logs", isDirectory: true))
        let cfg = config(tmp: tmp)
        let record = TipsTakeoverRecord(targetBundleID: "com.apple.tips",
                                        targetAppPath: "/var/containers/Bundle/Application/X/Tips.app",
                                        backupPath: "/docs/TipsBackup/com.apple.tips-1/Tips.app",
                                        installedExecutable: "Tips",
                                        helperBundleID: "com.lantern.helper",
                                        markerPath: "/var/containers/Bundle/Application/X/Tips.app/.LanternTips",
                                        kernelCachePath: "/docs/kernelcache")
        try record.save(to: cfg.recordFile)
        XCTAssertTrue(FileManager.default.fileExists(atPath: cfg.recordFile.path))

        let runner = TakeoverFakeRunner { _, args in
            let json = """
            {"ok":true,"action":"restore","targetBundleID":"com.apple.tips","targetAppPath":"/var/containers/Bundle/Application/X/Tips.app","backupPath":"/docs/TipsBackup/com.apple.tips-1/Tips.app","restoredBundleID":"com.apple.tips","kernelCache":"/docs/kernelcache"}
            """
            return CommandResult(executable: "/tmp/lantern-takeover", arguments: args, exitCode: 0,
                                 launched: true, stdout: json + "\n",
                                 stderr: "[step] restore | ok=1 | com.apple.tips restored from backup\n")
        }
        let engine = TipsTakeoverEngine(logStore: store, configuration: cfg, runner: runner,
                                        environmentProvider: { self.sampleEnvironment() },
                                        panicScanner: { [] })
        let report = engine.restore(record: record)
        XCTAssertEqual(report.outcome, .success)
        XCTAssertEqual(report.action, "restore")
        XCTAssertNotNil(report.record?.restoredAt)
        XCTAssertFalse(report.record?.isActive ?? true)
        XCTAssertFalse(FileManager.default.fileExists(atPath: cfg.recordFile.path))
        XCTAssertEqual(runner.calls.first?.first, "restore")
        let logText = try String(contentsOf: XCTUnwrap(report.logFile), encoding: .utf8)
        XCTAssertTrue(logText.contains("restore_tips"))
        XCTAssertTrue(logText.contains("\"success\""))
    }

    // MARK: - Helper installer stage 1 files

    func testHelperInstallerInstallsOptionalTakeoverAndXPF() throws {
        let tmp = try makeTempDir("stage1-installer")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let src = tmp.appendingPathComponent("bundle", isDirectory: true)
        try FileManager.default.createDirectory(at: src, withIntermediateDirectories: true)
        let dest = tmp.appendingPathComponent("Helpers", isDirectory: true)
        for name in [HelperInstaller.helperName, HelperInstaller.coreTrustName,
                     HelperInstaller.takeoverName, HelperInstaller.xpfLibraryName] {
            try Data("binary-\(name)".utf8).write(to: src.appendingPathComponent(name))
            let url = try HelperInstaller.installHelper(from: src.appendingPathComponent(name), named: name,
                                                        destinationDirectory: dest)
            let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
            let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
            XCTAssertEqual(perms & 0o777, 0o755)
        }
        XCTAssertTrue(FileManager.default.isExecutableFile(atPath: dest.appendingPathComponent("lantern-takeover").path))
        XCTAssertTrue(FileManager.default.isExecutableFile(atPath: dest.appendingPathComponent("libxpf.dylib").path))
    }

    func testMarkerRecordRebuildsRestoreInfo() {
        let marker = "LANTERN_TIPS_V1\ncom.lantern.helper\n/var/mobile/Containers/Data/Application/ABC/Documents/State/TipsBackup/com.apple.tips-1/Tips.app\n"
        let record = TipsTakeoverRecord.fromMarker(marker,
            targetBundleID: "com.apple.tips",
            targetAppPath: "/Applications/Tips.app",
            installedExecutable: "Tips",
            markerPath: "/Applications/Tips.app/.LanternTips",
            kernelCachePath: "/docs/kernelcache")
        XCTAssertEqual(record?.targetBundleID, "com.apple.tips")
        XCTAssertEqual(record?.targetAppPath, "/Applications/Tips.app")
        XCTAssertEqual(record?.backupPath,
                       "/var/mobile/Containers/Data/Application/ABC/Documents/State/TipsBackup/com.apple.tips-1/Tips.app")
        XCTAssertEqual(record?.helperBundleID, "com.lantern.helper")
        XCTAssertEqual(record?.installedExecutable, "Tips")
        XCTAssertEqual(record?.isActive, true)
        XCTAssertNil(TipsTakeoverRecord.fromMarker("wrong\ncom.lantern.helper\n/backup",
            targetBundleID: "com.apple.tips", targetAppPath: "/Applications/Tips.app",
            installedExecutable: "Tips", markerPath: "/m", kernelCachePath: "/k"))
        XCTAssertNil(TipsTakeoverRecord.fromMarker("LANTERN_TIPS_V1\n\n/backup",
            targetBundleID: "com.apple.tips", targetAppPath: "/Applications/Tips.app",
            installedExecutable: "Tips", markerPath: "/m", kernelCachePath: "/k"))
    }

    func testTakeoverRecordCodableRoundTrip() throws {
        let record = TipsTakeoverRecord(targetBundleID: "com.apple.tips",
                                        targetAppPath: "/Applications/Tips.app",
                                        backupPath: "/docs/backup/Tips.app",
                                        installedExecutable: "Tips",
                                        helperBundleID: "com.lantern.helper",
                                        markerPath: "/Applications/Tips.app/.LanternTips",
                                        kernelCachePath: "/docs/kernelcache")
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let data = try encoder.encode(record)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let decoded = try decoder.decode(TipsTakeoverRecord.self, from: data)
        XCTAssertEqual(decoded.targetBundleID, "com.apple.tips")
        XCTAssertEqual(decoded.backupPath, "/docs/backup/Tips.app")
        XCTAssertTrue(decoded.isActive)
        XCTAssertNil(decoded.restoredAt)
    }
}
