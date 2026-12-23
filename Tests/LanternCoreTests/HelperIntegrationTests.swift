import XCTest
@testable import LanternCore

/// Thread-safe recorder for commands passed to a fake runner.
private final class FakeRunner: CommandRunning, @unchecked Sendable {
    typealias Handler = @Sendable (_ executable: String, _ arguments: [String]) -> CommandResult
    private let lock = NSLock()
    private var _calls: [[String]] = []
    private let handler: Handler

    init(handler: @escaping Handler) {
        self.handler = handler
    }

    var calls: [[String]] {
        lock.lock(); defer { lock.unlock() }
        return _calls
    }

    func run(executable: String, arguments: [String], timeout: TimeInterval) -> CommandResult {
        lock.lock()
        _calls.append(arguments)
        lock.unlock()
        return handler(executable, arguments)
    }
}

private final class Box<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T

    init(_ value: T) { self.value = value }

    func withLock<R>(_ body: (inout T) -> R) -> R {
        lock.lock(); defer { lock.unlock() }
        return body(&value)
    }
}

fileprivate func argvValue(_ args: [String], after flag: String) -> String? {
    guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
    return args[idx + 1]
}

final class HelperIntegrationTests: XCTestCase {

    // MARK: - Fixture builders (minimal arm64 Mach-O inside an IPA)

    private func be32(_ v: UInt32) -> [UInt8] {
        [UInt8((v >> 24) & 0xff), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
    }

    private func putLE32(_ b: inout [UInt8], _ pos: Int, _ v: UInt32) {
        b[pos] = UInt8(v & 0xff)
        b[pos + 1] = UInt8((v >> 8) & 0xff)
        b[pos + 2] = UInt8((v >> 16) & 0xff)
        b[pos + 3] = UInt8((v >> 24) & 0xff)
    }

    private func putBE32(_ b: inout [UInt8], _ pos: Int, _ v: UInt32) {
        b[pos] = UInt8((v >> 24) & 0xff)
        b[pos + 1] = UInt8((v >> 16) & 0xff)
        b[pos + 2] = UInt8((v >> 8) & 0xff)
        b[pos + 3] = UInt8(v & 0xff)
    }

    private func signedMachO(identifier: String, entitlements: [String: PlistValue]) throws -> Data {
        let identBytes = Array(identifier.utf8) + [0]
        let pad = (4 - identBytes.count % 4) % 4
        let field = identBytes + [UInt8](repeating: 0, count: pad)
        var cd = [UInt8](repeating: 0, count: 44)
        putBE32(&cd, 0, 0xfade0c02)
        putBE32(&cd, 4, UInt32(44 + field.count))
        putBE32(&cd, 8, 0x20400)
        putBE32(&cd, 20, 44)
        cd[36] = 32
        cd[37] = 2
        cd[39] = 12
        cd += field

        let entPayload = [UInt8](try Entitlements.xmlData(entitlements))
        var entBlob = [UInt8](repeating: 0, count: 8)
        putBE32(&entBlob, 0, 0xfade7171)
        putBE32(&entBlob, 4, UInt32(8 + entPayload.count))
        entBlob += entPayload

        let blobs: [(UInt32, [UInt8])] = [(0, cd), (5, entBlob)]
        let headerLen = 12 + 8 * blobs.count
        var sig = [UInt8](repeating: 0, count: headerLen)
        putBE32(&sig, 0, 0xfade0cc0)
        putBE32(&sig, 8, UInt32(blobs.count))
        var offset = headerLen
        for (i, item) in blobs.enumerated() {
            putBE32(&sig, 12 + i * 8, item.0)
            putBE32(&sig, 12 + i * 8 + 4, UInt32(offset))
            offset += item.1.count
        }
        putBE32(&sig, 4, UInt32(offset))
        for item in blobs { sig += item.1 }

        var header = [UInt8](repeating: 0, count: 48)
        putLE32(&header, 0, 0xfeedfacf)
        putLE32(&header, 4, 0x0100000c) // arm64
        putLE32(&header, 8, 0)
        putLE32(&header, 12, 2) // MH_EXECUTE
        putLE32(&header, 16, 1)
        putLE32(&header, 20, 16)
        putLE32(&header, 32, 0x1d)
        putLE32(&header, 36, 16)
        putLE32(&header, 40, 48)
        putLE32(&header, 44, UInt32(sig.count))
        return Data(header + sig)
    }

    private func makeIPA(dir: URL, bundleID: String = "com.example.replacement",
                         entitlements: [String: PlistValue] = [
                            "platform-application": .bool(true),
                            "application-identifier": .string("TEAM.com.example.replacement"),
                         ]) throws -> URL {
        let info: [String: Any] = [
            "CFBundleIdentifier": bundleID,
            "CFBundleDisplayName": "Replacement",
            "CFBundleShortVersionString": "2.0",
            "CFBundleVersion": "20",
            "CFBundleExecutable": "Replacement",
            "MinimumOSVersion": "16.0",
        ]
        let infoData = try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
        let binary = try signedMachO(identifier: bundleID, entitlements: entitlements)
        let files: [(String, Data)] = [
            ("Payload/Replacement.app/Info.plist", infoData),
            ("Payload/Replacement.app/Replacement", binary),
        ]

        var out = Data()
        var central = Data()
        func le16(_ v: UInt16) -> Data { Data([UInt8(v & 0xff), UInt8((v >> 8) & 0xff)]) }
        func le32(_ v: UInt32) -> Data {
            Data([UInt8(v & 0xff), UInt8((v >> 8) & 0xff), UInt8((v >> 16) & 0xff), UInt8((v >> 24) & 0xff)])
        }
        func crc32(_ data: Data) -> UInt32 {
            var c: UInt32 = 0xFFFFFFFF
            for byte in data {
                c ^= UInt32(byte)
                for _ in 0..<8 { c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1) }
            }
            return c ^ 0xFFFFFFFF
        }
        for (name, data) in files {
            let nameBytes = Array(name.utf8)
            let crc = crc32(data)
            let offset = out.count
            out.append(le32(0x04034b50)); out.append(le16(20)); out.append(le16(0)); out.append(le16(0))
            out.append(le16(0)); out.append(le16(0))
            out.append(le32(crc)); out.append(le32(UInt32(data.count))); out.append(le32(UInt32(data.count)))
            out.append(le16(UInt16(nameBytes.count))); out.append(le16(0))
            out.append(contentsOf: nameBytes); out.append(data)

            central.append(le32(0x02014b50))
            central.append(le16(20)); central.append(le16(20)); central.append(le16(0)); central.append(le16(0))
            central.append(le16(0)); central.append(le16(0))
            central.append(le32(crc)); central.append(le32(UInt32(data.count))); central.append(le32(UInt32(data.count)))
            central.append(le16(UInt16(nameBytes.count))); central.append(le16(0)); central.append(le16(0))
            central.append(le16(0)); central.append(le16(0)); central.append(le32(0))
            central.append(le32(UInt32(offset))); central.append(contentsOf: nameBytes)
        }
        let cdOffset = out.count
        out.append(central)
        out.append(le32(0x06054b50)); out.append(le16(0)); out.append(le16(0))
        out.append(le16(UInt16(files.count))); out.append(le16(UInt16(files.count)))
        out.append(le32(UInt32(central.count))); out.append(le32(UInt32(cdOffset))); out.append(le16(0))
        let url = dir.appendingPathComponent("Replacement.ipa")
        try out.write(to: url)
        return url
    }

    private func makeTempDir(_ name: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("lantern-\(name)-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func okResult(_ args: [String], stdout: String) -> CommandResult {
        CommandResult(executable: "/helper", arguments: args, exitCode: 0, launched: true, stdout: stdout, stderr: "")
    }

    // MARK: - Helper client

    func testHelperClientBuildsArgsAndParsesSwapResult() throws {
        let runner = FakeRunner { _, args in
            let json = """
            {"ok":true,"mode":"coretrust","targetBundleID":"com.apple.tips","targetAppPath":"/var/containers/Bundle/Application/X/Tips.app","backupPath":"/tmp/backup/Tips.app","installedBundleID":"com.lantern.helper","installedVersion":"1.0","registeredAs":"System","signedBinaries":3}
            """
            return CommandResult(executable: "/helper", arguments: args, exitCode: 0, launched: true,
                                 stdout: json + "\n", stderr: "")
        }
        let client = HelperClient(helperURL: URL(fileURLWithPath: "/tmp/lantern-helper"),
                                  templateFile: URL(fileURLWithPath: "/tmp/template.bin"),
                                  runner: runner)
        let result = try client.swap(app: URL(fileURLWithPath: "/tmp/Payload/App.app"), mode: .coretrust,
                                     entitlements: URL(fileURLWithPath: "/tmp/ents.plist"),
                                     targetBundleID: "com.apple.tips",
                                     backupDirectory: URL(fileURLWithPath: "/tmp/backups"))
        XCTAssertEqual(result.mode, "coretrust")
        XCTAssertEqual(result.targetBundleID, "com.apple.tips")
        XCTAssertEqual(result.installedBundleID, "com.lantern.helper")
        XCTAssertEqual(result.backupPath, "/tmp/backup/Tips.app")
        let call = try XCTUnwrap(runner.calls.first)
        XCTAssertEqual(call[0], "swap")
        XCTAssertEqual(argvValue(call, after: "--mode"), "coretrust")
        XCTAssertEqual(argvValue(call, after: "--target"), "com.apple.tips")
        XCTAssertEqual(argvValue(call, after: "--template-file"), "/tmp/template.bin")
        XCTAssertEqual(argvValue(call, after: "--backup-dir"), "/tmp/backups")
    }

    func testHelperClientMapsTemplateExitCode10() {
        let runner = FakeRunner { _, args in
            CommandResult(executable: "/helper", arguments: args, exitCode: 10, launched: true,
                          stdout: "{\"ok\":false,\"error\":\"CoreTrust template not found\"}\n", stderr: "")
        }
        let client = HelperClient(helperURL: URL(fileURLWithPath: "/tmp/lantern-helper"), runner: runner)
        XCTAssertThrowsError(try client.install(app: URL(fileURLWithPath: "/tmp/App.app"), mode: .coretrust,
                                                entitlements: URL(fileURLWithPath: "/tmp/ents.plist"))) { error in
            let helperError = error as? HelperError
            XCTAssertEqual(helperError?.exitCode, 10)
            XCTAssertEqual(helperError?.isTemplateUnavailable, true)
            XCTAssertEqual(helperError?.isSigningFailure, true)
            XCTAssertEqual(helperError?.message, "CoreTrust template not found")
        }
    }

    // MARK: - Helper installer

    func testHelperInstallerCopiesBundledHelpersAndSetsExecutable() throws {
        let tmp = try makeTempDir("installer")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let src = tmp.appendingPathComponent("bundle", isDirectory: true)
        try FileManager.default.createDirectory(at: src, withIntermediateDirectories: true)
        let dest = tmp.appendingPathComponent("Helpers", isDirectory: true)
        for name in [HelperInstaller.helperName, HelperInstaller.coreTrustName] {
            try Data("binary-\(name)".utf8).write(to: src.appendingPathComponent(name))
            let url = try HelperInstaller.installHelper(from: src.appendingPathComponent(name), named: name,
                                                        destinationDirectory: dest)
            let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
            let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
            XCTAssertEqual(perms & 0o777, 0o755)
        }
    }

    // MARK: - Swap fallback and logging

    func testSwapFallsBackFromCoreTrustToAdHocAndStripsRiskyEntitlements() throws {
        let tmp = try makeTempDir("swap")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let ipa = try makeIPA(dir: tmp)
        let store = LogStore(directory: tmp.appendingPathComponent("Logs", isDirectory: true))
        let capturedAdHoc = Box<[String: PlistValue]?>(nil)

        let runner = FakeRunner { _, args in
            let mode = argvValue(args, after: "--mode")
            if mode == "coretrust" {
                return CommandResult(executable: "/helper", arguments: args, exitCode: 10, launched: true,
                                     stdout: "{\"ok\":false,\"error\":\"CoreTrust template not found\"}\n", stderr: "")
            }
            if let entsPath = argvValue(args, after: "--entitlements"),
               let data = try? Data(contentsOf: URL(fileURLWithPath: entsPath)),
               let parsed = try? Entitlements.parse(plistData: data) {
                capturedAdHoc.withLock { $0 = parsed }
            }
            let json = """
            {"ok":true,"mode":"adhoc","targetBundleID":"com.apple.tips","targetAppPath":"/var/containers/Bundle/Application/X/Tips.app","backupPath":"/tmp/backups/com.apple.tips/Tips.app","installedBundleID":"com.example.replacement","installedVersion":"2.0","registeredAs":"System","signedBinaries":1}
            """
            return CommandResult(executable: "/helper", arguments: args, exitCode: 0, launched: true,
                                 stdout: json, stderr: "")
        }
        let helper = HelperClient(helperURL: URL(fileURLWithPath: "/tmp/lantern-helper"),
                                  templateFile: tmp.appendingPathComponent("template.bin"),
                                  runner: runner)
        let config = SwapEngineConfiguration(stagingRoot: tmp.appendingPathComponent("Staging"),
                                              backupsDirectory: tmp.appendingPathComponent("Backups"),
                                              templateFile: tmp.appendingPathComponent("template.bin"))
        let engine = SwapEngine(logStore: store, helper: helper, configuration: config,
                                environmentProvider: {
                                    EnvironmentInfo(appVersion: "test", systemName: "iOS",
                                                    systemVersion: "16.6.1", deviceModel: "iPhone",
                                                    machineIdentifier: "iPhone12,8",
                                                    jailbreakRootExists: true, jailbreakRoot: "/var/jb",
                                                    hostName: "test", locale: "en_US", timeZone: "UTC")
                                },
                                panicScanner: { [] })
        let report = engine.replace(ipaURL: ipa, targetBundleID: "com.apple.tips",
                                    targetName: "Tips", targetVersion: "1.0")

        XCTAssertEqual(report.outcome, .success, "steps=\(report.steps) error=\(report.errorMessage ?? "nil")")
        XCTAssertEqual(report.usedPath, .adhoc)
        XCTAssertEqual(report.record?.backupPath, "/tmp/backups/com.apple.tips/Tips.app")
        XCTAssertEqual(report.record?.installedBundleID, "com.example.replacement")
        XCTAssertEqual(report.record?.state, .active)
        XCTAssertEqual(report.sha256.count, 64)

        // The ad-hoc helper call must not keep platform-application.
        let granted = capturedAdHoc.withLock { $0 }
        XCTAssertNotNil(granted)
        XCTAssertNil(granted?["platform-application"])
        XCTAssertEqual(granted?["application-identifier"], .string("TEAM.com.example.replacement"))

        // Both paths were tried in order, CoreTrust first.
        let swapCalls = runner.calls.filter { $0.first == "swap" }
        XCTAssertEqual(swapCalls.count, 2, "steps=\(report.steps) error=\(report.errorMessage ?? "nil")")
        if swapCalls.count >= 2 {
            XCTAssertEqual(argvValue(swapCalls[0], after: "--mode"), "coretrust")
            XCTAssertEqual(argvValue(swapCalls[1], after: "--mode"), "adhoc")
        }

        // Log has steps for both paths, entitlements and a success outcome.
        let events = store.events(inFileAt: try XCTUnwrap(report.logFile))
        let stepNames = events.filter { $0.kind == LogKind.step }.compactMap { $0.fields["step"] }
        XCTAssertTrue(stepNames.contains("checksum_sha256"))
        XCTAssertTrue(stepNames.contains("inspect_ipa"))
        XCTAssertTrue(stepNames.contains("swap_coretrust"))
        XCTAssertTrue(stepNames.contains("swap_adhoc"))
        XCTAssertTrue(events.contains { $0.kind == LogKind.entitlements })
        let outcome = events.first { $0.kind == LogKind.outcome }
        XCTAssertEqual(outcome?.fields["outcome"], "success")
    }

    // MARK: - Installer uses helper

    func testInstallerFirstInstallUsesAdHocHelperAndWritesBootstrapMarker() throws {
        let tmp = try makeTempDir("install")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let ipa = try makeIPA(dir: tmp)
        let store = LogStore(directory: tmp.appendingPathComponent("Logs", isDirectory: true))
        let runner = FakeRunner { _, args in
            if args.first == "install", argvValue(args, after: "--mode") == "adhoc" {
                let json = """
                {"ok":true,"mode":"adhoc","bundleID":"com.example.replacement","appPath":"/var/containers/Bundle/Application/X/Replacement.app","containerPath":"/var/containers/Bundle/Application/X","dataContainerPath":"/var/mobile/Containers/Data/Application/Y","registeredAs":"System","signedBinaries":1}
                """
                return CommandResult(executable: "/helper", arguments: args, exitCode: 0, launched: true,
                                     stdout: json, stderr: "")
            }
            return CommandResult(executable: "/helper", arguments: args, exitCode: 10, launched: true,
                                 stdout: "{\"ok\":false,\"error\":\"unexpected\"}", stderr: "")
        }
        let marker = tmp.appendingPathComponent("State/bootstrap.done")
        let config = InstallerConfiguration(bootstrapMarker: marker,
                                            stagingRoot: tmp.appendingPathComponent("Staging"),
                                            helperExecutable: tmp.appendingPathComponent("Helpers/lantern-helper"),
                                            templateFile: tmp.appendingPathComponent("State/template.bin"))
        let engine = InstallerEngine(logStore: store, configuration: config, runner: runner,
                                     environmentProvider: {
                                         EnvironmentInfo(appVersion: "test", systemName: "iOS",
                                                         systemVersion: "16.6.1", deviceModel: "iPhone",
                                                         machineIdentifier: "iPhone12,8",
                                                         jailbreakRootExists: true, jailbreakRoot: "/var/jb",
                                                         hostName: "test", locale: "en_US", timeZone: "UTC")
                                     },
                                     panicScanner: { [] })
        let report = engine.install(ipaURL: ipa, appName: "Replacement", bundleIdentifier: "com.example.replacement")
        XCTAssertEqual(report.outcome, .success, "reason=\(report.reason) error=\(report.errorMessage ?? "nil") steps=\(report.steps)")
        XCTAssertEqual(report.usedPath, .adhoc)
        XCTAssertTrue(FileManager.default.fileExists(atPath: marker.path))

        let calls = runner.calls.filter { $0.first == "install" }
        XCTAssertEqual(calls.count, 1)
        if let call = calls.first {
            XCTAssertEqual(argvValue(call, after: "--mode"), "adhoc")
            XCTAssertEqual(argvValue(call, after: "--template-file"), config.templateFile.path)
        }

        let events = store.events(inFileAt: try XCTUnwrap(report.logFile))
        let stepNames = events.filter { $0.kind == LogKind.step }.compactMap { $0.fields["step"] }
        XCTAssertTrue(stepNames.contains("adhoc_locate_helper"))
        XCTAssertTrue(stepNames.contains("adhoc_install"))
    }

    func testRestoreAndUninstallUseHelper() throws {
        let tmp = try makeTempDir("ops")
        defer { try? FileManager.default.removeItem(at: tmp) }
        let store = LogStore(directory: tmp.appendingPathComponent("Logs", isDirectory: true))
        let runner = FakeRunner { _, args in
            if args.first == "restore" {
                return CommandResult(executable: "/helper", arguments: args, exitCode: 0, launched: true,
                                     stdout: "{\"ok\":true,\"targetAppPath\":\"/Applications/Tips.app\",\"backupPath\":\"/tmp/backup/Tips.app\",\"restoredBundleID\":\"com.apple.tips\"}", stderr: "")
            }
            return CommandResult(executable: "/helper", arguments: args, exitCode: 0, launched: true,
                                 stdout: "{\"ok\":true,\"bundleID\":\"com.lantern.helper\",\"removedAppPath\":\"/var/containers/Bundle/Application/X/Helper.app\",\"removedDataPath\":\"/var/mobile/Containers/Data/Application/Y\"}", stderr: "")
        }
        let helper = HelperClient(helperURL: URL(fileURLWithPath: "/tmp/lantern-helper"), runner: runner)
        let engine = SwapEngine(logStore: store, helper: helper,
                                configuration: SwapEngineConfiguration(stagingRoot: tmp.appendingPathComponent("Staging"),
                                                                       backupsDirectory: tmp.appendingPathComponent("Backups")),
                                environmentProvider: {
                                    EnvironmentInfo(appVersion: "test", systemName: "iOS",
                                                    systemVersion: "16.6.1", deviceModel: "iPhone",
                                                    machineIdentifier: "iPhone12,8",
                                                    jailbreakRootExists: true, jailbreakRoot: "/var/jb",
                                                    hostName: "test", locale: "en_US", timeZone: "UTC")
                                },
                                panicScanner: { [] })
        let record = SwapRecord(targetBundleID: "com.apple.tips", targetAppPath: "/Applications/Tips.app",
                                originalVersion: "1.0", backupPath: "/tmp/backup/Tips.app",
                                installedBundleID: "com.lantern.helper", installedVersion: "1.0")
        let restored = engine.restore(record: record)
        XCTAssertEqual(restored.outcome, .success)
        XCTAssertEqual(restored.record?.state, .restored)
        XCTAssertEqual(restored.record?.installedBundleID, "com.apple.tips")

        let uninstalled = engine.uninstall(bundleID: "com.lantern.helper", appName: "Lantern Helper")
        XCTAssertEqual(uninstalled.outcome, .success)
        XCTAssertEqual(runner.calls.filter { $0.first == "restore" }.count, 1)
        XCTAssertEqual(runner.calls.filter { $0.first == "uninstall" }.count, 1)
    }
}
