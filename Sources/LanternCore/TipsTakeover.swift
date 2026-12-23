import Foundation

// MARK: - Takeover record (persisted in Documents/State)

/// What stage 1 changed. Saved after a successful Tips takeover so the restore
/// action is still available after the app restarts.
public struct TipsTakeoverRecord: Codable, Hashable, Sendable {
    public var targetBundleID: String
    public var targetAppPath: String
    public var backupPath: String
    public var installedExecutable: String
    public var helperBundleID: String
    public var markerPath: String
    public var kernelCachePath: String
    public var createdAt: Date
    public var restoredAt: Date?

    public init(targetBundleID: String, targetAppPath: String, backupPath: String,
                installedExecutable: String, helperBundleID: String, markerPath: String,
                kernelCachePath: String, createdAt: Date = Date(), restoredAt: Date? = nil) {
        self.targetBundleID = targetBundleID
        self.targetAppPath = targetAppPath
        self.backupPath = backupPath
        self.installedExecutable = installedExecutable
        self.helperBundleID = helperBundleID
        self.markerPath = markerPath
        self.kernelCachePath = kernelCachePath
        self.createdAt = createdAt
        self.restoredAt = restoredAt
    }

    public var isActive: Bool { restoredAt == nil }

    public static var defaultURL: URL {
        AppPaths.state.appendingPathComponent("tips-takeover.json")
    }

    public static func load(from url: URL = TipsTakeoverRecord.defaultURL) -> TipsTakeoverRecord? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try? decoder.decode(TipsTakeoverRecord.self, from: data)
    }

    /// Rebuilds the record from the `.LanternTips` marker inside the taken-over
    /// bundle. The Tips-slot helper runs with Tips' own data container, so the
    /// record saved by the normal-signed helper is not there; the marker carries
    /// the backup path so restore stays available from Tips.
    public static func fromMarker(_ text: String, targetBundleID: String,
                                  targetAppPath: String, installedExecutable: String,
                                  markerPath: String, kernelCachePath: String) -> TipsTakeoverRecord? {
        let lines = text.split(whereSeparator: \.isNewline).map(String.init)
        guard lines.count >= 3, lines[0] == "LANTERN_TIPS_V1" else { return nil }
        let helperID = lines[1]
        let backupPath = lines[2]
        guard !helperID.isEmpty, !backupPath.isEmpty else { return nil }
        return TipsTakeoverRecord(targetBundleID: targetBundleID, targetAppPath: targetAppPath,
                                  backupPath: backupPath, installedExecutable: installedExecutable,
                                  helperBundleID: helperID, markerPath: markerPath,
                                  kernelCachePath: kernelCachePath)
    }

    public func save(to url: URL = TipsTakeoverRecord.defaultURL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(),
                                                withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        try encoder.encode(self).write(to: url, options: .atomic)
    }
}

// MARK: - Helper result

/// JSON printed by the bundled `lantern-takeover` binary.
public struct HelperTakeoverResult: Codable, Hashable, Sendable {
    public var ok: Bool
    public var action: String
    public var targetBundleID: String
    public var targetAppPath: String
    public var backupPath: String
    public var installedExecutable: String
    public var helperBundleID: String
    public var restoredBundleID: String
    public var markerPath: String
    public var kernelCache: String
    public var error: String?
    public var stage: String?

    public init(ok: Bool = true, action: String = "", targetBundleID: String = "",
                targetAppPath: String = "", backupPath: String = "",
                installedExecutable: String = "", helperBundleID: String = "",
                restoredBundleID: String = "", markerPath: String = "",
                kernelCache: String = "", error: String? = nil, stage: String? = nil) {
        self.ok = ok
        self.action = action
        self.targetBundleID = targetBundleID
        self.targetAppPath = targetAppPath
        self.backupPath = backupPath
        self.installedExecutable = installedExecutable
        self.helperBundleID = helperBundleID
        self.restoredBundleID = restoredBundleID
        self.markerPath = markerPath
        self.kernelCache = kernelCache
        self.error = error
        self.stage = stage
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        action = try c.decodeIfPresent(String.self, forKey: .action) ?? ""
        targetBundleID = try c.decodeIfPresent(String.self, forKey: .targetBundleID) ?? ""
        targetAppPath = try c.decodeIfPresent(String.self, forKey: .targetAppPath) ?? ""
        backupPath = try c.decodeIfPresent(String.self, forKey: .backupPath) ?? ""
        installedExecutable = try c.decodeIfPresent(String.self, forKey: .installedExecutable) ?? ""
        helperBundleID = try c.decodeIfPresent(String.self, forKey: .helperBundleID) ?? ""
        restoredBundleID = try c.decodeIfPresent(String.self, forKey: .restoredBundleID) ?? ""
        markerPath = try c.decodeIfPresent(String.self, forKey: .markerPath) ?? ""
        kernelCache = try c.decodeIfPresent(String.self, forKey: .kernelCache) ?? ""
        error = try c.decodeIfPresent(String.self, forKey: .error)
        stage = try c.decodeIfPresent(String.self, forKey: .stage)
    }
}

/// One helper run: the decoded JSON plus the stderr progress lines that go
/// into the attempt log.
public struct HelperTakeoverRun: Sendable {
    public var result: HelperTakeoverResult
    public var stderr: String

    public init(result: HelperTakeoverResult, stderr: String) {
        self.result = result
        self.stderr = stderr
    }
}

// MARK: - Client for the bundled lantern-takeover binary

public struct TipsTakeoverClient: Sendable {
    public let executableURL: URL
    public var runner: CommandRunning
    public var timeout: TimeInterval

    public init(executableURL: URL,
                runner: CommandRunning = DefaultCommandRunner(),
                timeout: TimeInterval = 300) {
        self.executableURL = executableURL
        self.runner = runner
        self.timeout = timeout
    }

    public var isAvailable: Bool {
        FileManager.default.isExecutableFile(atPath: executableURL.path)
    }

    private func run(_ arguments: [String]) throws -> HelperTakeoverRun {
        let result = runner.run(executable: executableURL.path, arguments: arguments, timeout: timeout)
        let json = HelperClient.parseJSONObject(result.stdout)
        if !result.launched {
            let msg = result.launchError ?? result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw HelperError(message: msg.isEmpty ? "lantern-takeover did not start: \(executableURL.path)" : msg,
                              exitCode: result.exitCode, launched: false)
        }
        if result.timedOut {
            throw HelperError(message: "lantern-takeover timed out after \(Int(timeout))s",
                              exitCode: nil, launched: true)
        }
        if result.exitCode == 0, let json, (json["ok"] as? Bool) == true {
            let data = try JSONSerialization.data(withJSONObject: json)
            let decoded = try JSONDecoder().decode(HelperTakeoverResult.self, from: data)
            return HelperTakeoverRun(result: decoded, stderr: result.stderr)
        }
        let stderr = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        let helperMessage = (json?["error"] as? String)
            ?? (stderr.isEmpty ? nil : stderr)
            ?? "lantern-takeover failed with exit code \(result.exitCode.map(String.init) ?? "?")"
        throw HelperError(message: helperMessage, exitCode: result.exitCode, launched: true)
    }

    public func takeover(helperAppURL: URL, targetBundleID: String,
                         backupDirectory: URL, workDirectory: URL, kernelCache: URL,
                         targetPath: String? = nil) throws -> HelperTakeoverRun {
        let args = HelperCommand.takeover(targetBundleID: targetBundleID,
                                          helperApp: helperAppURL.path,
                                          backupDir: backupDirectory.path,
                                          workDir: workDirectory.path,
                                          kernelCache: kernelCache.path,
                                          targetPath: targetPath)
        return try run(args)
    }

    public func restore(targetBundleID: String, backup: String,
                        workDirectory: URL, kernelCache: URL,
                        targetPath: String? = nil) throws -> HelperTakeoverRun {
        let args = HelperCommand.restoreTips(targetBundleID: targetBundleID,
                                             backup: backup,
                                             workDir: workDirectory.path,
                                             kernelCache: kernelCache.path,
                                             targetPath: targetPath)
        return try run(args)
    }
}

// MARK: - Configuration and report

public struct TipsTakeoverConfiguration: Sendable {
    public var takeoverExecutable: URL
    public var backupDirectory: URL
    public var workDirectory: URL
    public var kernelCache: URL
    public var recordFile: URL
    public var panicScanWindow: TimeInterval

    public init(takeoverExecutable: URL = AppPaths.helpers.appendingPathComponent(HelperInstaller.takeoverName),
                backupDirectory: URL = AppPaths.state.appendingPathComponent("TipsBackup", isDirectory: true),
                workDirectory: URL = AppPaths.state.appendingPathComponent("TipsWork", isDirectory: true),
                kernelCache: URL = AppPaths.state.appendingPathComponent("kernelcache"),
                recordFile: URL = TipsTakeoverRecord.defaultURL,
                panicScanWindow: TimeInterval = 120) {
        self.takeoverExecutable = takeoverExecutable
        self.backupDirectory = backupDirectory
        self.workDirectory = workDirectory
        self.kernelCache = kernelCache
        self.recordFile = recordFile
        self.panicScanWindow = panicScanWindow
    }
}

public struct TipsTakeoverReport: Sendable {
    public var action: String
    public var outcome: InstallOutcome
    public var record: TipsTakeoverRecord?
    public var steps: [InstallStepResult]
    public var logFile: URL?
    public var crashReports: [String]
    public var errorMessage: String?

    public init(action: String, outcome: InstallOutcome, record: TipsTakeoverRecord? = nil,
                steps: [InstallStepResult] = [], logFile: URL? = nil,
                crashReports: [String] = [], errorMessage: String? = nil) {
        self.action = action
        self.outcome = outcome
        self.record = record
        self.steps = steps
        self.logFile = logFile
        self.crashReports = crashReports
        self.errorMessage = errorMessage
    }
}

// MARK: - Engine

/// Runs the stage 1 Tips takeover or its restore. Every run gets its own
/// JSON-lines attempt log, including the kernel step's progress lines.
public final class TipsTakeoverEngine {
    public let logStore: LogStore
    public let configuration: TipsTakeoverConfiguration
    private let runner: CommandRunning
    private let environmentProvider: () -> EnvironmentInfo
    private let panicScanner: () -> [PanicReport]

    public init(logStore: LogStore,
                configuration: TipsTakeoverConfiguration = TipsTakeoverConfiguration(),
                runner: CommandRunning = DefaultCommandRunner(),
                environmentProvider: @escaping () -> EnvironmentInfo = DeviceEnvironment.current,
                panicScanner: @escaping () -> [PanicReport] = { PanicLogScanner.scan() }) {
        self.logStore = logStore
        self.configuration = configuration
        self.runner = runner
        self.environmentProvider = environmentProvider
        self.panicScanner = panicScanner
    }

    // MARK: Take over Tips

    public func takeover(helperAppURL: URL, targetBundleID: String = "com.apple.tips") -> TipsTakeoverReport {
        let startedAt = Date()
        var steps: [InstallStepResult] = []
        let handle = openLog(inputPath: helperAppURL.path, label: "Tips takeover",
                             appName: "Lantern Helper", bundleIdentifier: targetBundleID)
        guard let handle else {
            return TipsTakeoverReport(action: "takeover", outcome: .failed,
                                      errorMessage: "Could not create the attempt log")
        }

        func record(_ name: String, ok: Bool, exitCode: Int32? = nil, error: String? = nil,
                    detail: String? = nil, since: Date = Date()) -> Bool {
            let step = appendStep(&steps, logStore: logStore, handle: handle, name: name, ok: ok,
                                  exitCode: exitCode, error: error, detail: detail, since: since)
            return step.ok
        }
        func finish(_ outcome: InstallOutcome, record rec: TipsTakeoverRecord?,
                    message: String?) -> TipsTakeoverReport {
            finishAttempt(logStore: logStore, handle: handle, action: "takeover",
                          outcome: outcome, record: rec, steps: steps,
                          startedAt: startedAt, window: configuration.panicScanWindow,
                          panicScanner: panicScanner, message: message)
        }

        let start = Date()
        let present = FileManager.default.isExecutableFile(atPath: configuration.takeoverExecutable.path)
        if !present && type(of: runner) == DefaultCommandRunner.self {
            let msg = "Bundled lantern-takeover not found or not executable: \(configuration.takeoverExecutable.path)"
            _ = record("locate_takeover", ok: false, error: msg, since: start)
            return finish(.failed, record: nil, message: msg)
        }
        _ = record("locate_takeover", ok: true, detail: configuration.takeoverExecutable.path, since: start)

        let client = TipsTakeoverClient(executableURL: configuration.takeoverExecutable, runner: runner)
        let runStart = Date()
        do {
            let run = try client.takeover(helperAppURL: helperAppURL,
                                          targetBundleID: targetBundleID,
                                          backupDirectory: configuration.backupDirectory,
                                          workDirectory: configuration.workDirectory,
                                          kernelCache: configuration.kernelCache)
            logHelperSteps(&steps, logStore: logStore, handle: handle, stderr: run.stderr)
            let result = run.result
            let rec = TipsTakeoverRecord(
                targetBundleID: result.targetBundleID.isEmpty ? targetBundleID : result.targetBundleID,
                targetAppPath: result.targetAppPath,
                backupPath: result.backupPath,
                installedExecutable: result.installedExecutable,
                helperBundleID: result.helperBundleID,
                markerPath: result.markerPath,
                kernelCachePath: result.kernelCache.isEmpty ? configuration.kernelCache.path : result.kernelCache,
                createdAt: Date())
            _ = record("takeover_tips", ok: true, exitCode: 0,
                       detail: "backup=\(rec.backupPath) target=\(rec.targetAppPath)", since: runStart)
            do {
                try rec.save(to: configuration.recordFile)
                _ = record("save_record", ok: true, detail: configuration.recordFile.path, since: Date())
            } catch {
                _ = record("save_record", ok: false, error: error.localizedDescription, since: Date())
            }
            return finish(.success, record: rec, message: "Tips now runs Lantern Helper")
        } catch let error as HelperError {
            _ = record("takeover_tips", ok: false, exitCode: error.exitCode,
                       error: error.message, since: runStart)
            return finish(.failed, record: nil, message: error.message)
        } catch {
            _ = record("takeover_tips", ok: false, error: error.localizedDescription, since: runStart)
            return finish(.failed, record: nil, message: error.localizedDescription)
        }
    }

    // MARK: Restore Tips

    public func restore(record: TipsTakeoverRecord) -> TipsTakeoverReport {
        let startedAt = Date()
        var steps: [InstallStepResult] = []
        let handle = openLog(inputPath: record.backupPath, label: "Tips restore",
                             appName: "Tips restore", bundleIdentifier: record.targetBundleID)
        guard let handle else {
            return TipsTakeoverReport(action: "restore", outcome: .failed,
                                      errorMessage: "Could not create the attempt log")
        }

        func recordStep(_ name: String, ok: Bool, exitCode: Int32? = nil, error: String? = nil,
                        detail: String? = nil, since: Date = Date()) -> Bool {
            appendStep(&steps, logStore: logStore, handle: handle, name: name, ok: ok,
                       exitCode: exitCode, error: error, detail: detail, since: since).ok
        }
        func finish(_ outcome: InstallOutcome, message: String?) -> TipsTakeoverReport {
            var restoreRecord = record
            if outcome == .success {
                restoreRecord.restoredAt = Date()
                try? FileManager.default.removeItem(at: configuration.recordFile)
            }
            return finishAttempt(logStore: logStore, handle: handle, action: "restore",
                                 outcome: outcome, record: restoreRecord, steps: steps,
                                 startedAt: startedAt, window: configuration.panicScanWindow,
                                 panicScanner: panicScanner, message: message)
        }

        let start = Date()
        let present = FileManager.default.isExecutableFile(atPath: configuration.takeoverExecutable.path)
        if !present && type(of: runner) == DefaultCommandRunner.self {
            let msg = "Bundled lantern-takeover not found or not executable: \(configuration.takeoverExecutable.path)"
            _ = recordStep("locate_takeover", ok: false, error: msg, since: start)
            return finish(.failed, message: msg)
        }
        _ = recordStep("locate_takeover", ok: true, detail: configuration.takeoverExecutable.path, since: start)

        let client = TipsTakeoverClient(executableURL: configuration.takeoverExecutable, runner: runner)
        let runStart = Date()
        do {
            let run = try client.restore(targetBundleID: record.targetBundleID,
                                         backup: record.backupPath,
                                         workDirectory: configuration.workDirectory,
                                         kernelCache: configuration.kernelCache,
                                         targetPath: record.targetAppPath)
            logHelperSteps(&steps, logStore: logStore, handle: handle, stderr: run.stderr)
            let result = run.result
            _ = recordStep("restore_tips", ok: true, exitCode: 0,
                           detail: "restored=\(result.restoredBundleID.isEmpty ? record.targetBundleID : result.restoredBundleID) from=\(record.backupPath)",
                           since: runStart)
            return finish(.success, message: "Original \(record.targetBundleID) restored")
        } catch let error as HelperError {
            _ = recordStep("restore_tips", ok: false, exitCode: error.exitCode,
                           error: error.message, since: runStart)
            return finish(.failed, message: error.message)
        } catch {
            _ = recordStep("restore_tips", ok: false, error: error.localizedDescription, since: runStart)
            return finish(.failed, message: error.localizedDescription)
        }
    }

    // MARK: Shared helpers

    private func openLog(inputPath: String, label: String, appName: String,
                         bundleIdentifier: String) -> AttemptLogHandle? {
        let env = environmentProvider()
        return try? logStore.startCustomAttempt(inputPath: inputPath, label: label, sha256: "",
                                                environment: env, appName: appName,
                                                bundleIdentifier: bundleIdentifier)
    }
}

// MARK: - Free helpers shared by takeover and restore

private func appendStep(_ steps: inout [InstallStepResult], logStore: LogStore,
                        handle: AttemptLogHandle, name: String, ok: Bool, exitCode: Int32?,
                        error: String?, detail: String?, since: Date) -> InstallStepResult {
    let ms = Int(Date().timeIntervalSince(since) * 1000)
    let step = InstallStepResult(name: name, exitCode: exitCode, errorText: error,
                                 durationMs: ms, detail: detail, ok: ok)
    steps.append(step)
    var extra: [String: String] = ["ok": ok ? "true" : "false"]
    if let detail { extra["detail"] = detail }
    logStore.logStep(handle, name: name, exitCode: exitCode,
                     errorText: error ?? (ok ? nil : detail), durationMs: ms, extra: extra)
    return step
}

private func finishAttempt(logStore: LogStore, handle: AttemptLogHandle, action: String,
                           outcome: InstallOutcome, record: TipsTakeoverRecord?,
                           steps: [InstallStepResult], startedAt: Date, window: TimeInterval,
                           panicScanner: () -> [PanicReport], message: String?) -> TipsTakeoverReport {
    let reports = panicScanner().filter { report in
        guard let m = report.modifiedAt else { return false }
        return abs(m.timeIntervalSince(startedAt)) <= window
    }
    let paths = reports.map(\.path)
    logStore.logCrashReports(handle, paths: paths)
    logStore.logOutcome(handle, outcome: outcome, summary: message ?? outcome.rawValue)
    try? logStore.prune()
    return TipsTakeoverReport(action: action, outcome: outcome, record: record, steps: steps,
                              logFile: handle.fileURL, crashReports: paths,
                              errorMessage: outcome == .success ? nil : message)
}

/// Reads the helper's `[step] name | ok=N | detail` stderr lines into the log.
private func logHelperSteps(_ steps: inout [InstallStepResult], logStore: LogStore,
                            handle: AttemptLogHandle, stderr: String) {
    for line in stderr.split(whereSeparator: \.isNewline) {
        let text = String(line)
        guard text.hasPrefix("[step] ") else { continue }
        let rest = String(text.dropFirst(7))
        let parts = rest.components(separatedBy: " | ")
        guard parts.count >= 2 else { continue }
        let name = parts[0]
        let ok = parts[1].contains("ok=1")
        let detail = parts.count > 2 ? parts[2...].joined(separator: " | ") : ""
        _ = appendStep(&steps, logStore: logStore, handle: handle, name: name, ok: ok,
                       exitCode: nil, error: ok ? nil : detail, detail: detail, since: Date())
    }
}
