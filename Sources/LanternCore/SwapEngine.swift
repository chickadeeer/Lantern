import Foundation

/// Result of a system-app replacement, restore, or clean uninstall.
public struct ReplacementReport: Sendable {
    public var outcome: InstallOutcome
    public var record: SwapRecord?
    public var usedPath: InstallPath?
    public var reason: String
    public var steps: [InstallStepResult]
    public var logFile: URL?
    public var crashReports: [String]
    public var errorMessage: String?
    public var warnings: [String]
    public var sha256: String
    public var inspection: IPAInspection?

    public init(outcome: InstallOutcome, record: SwapRecord? = nil, usedPath: InstallPath? = nil,
                reason: String, steps: [InstallStepResult] = [], logFile: URL? = nil,
                crashReports: [String] = [], errorMessage: String? = nil,
                warnings: [String] = [], sha256: String = "", inspection: IPAInspection? = nil) {
        self.outcome = outcome
        self.record = record
        self.usedPath = usedPath
        self.reason = reason
        self.steps = steps
        self.logFile = logFile
        self.crashReports = crashReports
        self.errorMessage = errorMessage
        self.warnings = warnings
        self.sha256 = sha256
        self.inspection = inspection
    }
}

public struct SwapEngineConfiguration: Sendable {
    public var paths: [InstallPath]
    public var stagingRoot: URL
    public var backupsDirectory: URL
    public var templateFile: URL
    public var panicScanWindow: TimeInterval

    public init(paths: [InstallPath] = [.coretrust, .adhoc],
                stagingRoot: URL = AppPaths.staging,
                backupsDirectory: URL = AppPaths.swapBackups,
                templateFile: URL = AppPaths.templateCache,
                panicScanWindow: TimeInterval = 120) {
        self.paths = paths
        self.stagingRoot = stagingRoot
        self.backupsDirectory = backupsDirectory
        self.templateFile = templateFile
        self.panicScanWindow = panicScanWindow
    }
}

/// Coordinates one replacement (or restore / uninstall) with the helper.
/// Every action gets its own JSON-lines attempt log. The IPA is hashed once,
/// inspected, unpacked and validated before the helper is called.
public final class SwapEngine {
    public let logStore: LogStore
    public let configuration: SwapEngineConfiguration
    public let helper: HelperClient?
    private let environmentProvider: () -> EnvironmentInfo
    private let panicScanner: () -> [PanicReport]

    public init(logStore: LogStore,
                helper: HelperClient?,
                configuration: SwapEngineConfiguration = SwapEngineConfiguration(),
                environmentProvider: @escaping () -> EnvironmentInfo = DeviceEnvironment.current,
                panicScanner: @escaping () -> [PanicReport] = { PanicLogScanner.scan() }) {
        self.logStore = logStore
        self.helper = helper
        self.configuration = configuration
        self.environmentProvider = environmentProvider
        self.panicScanner = panicScanner
    }

    // MARK: - Replace a target app

    /// Replaces `targetBundleID` at `targetPath` with the IPA. CoreTrust is
    /// tried first; ad-hoc is tried for the same app when signing on the
    /// CoreTrust path fails or no template is available.
    public func replace(ipaURL: URL, targetBundleID: String, targetPath: String? = nil,
                        targetName: String? = nil, targetVersion: String? = nil,
                        overrideEntitlements: [String: PlistValue]? = nil) -> ReplacementReport {
        let startedAt = Date()
        var steps: [InstallStepResult] = []
        var warnings: [String] = []

        let sha: String
        var hashError: String?
        do {
            sha = try SHA256.hex(ofFileAt: ipaURL)
        } catch {
            sha = "unavailable"
            hashError = error.localizedDescription
        }

        let env = environmentProvider()
        let handle: AttemptLogHandle
        do {
            handle = try logStore.startAttempt(
                ipaPath: ipaURL.path, sha256: sha, environment: env,
                appName: targetName ?? targetBundleID,
                bundleIdentifier: targetBundleID)
        } catch {
            return ReplacementReport(outcome: .failed, reason: "Could not open attempt log",
                                     errorMessage: "Could not create attempt log: \(error.localizedDescription)",
                                     sha256: sha)
        }

        func record(_ name: String, ok: Bool, exitCode: Int32? = nil, error: String? = nil,
                    detail: String? = nil, since: Date = Date()) -> Bool {
            let ms = Int(Date().timeIntervalSince(since) * 1000)
            let step = InstallStepResult(name: name, exitCode: exitCode, errorText: error,
                                         durationMs: ms, detail: detail, ok: ok)
            steps.append(step)
            var extra: [String: String] = ["ok": ok ? "true" : "false"]
            if let detail { extra["detail"] = detail }
            logStore.logStep(handle, name: name, exitCode: exitCode,
                             errorText: error ?? (ok ? nil : detail), durationMs: ms, extra: extra)
            return ok
        }

        func finish(_ outcome: InstallOutcome, record swap: SwapRecord?, path: InstallPath?,
                    reason: String, message: String?, inspection: IPAInspection?,
                    logNote: String? = nil) -> ReplacementReport {
            let reports = panicScanner().filter { report in
                guard let m = report.modifiedAt else { return false }
                return abs(m.timeIntervalSince(startedAt)) <= configuration.panicScanWindow
            }
            let reportPaths = reports.map(\.path)
            logStore.logCrashReports(handle, paths: reportPaths)
            logStore.logOutcome(handle, outcome: outcome, summary: message ?? logNote ?? outcome.rawValue)
            try? logStore.prune()
            return ReplacementReport(outcome: outcome, record: swap, usedPath: path, reason: reason,
                                     steps: steps, logFile: handle.fileURL, crashReports: reportPaths,
                                     errorMessage: outcome == .success ? nil : message,
                                     warnings: warnings, sha256: sha, inspection: inspection)
        }

        // 1. Checksum, once, before any path.
        let checksumStart = Date()
        if let hashError {
            _ = record("checksum_sha256", ok: false, error: hashError, since: checksumStart)
            return finish(.failed, record: nil, path: nil, reason: "Checksum failed",
                          message: "SHA-256 failed: \(hashError)", inspection: nil)
        }
        guard record("checksum_sha256", ok: sha.count == 64, detail: sha, since: checksumStart) else {
            return finish(.failed, record: nil, path: nil, reason: "Checksum failed",
                          message: "IPA could not be read for checksum", inspection: nil)
        }

        // 2. Inspect archive, nested binaries and entitlements.
        let inspectStart = Date()
        let inspection: IPAInspection
        do {
            inspection = try IPAInspector.inspect(ipaURL: ipaURL)
        } catch {
            _ = record("inspect_ipa", ok: false, error: error.localizedDescription, since: inspectStart)
            return finish(.failed, record: nil, path: nil, reason: "Inspection failed",
                          message: "IPA inspection failed: \(error.localizedDescription)", inspection: nil)
        }
        let inspectOK = inspection.errors.isEmpty
        _ = record("inspect_ipa", ok: inspectOK,
                   error: inspectOK ? nil : inspection.errors.joined(separator: "; "),
                   detail: "bundle=\(inspection.bundleIdentifier ?? "?") binaries=\(inspection.binaries.count) extensions=\(inspection.extensions.count)",
                   since: inspectStart)
        warnings.append(contentsOf: inspection.warnings)
        for warning in inspection.warnings {
            try? logStore.append(LogEvent(kind: LogKind.note, message: "Warning: \(warning)"), to: handle)
        }
        if !inspectOK {
            return finish(.failed, record: nil, path: nil, reason: "Inspection failed",
                          message: inspection.errors.joined(separator: "; "), inspection: inspection)
        }

        let nestedStart = Date()
        let nested = inspection.nestedBinaries
        let nestedDetail = "nestedBinaries=\(nested.count) extensions=\(inspection.extensions.count) multipleSigners=\(inspection.multipleSigners)"
        _ = record("check_nested_code", ok: true, detail: nestedDetail, since: nestedStart)
        if inspection.multipleSigners {
            let msg = "Multiple signers detected across \(inspection.binaries.count) binaries"
            warnings.append(msg)
            try? logStore.append(LogEvent(kind: LogKind.note, message: "Warning: \(msg)"), to: handle)
        }

        var requested = inspection.entitlements
        for (_, ext) in inspection.extensionEntitlements where !ext.isEmpty {
            requested.merge(ext) { current, _ in current }
        }
        let risky = Entitlements.riskyKeys(requested)
        if !risky.isEmpty {
            let msg = "Risky entitlements requested: \(risky.joined(separator: ", "))"
            warnings.append(msg)
            try? logStore.append(LogEvent(kind: LogKind.note, message: "Warning: \(msg)"), to: handle)
        }

        // 3. Unpack into private staging.
        let unpackStart = Date()
        let stagingDir = configuration.stagingRoot.appendingPathComponent("swap-" + handle.id, isDirectory: true)
        do {
            try InstallerEngine.unpack(ipaURL: ipaURL, to: stagingDir)
            _ = record("unpack", ok: true, detail: stagingDir.path, since: unpackStart)
        } catch {
            _ = record("unpack", ok: false, error: error.localizedDescription, since: unpackStart)
            return finish(.failed, record: nil, path: nil, reason: "Unpack failed",
                          message: "Unpack failed: \(error.localizedDescription)", inspection: inspection)
        }

        // 4. Validate the bundle.
        let validateStart = Date()
        guard let bundlePath = inspection.appBundlePath else {
            _ = record("validate_bundle", ok: false, error: "No Payload/*.app found", since: validateStart)
            try? FileManager.default.removeItem(at: stagingDir)
            return finish(.failed, record: nil, path: nil, reason: "Bundle validation failed",
                          message: "No Payload/*.app found", inspection: inspection)
        }
        let extractedApp = stagingDir.appendingPathComponent(bundlePath, isDirectory: true)
        let validation = InstallerEngine.validateBundle(inspection: inspection, extractedAppURL: extractedApp)
        _ = record("validate_bundle", ok: validation.ok, error: validation.error,
                   detail: validation.detail, since: validateStart)
        if !validation.ok {
            try? FileManager.default.removeItem(at: stagingDir)
            return finish(.failed, record: nil, path: nil, reason: "Bundle validation failed",
                          message: validation.error ?? validation.detail, inspection: inspection)
        }

        defer { try? FileManager.default.removeItem(at: stagingDir) }

        guard let helper else {
            let start = Date()
            let msg = "Helper binary is not available (expected in the app bundle)"
            _ = record("locate_helper", ok: false, error: msg, since: start)
            return finish(.failed, record: nil, path: nil, reason: "Helper missing",
                          message: msg, inspection: inspection)
        }

        // 5. Try paths: CoreTrust first, ad-hoc as the per-app backup.
        let order = InstallPolicy.pathOrder(configured: configuration.paths, firstInstall: false)
        var lastError: String?
        for path in order.paths {
            logStore.logPathChosen(handle, path: path, reason: order.reason)
            let granted = InstallPolicy.grantedEntitlements(for: path, requested: requested, override: overrideEntitlements)
            let comparison = Entitlements.comparison(requested: requested, granted: granted)
            logStore.logEntitlements(handle, comparison: comparison)
            if path == .adhoc, !comparison.dropped.isEmpty {
                warnings.append("Ad-hoc path dropped \(comparison.dropped.count) entitlement(s)")
            }

            let entitlementsURL = stagingDir.appendingPathComponent("entitlements-\(path.rawValue).plist")
            do {
                let data = try Entitlements.xmlData(granted)
                try data.write(to: entitlementsURL, options: .atomic)
            } catch {
                _ = record("write_entitlements", ok: false, error: error.localizedDescription)
                lastError = error.localizedDescription
                continue
            }

            let start = Date()
            do {
                let result = try helper.swap(app: extractedApp, mode: path,
                                             entitlements: entitlementsURL,
                                             targetBundleID: targetBundleID,
                                             backupDirectory: configuration.backupsDirectory,
                                             targetPath: targetPath)
                let detail = "mode=\(result.mode) target=\(result.targetAppPath) backup=\(result.backupPath) installed=\(result.installedBundleID) \(result.installedVersion) registeredAs=\(result.registeredAs)"
                _ = record(path == .coretrust ? "swap_coretrust" : "swap_adhoc", ok: true,
                           exitCode: 0, detail: detail, since: start)
                let recordValue = SwapRecord(
                    targetBundleID: result.targetBundleID.isEmpty ? targetBundleID : result.targetBundleID,
                    targetAppPath: result.targetAppPath,
                    originalVersion: targetVersion,
                    backupPath: result.backupPath,
                    backupDate: Date(),
                    installedBundleID: result.installedBundleID,
                    installedVersion: result.installedVersion.isEmpty ? nil : result.installedVersion,
                    state: .active,
                    replacementSHA256: sha)
                return finish(.success, record: recordValue, path: path, reason: order.reason,
                              message: "Replaced \(targetBundleID) via \(path.displayName)", inspection: inspection)
            } catch let error as HelperError {
                _ = record(path == .coretrust ? "swap_coretrust" : "swap_adhoc", ok: false,
                           exitCode: error.exitCode, error: error.message, since: start)
                lastError = error.message
                if path == .coretrust && error.isSigningFailure {
                    // Ad-hoc is the per-app backup when CoreTrust cannot sign.
                    continue
                }
                return finish(.failed, record: nil, path: path, reason: order.reason,
                              message: error.message, inspection: inspection)
            } catch {
                _ = record(path == .coretrust ? "swap_coretrust" : "swap_adhoc", ok: false,
                           error: error.localizedDescription, since: start)
                lastError = error.localizedDescription
                if path == .coretrust { continue }
                return finish(.failed, record: nil, path: path, reason: order.reason,
                              message: error.localizedDescription, inspection: inspection)
            }
        }

        return finish(.failed, record: nil, path: order.paths.last, reason: order.reason,
                      message: lastError ?? "All swap paths failed", inspection: inspection)
    }

    // MARK: - Restore

    public func restore(record: SwapRecord) -> ReplacementReport {
        let startedAt = Date()
        let env = environmentProvider()
        let handle: AttemptLogHandle
        do {
            handle = try logStore.startAttempt(ipaPath: record.backupPath, sha256: record.replacementSHA256 ?? "",
                                               environment: env, appName: record.targetBundleID,
                                               bundleIdentifier: record.targetBundleID)
        } catch {
            return ReplacementReport(outcome: .failed, reason: "Restore failed",
                                     errorMessage: "Could not create attempt log: \(error.localizedDescription)")
        }
        var steps: [InstallStepResult] = []
        let start = Date()
        do {
            guard let helper else {
                throw HelperError(message: "Helper binary is not available", exitCode: nil, launched: false)
            }
            let result = try helper.restore(targetPath: record.targetAppPath,
                                            backup: record.backupPath,
                                            targetBundleID: record.targetBundleID)
            var updated = record
            updated.state = .restored
            if !result.restoredBundleID.isEmpty {
                updated.installedBundleID = result.restoredBundleID
            }
            let detail = "restored=\(result.restoredBundleID) path=\(result.targetAppPath) backup=\(result.backupPath)"
            let ms = Int(Date().timeIntervalSince(start) * 1000)
            steps.append(InstallStepResult(name: "restore", exitCode: 0, errorText: nil,
                                           durationMs: ms, detail: detail, ok: true))
            logStore.logStep(handle, name: "restore", exitCode: 0, errorText: nil, durationMs: ms, extra: ["detail": detail])
            return finishSimple(handle: handle, outcome: .success, record: updated, steps: steps,
                                startedAt: startedAt, message: "Restored \(record.targetBundleID) from backup")
        } catch {
            let message = (error as? HelperError)?.message ?? error.localizedDescription
            let code = (error as? HelperError)?.exitCode
            let ms = Int(Date().timeIntervalSince(start) * 1000)
            steps.append(InstallStepResult(name: "restore", exitCode: code, errorText: message,
                                           durationMs: ms, detail: nil, ok: false))
            logStore.logStep(handle, name: "restore", exitCode: code, errorText: message, durationMs: ms)
            return finishSimple(handle: handle, outcome: .failed, record: nil, steps: steps,
                                startedAt: startedAt, message: "Restore failed: \(message)")
        }
    }

    // MARK: - Clean uninstall

    public func uninstall(bundleID: String, appName: String? = nil) -> ReplacementReport {
        let startedAt = Date()
        let env = environmentProvider()
        let handle: AttemptLogHandle
        do {
            handle = try logStore.startAttempt(ipaPath: "uninstall:\(bundleID)", sha256: "",
                                               environment: env, appName: appName ?? bundleID,
                                               bundleIdentifier: bundleID)
        } catch {
            return ReplacementReport(outcome: .failed, reason: "Uninstall failed",
                                     errorMessage: "Could not create attempt log: \(error.localizedDescription)")
        }
        var steps: [InstallStepResult] = []
        let start = Date()
        do {
            guard let helper else {
                throw HelperError(message: "Helper binary is not available", exitCode: nil, launched: false)
            }
            let result = try helper.uninstall(bundleID: bundleID)
            let detail = "removedApp=\(result.removedAppPath) removedData=\(result.removedDataPath)"
            let ms = Int(Date().timeIntervalSince(start) * 1000)
            steps.append(InstallStepResult(name: "clean_uninstall", exitCode: 0, errorText: nil,
                                           durationMs: ms, detail: detail, ok: true))
            logStore.logStep(handle, name: "clean_uninstall", exitCode: 0, errorText: nil,
                             durationMs: ms, extra: ["detail": detail])
            return finishSimple(handle: handle, outcome: .success, record: nil, steps: steps,
                                startedAt: startedAt, message: "Uninstalled \(bundleID) and removed its data")
        } catch {
            let message = (error as? HelperError)?.message ?? error.localizedDescription
            let code = (error as? HelperError)?.exitCode
            let ms = Int(Date().timeIntervalSince(start) * 1000)
            steps.append(InstallStepResult(name: "clean_uninstall", exitCode: code, errorText: message,
                                           durationMs: ms, detail: nil, ok: false))
            logStore.logStep(handle, name: "clean_uninstall", exitCode: code, errorText: message, durationMs: ms)
            return finishSimple(handle: handle, outcome: .failed, record: nil, steps: steps,
                                startedAt: startedAt, message: "Uninstall failed: \(message)")
        }
    }

    private func finishSimple(handle: AttemptLogHandle, outcome: InstallOutcome, record: SwapRecord?,
                              steps: [InstallStepResult], startedAt: Date, message: String) -> ReplacementReport {
        let reports = panicScanner().filter { report in
            guard let m = report.modifiedAt else { return false }
            return abs(m.timeIntervalSince(startedAt)) <= configuration.panicScanWindow
        }
        let paths = reports.map(\.path)
        logStore.logCrashReports(handle, paths: paths)
        logStore.logOutcome(handle, outcome: outcome, summary: message)
        try? logStore.prune()
        return ReplacementReport(outcome: outcome, record: record, usedPath: nil,
                                 reason: "Helper operation", steps: steps, logFile: handle.fileURL,
                                 crashReports: paths,
                                 errorMessage: outcome == .success ? nil : message,
                                 warnings: [], sha256: record?.replacementSHA256 ?? "")
    }
}
