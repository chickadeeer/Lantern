import Foundation

// MARK: - Configuration and results

public struct InstallerConfiguration: Sendable {
    /// Paths to try in order. CoreTrust is always first, except on the very
    /// first install on the device, which is ad-hoc to bootstrap.
    public var paths: [InstallPath]
    /// When this file is missing, the next attempt is treated as the first install.
    public var bootstrapMarker: URL
    public var stagingRoot: URL
    /// Bundled root helper (lantern-helper) installed into AppPaths.helpers.
    public var helperExecutable: URL
    /// Cached CoreTrust template extracted on device.
    public var templateFile: URL
    public var panicScanWindow: TimeInterval

    public init(paths: [InstallPath] = [.coretrust, .adhoc],
                bootstrapMarker: URL = AppPaths.bootstrapMarker,
                stagingRoot: URL = AppPaths.staging,
                helperExecutable: URL = AppPaths.helpers.appendingPathComponent(HelperInstaller.helperName),
                templateFile: URL = AppPaths.templateCache,
                panicScanWindow: TimeInterval = 120) {
        self.paths = paths
        self.bootstrapMarker = bootstrapMarker
        self.stagingRoot = stagingRoot
        self.helperExecutable = helperExecutable
        self.templateFile = templateFile
        self.panicScanWindow = panicScanWindow
    }
}

public struct InstallStepResult: Codable, Hashable, Sendable {
    public var name: String
    public var exitCode: Int32?
    public var errorText: String?
    public var durationMs: Int
    public var detail: String?
    public var ok: Bool
}

public struct InstallReport: Sendable {
    public var outcome: InstallOutcome
    public var usedPath: InstallPath?
    public var reason: String
    public var steps: [InstallStepResult]
    public var entitlements: EntitlementComparison?
    public var logFile: URL?
    public var crashReports: [String]
    public var errorMessage: String?
    public var inspection: IPAInspection?
    public var sha256: String
    public var warnings: [String]
}

// MARK: - Path rules

public enum InstallPolicy {
    /// Entitlements actually granted under a path.
    /// CoreTrust keeps the requested set. Ad-hoc strips the TrollStore-only and
    /// other risky keys.
    public static func grantedEntitlements(for path: InstallPath,
                                           requested: [String: PlistValue],
                                           override: [String: PlistValue]?) -> [String: PlistValue] {
        let base = override ?? requested
        switch path {
        case .coretrust:
            return base
        case .adhoc:
            let strip = Set(Entitlements.trollStoreOnlyKeys + Entitlements.additionalRiskyKeys)
            return base.filter { !strip.contains($0.key) }
        }
    }

    /// True when the device has never had a successful Lantern install yet.
    public static func isFirstInstall(bootstrapMarker: URL) -> Bool {
        !FileManager.default.fileExists(atPath: bootstrapMarker.path)
    }

    /// The path order for this attempt.
    public static func pathOrder(configured: [InstallPath], firstInstall: Bool) -> (paths: [InstallPath], reason: String) {
        var order = configured
        // CoreTrust is always first for normal attempts.
        if let idx = order.firstIndex(of: .coretrust), idx != 0 {
            order.remove(at: idx)
            order.insert(.coretrust, at: 0)
        }
        if firstInstall {
            // First install is ad-hoc: CoreTrust cannot run until something is installed.
            let adhocFirst = order.filter { $0 != .adhoc } .isEmpty ? [.adhoc] : [.adhoc] + order.filter { $0 != .adhoc }
            return (adhocFirst, "First install on this device: ad-hoc first because CoreTrust cannot run until an app is installed")
        }
        return (order, "CoreTrust first")
    }
}

// MARK: - Engine

/// Runs one install attempt. Every attempt gets its own JSONL log file.
public final class InstallerEngine {
    public let logStore: LogStore
    public let configuration: InstallerConfiguration
    private let runner: CommandRunning
    private let environmentProvider: () -> EnvironmentInfo
    private let panicScanner: () -> [PanicReport]

    public init(logStore: LogStore,
                configuration: InstallerConfiguration = InstallerConfiguration(),
                runner: CommandRunning = DefaultCommandRunner(),
                environmentProvider: @escaping () -> EnvironmentInfo = DeviceEnvironment.current,
                panicScanner: @escaping () -> [PanicReport] = { PanicLogScanner.scan() }) {
        self.logStore = logStore
        self.configuration = configuration
        self.runner = runner
        self.environmentProvider = environmentProvider
        self.panicScanner = panicScanner
    }

    public func install(ipaURL: URL, appName: String? = nil, bundleIdentifier: String? = nil,
                        overrideEntitlements: [String: PlistValue]? = nil) -> InstallReport {
        let startedAt = Date()
        var steps: [InstallStepResult] = []
        var warnings: [String] = []

        // Checksum first, before anything else. If hashing fails we still open a log.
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
            handle = try logStore.startAttempt(ipaPath: ipaURL.path, sha256: sha, environment: env,
                                               appName: appName, bundleIdentifier: bundleIdentifier)
        } catch {
            return InstallReport(outcome: .failed, usedPath: nil, reason: "Could not open attempt log",
                                 steps: [], entitlements: nil, logFile: nil, crashReports: [],
                                 errorMessage: "Could not create attempt log: \(error.localizedDescription)",
                                 inspection: nil, sha256: sha, warnings: [])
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

        func finish(_ outcome: InstallOutcome, path: InstallPath?, reason: String,
                    message: String?, comparison: EntitlementComparison?, inspection: IPAInspection?) -> InstallReport {
            let reports = panicScanner().filter { report in
                guard let m = report.modifiedAt else { return false }
                return abs(m.timeIntervalSince(startedAt)) <= configuration.panicScanWindow
            }
            let reportPaths = reports.map(\.path)
            logStore.logCrashReports(handle, paths: reportPaths)
            logStore.logOutcome(handle, outcome: outcome, summary: message ?? outcome.rawValue)
            try? logStore.prune()
            return InstallReport(outcome: outcome, usedPath: path, reason: reason, steps: steps,
                                 entitlements: comparison, logFile: handle.fileURL,
                                 crashReports: reportPaths, errorMessage: outcome == .success ? nil : message,
                                 inspection: inspection, sha256: sha, warnings: warnings)
        }

        // Step: checksum.
        let checksumStart = Date()
        if let hashError {
            _ = record("checksum_sha256", ok: false, error: hashError, since: checksumStart)
            return finish(.failed, path: nil, reason: "Checksum failed",
                          message: "SHA-256 failed: \(hashError)", comparison: nil, inspection: nil)
        }
        let checksumOK = sha.count == 64 && FileManager.default.fileExists(atPath: ipaURL.path)
        if !record("checksum_sha256", ok: checksumOK, detail: sha, since: checksumStart) {
            return finish(.failed, path: nil, reason: "Checksum failed",
                          message: "IPA could not be read for checksum", comparison: nil, inspection: nil)
        }

        // Step: inspect archive and bundle.
        let inspectStart = Date()
        let inspection: IPAInspection
        do {
            inspection = try IPAInspector.inspect(ipaURL: ipaURL)
        } catch {
            _ = record("inspect_ipa", ok: false, error: error.localizedDescription, since: inspectStart)
            return finish(.failed, path: nil, reason: "Inspection failed",
                          message: "IPA inspection failed: \(error.localizedDescription)",
                          comparison: nil, inspection: nil)
        }
        let inspectOK = inspection.errors.isEmpty
        _ = record("inspect_ipa", ok: inspectOK,
                   error: inspectOK ? nil : inspection.errors.joined(separator: "; "),
                   detail: "bundle=\(inspection.bundleIdentifier ?? "?") binaries=\(inspection.binaries.count) extensions=\(inspection.extensions.count)",
                   since: inspectStart)
        warnings.append(contentsOf: inspection.warnings)
        for w in inspection.warnings {
            try? logStore.append(LogEvent(kind: LogKind.note, message: "Warning: \(w)"), to: handle)
        }
        if !inspectOK {
            return finish(.failed, path: nil, reason: "Inspection failed",
                          message: inspection.errors.joined(separator: "; "), comparison: nil, inspection: inspection)
        }

        // Step: unpack to private staging. Safe paths only.
        let unpackStart = Date()
        let stagingDir = configuration.stagingRoot.appendingPathComponent(handle.id, isDirectory: true)
        do {
            try Self.unpack(ipaURL: ipaURL, to: stagingDir)
            _ = record("unpack", ok: true, detail: stagingDir.path, since: unpackStart)
        } catch {
            _ = record("unpack", ok: false, error: error.localizedDescription, since: unpackStart)
            return finish(.failed, path: nil, reason: "Unpack failed",
                          message: "Unpack failed: \(error.localizedDescription)", comparison: nil, inspection: inspection)
        }

        // Step: validate bundle before any install.
        let validateStart = Date()
        let bundlePath = inspection.appBundlePath ?? ""
        let extractedApp = stagingDir.appendingPathComponent(bundlePath, isDirectory: true)
        let validation = Self.validateBundle(inspection: inspection, extractedAppURL: extractedApp)
        _ = record("validate_bundle", ok: validation.ok, error: validation.error,
                   detail: validation.detail, since: validateStart)
        if !validation.ok {
            return finish(.failed, path: nil, reason: "Bundle validation failed",
                          message: validation.error ?? validation.detail, comparison: nil, inspection: inspection)
        }

        // Step: nested binaries and extensions check.
        let nestedStart = Date()
        let nested = inspection.nestedBinaries
        let nestedDetail = "nestedBinaries=\(nested.count) extensions=\(inspection.extensions.count) multipleSigners=\(inspection.multipleSigners)"
        var nestedError: String?
        if inspection.multipleSigners {
            let msg = "Multiple signers detected across \(inspection.binaries.count) binaries; this is a likely install failure cause"
            warnings.append(msg)
            nestedError = nil // recorded as a warning, not a blocker
        }
        _ = record("check_nested_code", ok: true, error: nestedError, detail: nestedDetail, since: nestedStart)
        if inspection.multipleSigners {
            try? logStore.append(LogEvent(kind: LogKind.note, message: "Warning: multiple signers", fields: ["nestedBinaries": String(nested.count)]), to: handle)
        }

        // Entitlements the app asks for (main app plus extensions).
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

        // Pick path order. First install is ad-hoc.
        let firstInstall = InstallPolicy.isFirstInstall(bootstrapMarker: configuration.bootstrapMarker)
        let order = InstallPolicy.pathOrder(configured: configuration.paths, firstInstall: firstInstall)

        var lastError: String?
        var lastComparison: EntitlementComparison?
        for path in order.paths {
            logStore.logPathChosen(handle, path: path, reason: order.reason)
            let granted = InstallPolicy.grantedEntitlements(for: path, requested: requested, override: overrideEntitlements)
            let comparison = Entitlements.comparison(requested: requested, granted: granted)
            lastComparison = comparison
            logStore.logEntitlements(handle, comparison: comparison)
            if path == .coretrust, !comparison.dropped.isEmpty {
                warnings.append("CoreTrust path dropped \(comparison.dropped.count) entitlement(s)")
            }

            let result: (ok: Bool, error: String?) = runPath(path, ipaURL: ipaURL, extractedApp: extractedApp,
                                                             inspection: inspection, comparison: comparison, handle: handle,
                                                             stagingDir: stagingDir, firstInstall: firstInstall,
                                                             record: record)
            if result.ok {
                if firstInstall {
                    try? FileManager.default.createDirectory(at: configuration.bootstrapMarker.deletingLastPathComponent(),
                                                             withIntermediateDirectories: true)
                    try? Data("first install succeeded via \(path.rawValue)\n".utf8)
                        .write(to: configuration.bootstrapMarker, options: .atomic)
                }
                Self.cleanupStaging(stagingDir)
                return finish(.success, path: path, reason: order.reason,
                              message: "Installed via \(path.displayName)", comparison: comparison, inspection: inspection)
            }
            lastError = result.error ?? "\(path.displayName) failed"
            // Fall back to the next path for this app.
        }

        Self.cleanupStaging(stagingDir)
        return finish(.failed, path: order.paths.last, reason: order.reason,
                      message: lastError ?? "All install paths failed", comparison: lastComparison, inspection: inspection)
    }

    // MARK: Path execution

    private func runPath(_ path: InstallPath, ipaURL: URL, extractedApp: URL, inspection: IPAInspection,
                         comparison: EntitlementComparison, handle: AttemptLogHandle, stagingDir: URL,
                         firstInstall: Bool,
                         record: (String, Bool, Int32?, String?, String?, Date) -> Bool) -> (ok: Bool, error: String?) {
        let entitlementsURL = stagingDir.appendingPathComponent("lantern-entitlements.plist")
        do {
            let entsData = try Entitlements.xmlData(comparison.granted)
            try entsData.write(to: entitlementsURL, options: .atomic)
        } catch {
            let start = Date()
            let msg = "Could not write entitlements: \(error.localizedDescription)"
            _ = record("write_entitlements", false, nil, msg, nil, start)
            return (false, msg)
        }

        let helper = HelperClient(helperURL: configuration.helperExecutable,
                                  templateFile: configuration.templateFile,
                                  runner: runner, defaultTimeout: 240)
        let stepName = path == .coretrust ? "coretrust_install" : "adhoc_install"
        let locateStep = path == .coretrust ? "coretrust_locate_helper" : "adhoc_locate_helper"
        let locateStart = Date()
        let helperPresent = FileManager.default.isExecutableFile(atPath: configuration.helperExecutable.path)
        // When a custom runner is injected (tests) the file does not need to exist.
        if !helperPresent && type(of: runner) == DefaultCommandRunner.self {
            let msg = "Helper not found or not executable: \(configuration.helperExecutable.path)"
            _ = record(locateStep, false, nil, msg, nil, locateStart)
            return (false, msg)
        }
        _ = record(locateStep, true, nil, nil, configuration.helperExecutable.path, locateStart)

        let start = Date()
        do {
            let result = try helper.install(app: extractedApp, mode: path, entitlements: entitlementsURL)
            let detail = "mode=\(result.mode) bundle=\(result.bundleID) appPath=\(result.appPath) registeredAs=\(result.registeredAs) signedBinaries=\(result.signedBinaries)"
            _ = record(stepName, true, 0, nil, detail, start)
            return (true, nil)
        } catch let error as HelperError {
            _ = record(stepName, false, error.exitCode, error.message, "mode=\(path.rawValue)", start)
            return (false, error.message)
        } catch {
            _ = record(stepName, false, nil, error.localizedDescription, "mode=\(path.rawValue)", start)
            return (false, error.localizedDescription)
        }
    }

    // MARK: Helpers

    private static func cleanupStaging(_ dir: URL) {
        try? FileManager.default.removeItem(at: dir)
    }

    /// Extracts an IPA into a staging directory. Rejects absolute paths and `..`.
    public static func unpack(ipaURL: URL, to destination: URL) throws {
        let zip = try ZipArchive(url: ipaURL)
        let fm = FileManager.default
        let root = destination.standardizedFileURL
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        for entry in zip.entries {
            let path = entry.path
            let normalized = (path as NSString).standardizingPath
            if path.hasPrefix("/") || normalized.hasPrefix("..") || path.contains("/../") || normalized == ".." {
                throw LanternError.install("Unsafe path in IPA: \(path)")
            }
            let target = root.appendingPathComponent(normalized)
            if entry.isDirectory || path.hasSuffix("/") {
                try fm.createDirectory(at: target, withIntermediateDirectories: true)
                continue
            }
            let data = try zip.data(for: entry)
            try fm.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: target, options: .atomic)
        }
    }

    public struct BundleValidation: Sendable {
        public var ok: Bool
        public var error: String?
        public var detail: String
    }

    /// Checks that the extracted bundle has an Info.plist, an executable, and an arm64 slice.
    public static func validateBundle(inspection: IPAInspection, extractedAppURL: URL) -> BundleValidation {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: extractedAppURL.path, isDirectory: &isDir), isDir.boolValue else {
            return BundleValidation(ok: false, error: "App bundle missing after unpack: \(extractedAppURL.path)", detail: "missing app bundle")
        }
        guard let bundleID = inspection.bundleIdentifier, !bundleID.isEmpty else {
            return BundleValidation(ok: false, error: "Info.plist has no CFBundleIdentifier", detail: "missing bundle id")
        }
        guard let executable = inspection.mainExecutable, !executable.isEmpty else {
            return BundleValidation(ok: false, error: "Info.plist has no CFBundleExecutable", detail: "missing executable name")
        }
        // `mainExecutable` is relative to the IPA root (e.g. Payload/A.app/A),
        // while `extractedAppURL` already points at Payload/A.app.
        var executableName = executable
        if let bundlePath = inspection.appBundlePath, executable.hasPrefix(bundlePath + "/") {
            executableName = String(executable.dropFirst(bundlePath.count + 1))
        } else {
            executableName = (executable as NSString).lastPathComponent
        }
        let executableURL = extractedAppURL.appendingPathComponent(executableName)
        guard fm.isExecutableFile(atPath: executableURL.path) || fm.fileExists(atPath: executableURL.path) else {
            return BundleValidation(ok: false, error: "Main executable missing: \(executableName)", detail: "missing executable")
        }
        guard let mainBinary = inspection.binaries.first(where: { $0.path.hasSuffix("/\(executable)") && !$0.isNestedCode })
                ?? inspection.binaries.first(where: { !$0.isNestedCode }) else {
            return BundleValidation(ok: false, error: "No main Mach-O binary found in bundle", detail: "no main binary")
        }
        let armOK = mainBinary.architectures.contains { $0 == "arm64" || $0 == "arm64e" }
        if !armOK {
            return BundleValidation(ok: false,
                                    error: "Main binary has no arm64 slice (found: \(mainBinary.architectures.joined(separator: ", ")))",
                                    detail: "architectures=\(mainBinary.architectures)")
        }
        return BundleValidation(ok: true, error: nil,
                                detail: "bundle=\(bundleID) executable=\(executable) arch=\(mainBinary.architectures.joined(separator: ","))")
    }
}
