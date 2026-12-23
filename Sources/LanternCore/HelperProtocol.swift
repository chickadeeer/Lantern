import Foundation

// MARK: - Helper models (JSON printed by lantern-helper)

public struct HelperAppInfo: Codable, Hashable, Identifiable, Sendable {
    public var bundleID: String
    public var name: String
    public var version: String
    public var path: String
    public var containerPath: String
    public var kind: String
    public var state: String

    public var id: String { bundleID + "|" + path }
    public var isSystem: Bool { kind.lowercased() == "system" }
    public var isVictim: Bool {
        let b = bundleID.lowercased()
        let n = name.lowercased()
        return b.contains("victim") || n.contains("victim")
    }

    public init(bundleID: String, name: String, version: String = "", path: String = "",
                containerPath: String = "", kind: String = "unknown", state: String = "") {
        self.bundleID = bundleID
        self.name = name
        self.version = version
        self.path = path
        self.containerPath = containerPath
        self.kind = kind
        self.state = state
    }

    private enum CodingKeys: String, CodingKey {
        case bundleID, name, version, path, containerPath, kind, state
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        bundleID = try c.decodeIfPresent(String.self, forKey: .bundleID) ?? ""
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? bundleID
        version = try c.decodeIfPresent(String.self, forKey: .version) ?? ""
        path = try c.decodeIfPresent(String.self, forKey: .path) ?? ""
        containerPath = try c.decodeIfPresent(String.self, forKey: .containerPath) ?? ""
        kind = try c.decodeIfPresent(String.self, forKey: .kind) ?? "unknown"
        state = try c.decodeIfPresent(String.self, forKey: .state) ?? ""
    }
}

public struct HelperSignResult: Codable, Hashable, Sendable {
    public var mode: String
    public var bundleID: String
    public var signedBinaries: Int

    public init(mode: String, bundleID: String, signedBinaries: Int) {
        self.mode = mode
        self.bundleID = bundleID
        self.signedBinaries = signedBinaries
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? ""
        bundleID = try c.decodeIfPresent(String.self, forKey: .bundleID) ?? ""
        signedBinaries = try c.decodeIfPresent(Int.self, forKey: .signedBinaries) ?? 0
    }
}

public struct HelperInstallResult: Codable, Hashable, Sendable {
    public var mode: String
    public var bundleID: String
    public var appPath: String
    public var containerPath: String
    public var dataContainerPath: String
    public var registeredAs: String
    public var signedBinaries: Int

    public init(mode: String, bundleID: String, appPath: String, containerPath: String,
                dataContainerPath: String, registeredAs: String, signedBinaries: Int) {
        self.mode = mode
        self.bundleID = bundleID
        self.appPath = appPath
        self.containerPath = containerPath
        self.dataContainerPath = dataContainerPath
        self.registeredAs = registeredAs
        self.signedBinaries = signedBinaries
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? ""
        bundleID = try c.decodeIfPresent(String.self, forKey: .bundleID) ?? ""
        appPath = try c.decodeIfPresent(String.self, forKey: .appPath) ?? ""
        containerPath = try c.decodeIfPresent(String.self, forKey: .containerPath) ?? ""
        dataContainerPath = try c.decodeIfPresent(String.self, forKey: .dataContainerPath) ?? ""
        registeredAs = try c.decodeIfPresent(String.self, forKey: .registeredAs) ?? ""
        signedBinaries = try c.decodeIfPresent(Int.self, forKey: .signedBinaries) ?? 0
    }
}

public struct HelperSwapResult: Codable, Hashable, Sendable {
    public var mode: String
    public var targetBundleID: String
    public var targetAppPath: String
    public var backupPath: String
    public var installedBundleID: String
    public var installedVersion: String
    public var registeredAs: String
    public var signedBinaries: Int

    public init(mode: String, targetBundleID: String, targetAppPath: String, backupPath: String,
                installedBundleID: String, installedVersion: String, registeredAs: String,
                signedBinaries: Int) {
        self.mode = mode
        self.targetBundleID = targetBundleID
        self.targetAppPath = targetAppPath
        self.backupPath = backupPath
        self.installedBundleID = installedBundleID
        self.installedVersion = installedVersion
        self.registeredAs = registeredAs
        self.signedBinaries = signedBinaries
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? ""
        targetBundleID = try c.decodeIfPresent(String.self, forKey: .targetBundleID) ?? ""
        targetAppPath = try c.decodeIfPresent(String.self, forKey: .targetAppPath) ?? ""
        backupPath = try c.decodeIfPresent(String.self, forKey: .backupPath) ?? ""
        installedBundleID = try c.decodeIfPresent(String.self, forKey: .installedBundleID) ?? ""
        installedVersion = try c.decodeIfPresent(String.self, forKey: .installedVersion) ?? ""
        registeredAs = try c.decodeIfPresent(String.self, forKey: .registeredAs) ?? ""
        signedBinaries = try c.decodeIfPresent(Int.self, forKey: .signedBinaries) ?? 0
    }
}

public struct HelperRestoreResult: Codable, Hashable, Sendable {
    public var targetAppPath: String
    public var backupPath: String
    public var restoredBundleID: String

    public init(targetAppPath: String, backupPath: String, restoredBundleID: String) {
        self.targetAppPath = targetAppPath
        self.backupPath = backupPath
        self.restoredBundleID = restoredBundleID
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        targetAppPath = try c.decodeIfPresent(String.self, forKey: .targetAppPath) ?? ""
        backupPath = try c.decodeIfPresent(String.self, forKey: .backupPath) ?? ""
        restoredBundleID = try c.decodeIfPresent(String.self, forKey: .restoredBundleID) ?? ""
    }
}

public struct HelperUninstallResult: Codable, Hashable, Sendable {
    public var bundleID: String
    public var removedAppPath: String
    public var removedDataPath: String

    public init(bundleID: String, removedAppPath: String, removedDataPath: String) {
        self.bundleID = bundleID
        self.removedAppPath = removedAppPath
        self.removedDataPath = removedDataPath
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        bundleID = try c.decodeIfPresent(String.self, forKey: .bundleID) ?? ""
        removedAppPath = try c.decodeIfPresent(String.self, forKey: .removedAppPath) ?? ""
        removedDataPath = try c.decodeIfPresent(String.self, forKey: .removedDataPath) ?? ""
    }
}

// MARK: - Errors

public struct HelperError: Error, LocalizedError, Equatable, Sendable {
    public var message: String
    public var exitCode: Int32?
    public var launched: Bool

    public init(message: String, exitCode: Int32?, launched: Bool = true) {
        self.message = message
        self.exitCode = exitCode
        self.launched = launched
    }

    public var errorDescription: String? { message }
    public var isTemplateUnavailable: Bool { launched && exitCode == 10 }
    /// Exit 10 (no CoreTrust template) and exit 20 (signing failed) are the
    /// cases where the ad-hoc fallback applies.
    public var isSigningFailure: Bool { launched && (exitCode == 10 || exitCode == 20) }
    public var isOperationFailure: Bool { launched && exitCode == 30 }
}

// MARK: - Command construction

public enum HelperCommand {
    public static func listApps() -> [String] {
        ["list-apps"]
    }

    public static func version() -> [String] {
        ["version"]
    }

    public static func sign(app: String, mode: InstallPath, entitlements: String,
                            templateFile: String? = nil) -> [String] {
        var args = ["sign", "--mode", mode.rawValue, "--app", app, "--entitlements", entitlements]
        if let templateFile { args += ["--template-file", templateFile] }
        return args
    }

    public static func install(app: String, mode: InstallPath, entitlements: String,
                               templateFile: String? = nil) -> [String] {
        var args = ["install", "--mode", mode.rawValue, "--app", app, "--entitlements", entitlements]
        if let templateFile { args += ["--template-file", templateFile] }
        return args
    }

    public static func swap(app: String, targetBundleID: String, backupDir: String,
                            mode: InstallPath, entitlements: String,
                            targetPath: String? = nil, templateFile: String? = nil) -> [String] {
        var args = ["swap", "--mode", mode.rawValue, "--app", app,
                    "--target", targetBundleID, "--backup-dir", backupDir,
                    "--entitlements", entitlements]
        if let targetPath { args += ["--target-path", targetPath] }
        if let templateFile { args += ["--template-file", templateFile] }
        return args
    }

    public static func restore(targetPath: String, backup: String, targetBundleID: String? = nil) -> [String] {
        var args = ["restore", "--target-path", targetPath, "--backup", backup]
        if let targetBundleID { args += ["--target", targetBundleID] }
        return args
    }

    public static func uninstall(bundleID: String) -> [String] {
        ["uninstall", "--bundle", bundleID]
    }

    /// Stage 1: back up a system app (default Tips) and put Lantern Helper in
    /// its slot with the kernel step. Runs through the bundled lantern-takeover.
    public static func takeover(targetBundleID: String, helperApp: String, backupDir: String,
                                workDir: String, kernelCache: String,
                                targetPath: String? = nil) -> [String] {
        var args = ["takeover", "--target-bundle", targetBundleID, "--helper-app", helperApp,
                    "--backup-dir", backupDir, "--work-dir", workDir,
                    "--kernel-cache", kernelCache]
        if let targetPath { args += ["--target-path", targetPath] }
        return args
    }

    /// Restores the original bundle saved by the Tips takeover.
    public static func restoreTips(targetBundleID: String, backup: String, workDir: String,
                                   kernelCache: String, targetPath: String? = nil) -> [String] {
        var args = ["restore", "--target-bundle", targetBundleID, "--backup", backup,
                    "--work-dir", workDir, "--kernel-cache", kernelCache]
        if let targetPath { args += ["--target-path", targetPath] }
        return args
    }
}

// MARK: - Client

/// Runs the bundled privileged helper and decodes its JSON output.
public struct HelperClient: Sendable {
    public let helperURL: URL
    public var templateFile: URL?
    public var runner: CommandRunning
    public var defaultTimeout: TimeInterval

    public init(helperURL: URL,
                templateFile: URL? = AppPaths.templateCache,
                runner: CommandRunning = DefaultCommandRunner(),
                defaultTimeout: TimeInterval = 300) {
        self.helperURL = helperURL
        self.templateFile = templateFile
        self.runner = runner
        self.defaultTimeout = defaultTimeout
    }

    public var isAvailable: Bool {
        FileManager.default.isExecutableFile(atPath: helperURL.path)
    }

    // MARK: Low level

    private func run(_ arguments: [String], timeout: TimeInterval? = nil) throws -> [String: Any] {
        let result = runner.run(executable: helperURL.path, arguments: arguments,
                                timeout: timeout ?? defaultTimeout)
        let json = Self.parseJSONObject(result.stdout)

        if !result.launched {
            let msg = result.launchError ?? result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw HelperError(message: msg.isEmpty ? "Helper did not start: \(helperURL.path)" : msg,
                              exitCode: result.exitCode, launched: false)
        }
        if result.timedOut {
            throw HelperError(message: "Helper timed out after \(Int(timeout ?? defaultTimeout))s",
                              exitCode: nil, launched: true)
        }
        if result.exitCode == 0, let json, (json["ok"] as? Bool) == true {
            return json
        }
        let helperMessage = (json?["error"] as? String)
            ?? Self.bestErrorMessage(result.stdout, result.stderr)
            ?? "Helper failed with exit code \(result.exitCode.map(String.init) ?? "?")"
        throw HelperError(message: helperMessage, exitCode: result.exitCode, launched: true)
    }

    /// Extracts the JSON object the helper prints on stdout.
    public static func parseJSONObject(_ text: String) -> [String: Any]? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let data = trimmed.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data),
           let dict = obj as? [String: Any] {
            return dict
        }
        // Tolerate stray lines around the JSON object.
        guard let start = trimmed.firstIndex(of: "{"), let end = trimmed.lastIndex(of: "}"), start < end else {
            return nil
        }
        let slice = String(trimmed[start...end])
        if let data = slice.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            return obj
        }
        return nil
    }

    private static func bestErrorMessage(_ stdout: String, _ stderr: String) -> String? {
        let err = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
        if !err.isEmpty { return err }
        let out = stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return out.isEmpty ? nil : out
    }

    private func decode<T: Decodable>(_ type: T.Type, from json: [String: Any]) throws -> T {
        let data = try JSONSerialization.data(withJSONObject: json)
        return try JSONDecoder().decode(T.self, from: data)
    }

    private var templatePath: String? {
        templateFile?.path
    }

    // MARK: Commands

    public func version() throws -> String {
        let json = try run(HelperCommand.version(), timeout: 30)
        return json["version"] as? String ?? ""
    }

    public func listApps() throws -> [HelperAppInfo] {
        let json = try run(HelperCommand.listApps(), timeout: 90)
        let data = try JSONSerialization.data(withJSONObject: json)
        struct Envelope: Decodable { var apps: [HelperAppInfo] }
        return try JSONDecoder().decode(Envelope.self, from: data).apps
    }

    public func sign(app: URL, mode: InstallPath, entitlements: URL) throws -> HelperSignResult {
        let args = HelperCommand.sign(app: app.path, mode: mode, entitlements: entitlements.path,
                                      templateFile: templatePath)
        let json = try run(args)
        return try decode(HelperSignResult.self, from: json)
    }

    public func install(app: URL, mode: InstallPath, entitlements: URL) throws -> HelperInstallResult {
        let args = HelperCommand.install(app: app.path, mode: mode, entitlements: entitlements.path,
                                         templateFile: templatePath)
        let json = try run(args)
        return try decode(HelperInstallResult.self, from: json)
    }

    public func swap(app: URL, mode: InstallPath, entitlements: URL,
                     targetBundleID: String, backupDirectory: URL,
                     targetPath: String? = nil) throws -> HelperSwapResult {
        let args = HelperCommand.swap(app: app.path, targetBundleID: targetBundleID,
                                      backupDir: backupDirectory.path, mode: mode,
                                      entitlements: entitlements.path, targetPath: targetPath,
                                      templateFile: templatePath)
        let json = try run(args)
        return try decode(HelperSwapResult.self, from: json)
    }

    public func restore(targetPath: String, backup: String, targetBundleID: String? = nil) throws -> HelperRestoreResult {
        let args = HelperCommand.restore(targetPath: targetPath, backup: backup, targetBundleID: targetBundleID)
        let json = try run(args)
        return try decode(HelperRestoreResult.self, from: json)
    }

    public func uninstall(bundleID: String) throws -> HelperUninstallResult {
        let args = HelperCommand.uninstall(bundleID: bundleID)
        let json = try run(args)
        return try decode(HelperUninstallResult.self, from: json)
    }
}

// MARK: - Locating and installing bundled helpers

public enum HelperInstaller {
    public static let helperName = "lantern-helper"
    public static let coreTrustName = "lantern-coretrust"
    /// Stage 1 kernel-step binary. Bundled in Lantern Helper only.
    public static let takeoverName = "lantern-takeover"
    /// Ported TrollInstallerX xpf library loaded by lantern-takeover from its
    /// own folder. Bundled in Lantern Helper only.
    public static let xpfLibraryName = "libxpf.dylib"

    /// Candidate locations for a helper resource inside an app bundle.
    public static func candidateURLs(named name: String, bundle: Bundle) -> [URL] {
        var urls: [URL] = []
        if let res = bundle.resourceURL {
            urls.append(res.appendingPathComponent(name))
            urls.append(res.appendingPathComponent("Helpers").appendingPathComponent(name))
        }
        urls.append(bundle.bundleURL.appendingPathComponent(name))
        urls.append(bundle.bundleURL.appendingPathComponent("Helpers").appendingPathComponent(name))
        var seen = Set<String>()
        return urls.filter { seen.insert($0.path).inserted }
    }

    public static func bundledHelperURL(named name: String, bundle: Bundle = .main) -> URL? {
        candidateURLs(named: name, bundle: bundle).first { FileManager.default.fileExists(atPath: $0.path) }
    }

    /// Copies one helper binary into `destinationDirectory` and marks it executable.
    @discardableResult
    public static func installHelper(from source: URL, named name: String,
                                     destinationDirectory: URL) throws -> URL {
        let fm = FileManager.default
        try fm.createDirectory(at: destinationDirectory, withIntermediateDirectories: true)
        let dest = destinationDirectory.appendingPathComponent(name)
        if source.standardizedFileURL.path != dest.standardizedFileURL.path {
            if fm.fileExists(atPath: dest.path) {
                try fm.removeItem(at: dest)
            }
            try fm.copyItem(at: source, to: dest)
        }
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dest.path)
        return dest
    }

    /// Installs both bundled helpers into the app's state folder and returns
    /// the root helper URL. Throws when a bundled helper is missing.
    @discardableResult
    public static func installBundledHelpers(bundle: Bundle = .main,
                                             destinationDirectory: URL = AppPaths.helpers) throws -> URL {
        guard let helperSrc = bundledHelperURL(named: helperName, bundle: bundle) else {
            throw HelperError(message: "Bundled \(helperName) is missing from the app bundle", exitCode: nil, launched: false)
        }
        guard let coreSrc = bundledHelperURL(named: coreTrustName, bundle: bundle) else {
            throw HelperError(message: "Bundled \(coreTrustName) is missing from the app bundle", exitCode: nil, launched: false)
        }
        _ = try installHelper(from: coreSrc, named: coreTrustName, destinationDirectory: destinationDirectory)
        let helper = try installHelper(from: helperSrc, named: helperName, destinationDirectory: destinationDirectory)
        // Stage 1 files are optional: only Lantern Helper bundles them.
        if let takeoverSrc = bundledHelperURL(named: takeoverName, bundle: bundle) {
            _ = try installHelper(from: takeoverSrc, named: takeoverName, destinationDirectory: destinationDirectory)
            if let xpfSrc = bundledHelperURL(named: xpfLibraryName, bundle: bundle) {
                _ = try installHelper(from: xpfSrc, named: xpfLibraryName, destinationDirectory: destinationDirectory)
            }
        }
        return helper
    }

    /// Installs helpers when possible and returns a client for the bundled
    /// root helper. Returns nil when the helpers are not bundled (for example
    /// in a unit test or a development build without helpers).
    public static func configuredClient(bundle: Bundle = .main,
                                        templateFile: URL = AppPaths.templateCache,
                                        runner: CommandRunning = DefaultCommandRunner()) -> HelperClient? {
        guard let helper = try? installBundledHelpers(bundle: bundle) else { return nil }
        return HelperClient(helperURL: helper, templateFile: templateFile, runner: runner)
    }
}
