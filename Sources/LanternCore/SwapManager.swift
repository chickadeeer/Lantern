import Foundation

/// A replaceable system app found on the device.
public struct SystemApp: Codable, Hashable, Identifiable, Sendable {
    public var id: String { bundleID }
    public var bundleID: String
    public var name: String
    public var version: String?
    public var path: String

    public init(bundleID: String, name: String, version: String? = nil, path: String) {
        self.bundleID = bundleID
        self.name = name
        self.version = version
        self.path = path
    }
}

public struct SwapStepLog: Codable, Hashable, Sendable {
    public var name: String
    public var ok: Bool
    public var detail: String
}

public enum SwapError: Error, LocalizedError, Sendable {
    case targetNotFound(String)
    case verificationFailed(String)
    case bundleInvalid(String)
    case backupFailed(String)
    case replaceFailed(String)
    case restoreFailed(String)

    public var errorDescription: String? {
        switch self {
        case .targetNotFound(let m): return "Target app not found: \(m)"
        case .verificationFailed(let m): return "Verification failed: \(m)"
        case .bundleInvalid(let m): return "Bundle invalid: \(m)"
        case .backupFailed(let m): return "Backup failed: \(m)"
        case .replaceFailed(let m): return "Replace failed: \(m)"
        case .restoreFailed(let m): return "Restore failed: \(m)"
        }
    }
}

/// Literal system-app replacement: checksum first, unpack, check entitlements,
/// validate the bundle, back up the original bundle, then replace. Restoring
/// puts the backup back.
public final class SwapManager {
    public let appsRoot: URL
    public let backupsDirectory: URL
    private let fm = FileManager.default

    public init(appsRoot: URL = URL(fileURLWithPath: "/var/containers/Bundle/Application", isDirectory: true),
                backupsDirectory: URL = AppPaths.swapBackups) {
        self.appsRoot = appsRoot
        self.backupsDirectory = backupsDirectory
    }

    /// Lists installed apps under the apps root. Returns an empty list when the
    /// folder cannot be read (sandbox restrictions on a non-jailbroken run).
    public func detectInstalledApps() -> [SystemApp] {
        guard let containers = try? fm.contentsOfDirectory(at: appsRoot, includingPropertiesForKeys: [.isDirectoryKey], options: [.skipsHiddenFiles]) else {
            return []
        }
        var result: [SystemApp] = []
        for container in containers {
            guard let children = try? fm.contentsOfDirectory(at: container, includingPropertiesForKeys: nil, options: [.skipsHiddenFiles]) else { continue }
            for app in children where app.pathExtension == "app" {
                guard let info = readInfoPlist(app) else { continue }
                let bundleID = info["CFBundleIdentifier"]?.stringValue ?? ""
                guard !bundleID.isEmpty else { continue }
                let name = info["CFBundleDisplayName"]?.stringValue ?? info["CFBundleName"]?.stringValue ?? app.deletingPathExtension().lastPathComponent
                let version = info["CFBundleShortVersionString"]?.stringValue
                result.append(SystemApp(bundleID: bundleID, name: name, version: version, path: app.path))
            }
        }
        return result.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// Finds one installed app by bundle ID.
    public func findApp(bundleID: String) -> SystemApp? {
        detectInstalledApps().first { $0.bundleID == bundleID }
    }

    public struct PreparedReplacement: Sendable {
        public var inspection: IPAInspection
        public var appBundleURL: URL
        public var stagingDirectory: URL
    }

    /// Steps that must pass before the swap: checksum, unpack, entitlements, bundle validation.
    public func prepareReplacement(ipaURL: URL, workDirectory: URL) throws -> PreparedReplacement {
        // 1. Checksum.
        guard let sha = try? SHA256.hex(ofFileAt: ipaURL), sha.count == 64 else {
            throw SwapError.verificationFailed("Could not compute SHA-256 of \(ipaURL.lastPathComponent)")
        }
        // 2. Inspect + entitlements check + bundle validation.
        let inspection: IPAInspection
        do {
            inspection = try IPAInspector.inspect(ipaURL: ipaURL)
        } catch {
            throw SwapError.bundleInvalid("IPA inspection failed: \(error.localizedDescription)")
        }
        guard inspection.errors.isEmpty else {
            throw SwapError.bundleInvalid(inspection.errors.joined(separator: "; "))
        }
        guard !inspection.entitlements.isEmpty || inspection.provisioning != nil else {
            throw SwapError.verificationFailed("No entitlements or provisioning profile found in the replacement IPA")
        }
        // 3. Unpack.
        let staging = workDirectory.appendingPathComponent("swap-\(UUID().uuidString.prefix(8))", isDirectory: true)
        do {
            try InstallerEngine.unpack(ipaURL: ipaURL, to: staging)
        } catch {
            throw SwapError.bundleInvalid("Unpack failed: \(error.localizedDescription)")
        }
        guard let bundlePath = inspection.appBundlePath else {
            throw SwapError.bundleInvalid("No Payload/*.app found")
        }
        let appURL = staging.appendingPathComponent(bundlePath, isDirectory: true)
        let validation = InstallerEngine.validateBundle(inspection: inspection, extractedAppURL: appURL)
        guard validation.ok else {
            throw SwapError.bundleInvalid(validation.error ?? "Bundle validation failed")
        }
        return PreparedReplacement(inspection: inspection, appBundleURL: appURL, stagingDirectory: staging)
    }

    /// Swaps the prepared replacement into the target app. The original is backed up first.
    public func performSwap(prepared: PreparedReplacement, target: SystemApp, originalVersion: String?) throws -> SwapRecord {
        let targetURL = URL(fileURLWithPath: target.path, isDirectory: true)
        guard fm.fileExists(atPath: targetURL.path) else {
            throw SwapError.targetNotFound(target.path)
        }
        let backupRoot = backupsDirectory.appendingPathComponent("\(target.bundleID)-\(Self.timestamp())", isDirectory: true)
        let backupApp = backupRoot.appendingPathComponent(targetURL.lastPathComponent, isDirectory: true)
        do {
            try fm.createDirectory(at: backupRoot, withIntermediateDirectories: true)
            try fm.copyItem(at: targetURL, to: backupApp)
        } catch {
            throw SwapError.backupFailed("Could not back up \(target.path): \(error.localizedDescription)")
        }

        // Replace contents of the target bundle with the new bundle.
        do {
            let contents = try fm.contentsOfDirectory(at: targetURL, includingPropertiesForKeys: nil, options: [])
            for item in contents {
                try fm.removeItem(at: item)
            }
            let newContents = try fm.contentsOfDirectory(at: prepared.appBundleURL, includingPropertiesForKeys: nil, options: [])
            for item in newContents {
                try fm.copyItem(at: item, to: targetURL.appendingPathComponent(item.lastPathComponent))
            }
        } catch {
            // Put the backup back on failure so the device is not left half-swapped.
            try? fm.removeItem(at: targetURL)
            try? fm.copyItem(at: backupApp, to: targetURL)
            throw SwapError.replaceFailed("Could not replace \(target.path): \(error.localizedDescription). Original restored from backup.")
        }

        return SwapRecord(
            targetBundleID: target.bundleID,
            targetAppPath: target.path,
            originalVersion: originalVersion,
            backupPath: backupApp.path,
            backupDate: Date(),
            installedBundleID: prepared.inspection.bundleIdentifier ?? target.bundleID,
            installedVersion: prepared.inspection.shortVersion,
            state: .active,
            replacementSHA256: prepared.inspection.sha256
        )
    }

    /// Puts the backed-up original bundle back over the target.
    public func restore(record: SwapRecord) throws -> SwapRecord {
        let targetURL = URL(fileURLWithPath: record.targetAppPath, isDirectory: true)
        let backupURL = URL(fileURLWithPath: record.backupPath, isDirectory: true)
        guard fm.fileExists(atPath: backupURL.path) else {
            throw SwapError.restoreFailed("Backup missing: \(record.backupPath)")
        }
        do {
            if fm.fileExists(atPath: targetURL.path) {
                let contents = try fm.contentsOfDirectory(at: targetURL, includingPropertiesForKeys: nil, options: [])
                for item in contents {
                    try fm.removeItem(at: item)
                }
            } else {
                try fm.createDirectory(at: targetURL, withIntermediateDirectories: true)
            }
            let backupContents = try fm.contentsOfDirectory(at: backupURL, includingPropertiesForKeys: nil, options: [])
            for item in backupContents {
                try fm.copyItem(at: item, to: targetURL.appendingPathComponent(item.lastPathComponent))
            }
        } catch {
            throw SwapError.restoreFailed("Could not restore \(record.targetAppPath): \(error.localizedDescription)")
        }
        var updated = record
        updated.state = .restored
        return updated
    }

    /// Reads the version of an installed app bundle.
    public func appVersion(at path: String) -> String? {
        readInfoPlist(URL(fileURLWithPath: path, isDirectory: true))?["CFBundleShortVersionString"]?.stringValue
    }

    private func readInfoPlist(_ appURL: URL) -> [String: PlistValue]? {
        let plistURL = appURL.appendingPathComponent("Info.plist")
        guard let data = try? Data(contentsOf: plistURL),
              let value = try? PlistValue(plistData: data),
              let dict = value.dictionaryValue else { return nil }
        return dict
    }

    static func timestamp() -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "yyyyMMdd-HHmmss"
        return f.string(from: Date())
    }
}
