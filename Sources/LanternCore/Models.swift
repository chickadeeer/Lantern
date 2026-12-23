import Foundation

// MARK: - Plist values

/// A property-list value, kept as a Codable enum so entitlements and Info.plist
/// values can be shown, compared, edited and logged without losing type.
public enum PlistValue: Codable, Hashable, Sendable {
    case string(String)
    case bool(Bool)
    case integer(Int64)
    case real(Double)
    case date(Date)
    case data(Data)
    case array([PlistValue])
    case dictionary([String: PlistValue])

    public init?(_ any: Any) {
        if let v = any as? String { self = .string(v) }
        else if let v = any as? Bool { self = .bool(v) }
        else if let v = any as? Int { self = .integer(Int64(v)) }
        else if let v = any as? Int64 { self = .integer(v) }
        else if let v = any as? Double { self = .real(v) }
        else if let v = any as? Float { self = .real(Double(v)) }
        else if let v = any as? Date { self = .date(v) }
        else if let v = any as? Data { self = .data(v) }
        else if let v = any as? [Any] {
            var out: [PlistValue] = []
            for item in v {
                guard let parsed = PlistValue(item) else { return nil }
                out.append(parsed)
            }
            self = .array(out)
        } else if let v = any as? [String: Any] {
            var out: [String: PlistValue] = [:]
            for (key, item) in v {
                guard let parsed = PlistValue(item) else { return nil }
                out[key] = parsed
            }
            self = .dictionary(out)
        } else {
            return nil
        }
    }

    /// The value as a Foundation plist object (for XML/binary plist output).
    public var anyValue: Any {
        switch self {
        case .string(let v): return v
        case .bool(let v): return v
        case .integer(let v): return NSNumber(value: v)
        case .real(let v): return v
        case .date(let v): return v
        case .data(let v): return v
        case .array(let v): return v.map(\.anyValue)
        case .dictionary(let v): return v.mapValues(\.anyValue)
        }
    }

    public init(plistData: Data) throws {
        var format = PropertyListSerialization.PropertyListFormat.xml
        let object = try PropertyListSerialization.propertyList(from: plistData, options: [], format: &format)
        guard let value = PlistValue(object) else {
            throw LanternError.plistParse("Unsupported plist value")
        }
        self = value
    }

    public var stringValue: String? {
        if case .string(let v) = self { return v }
        if case .integer(let v) = self { return String(v) }
        if case .bool(let v) = self { return v ? "true" : "false" }
        return nil
    }

    public var boolValue: Bool? {
        if case .bool(let v) = self { return v }
        if case .integer(let v) = self { return v != 0 }
        return nil
    }

    public var arrayValue: [PlistValue]? {
        if case .array(let v) = self { return v }
        return nil
    }

    public var dictionaryValue: [String: PlistValue]? {
        if case .dictionary(let v) = self { return v }
        return nil
    }
}

// MARK: - Errors

public enum LanternError: Error, LocalizedError, Sendable {
    case plistParse(String)
    case zip(String)
    case machO(String)
    case inspect(String)
    case io(String)
    case install(String)
    case swap(String)

    public var errorDescription: String? {
        switch self {
        case .plistParse(let m): return "Plist error: \(m)"
        case .zip(let m): return "ZIP error: \(m)"
        case .machO(let m): return "Mach-O error: \(m)"
        case .inspect(let m): return "Inspection error: \(m)"
        case .io(let m): return "I/O error: \(m)"
        case .install(let m): return "Install error: \(m)"
        case .swap(let m): return "Swap error: \(m)"
        }
    }
}

// MARK: - Install path and outcomes

/// CoreTrust is always tried first. Ad-hoc is the backup, per app.
public enum InstallPath: String, Codable, Sendable, CaseIterable {
    case coretrust
    case adhoc

    public var displayName: String {
        switch self {
        case .coretrust: return "CoreTrust"
        case .adhoc: return "Ad-hoc"
        }
    }
}

public enum InstallOutcome: String, Codable, Sendable {
    case success
    case failed
    case cancelled
}

public enum QueueStatus: String, Codable, Sendable {
    case queued
    case running
    case succeeded
    case failed
    case cancelled
}

// MARK: - Inspection

public struct ProvisioningInfo: Codable, Hashable, Sendable {
    public var name: String?
    public var teamID: String?
    public var teamName: String?
    public var applicationIdentifier: String?
    public var expirationDate: Date?
    public var entitlements: [String: PlistValue]
    public var isExpired: Bool?
    public var platforms: [String]

    public init(name: String? = nil, teamID: String? = nil, teamName: String? = nil,
                applicationIdentifier: String? = nil, expirationDate: Date? = nil,
                entitlements: [String: PlistValue] = [:], isExpired: Bool? = nil,
                platforms: [String] = []) {
        self.name = name
        self.teamID = teamID
        self.teamName = teamName
        self.applicationIdentifier = applicationIdentifier
        self.expirationDate = expirationDate
        self.entitlements = entitlements
        self.isExpired = isExpired
        self.platforms = platforms
    }
}

/// One Mach-O binary inside the IPA.
public struct BinaryInfo: Codable, Hashable, Sendable {
    /// Path relative to the IPA root, e.g. `Payload/Foo.app/Foo`.
    public var path: String
    public var architectures: [String]
    public var isExecutable: Bool
    public var isNestedCode: Bool
    public var hasCodeSignature: Bool
    public var signedEntitlements: [String: PlistValue]
    /// CodeDirectory identifier of the preferred signature (the signer name).
    public var signerIdentifier: String?
    /// Every distinct CodeDirectory identifier found in the binary.
    public var signerIdentifiers: [String]

    public init(path: String, architectures: [String] = [], isExecutable: Bool = false,
                isNestedCode: Bool = false, hasCodeSignature: Bool = false,
                signedEntitlements: [String: PlistValue] = [:],
                signerIdentifier: String? = nil, signerIdentifiers: [String] = []) {
        self.path = path
        self.architectures = architectures
        self.isExecutable = isExecutable
        self.isNestedCode = isNestedCode
        self.hasCodeSignature = hasCodeSignature
        self.signedEntitlements = signedEntitlements
        self.signerIdentifier = signerIdentifier
        self.signerIdentifiers = signerIdentifiers
    }
}

public struct AppExtensionInfo: Codable, Hashable, Sendable {
    public var path: String
    public var bundleIdentifier: String?
    public var extensionPoint: String?
    public var executable: String?

    public init(path: String, bundleIdentifier: String? = nil, extensionPoint: String? = nil, executable: String? = nil) {
        self.path = path
        self.bundleIdentifier = bundleIdentifier
        self.extensionPoint = extensionPoint
        self.executable = executable
    }
}

/// Result of inspecting an IPA before any install attempt.
public struct IPAInspection: Codable, Hashable, Sendable {
    public var ipaPath: String
    public var sha256: String
    /// e.g. `Payload/Foo.app`
    public var appBundlePath: String?
    public var bundleIdentifier: String?
    public var displayName: String?
    public var shortVersion: String?
    public var buildVersion: String?
    public var minimumOSVersion: String?
    public var mainExecutable: String?
    /// All Mach-O binaries found, main executable included.
    public var binaries: [BinaryInfo]
    public var extensions: [AppExtensionInfo]
    /// Entitlements the main app was signed with (requested).
    public var entitlements: [String: PlistValue]
    /// Entitlements of each extension, keyed by extension bundle path.
    public var extensionEntitlements: [String: [String: PlistValue]]
    public var provisioning: ProvisioningInfo?
    /// True when binaries carry more than one distinct signer. A likely failure cause.
    public var multipleSigners: Bool
    public var warnings: [String]
    public var errors: [String]
    public var inspectedAt: Date

    public init(ipaPath: String, sha256: String, appBundlePath: String? = nil,
                bundleIdentifier: String? = nil, displayName: String? = nil,
                shortVersion: String? = nil, buildVersion: String? = nil,
                minimumOSVersion: String? = nil, mainExecutable: String? = nil,
                binaries: [BinaryInfo] = [], extensions: [AppExtensionInfo] = [],
                entitlements: [String: PlistValue] = [:],
                extensionEntitlements: [String: [String: PlistValue]] = [:],
                provisioning: ProvisioningInfo? = nil, multipleSigners: Bool = false,
                warnings: [String] = [], errors: [String] = [],
                inspectedAt: Date = Date()) {
        self.ipaPath = ipaPath
        self.sha256 = sha256
        self.appBundlePath = appBundlePath
        self.bundleIdentifier = bundleIdentifier
        self.displayName = displayName
        self.shortVersion = shortVersion
        self.buildVersion = buildVersion
        self.minimumOSVersion = minimumOSVersion
        self.mainExecutable = mainExecutable
        self.binaries = binaries
        self.extensions = extensions
        self.entitlements = entitlements
        self.extensionEntitlements = extensionEntitlements
        self.provisioning = provisioning
        self.multipleSigners = multipleSigners
        self.warnings = warnings
        self.errors = errors
        self.inspectedAt = inspectedAt
    }

    /// Nested binaries: executable Mach-O files other than the main executable.
    /// Frameworks, dylibs, app extensions and embedded helpers count.
    public var nestedBinaries: [BinaryInfo] {
        binaries.filter { $0.isNestedCode }
    }
}

// MARK: - Entitlements comparison

/// What the IPA asked for, and what the chosen install path will grant it.
public struct EntitlementComparison: Codable, Hashable, Sendable {
    public var requested: [String: PlistValue]
    public var granted: [String: PlistValue]

    public init(requested: [String: PlistValue], granted: [String: PlistValue]) {
        self.requested = requested
        self.granted = granted
    }

    public var dropped: [String: PlistValue] {
        requested.filter { key, value in granted[key] != value }
    }

    public var added: [String: PlistValue] {
        granted.filter { key, value in requested[key] != value }
    }
}

// MARK: - Queue

public struct QueueItem: Codable, Hashable, Identifiable, Sendable {
    public var id: UUID
    public var ipaPath: String
    public var appName: String?
    public var bundleIdentifier: String?
    public var status: QueueStatus
    public var attempts: Int
    public var lastError: String?
    public var createdAt: Date
    public var updatedAt: Date
    public var outcome: InstallOutcome?
    public var usedPath: InstallPath?
    public var logFile: String?

    public init(id: UUID = UUID(), ipaPath: String, appName: String? = nil,
                bundleIdentifier: String? = nil, status: QueueStatus = .queued,
                attempts: Int = 0, lastError: String? = nil, createdAt: Date = Date(),
                updatedAt: Date = Date(), outcome: InstallOutcome? = nil,
                usedPath: InstallPath? = nil, logFile: String? = nil) {
        self.id = id
        self.ipaPath = ipaPath
        self.appName = appName
        self.bundleIdentifier = bundleIdentifier
        self.status = status
        self.attempts = attempts
        self.lastError = lastError
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.outcome = outcome
        self.usedPath = usedPath
        self.logFile = logFile
    }

    public var canRetry: Bool {
        status == .failed || status == .cancelled
    }
}

// MARK: - Snapshots and swaps

/// Recorded before an install so the user can see what changed or remove cleanly.
public struct InstallSnapshot: Codable, Hashable, Identifiable, Sendable {
    public var id: UUID
    public var date: Date
    public var appDisplayName: String
    public var bundleIdentifier: String?
    public var installedAppPath: String?
    public var dataContainerPath: String?
    public var existedBefore: Bool

    public init(id: UUID = UUID(), date: Date = Date(), appDisplayName: String,
                bundleIdentifier: String? = nil, installedAppPath: String? = nil,
                dataContainerPath: String? = nil, existedBefore: Bool) {
        self.id = id
        self.date = date
        self.appDisplayName = appDisplayName
        self.bundleIdentifier = bundleIdentifier
        self.installedAppPath = installedAppPath
        self.dataContainerPath = dataContainerPath
        self.existedBefore = existedBefore
    }
}

public enum SwapState: String, Codable, Sendable {
    case active
    case restored
    case failed
}

/// One system-app replacement. The original bundle is backed up first.
public struct SwapRecord: Codable, Hashable, Identifiable, Sendable {
    public var id: UUID
    public var targetBundleID: String
    public var targetAppPath: String
    public var originalVersion: String?
    public var backupPath: String
    public var backupDate: Date
    public var installedBundleID: String
    public var installedVersion: String?
    public var state: SwapState
    /// Checksum of the replacement IPA that was swapped in.
    public var replacementSHA256: String?

    public init(id: UUID = UUID(), targetBundleID: String, targetAppPath: String,
                originalVersion: String? = nil, backupPath: String, backupDate: Date = Date(),
                installedBundleID: String, installedVersion: String? = nil,
                state: SwapState = .active, replacementSHA256: String? = nil) {
        self.id = id
        self.targetBundleID = targetBundleID
        self.targetAppPath = targetAppPath
        self.originalVersion = originalVersion
        self.backupPath = backupPath
        self.backupDate = backupDate
        self.installedBundleID = installedBundleID
        self.installedVersion = installedVersion
        self.state = state
        self.replacementSHA256 = replacementSHA256
    }
}

// MARK: - Environment

/// Facts about the device that go into every attempt log.
public struct EnvironmentInfo: Codable, Hashable, Sendable {
    public var appVersion: String
    public var systemName: String
    public var systemVersion: String
    public var deviceModel: String
    public var machineIdentifier: String
    public var jailbreakRootExists: Bool
    public var jailbreakRoot: String
    public var hostName: String
    public var locale: String
    public var timeZone: String

    public init(appVersion: String, systemName: String, systemVersion: String,
                deviceModel: String, machineIdentifier: String,
                jailbreakRootExists: Bool, jailbreakRoot: String = "/var/jb",
                hostName: String = "", locale: String = "", timeZone: String = "") {
        self.appVersion = appVersion
        self.systemName = systemName
        self.systemVersion = systemVersion
        self.deviceModel = deviceModel
        self.machineIdentifier = machineIdentifier
        self.jailbreakRootExists = jailbreakRootExists
        self.jailbreakRoot = jailbreakRoot
        self.hostName = hostName
        self.locale = locale
        self.timeZone = timeZone
    }
}

// MARK: - Repo browsing

/// One downloadable app from a repo.
public struct RepoApp: Codable, Hashable, Identifiable, Sendable {
    public var id: String { "\(repoName ?? "")|\(downloadURL.absoluteString)" }
    public var name: String
    public var bundleIdentifier: String?
    public var version: String?
    public var versionDescription: String?
    public var iconURL: URL?
    public var downloadURL: URL
    public var sizeBytes: Int?
    public var repoName: String?
    public var localizedDescription: String?
    public var developerName: String?
    public var minimumOSVersion: String?
    public var screenshotURLs: [URL]

    public init(name: String, bundleIdentifier: String? = nil, version: String? = nil,
                versionDescription: String? = nil, iconURL: URL? = nil,
                downloadURL: URL, sizeBytes: Int? = nil, repoName: String? = nil,
                localizedDescription: String? = nil, developerName: String? = nil,
                minimumOSVersion: String? = nil, screenshotURLs: [URL] = []) {
        self.name = name
        self.bundleIdentifier = bundleIdentifier
        self.version = version
        self.versionDescription = versionDescription
        self.iconURL = iconURL
        self.downloadURL = downloadURL
        self.sizeBytes = sizeBytes
        self.repoName = repoName
        self.localizedDescription = localizedDescription
        self.developerName = developerName
        self.minimumOSVersion = minimumOSVersion
        self.screenshotURLs = screenshotURLs
    }
}

/// A configured app repo.
public struct RepoSource: Codable, Hashable, Identifiable, Sendable {
    public var id: UUID
    public var name: String
    public var url: URL
    public var kind: RepoKind

    public init(id: UUID = UUID(), name: String, url: URL, kind: RepoKind = .auto) {
        self.id = id
        self.name = name
        self.url = url
        self.kind = kind
    }
}

public enum RepoKind: String, Codable, Sendable {
    case auto
    case altstore
    case trollstore
    case lanternJSON
}

// MARK: - App settings

public struct AppSettings: Codable, Hashable, Sendable {
    /// Extra repos the user added. Built-in defaults live in RepoBrowser.
    public var repos: [RepoSource]
    /// Max total log bytes kept on disk.
    public var maxLogBytes: Int64
    /// Max bytes for one attempt log file before it is truncated/rotated.
    public var maxAttemptLogBytes: Int64
    /// Default target for system-app replacement. Tips by default.
    public var defaultSwapTargetBundleID: String
    /// Optional phone-local staging folder that helpers can read.
    public var stagingDirectory: String

    public init(repos: [RepoSource] = [], maxLogBytes: Int64 = 20 * 1024 * 1024,
                maxAttemptLogBytes: Int64 = 2 * 1024 * 1024,
                defaultSwapTargetBundleID: String = "com.apple.tips",
                stagingDirectory: String = "") {
        self.repos = repos
        self.maxLogBytes = maxLogBytes
        self.maxAttemptLogBytes = maxAttemptLogBytes
        self.defaultSwapTargetBundleID = defaultSwapTargetBundleID
        self.stagingDirectory = stagingDirectory
    }
}
