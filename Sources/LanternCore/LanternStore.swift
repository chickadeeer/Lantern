import Foundation

/// Small JSON-file persistence for settings, the queue, snapshots, swaps and
/// entitlement overrides. One file per collection inside the state folder.
public final class LanternStore {
    public let directory: URL
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init(directory: URL = AppPaths.state) {
        self.directory = directory
        encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    private func url(_ name: String) -> URL {
        directory.appendingPathComponent("\(name).json")
    }

    public func load<T: Decodable>(_ type: T.Type, from name: String, default defaultValue: T) -> T {
        guard let data = try? Data(contentsOf: url(name)),
              let value = try? decoder.decode(T.self, from: data) else { return defaultValue }
        return value
    }

    @discardableResult
    public func save<T: Encodable>(_ value: T, to name: String) -> Bool {
        guard let data = try? encoder.encode(value) else { return false }
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            try data.write(to: url(name), options: .atomic)
            return true
        } catch {
            return false
        }
    }

    // MARK: Typed accessors

    public var settings: AppSettings {
        get { load(AppSettings.self, from: "settings", default: AppSettings()) }
        set { save(newValue, to: "settings") }
    }

    public var queue: [QueueItem] {
        get { load([QueueItem].self, from: "queue", default: []) }
        set { save(newValue, to: "queue") }
    }

    public var snapshots: [InstallSnapshot] {
        get { load([InstallSnapshot].self, from: "snapshots", default: []) }
        set { save(newValue, to: "snapshots") }
    }

    public var swaps: [SwapRecord] {
        get { load([SwapRecord].self, from: "swaps", default: []) }
        set { save(newValue, to: "swaps") }
    }

    /// Entitlement overrides, keyed by bundle ID.
    public var entitlementOverrides: [String: [String: PlistValue]] {
        get { load([String: [String: PlistValue]].self, from: "entitlement-overrides", default: [:]) }
        set { save(newValue, to: "entitlement-overrides") }
    }

    public var repos: [RepoSource] {
        get { load([RepoSource].self, from: "repos", default: []) }
        set { save(newValue, to: "repos") }
    }
}
