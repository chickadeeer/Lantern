import Foundation

// MARK: - Log event model

/// Event kind names used in the JSON lines log.
public enum LogKind {
    public static let attemptStarted = "attempt_started"
    public static let environment = "environment"
    public static let pathChosen = "path_chosen"
    public static let step = "step"
    public static let entitlements = "entitlements"
    public static let crashReport = "crash_report"
    public static let outcome = "outcome"
    public static let note = "note"
    public static let manifest = "manifest"
    public static let attemptBoundary = "attempt_boundary"
}

/// One JSON line in an attempt log file.
public struct LogEvent: Codable, Hashable, Sendable {
    public var timestamp: Date
    public var kind: String
    public var message: String?
    public var fields: [String: String]

    public init(timestamp: Date = Date(), kind: String, message: String? = nil,
                fields: [String: String] = [:]) {
        self.timestamp = timestamp
        self.kind = kind
        self.message = message
        self.fields = fields
    }
}

/// Handle to one attempt's log file.
public struct AttemptLogHandle: Hashable, Sendable {
    public let id: String
    public let fileURL: URL

    public init(id: String, fileURL: URL) {
        self.id = id
        self.fileURL = fileURL
    }
}

/// Summary parsed from an attempt log file.
public struct AttemptLogSummary: Codable, Hashable, Identifiable, Sendable {
    public var id: String
    public var fileURL: URL
    public var startedAt: Date?
    public var ipaPath: String?
    public var sha256: String?
    public var appName: String?
    public var outcome: String?
    public var usedPath: String?
    public var byteSize: Int64

    public init(id: String, fileURL: URL, startedAt: Date? = nil, ipaPath: String? = nil,
                sha256: String? = nil, appName: String? = nil, outcome: String? = nil,
                usedPath: String? = nil, byteSize: Int64 = 0) {
        self.id = id
        self.fileURL = fileURL
        self.startedAt = startedAt
        self.ipaPath = ipaPath
        self.sha256 = sha256
        self.appName = appName
        self.outcome = outcome
        self.usedPath = usedPath
        self.byteSize = byteSize
    }
}

// MARK: - Log store

/// Writes one JSON-lines file per install attempt, caps disk use, and exports
/// every attempt into one shareable file.
///
/// Not thread-safe. Call it from one actor (the install queue) at a time.
public final class LogStore {
    public let directory: URL
    public let maxTotalBytes: Int64
    public let maxAttemptLogBytes: Int64

    /// Handles whose files already reached the per-file cap.
    private var cappedHandles: Set<String> = []

    /// Shared coders. Sorted keys keep lines stable and diffable.
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init(directory: URL, maxTotalBytes: Int64 = 20 * 1024 * 1024,
                maxAttemptLogBytes: Int64 = 2 * 1024 * 1024) {
        self.directory = directory
        self.maxTotalBytes = maxTotalBytes
        self.maxAttemptLogBytes = maxAttemptLogBytes
        self.encoder = LogStore.makeEncoder()
        self.decoder = LogStore.makeDecoder()
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    // MARK: Coding helpers

    static func makeDateFormatter() -> ISO8601DateFormatter {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        f.timeZone = TimeZone(identifier: "UTC")
        return f
    }

    static func makeEncoder() -> JSONEncoder {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        e.dateEncodingStrategy = .custom { date, encoder in
            var c = encoder.singleValueContainer()
            try c.encode(makeDateFormatter().string(from: date))
        }
        return e
    }

    static func makeDecoder() -> JSONDecoder {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { decoder in
            let c = try decoder.singleValueContainer()
            let s = try c.decode(String.self)
            let f = makeDateFormatter()
            if let date = f.date(from: s) { return date }
            f.formatOptions = [.withInternetDateTime]
            if let date = f.date(from: s) { return date }
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "Bad date: \(s)")
        }
        return d
    }

    private static func utcStamp(_ date: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = TimeZone(identifier: "UTC")
        f.dateFormat = "yyyyMMdd-HHmmss"
        return f.string(from: date)
    }

    private func encodeLine(_ event: LogEvent) throws -> Data {
        var data = try encoder.encode(event)
        data.append(0x0A) // newline
        return data
    }

    private func jsonString<T: Encodable>(_ value: T) -> String {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        e.dateEncodingStrategy = .iso8601
        guard let data = try? e.encode(value), let s = String(data: data, encoding: .utf8) else {
            return ""
        }
        return s
    }

    private func fileSize(_ url: URL) -> Int64 {
        let values = try? url.resourceValues(forKeys: [.fileSizeKey])
        return Int64(values?.fileSize ?? 0)
    }

    private func appendRaw(_ data: Data, to url: URL) throws {
        if !FileManager.default.fileExists(atPath: url.path) {
            try data.write(to: url, options: .atomic)
            return
        }
        let fh = try FileHandle(forWritingTo: url)
        defer { try? fh.close() }
        try fh.seekToEnd()
        try fh.write(contentsOf: data)
    }

    // MARK: Attempt lifecycle

    /// Creates a fresh attempt file and writes the header and environment events.
    public func startAttempt(ipaPath: String, sha256: String, environment: EnvironmentInfo,
                             appName: String? = nil, bundleIdentifier: String? = nil) throws -> AttemptLogHandle {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let now = Date()
        // Short random suffix so two attempts in the same second never share a file.
        let suffix = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(6)).lowercased()
        let id = "\(Self.utcStamp(now))-\(suffix)"
        let url = directory.appendingPathComponent("attempt-\(id).jsonl")
        let handle = AttemptLogHandle(id: id, fileURL: url)
        cappedHandles.remove(id)

        var fields: [String: String] = [
            "attemptId": id,
            "ipaPath": ipaPath,
            "sha256": sha256,
            "logFile": url.path,
        ]
        if let appName { fields["appName"] = appName }
        if let bundleIdentifier { fields["bundleIdentifier"] = bundleIdentifier }
        let started = LogEvent(timestamp: now, kind: LogKind.attemptStarted,
                               message: "Install attempt started", fields: fields)
        try appendRaw(try encodeLine(started), to: url)

        var envFields: [String: String] = [
            "environment": jsonString(environment),
            "appVersion": environment.appVersion,
            "systemName": environment.systemName,
            "systemVersion": environment.systemVersion,
            "deviceModel": environment.deviceModel,
            "machineIdentifier": environment.machineIdentifier,
            "jailbreakRootExists": environment.jailbreakRootExists ? "true" : "false",
            "jailbreakRoot": environment.jailbreakRoot,
            "hostName": environment.hostName,
            "locale": environment.locale,
            "timeZone": environment.timeZone,
        ]
        envFields = envFields.filter { !$0.value.isEmpty }
        let env = LogEvent(timestamp: now, kind: LogKind.environment,
                           message: "Environment snapshot", fields: envFields)
        try appendRaw(try encodeLine(env), to: url)
        return handle
    }

    /// Creates a fresh attempt file for a non-IPA attempt (for example the
    /// Tips takeover kernel step). Same JSON-lines format as an install log.
    public func startCustomAttempt(inputPath: String, label: String, sha256: String,
                                   environment: EnvironmentInfo, appName: String? = nil,
                                   bundleIdentifier: String? = nil) throws -> AttemptLogHandle {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let now = Date()
        let suffix = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(6)).lowercased()
        let id = "\(Self.utcStamp(now))-\(suffix)"
        let url = directory.appendingPathComponent("attempt-\(id).jsonl")
        let handle = AttemptLogHandle(id: id, fileURL: url)
        cappedHandles.remove(id)

        var fields: [String: String] = [
            "attemptId": id,
            "inputPath": inputPath,
            "label": label,
            "sha256": sha256,
            "logFile": url.path,
        ]
        if let appName { fields["appName"] = appName }
        if let bundleIdentifier { fields["bundleIdentifier"] = bundleIdentifier }
        let started = LogEvent(timestamp: now, kind: LogKind.attemptStarted,
                               message: "\(label) attempt started", fields: fields)
        try appendRaw(try encodeLine(started), to: url)

        var envFields: [String: String] = [
            "environment": jsonString(environment),
            "appVersion": environment.appVersion,
            "systemName": environment.systemName,
            "systemVersion": environment.systemVersion,
            "deviceModel": environment.deviceModel,
            "machineIdentifier": environment.machineIdentifier,
            "jailbreakRootExists": environment.jailbreakRootExists ? "true" : "false",
            "jailbreakRoot": environment.jailbreakRoot,
            "hostName": environment.hostName,
            "locale": environment.locale,
            "timeZone": environment.timeZone,
        ]
        envFields = envFields.filter { !$0.value.isEmpty }
        let env = LogEvent(timestamp: now, kind: LogKind.environment,
                           message: "Environment snapshot", fields: envFields)
        try appendRaw(try encodeLine(env), to: url)
        return handle
    }

    /// Appends one event as a compact JSON line. Respects the per-file cap.
    public func append(_ event: LogEvent, to handle: AttemptLogHandle) throws {
        if cappedHandles.contains(handle.id) { return }
        let data = try encodeLine(event)
        let current = fileSize(handle.fileURL)
        if current + Int64(data.count) > maxAttemptLogBytes {
            cappedHandles.insert(handle.id)
            // Write one note if it fits. Never split an event, never exceed the cap.
            let note = LogEvent(kind: LogKind.note,
                                message: "Per-file log cap reached (\(maxAttemptLogBytes) bytes); further events are not written to this file.",
                                fields: ["capBytes": String(maxAttemptLogBytes)])
            if let noteData = try? encodeLine(note), current + Int64(noteData.count) <= maxAttemptLogBytes {
                try appendRaw(noteData, to: handle.fileURL)
            }
            return
        }
        try appendRaw(data, to: handle.fileURL)
    }

    // MARK: Convenience events

    public func logStep(_ handle: AttemptLogHandle, name: String, exitCode: Int32?,
                        errorText: String?, durationMs: Int?, extra: [String: String] = [:]) {
        var fields = extra
        fields["step"] = name
        if let exitCode { fields["exitCode"] = String(exitCode) }
        if let errorText, !errorText.isEmpty { fields["errorText"] = errorText }
        if let durationMs { fields["durationMs"] = String(durationMs) }
        let event = LogEvent(kind: LogKind.step, message: errorText, fields: fields)
        try? append(event, to: handle)
    }

    public func logPathChosen(_ handle: AttemptLogHandle, path: InstallPath, reason: String) {
        let event = LogEvent(kind: LogKind.pathChosen, message: reason,
                             fields: ["path": path.rawValue, "reason": reason])
        try? append(event, to: handle)
    }

    public func logEntitlements(_ handle: AttemptLogHandle, comparison: EntitlementComparison) {
        let dropped = comparison.dropped.keys.sorted()
        let added = comparison.added.keys.sorted()
        let fields: [String: String] = [
            "requested": jsonString(comparison.requested),
            "granted": jsonString(comparison.granted),
            "dropped": dropped.joined(separator: ","),
            "added": added.joined(separator: ","),
            "requestedCount": String(comparison.requested.count),
            "grantedCount": String(comparison.granted.count),
        ]
        let event = LogEvent(kind: LogKind.entitlements,
                             message: dropped.isEmpty ? "No entitlements dropped" : "Dropped: \(dropped.joined(separator: ", "))",
                             fields: fields)
        try? append(event, to: handle)
    }

    public func logCrashReports(_ handle: AttemptLogHandle, paths: [String]) {
        let event = LogEvent(kind: LogKind.crashReport,
                             message: paths.isEmpty ? "No matching crash or panic report" : "Matching reports: \(paths.count)",
                             fields: ["paths": jsonString(paths), "count": String(paths.count)])
        try? append(event, to: handle)
    }

    public func logOutcome(_ handle: AttemptLogHandle, outcome: InstallOutcome, summary: String) {
        let event = LogEvent(kind: LogKind.outcome, message: summary,
                             fields: ["outcome": outcome.rawValue, "summary": summary])
        try? append(event, to: handle)
    }

    // MARK: Reading

    private func attemptFiles() -> [URL] {
        let fm = FileManager.default
        guard let urls = try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: [.contentModificationDateKey, .fileSizeKey, .creationDateKey],
                                                     options: [.skipsHiddenFiles]) else { return [] }
        return urls.filter { $0.lastPathComponent.hasPrefix("attempt-") && $0.pathExtension == "jsonl" }
    }

    /// Parses one attempt file. Malformed lines are skipped.
    public func events(inFileAt url: URL) -> [LogEvent] {
        guard let text = try? String(contentsOf: url, encoding: .utf8) else { return [] }
        var out: [LogEvent] = []
        for line in text.split(separator: "\n", omittingEmptySubsequences: true) {
            if let event = try? decoder.decode(LogEvent.self, from: Data(line.utf8)) {
                out.append(event)
            }
        }
        return out
    }

    public func events(for handle: AttemptLogHandle) throws -> [LogEvent] {
        events(inFileAt: handle.fileURL)
    }

    public func rawText(for fileURL: URL) throws -> String {
        try String(contentsOf: fileURL, encoding: .utf8)
    }

    /// Lists all attempts, newest first.
    public func listAttempts() -> [AttemptLogSummary] {
        let fm = FileManager.default
        var summaries: [AttemptLogSummary] = []
        for url in attemptFiles() {
            let events = events(inFileAt: url)
            let started = events.first { $0.kind == LogKind.attemptStarted }
            let outcome = events.last { $0.kind == LogKind.outcome }
            let chosen = events.last { $0.kind == LogKind.pathChosen }
            let fileName = url.deletingPathExtension().lastPathComponent
            let id = started?.fields["attemptId"] ?? String(fileName.dropFirst("attempt-".count))
            let attrs = try? fm.attributesOfItem(atPath: url.path)
            let size = (attrs?[.size] as? NSNumber)?.int64Value ?? 0
            let modified = attrs?[.modificationDate] as? Date
            summaries.append(AttemptLogSummary(
                id: id,
                fileURL: url,
                startedAt: started?.timestamp ?? modified,
                ipaPath: started?.fields["ipaPath"],
                sha256: started?.fields["sha256"],
                appName: started?.fields["appName"],
                outcome: outcome?.fields["outcome"],
                usedPath: chosen?.fields["path"],
                byteSize: size
            ))
        }
        return summaries.sorted { a, b in
            let da = a.startedAt ?? .distantPast
            let db = b.startedAt ?? .distantPast
            if da != db { return da > db }
            return a.id > b.id
        }
    }

    // MARK: Export

    /// Produces one shareable file with a manifest line and every attempt's raw lines.
    public func exportAll(to destinationDirectory: URL) throws -> URL {
        let fm = FileManager.default
        try fm.createDirectory(at: destinationDirectory, withIntermediateDirectories: true)
        let attempts = listAttempts()
        let stamp = Self.utcStamp(Date())
        let outURL = destinationDirectory.appendingPathComponent("lantern-logs-\(stamp).jsonl")
        var out = Data()
        let manifest = LogEvent(kind: LogKind.manifest,
                                message: "Lantern log export",
                                fields: ["attemptCount": String(attempts.count),
                                         "exportedAt": LogStore.makeDateFormatter().string(from: Date()),
                                         "format": "jsonl"])
        out.append(try encodeLine(manifest))
        for summary in attempts.reversed() {
            let boundary = LogEvent(kind: LogKind.attemptBoundary, message: "attempt-\(summary.id)",
                                    fields: ["attemptId": summary.id,
                                             "file": summary.fileURL.lastPathComponent,
                                             "outcome": summary.outcome ?? ""])
            out.append(try encodeLine(boundary))
            if let raw = try? String(contentsOf: summary.fileURL, encoding: .utf8) {
                let trimmed = raw.hasSuffix("\n") ? raw : raw + "\n"
                out.append(Data(trimmed.utf8))
            }
        }
        try out.write(to: outURL, options: .atomic)
        return outURL
    }

    // MARK: Prune / delete

    /// Deletes the oldest attempt files until total size is under `maxTotalBytes`.
    public func prune() throws {
        let fm = FileManager.default
        let files = attemptFiles()
        var entries: [(url: URL, date: Date, size: Int64)] = []
        for url in files {
            let attrs = try? fm.attributesOfItem(atPath: url.path)
            let size = (attrs?[.size] as? NSNumber)?.int64Value ?? 0
            let date = (attrs?[.creationDate] as? Date) ?? (attrs?[.modificationDate] as? Date) ?? .distantPast
            entries.append((url, date, size))
        }
        var total = entries.reduce(Int64(0)) { $0 + $1.size }
        // Oldest first.
        entries.sort { $0.date < $1.date }
        for entry in entries {
            if total <= maxTotalBytes { break }
            try? fm.removeItem(at: entry.url)
            cappedHandles.remove(entry.url.deletingPathExtension().lastPathComponent
                .replacingOccurrences(of: "attempt-", with: ""))
            total -= entry.size
        }
        // Remove zero-byte temp files left behind.
        if let leftovers = try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: [.fileSizeKey]) {
            for url in leftovers {
                let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
                let name = url.lastPathComponent
                if size == 0 && (name.hasSuffix(".tmp") || name.hasSuffix(".jsonl")) {
                    try? fm.removeItem(at: url)
                }
            }
        }
    }

    public func deleteAttempt(_ summary: AttemptLogSummary) throws {
        try FileManager.default.removeItem(at: summary.fileURL)
        cappedHandles.remove(summary.id)
    }
}
