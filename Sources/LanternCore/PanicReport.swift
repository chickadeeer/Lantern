import Foundation

public enum PanicKind: String, Codable, Sendable {
    case panic
    case crash
    case jetsam
    case unknown
}

/// One crash, panic or jetsam report file found on disk.
public struct PanicReport: Codable, Hashable, Identifiable, Sendable {
    public var id: String { path }
    public var path: String
    public var fileName: String
    public var modifiedAt: Date?
    public var kind: PanicKind
    public var summary: String
    public var rawExcerpt: String

    public init(path: String, fileName: String, modifiedAt: Date? = nil,
                kind: PanicKind = .unknown, summary: String = "", rawExcerpt: String = "") {
        self.path = path
        self.fileName = fileName
        self.modifiedAt = modifiedAt
        self.kind = kind
        self.summary = summary
        self.rawExcerpt = rawExcerpt
    }
}

/// Finds kernel panic, crash and jetsam reports that a sandboxed app can read.
public enum PanicLogScanner {
    private static let maxReadBytes = 64 * 1024
    private static let excerptLimit = 500

    /// Candidate report folders on iOS. Some do not exist or are unreadable
    /// from the app sandbox; the scanner skips those.
    public static func defaultSearchDirectories() -> [URL] {
        let paths = [
            "/private/var/mobile/Library/Logs/CrashReporter/Panics",
            "/private/var/mobile/Library/Logs/CrashReporter",
            "/private/var/mobile/Library/Logs/CrashReporter/Retired",
            "/private/var/mobile/Library/DiagnosticReports",
            "/var/mobile/Library/Logs/CrashReporter/Panics",
            "/var/mobile/Library/Logs/CrashReporter",
            "/var/mobile/Library/Logs/CrashReporter/Retired",
            "/var/mobile/Library/DiagnosticReports",
        ]
        return paths.map { URL(fileURLWithPath: $0, isDirectory: true) }
    }

    /// Tells the UI which candidate folders can actually be read.
    public static func searchableDirectories() -> [(path: String, readable: Bool)] {
        let fm = FileManager.default
        return defaultSearchDirectories().map { url in
            var isDir: ObjCBool = false
            let exists = fm.fileExists(atPath: url.path, isDirectory: &isDir)
            let readable = exists && isDir.boolValue && fm.isReadableFile(atPath: url.path)
            return (url.path, readable)
        }
    }

    /// Scans folders for report files. Unreadable folders and files are skipped.
    public static func scan(directories: [URL] = defaultSearchDirectories()) -> [PanicReport] {
        let fm = FileManager.default
        var seen = Set<String>()
        var reports: [PanicReport] = []
        for dir in directories {
            guard let urls = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: [.contentModificationDateKey], options: [.skipsHiddenFiles]) else {
                continue
            }
            for url in urls {
                let ext = url.pathExtension.lowercased()
                guard ["ips", "panic", "plist"].contains(ext) else { continue }
                // CrashReporter holds crash and panic .ips reports under many names
                // (SpringBoard-..., panic-full-..., JetsamEvent-...), so accept any .ips
                // in these folders. Other extensions must look like a report by name.
                if ext != "ips" {
                    let lower = url.lastPathComponent.lowercased()
                    guard lower.contains("panic") || lower.contains("crash") || lower.contains("jetsam") || lower.contains("resetcounter") else { continue }
                }
                guard !seen.contains(url.path) else { continue }
                guard let report = parseReport(at: url) else { continue }
                seen.insert(url.path)
                reports.append(report)
            }
        }
        return reports.sorted { ($0.modifiedAt ?? .distantPast) > ($1.modifiedAt ?? .distantPast) }
    }

    /// Parses a single report file. Returns nil when the file cannot be read.
    public static func parseReport(at url: URL) -> PanicReport? {
        let fm = FileManager.default
        guard fm.isReadableFile(atPath: url.path) else { return nil }
        guard let fh = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? fh.close() }
        let data = (try? fh.read(upToCount: maxReadBytes)) ?? Data()
        guard !data.isEmpty || fm.fileExists(atPath: url.path) else { return nil }
        let text = String(decoding: data, as: UTF8.self)
        let attrs = try? fm.attributesOfItem(atPath: url.path)
        let modified = attrs?[.modificationDate] as? Date
        let name = url.lastPathComponent
        let lower = name.lowercased()

        var fields: [String: String] = [:]
        // .ips files: first line is a JSON header, the rest is usually a JSON body.
        if url.pathExtension.lowercased() == "ips", let firstLine = text.split(separator: "\n", maxSplits: 1, omittingEmptySubsequences: true).first {
            if let headerData = try? JSONSerialization.jsonObject(with: Data(firstLine.utf8)) as? [String: Any] {
                for (k, v) in headerData {
                    fields[k] = String(describing: v)
                }
            }
        }
        // Try to read panicString / bug_type from JSON or plist content.
        if let panicString = extractPanicString(from: text) {
            fields["panicString"] = panicString
        }
        if let bugType = extractString(from: text, key: "bug_type") {
            fields["bug_type"] = bugType
        }

        var kind: PanicKind = .unknown
        if lower.contains("panic") { kind = .panic }
        else if lower.contains("jetsam") { kind = .jetsam }
        else if lower.contains("crash") { kind = .crash }
        let joined = fields.values.joined(separator: " ").lowercased()
        if kind == .unknown {
            if joined.contains("panic") || name.lowercased().contains("resetcounter") { kind = .panic }
            else if joined.contains("jetsam") { kind = .jetsam }
            else if joined.contains("bug_type") || lower.contains("ips") { kind = .crash }
        }

        let panicString = fields["panicString"] ?? extractFirstLine(from: text)
        var summaryParts: [String] = []
        summaryParts.append(kind.rawValue.uppercased())
        if let e = extractString(from: text, key: "bug_type") ?? fields["bug_type"] {
            summaryParts.append("bug_type \(e)")
        }
        if !panicString.isEmpty {
            summaryParts.append(panicString.replacingOccurrences(of: "\n", with: " "))
        }
        let summary = summaryParts.joined(separator: " — ")
        let excerpt = String(text.prefix(excerptLimit))
        return PanicReport(path: url.path, fileName: name, modifiedAt: modified,
                           kind: kind, summary: summary, rawExcerpt: excerpt)
    }

    /// Reports modified within +/- `window` seconds around `date`.
    public static func reports(around date: Date, window: TimeInterval, in reports: [PanicReport]) -> [PanicReport] {
        reports.filter { report in
            guard let m = report.modifiedAt else { return false }
            return abs(m.timeIntervalSince(date)) <= window
        }
    }

    // MARK: Parsing helpers

    private static func extractFirstLine(from text: String) -> String {
        String(text.prefix { $0 != "\n" && $0 != "\r" }).trimmingCharacters(in: .whitespaces)
    }

    private static func extractPanicString(from text: String) -> String? {
        // JSON body style: "panicString" : "...."
        if let value = extractJSONStringValue(in: text, key: "panicString") {
            return value
        }
        // Plist style: <key>panicString</key><string>....</string>
        if let value = extractPlistStringValue(in: text, key: "panicString") {
            return value
        }
        return nil
    }

    private static func extractString(from text: String, key: String) -> String? {
        extractJSONStringValue(in: text, key: key) ?? extractPlistStringValue(in: text, key: key)
    }

    private static func extractJSONStringValue(in text: String, key: String) -> String? {
        let pattern = "\"\(key)\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\""
        guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else { return nil }
        let ns = text as NSString
        guard let match = regex.firstMatch(in: text, options: [], range: NSRange(location: 0, length: ns.length)),
              match.numberOfRanges > 1 else { return nil }
        let raw = ns.substring(with: match.range(at: 1))
        // Unescape common sequences without a full JSON parse.
        let data = Data("\"\(raw)\"".utf8)
        if let decoded = try? JSONSerialization.jsonObject(with: data, options: .fragmentsAllowed) as? String {
            return decoded
        }
        return raw
    }

    private static func extractPlistStringValue(in text: String, key: String) -> String? {
        let pattern = "<key>\\s*\(NSRegularExpression.escapedPattern(for: key))\\s*</key>\\s*<string>([\\s\\S]*?)</string>"
        guard let regex = try? NSRegularExpression(pattern: pattern, options: []) else { return nil }
        let ns = text as NSString
        guard let match = regex.firstMatch(in: text, options: [], range: NSRange(location: 0, length: ns.length)),
              match.numberOfRanges > 1 else { return nil }
        return ns.substring(with: match.range(at: 1))
            .replacingOccurrences(of: "&lt;", with: "<")
            .replacingOccurrences(of: "&gt;", with: ">")
            .replacingOccurrences(of: "&amp;", with: "&")
    }
}
