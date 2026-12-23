#if canImport(SwiftUI) && canImport(UIKit)
import Foundation
import SwiftUI
import UniformTypeIdentifiers
import LanternCore

struct LocalIPA: Identifiable, Hashable {
    var id: String { url.path }
    var url: URL
    var name: String { url.deletingPathExtension().lastPathComponent }
}

struct ExportedFile: Identifiable {
    let id = UUID()
    let url: URL
}

struct DetectedTarget: Identifiable, Hashable {
    var id: String { bundleID }
    var bundleID: String
    var name: String
    var version: String?
    var kind: String = ""
    var isVictim: Bool = false
}

@MainActor
final class AppModel: ObservableObject {
    let store: LanternStore
    let logStore: LogStore

    @Published var importedIPAs: [LocalIPA] = []
    @Published var inspections: [String: IPAInspection] = [:]
    @Published var inspectionErrors: [String: String] = [:]
    @Published var queue: [QueueItem] = []
    @Published var snapshots: [InstallSnapshot] = []
    @Published var swaps: [SwapRecord] = []
    @Published var overrides: [String: [String: PlistValue]] = [:]
    @Published var repos: [RepoSource] = []
    @Published var repoApps: [UUID: [RepoApp]] = [:]
    @Published var repoErrors: [UUID: String] = [:]
    @Published var loadingRepos: Set<UUID> = []
    @Published var logSummaries: [AttemptLogSummary] = []
    @Published var panicReports: [PanicReport] = []
    @Published var targets: [DetectedTarget] = []
    @Published var isRunningQueue = false
    @Published var busyMessage: String?
    @Published var banner: String?
    @Published var helperStatus: String?
    @Published var exportFile: ExportedFile?

    /// Client for the bundled root helper. Nil when the helper is missing.
    private(set) var helperClient: HelperClient?

    init() {
        store = LanternStore(directory: AppPaths.state)
        logStore = LogStore(directory: AppPaths.logs)
        queue = store.queue
        snapshots = store.snapshots
        swaps = store.swaps
        overrides = store.entitlementOverrides
        repos = store.repos
        if repos.isEmpty {
            repos = RepoBrowser.builtInSources()
        }
    }

    // MARK: Startup and refresh

    /// Copies the bundled helper binaries into AppPaths.helpers and makes them
    /// executable. Called once at start; safe to call again.
    func ensureHelpers() {
        do {
            let helperURL = try HelperInstaller.installBundledHelpers()
            helperClient = HelperClient(helperURL: helperURL)
            helperStatus = nil
        } catch {
            helperClient = nil
            helperStatus = "Helper setup failed: \(error.localizedDescription)"
        }
    }

    func start() {
        ensureHelpers()
        refreshImports()
        refreshLogs()
        refreshPanicReports()
        refreshTargets()
        for repo in repos {
            Task { await fetch(repo) }
        }
    }

    func refreshImports() {
        let fm = FileManager.default
        let dir = AppPaths.documents.appendingPathComponent("Imports", isDirectory: true)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        let urls = (try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? []
        importedIPAs = urls.filter { $0.pathExtension.lowercased() == "ipa" }
            .sorted { $0.lastPathComponent.localizedCaseInsensitiveCompare($1.lastPathComponent) == .orderedAscending }
            .map { LocalIPA(url: $0) }
        for ipa in importedIPAs where inspections[ipa.id] == nil && inspectionErrors[ipa.id] == nil {
            inspect(ipa)
        }
    }

    func importFiles(_ urls: [URL]) {
        let fm = FileManager.default
        let dir = AppPaths.documents.appendingPathComponent("Imports", isDirectory: true)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        for url in urls {
            let dest = dir.appendingPathComponent(url.lastPathComponent)
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            if dest.path != url.path {
                do {
                    if fm.fileExists(atPath: dest.path) { try fm.removeItem(at: dest) }
                    try fm.copyItem(at: url, to: dest)
                } catch {
                    banner = "Import failed for \(url.lastPathComponent): \(error.localizedDescription)"
                }
            }
        }
        refreshImports()
    }

    func inspect(_ ipa: LocalIPA) {
        let url = ipa.url
        Task.detached(priority: .userInitiated) {
            do {
                let result = try IPAInspector.inspect(ipaURL: url)
                await MainActor.run {
                    self.inspections[ipa.id] = result
                    self.inspectionErrors[ipa.id] = nil
                }
            } catch {
                await MainActor.run {
                    self.inspectionErrors[ipa.id] = error.localizedDescription
                }
            }
        }
    }

    func refreshLogs() {
        logSummaries = logStore.listAttempts()
    }

    func refreshPanicReports() {
        let scanner = PanicLogScanner.self
        Task.detached(priority: .utility) {
            let reports = scanner.scan()
            await MainActor.run { self.panicReports = reports }
        }
    }

    func refreshTargets() {
        guard let helper = helperClient else {
            // No helper (for example a simulator/test build): try the direct folder scan.
            let manager = SwapManager()
            Task.detached(priority: .userInitiated) {
                let apps = manager.detectInstalledApps().map {
                    DetectedTarget(bundleID: $0.bundleID, name: $0.name, version: $0.version)
                }
                await MainActor.run { self.targets = apps }
            }
            return
        }
        Task.detached(priority: .userInitiated) {
            if let apps = try? helper.listApps() {
                let mapped = apps.map {
                    DetectedTarget(bundleID: $0.bundleID, name: $0.name,
                                   version: $0.version.isEmpty ? nil : $0.version,
                                   kind: $0.kind, isVictim: $0.isVictim)
                }
                await MainActor.run { self.targets = mapped }
            } else {
                await MainActor.run {
                    self.banner = "Could not list installed apps with the helper"
                }
            }
        }
    }

    // MARK: Entitlement overrides

    func overrideEntitlements(for bundleID: String) -> [String: PlistValue]? {
        overrides[bundleID]
    }

    func saveOverride(bundleID: String, entitlements: [String: PlistValue]) {
        overrides[bundleID] = entitlements
        store.entitlementOverrides = overrides
        banner = "Saved entitlement overrides for \(bundleID)"
    }

    func clearOverride(bundleID: String) {
        overrides.removeValue(forKey: bundleID)
        store.entitlementOverrides = overrides
    }

    // MARK: Queue and installs

    func enqueue(_ urls: [URL], appName: String? = nil, bundleIdentifier: String? = nil) {
        guard !urls.isEmpty else { return }
        for url in urls {
            let item = QueueItem(ipaPath: url.path, appName: appName, bundleIdentifier: bundleIdentifier)
            queue.append(item)
        }
        persistQueue()
        processQueue()
    }

    private func persistQueue() {
        store.queue = queue
    }

    private func updateItem(_ id: UUID, _ transform: (QueueItem) -> QueueItem) {
        guard let idx = queue.firstIndex(where: { $0.id == id }) else { return }
        queue[idx] = transform(queue[idx])
        persistQueue()
    }

    func retry(_ item: QueueItem) {
        updateItem(item.id) { QueueRunner.retry($0) }
        processQueue()
    }

    func cancel(_ item: QueueItem) {
        updateItem(item.id) { QueueRunner.cancel($0) }
    }

    func remove(_ item: QueueItem) {
        queue = QueueRunner.remove(item, from: queue)
        persistQueue()
    }

    func clearFinished() {
        queue.removeAll { $0.status == .succeeded || $0.status == .cancelled }
        persistQueue()
    }

    func processQueue() {
        guard !isRunningQueue else { return }
        guard let next = QueueRunner.nextQueued(in: queue) else { return }
        isRunningQueue = true
        let ipaURL = URL(fileURLWithPath: next.ipaPath)
        let cached = inspections[next.ipaPath]

        // Snapshot before install.
        let bundleID = next.bundleIdentifier ?? cached?.bundleIdentifier
        let displayName = next.appName ?? cached?.displayName ?? ipaURL.deletingPathExtension().lastPathComponent
        let existing = bundleID.flatMap { SwapManager().findApp(bundleID: $0) }
        let snapshot = InstallSnapshot(appDisplayName: displayName, bundleIdentifier: bundleID,
                                       installedAppPath: existing?.path,
                                       dataContainerPath: nil, existedBefore: existing != nil)
        snapshots.insert(snapshot, at: 0)
        store.snapshots = snapshots

        let override = bundleID.flatMap { overrides[$0] }
        updateItem(next.id) { QueueRunner.markRunning($0) }

        let logStore = self.logStore
        let helperURL = helperClient?.helperURL
            ?? AppPaths.helpers.appendingPathComponent(HelperInstaller.helperName)
        Task.detached(priority: .userInitiated) {
            let configuration = InstallerConfiguration(helperExecutable: helperURL)
            let engine = InstallerEngine(logStore: logStore, configuration: configuration)
            let report = engine.install(ipaURL: ipaURL, appName: displayName,
                                        bundleIdentifier: bundleID, overrideEntitlements: override)
            await MainActor.run {
                self.finishQueueItem(next.id, report: report)
                self.isRunningQueue = false
                self.refreshLogs()
                self.refreshPanicReports()
                self.processQueue()
            }
        }
    }

    private func finishQueueItem(_ id: UUID, report: InstallReport) {
        guard let idx = queue.firstIndex(where: { $0.id == id }) else { return }
        var updated = QueueRunner.finish(queue[idx], report: report)
        if let inspection = report.inspection {
            updated.appName = updated.appName ?? inspection.displayName
            updated.bundleIdentifier = updated.bundleIdentifier ?? inspection.bundleIdentifier
        }
        queue[idx] = updated
        persistQueue()
        switch report.outcome {
        case .success:
            banner = "Installed \(updated.appName ?? "app") via \(report.usedPath?.displayName ?? "?")"
        case .failed:
            banner = "Install failed for \(updated.appName ?? "app"): \(report.errorMessage ?? "unknown error")"
        case .cancelled:
            banner = "Install cancelled"
        }
    }

    // MARK: Repos

    func addRepo(name: String, urlString: String) {
        let trimmed = urlString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed), let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https" else {
            banner = "Repo URL must start with http:// or https://"
            return
        }
        let repo = RepoSource(name: name.trimmingCharacters(in: .whitespaces).isEmpty ? (url.host ?? trimmed) : name, url: url)
        repos.append(repo)
        store.repos = repos
        Task { await fetch(repo) }
    }

    func removeRepo(_ repo: RepoSource) {
        repos.removeAll { $0.id == repo.id }
        repoApps.removeValue(forKey: repo.id)
        repoErrors.removeValue(forKey: repo.id)
        store.repos = repos
    }

    func fetch(_ repo: RepoSource) async {
        loadingRepos.insert(repo.id)
        defer { loadingRepos.remove(repo.id) }
        do {
            let apps = try await RepoBrowser.fetch(source: repo)
            repoApps[repo.id] = apps
            repoErrors[repo.id] = nil
        } catch {
            repoErrors[repo.id] = error.localizedDescription
        }
    }

    func downloadAndEnqueue(_ app: RepoApp) {
        busyMessage = "Downloading \(app.name)…"
        Task {
            defer { busyMessage = nil }
            do {
                let safe = app.name.components(separatedBy: CharacterSet.alphanumerics.inverted).joined()
                let fileName = (safe.isEmpty ? "app" : safe) + (app.version.map { "-\($0)" } ?? "") + ".ipa"
                let dir = AppPaths.documents.appendingPathComponent("Imports", isDirectory: true)
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let (tmp, response) = try await URLSession.shared.download(from: app.downloadURL)
                if let http = response as? HTTPURLResponse, http.statusCode != 200 {
                    throw LanternError.io("Download failed with HTTP \(http.statusCode)")
                }
                let dest = dir.appendingPathComponent(fileName)
                if FileManager.default.fileExists(atPath: dest.path) { try FileManager.default.removeItem(at: dest) }
                try FileManager.default.moveItem(at: tmp, to: dest)
                refreshImports()
                enqueue([dest], appName: app.name, bundleIdentifier: app.bundleIdentifier)
            } catch {
                banner = "Download failed for \(app.name): \(error.localizedDescription)"
            }
        }
    }

    // MARK: Swaps

    func performSwap(ipaURL: URL, targetBundleID: String) {
        guard helperClient != nil else {
            banner = helperStatus ?? "The helper is not available"
            return
        }
        busyMessage = "Swapping \(targetBundleID)…"
        let helper = helperClient
        let logStore = self.logStore
        let override = overrides[targetBundleID]
        let target = targets.first { $0.bundleID == targetBundleID }
        Task.detached(priority: .userInitiated) {
            let engine = SwapEngine(logStore: logStore, helper: helper)
            let report = engine.replace(ipaURL: ipaURL, targetBundleID: targetBundleID,
                                        targetName: target?.name ?? targetBundleID,
                                        targetVersion: target?.version,
                                        overrideEntitlements: override)
            await MainActor.run {
                self.busyMessage = nil
                if let record = report.record, report.outcome == .success {
                    self.swaps.insert(record, at: 0)
                    self.store.swaps = self.swaps
                    self.banner = "Replaced \(targetBundleID) via \(report.usedPath?.displayName ?? "?"). Backup saved; restart the app or respring."
                    self.refreshTargets()
                } else {
                    self.banner = "Swap failed: \(report.errorMessage ?? "unknown error")"
                }
                self.refreshLogs()
                self.refreshPanicReports()
            }
        }
    }

    func restoreSwap(_ record: SwapRecord) {
        guard helperClient != nil else {
            banner = helperStatus ?? "The helper is not available"
            return
        }
        busyMessage = "Restoring \(record.targetBundleID)…"
        let helper = helperClient
        let logStore = self.logStore
        Task.detached(priority: .userInitiated) {
            let engine = SwapEngine(logStore: logStore, helper: helper)
            let report = engine.restore(record: record)
            await MainActor.run {
                self.busyMessage = nil
                if report.outcome == .success, let updated = report.record {
                    if let idx = self.swaps.firstIndex(where: { $0.id == record.id }) {
                        self.swaps[idx] = updated
                    }
                    self.store.swaps = self.swaps
                    self.banner = "Restored original \(record.targetBundleID) from backup"
                } else {
                    self.banner = "Restore failed: \(report.errorMessage ?? "unknown error")"
                }
                self.refreshLogs()
                self.refreshPanicReports()
            }
        }
    }

    /// Removes a Lantern-installed app and its data container.
    func uninstallApp(bundleID: String, name: String?) {
        guard helperClient != nil else {
            banner = helperStatus ?? "The helper is not available"
            return
        }
        busyMessage = "Uninstalling \(name ?? bundleID)…"
        let helper = helperClient
        let logStore = self.logStore
        Task.detached(priority: .userInitiated) {
            let engine = SwapEngine(logStore: logStore, helper: helper)
            let report = engine.uninstall(bundleID: bundleID, appName: name)
            await MainActor.run {
                self.busyMessage = nil
                if report.outcome == .success {
                    self.targets.removeAll { $0.bundleID == bundleID }
                    self.banner = "Uninstalled \(bundleID) and removed its data"
                } else {
                    self.banner = "Uninstall failed: \(report.errorMessage ?? "unknown error")"
                }
                self.refreshLogs()
                self.refreshPanicReports()
            }
        }
    }

    // MARK: Logs

    func exportLogs() {
        do {
            let url = try logStore.exportAll(to: AppPaths.exports)
            exportFile = ExportedFile(url: url)
        } catch {
            banner = "Log export failed: \(error.localizedDescription)"
        }
    }

    func logText(for summary: AttemptLogSummary) -> String {
        (try? logStore.rawText(for: summary.fileURL)) ?? ""
    }

    func events(for summary: AttemptLogSummary) -> [LogEvent] {
        logStore.events(inFileAt: summary.fileURL)
    }
}

#endif
