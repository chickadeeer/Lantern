#if canImport(SwiftUI) && canImport(UIKit)
import Foundation
import SwiftUI
import LanternCore

/// Drives Lantern Helper: fetch a release from chickadeeer/LanternIPAs, verify
/// the IPA hash, inspect entitlements, pick a target (Tips by default), ask for
/// confirmation, back up the target and replace it. CoreTrust is tried first;
/// ad-hoc is the fallback.
@MainActor
final class HelperModel: ObservableObject {
    enum Stage: String {
        case idle
        case loadingRelease
        case readyToDownload
        case downloading
        case verifying
        case readyToReplace
        case replacing
        case done
        case failed
    }

    @Published var stage: Stage = .idle
    @Published var statusMessage = ""
    @Published var errorMessage: String?
    @Published var release: GitHubRelease?
    @Published var assets: [ReleaseAsset] = []
    @Published var selectedAssetName = ""
    @Published var manifest: ReleaseManifest?
    @Published var verified: VerifiedDownload?
    @Published var inspection: IPAInspection?
    @Published var targets: [HelperAppInfo] = []
    @Published var selectedTargetBundleID = HelperModel.defaultTargetBundleID
    @Published var customTargetBundleID = ""
    @Published var busy = false
    @Published var showConfirmation = false
    @Published var swapReport: ReplacementReport?
    @Published var lastRecord: SwapRecord?
    @Published var directURL = ""
    @Published var directSHA256 = ""
    @Published var helperStatus: String?
    @Published var exportedLog: URL?
    @Published var lastLogFile: URL?

    static let defaultTargetBundleID = "com.apple.tips"
    static let victimBundleID = "com.lantern.victim"

    let releaseClient = ReleaseClient()
    let logStore = LogStore(directory: AppPaths.logs)
    private(set) var helperClient: HelperClient?
    private let importsDirectory = AppPaths.documents.appendingPathComponent("Imports", isDirectory: true)

    // MARK: Startup

    func start() {
        ensureHelpers()
        loadRelease()
        refreshTargets()
    }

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

    func refreshTargets() {
        guard let helper = helperClient else { return }
        Task.detached(priority: .userInitiated) {
            do {
                let apps = try helper.listApps()
                await MainActor.run {
                    self.targets = apps
                    if self.selectedTargetBundleID.isEmpty {
                        self.selectedTargetBundleID = HelperModel.defaultTargetBundleID
                    }
                }
            } catch {
                await MainActor.run {
                    self.errorMessage = "Could not list installed apps: \(error.localizedDescription)"
                }
            }
        }
    }

    // MARK: Derived state

    var effectiveTargetBundleID: String {
        let custom = customTargetBundleID.trimmingCharacters(in: .whitespacesAndNewlines)
        return custom.isEmpty ? selectedTargetBundleID : custom
    }

    var effectiveTarget: HelperAppInfo? {
        targets.first { $0.bundleID == effectiveTargetBundleID }
    }

    var targetDisplayName: String {
        if let t = effectiveTarget { return "\(t.name) (\(t.bundleID))" }
        return effectiveTargetBundleID.isEmpty ? "no target" : effectiveTargetBundleID
    }

    var isTargetVictim: Bool {
        let id = effectiveTargetBundleID.lowercased()
        return effectiveTarget?.isVictim == true || id == HelperModel.victimBundleID || id.contains("victim")
    }

    var selectedAsset: ReleaseAsset? {
        assets.first { $0.name == selectedAssetName }
    }

    var canDownload: Bool {
        !busy && selectedAsset != nil && release != nil
    }

    var canReplace: Bool {
        guard !busy, verified != nil, let inspection else { return false }
        return inspection.errors.isEmpty && !effectiveTargetBundleID.isEmpty && helperClient != nil
    }

    // MARK: Release

    func loadRelease() {
        guard !busy else { return }
        busy = true
        errorMessage = nil
        stage = .loadingRelease
        statusMessage = "Checking the latest release in \(ReleaseClient.defaultRepo)…"
        let client = releaseClient
        Task.detached(priority: .userInitiated) {
            do {
                let rel = try client.fetchLatestRelease()
                let assets = client.ipaAssets(in: rel)
                let manifest = try? client.fetchManifest(from: rel)
                await MainActor.run {
                    self.release = rel
                    self.assets = assets
                    self.manifest = manifest
                    if assets.contains(where: { $0.name == ReleaseClient.defaultAssetName }) {
                        self.selectedAssetName = ReleaseClient.defaultAssetName
                    } else if let first = assets.first {
                        self.selectedAssetName = first.name
                    } else {
                        self.selectedAssetName = ""
                    }
                    self.busy = false
                    if assets.isEmpty {
                        self.stage = .failed
                        self.errorMessage = "Release \(rel.tagName) has no .ipa assets. Use the direct link fallback below."
                    } else {
                        self.stage = .readyToDownload
                        self.statusMessage = "Release \(rel.tagName): \(assets.count) IPA asset(s). Download to verify SHA-256."
                    }
                }
            } catch {
                await MainActor.run {
                    self.busy = false
                    self.stage = .failed
                    self.errorMessage = "Could not load a release from \(ReleaseClient.defaultRepo): \(error.localizedDescription). Use the direct link fallback below."
                    self.statusMessage = ""
                }
            }
        }
    }

    // MARK: Download and verify

    func downloadSelected() {
        guard !busy else { return }
        guard let release, let asset = selectedAsset else {
            errorMessage = "Choose a release asset first."
            return
        }
        busy = true
        errorMessage = nil
        stage = .downloading
        statusMessage = "Downloading \(asset.name)…"
        let client = releaseClient
        let manifest = self.manifest
        Task.detached(priority: .userInitiated) {
            do {
                let expected = try client.expectedSHA256(for: asset, in: release, manifest: manifest)
                guard let expected else {
                    await MainActor.run {
                        self.busy = false
                        self.stage = .failed
                        self.errorMessage = "Release \(release.tagName) has no SHA-256 file or manifest entry for \(asset.name). Lantern Helper will not install an unverified IPA."
                        self.statusMessage = ""
                    }
                    return
                }
                await MainActor.run {
                    self.stage = .verifying
                    self.statusMessage = "Downloaded. Verifying SHA-256…"
                }
                let download = try client.downloadAndVerify(asset: asset, expectedSHA256: expected,
                                                            to: self.importsDirectory)
                await self.finishDownload(download)
            } catch {
                await MainActor.run {
                    self.busy = false
                    self.stage = .failed
                    self.errorMessage = error.localizedDescription
                    self.statusMessage = ""
                }
            }
        }
    }

    /// Fallback when the repo has no release yet: paste a direct IPA URL and
    /// its SHA-256. The hash is still required and still verified.
    func downloadDirect() {
        guard !busy else { return }
        let urlString = directURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: urlString),
              let scheme = url.scheme?.lowercased(), scheme == "https" else {
            errorMessage = "Enter a direct https:// URL to an IPA."
            return
        }
        let rawHash = directSHA256.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let hash = ReleaseClient.normalizeSHA256(rawHash) else {
            errorMessage = "Enter the expected SHA-256 (64 hex characters)."
            return
        }
        let asset = ReleaseAsset(name: url.lastPathComponent.lowercased().hasSuffix(".ipa") ? url.lastPathComponent : "Lantern.ipa",
                                 downloadURL: url)
        busy = true
        errorMessage = nil
        stage = .downloading
        swapReport = nil
        lastRecord = nil
        statusMessage = "Downloading \(asset.name)…"
        let client = releaseClient
        Task.detached(priority: .userInitiated) {
            do {
                let download = try client.downloadAndVerify(asset: asset, expectedSHA256: hash,
                                                            to: self.importsDirectory)
                await self.finishDownload(download)
            } catch {
                await MainActor.run {
                    self.busy = false
                    self.stage = .failed
                    self.errorMessage = error.localizedDescription
                    self.statusMessage = ""
                }
            }
        }
    }

    private func finishDownload(_ download: VerifiedDownload) async {
        await MainActor.run {
            self.verified = download
            self.inspection = nil
            self.swapReport = nil
            self.lastRecord = nil
            self.stage = .verifying
            self.statusMessage = "SHA-256 verified. Inspecting app bundle and entitlements…"
        }
        do {
            let insp = try IPAInspector.inspect(ipaURL: download.fileURL)
            await MainActor.run {
                self.inspection = insp
                self.busy = false
                if insp.errors.isEmpty {
                    self.stage = .readyToReplace
                    self.statusMessage = "Verified and inspected. Review entitlements, choose a target, then confirm."
                } else {
                    self.stage = .failed
                    self.errorMessage = "IPA inspection failed: \(insp.errors.joined(separator: "; "))"
                }
            }
        } catch {
            await MainActor.run {
                self.inspection = nil
                self.busy = false
                self.stage = .failed
                self.errorMessage = "Inspection failed: \(error.localizedDescription)"
            }
        }
    }

    // MARK: Replace and restore

    func requestReplace() {
        guard canReplace else { return }
        showConfirmation = true
    }

    /// Called after the user confirms in the alert.
    func confirmReplace() {
        guard let verified, let inspection, inspection.errors.isEmpty else {
            errorMessage = "Download and verify an IPA first."
            return
        }
        guard !effectiveTargetBundleID.isEmpty else {
            errorMessage = "Choose a target app or enter its bundle ID."
            return
        }
        guard let helper = helperClient else {
            errorMessage = helperStatus ?? "The helper is not available."
            return
        }
        busy = true
        errorMessage = nil
        stage = .replacing
        swapReport = nil
        lastRecord = nil
        let targetBundleID = effectiveTargetBundleID
        let targetName = effectiveTarget?.name ?? targetBundleID
        let targetVersion = effectiveTarget?.version
        let isVictim = isTargetVictim
        statusMessage = isVictim
            ? "Test swap on Victim, then check the result. Backing up \(targetBundleID)…"
            : "Backing up \(targetBundleID), then replacing it (CoreTrust first, ad-hoc fallback)…"
        let logStore = self.logStore
        let ipaURL = verified.fileURL
        Task.detached(priority: .userInitiated) {
            let engine = SwapEngine(logStore: logStore, helper: helper)
            let report = engine.replace(ipaURL: ipaURL, targetBundleID: targetBundleID,
                                        targetName: targetName, targetVersion: targetVersion)
            await MainActor.run {
                self.busy = false
                self.swapReport = report
                self.lastRecord = report.record
                self.lastLogFile = report.logFile
                self.exportLogs()
                if report.outcome == .success, let record = report.record {
                    self.stage = .done
                    self.statusMessage = "Replaced \(targetBundleID) via \(report.usedPath?.displayName ?? "?"). Backup: \(record.backupPath)"
                    self.refreshTargets()
                } else {
                    self.stage = .failed
                    self.errorMessage = report.errorMessage ?? "Replace failed"
                    self.statusMessage = ""
                }
            }
        }
    }

    func restoreLast() {
        guard let record = lastRecord, !busy else { return }
        guard let helper = helperClient else {
            errorMessage = helperStatus ?? "The helper is not available."
            return
        }
        busy = true
        errorMessage = nil
        stage = .replacing
        statusMessage = "Restoring \(record.targetBundleID) from backup…"
        let logStore = self.logStore
        Task.detached(priority: .userInitiated) {
            let engine = SwapEngine(logStore: logStore, helper: helper)
            let report = engine.restore(record: record)
            await MainActor.run {
                self.busy = false
                self.swapReport = report
                if let updated = report.record, report.outcome == .success {
                    self.lastRecord = updated
                    self.stage = .done
                    self.statusMessage = "Restored original \(record.targetBundleID) from backup."
                } else {
                    self.stage = .failed
                    self.errorMessage = report.errorMessage ?? "Restore failed"
                    self.statusMessage = ""
                }
                self.lastLogFile = report.logFile
                self.exportLogs()
                self.refreshTargets()
            }
        }
    }

    func exportLogs() {
        do {
            try FileManager.default.createDirectory(at: AppPaths.exports, withIntermediateDirectories: true)
            exportedLog = try logStore.exportAll(to: AppPaths.exports)
        } catch {
            // Log export is a convenience; do not replace the main status.
            exportedLog = nil
        }
    }
}
#endif
