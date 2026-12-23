#if canImport(SwiftUI) && canImport(UIKit)
import SwiftUI
import LanternCore

struct HelperRootView: View {
    @EnvironmentObject var model: HelperModel

    var body: some View {
        NavigationStack {
            List {
                if let status = model.helperStatus {
                    Section {
                        Label(status, systemImage: "exclamationmark.triangle.fill")
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }

                stageOneSection
                stageTwoSection
                releaseSection
                downloadSection
                if let inspection = model.inspection {
                    inspectionSection(inspection)
                }
                targetSection
                replaceSection
                if let report = model.swapReport {
                    resultSection(report)
                }
                logSection
                aboutSection
            }
            .navigationTitle("Lantern Helper")
            .onAppear {
                if model.targets.isEmpty { model.refreshTargets() }
            }
            .confirmationDialog(
                "Replace \(model.targetDisplayName)?",
                isPresented: $model.showConfirmation,
                titleVisibility: .visible
            ) {
                Button("Back up and replace", role: .destructive) {
                    model.confirmReplace()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Lantern Helper will back up the original \(model.effectiveTargetBundleID) bundle first, then replace it with the verified IPA. CoreTrust is tried first; ad-hoc is the fallback. Restart the app or respring to see the change.\n\nTest on the Victim app before any real system app.")
            }
            .confirmationDialog(
                "Back up Tips and take over Tips?",
                isPresented: $model.showTakeoverConfirmation,
                titleVisibility: .visible
            ) {
                Button("Back up and take over Tips", role: .destructive) {
                    model.confirmTakeoverTips()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Stage 1 runs the kfd kernel step to write into Tips. It backs up the complete original Tips bundle first, then puts Lantern Helper into the Tips slot. Root access ends when the step finishes. Tips stays the Tips slot. No general jailbreak is added.")
            }
            .confirmationDialog(
                "Restore the original Tips?",
                isPresented: $model.showRestoreTipsConfirmation,
                titleVisibility: .visible
            ) {
                Button("Restore original Tips", role: .destructive) {
                    model.confirmRestoreTips()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This copies the saved original Tips bundle back over the Tips slot.")
            }
            .confirmationDialog(
                "Install Lantern?",
                isPresented: $model.showInstallLanternConfirmation,
                titleVisibility: .visible
            ) {
                Button("Install Lantern") {
                    model.confirmInstallLantern()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("The helper installs the verified Lantern.ipa through the CoreTrust path, with the ad-hoc fallback per app. Lantern is not re-signed after install, so it keeps the entitlements it was built with.")
            }
        }
    }

    // MARK: Stage 1 - take over Tips

    @ViewBuilder
    private var stageOneSection: some View {
        Section {
            if model.isRunningAsTips {
                Label("Running as Tips (system app slot)", systemImage: "checkmark.seal.fill")
                    .font(.caption)
                    .foregroundStyle(.green)
            }
            if let record = model.takeoverRecord, record.isActive {
                LabeledContent("State", value: "Lantern Helper occupies Tips")
                LabeledContent("Target", value: record.targetBundleID)
                LabeledContent("Installed executable", value: record.installedExecutable)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Backup").font(.caption).foregroundStyle(.secondary)
                    Text(record.backupPath).font(.caption2.monospaced()).foregroundStyle(.secondary)
                }
                Button(role: .destructive) {
                    model.requestRestoreTips()
                } label: {
                    Label("Restore original Tips from backup", systemImage: "arrow.uturn.backward.circle")
                }
                .disabled(!model.canRestoreTips)
            } else {
                Text("Tips is not taken over yet. Stage 1 backs up Tips, runs the kfd kernel step, and puts Lantern Helper into the Tips slot.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Button {
                    model.requestTakeoverTips()
                } label: {
                    Label("Back up Tips and take over Tips", systemImage: "wrench.and.screwdriver")
                        .font(.body.weight(.semibold))
                }
                .disabled(!model.canTakeoverTips)
                if !model.takeoverExecutableAvailable {
                    Label("lantern-takeover is not available in the app bundle.", systemImage: "exclamationmark.triangle")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            }
            if let report = model.takeoverReport, report.action == "takeover" {
                takeoverResult(report)
            }
        } header: {
            Text("Stage 1 · Take over Tips")
        } footer: {
            Text("Runs the kernel step ported from TrollInstallerX to write into Tips. The original Tips bundle is backed up first, and restore is always available. Root access ends when the step finishes; Lantern adds no general jailbreak. Reopen Tips to continue with stage 2.")
        }
    }

    @ViewBuilder
    private func takeoverResult(_ report: TipsTakeoverReport) -> some View {
        LabeledContent("Outcome", value: report.outcome.rawValue.capitalized)
        if let record = report.record ?? model.takeoverRecord {
            LabeledContent("Backup", value: URL(fileURLWithPath: record.backupPath).lastPathComponent)
        }
        if let error = report.errorMessage {
            Text(error).font(.caption).foregroundStyle(.red)
        }
        DisclosureGroup("Steps (\(report.steps.count))") {
            ForEach(Array(report.steps.enumerated()), id: \.offset) { _, step in
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: step.ok ? "checkmark.circle.fill" : "xmark.octagon.fill")
                        .foregroundStyle(step.ok ? .green : .red)
                        .font(.caption)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(step.name).font(.caption.monospaced())
                        if let detail = step.detail, !detail.isEmpty {
                            Text(detail).font(.caption2).foregroundStyle(.secondary)
                        }
                        if let err = step.errorText, !err.isEmpty {
                            Text(err).font(.caption2).foregroundStyle(.red)
                        }
                    }
                }
            }
        }
    }

    // MARK: Stage 2 - install Lantern

    @ViewBuilder
    private var stageTwoSection: some View {
        Section {
            if model.isLanternIPASelected && model.verified != nil {
                Button {
                    model.requestInstallLantern()
                } label: {
                    Label("Install Lantern (CoreTrust first, ad-hoc fallback)", systemImage: "arrow.down.app.fill")
                        .font(.body.weight(.semibold))
                }
                .disabled(!model.canInstallLantern)
            } else {
                Text("Download and verify Lantern.ipa from the release above first. Stage 2 installs that verified IPA as Lantern.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            if let report = model.installReport {
                LabeledContent("Outcome", value: report.outcome.rawValue.capitalized)
                if let used = report.usedPath {
                    LabeledContent("Install path", value: used.displayName)
                }
                if let error = report.errorMessage {
                    Text(error).font(.caption).foregroundStyle(.red)
                }
                if model.installReport?.outcome == .success {
                    Text("Lantern is installed and was not re-signed after install.")
                        .font(.caption)
                        .foregroundStyle(.green)
                }
            }
        } header: {
            Text("Stage 2 · Install Lantern")
        } footer: {
            Text("Lantern Helper, running as Tips, installs Lantern through the CoreTrust path with the ad-hoc fallback per app. Lantern is not re-signed after install, so it keeps the entitlements it was built with.")
        }
    }

    // MARK: About

    @ViewBuilder
    private var aboutSection: some View {
        Section {
            LabeledContent("Lantern Helper", value: DeviceEnvironment.appVersion)
            Text(LanternCredits.stageOneNotice)
                .font(.caption)
                .foregroundStyle(.secondary)
            Link("TrollInstallerX on GitHub", destination: LanternCredits.trollInstallerXURL)
                .font(.caption)
            Link("kfd on GitHub", destination: LanternCredits.kfdURL)
                .font(.caption)
        } header: {
            Text("About and credits")
        }
    }

    // MARK: Release

    @ViewBuilder
    private var releaseSection: some View {
        Section {
            if let release = model.release {
                LabeledContent("Release", value: release.tagName)
                if let name = release.name, !name.isEmpty, name != release.tagName {
                    LabeledContent("Name", value: name)
                }
                if let date = release.publishedAt {
                    LabeledContent("Published", value: date.formatted(date: .abbreviated, time: .shortened))
                }
                if model.assets.isEmpty {
                    Text("This release has no .ipa assets.").font(.caption).foregroundStyle(.orange)
                } else {
                    Picker("IPA asset", selection: $model.selectedAssetName) {
                        ForEach(model.assets, id: \.name) { asset in
                            Text(assetLabel(asset)).tag(asset.name)
                        }
                    }
                    .disabled(model.busy)
                }
                Button {
                    model.downloadSelected()
                } label: {
                    Label("Download and verify SHA-256", systemImage: "arrow.down.circle")
                }
                .disabled(!model.canDownload)
            } else {
                Text("No release loaded yet.").font(.footnote).foregroundStyle(.secondary)
            }
            if let error = model.errorMessage, model.verified == nil || model.stage == .failed {
                Text(error).font(.caption).foregroundStyle(.red)
            }
            if !model.busy && !model.statusMessage.isEmpty {
                Text(model.statusMessage).font(.caption).foregroundStyle(.secondary)
            }
            if model.busy {
                HStack(spacing: 8) {
                    ProgressView().scaleEffect(0.8)
                    Text(model.statusMessage).font(.caption).foregroundStyle(.secondary)
                }
            }
            Button {
                model.loadRelease()
            } label: {
                Label("Reload release", systemImage: "arrow.clockwise")
            }
            .disabled(model.busy)
        } header: {
            Text("Release · \(ReleaseClient.defaultRepo)")
        } footer: {
            Text("The IPA is verified against the release's .sha256 file or lantern-manifest.json before anything else happens. No hash means no install.")
        }

        Section {
            DisclosureGroup("Direct IPA link (fallback)") {
                TextField("https://…/Lantern.ipa", text: $model.directURL)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .font(.caption)
                TextField("Expected SHA-256 (64 hex)", text: $model.directSHA256)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .font(.caption.monospaced())
                Button {
                    model.downloadDirect()
                } label: {
                    Label("Download direct and verify", systemImage: "link")
                }
                .disabled(model.busy)
            }
        } footer: {
            Text("Use this only while \(ReleaseClient.defaultRepo) has no release. The SHA-256 is still required.")
        }
    }

    private func assetLabel(_ asset: ReleaseAsset) -> String {
        if let size = asset.sizeBytes {
            return "\(asset.name) (\(ByteCountFormatter.string(fromByteCount: Int64(size), countStyle: .file)))"
        }
        return asset.name
    }

    // MARK: Download status and inspection

    @ViewBuilder
    private var downloadSection: some View {
        if let verified = model.verified {
            Section("Verified download") {
                LabeledContent("Asset", value: verified.asset.name)
                LabeledContent("Size", value: ByteCountFormatter.string(fromByteCount: Int64(verified.byteSize), countStyle: .file))
                VStack(alignment: .leading, spacing: 2) {
                    Label("SHA-256 verified", systemImage: "checkmark.seal.fill")
                        .font(.caption)
                        .foregroundStyle(.green)
                    Text(verified.sha256).font(.caption2.monospaced()).foregroundStyle(.secondary)
                }
                Text(verified.fileURL.path).font(.caption2).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private func inspectionSection(_ info: IPAInspection) -> some View {
        Section("IPA to install") {
            LabeledContent("App", value: info.displayName ?? "—")
            LabeledContent("Bundle ID", value: info.bundleIdentifier ?? "—")
            LabeledContent("Version", value: "\(info.shortVersion ?? "—") (\(info.buildVersion ?? "—"))")
            LabeledContent("Minimum iOS", value: info.minimumOSVersion ?? "—")
            LabeledContent("Binaries", value: "\(info.binaries.count) · nested \(info.nestedBinaries.count) · extensions \(info.extensions.count)")
            if info.multipleSigners {
                Label("Multiple signers detected", systemImage: "exclamationmark.triangle")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
            ForEach(info.errors, id: \.self) { err in
                Label(err, systemImage: "xmark.octagon")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
            ForEach(info.warnings, id: \.self) { warning in
                Label(warning, systemImage: "exclamationmark.triangle")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
            if let profile = info.provisioning {
                LabeledContent("Profile", value: profile.name ?? "—")
                LabeledContent("Team", value: profile.teamName ?? profile.teamID ?? "—")
            }
        }

        Section {
            if info.entitlements.isEmpty {
                Text("No entitlements found in the main app.").font(.footnote).foregroundStyle(.secondary)
            }
            ForEach(info.entitlements.keys.sorted(), id: \.self) { key in
                VStack(alignment: .leading, spacing: 2) {
                    HStack(alignment: .firstTextBaseline) {
                        Text(key).font(.caption.monospaced())
                        if isRisky(key) {
                            Text("RISKY").font(.caption2.bold()).foregroundStyle(.orange)
                        }
                    }
                    Text(display(info.entitlements[key])).font(.caption2).foregroundStyle(.secondary)
                }
            }
            if info.extensionEntitlements.values.contains(where: { !$0.isEmpty }) {
                Text("Extensions also carry entitlements; they are included in the review and in the install.").font(.caption2).foregroundStyle(.secondary)
            }
        } header: {
            Text("Entitlements (requested)")
        } footer: {
            Text("CoreTrust keeps the requested entitlements. If CoreTrust is unavailable and ad-hoc is used, TrollStore-only and other risky entitlements are dropped.")
        }
    }

    private func isRisky(_ key: String) -> Bool {
        let risky = Set(Entitlements.trollStoreOnlyKeys + Entitlements.additionalRiskyKeys)
        return risky.contains(key)
    }

    private func display(_ value: PlistValue?) -> String {
        guard let value else { return "" }
        if let s = value.stringValue { return s }
        if case .data(let d) = value { return "<\(d.count) bytes>" }
        return String(describing: value)
    }

    // MARK: Target

    @ViewBuilder
    private var targetSection: some View {
        Section {
            Picker("Target app", selection: $model.selectedTargetBundleID) {
                if !model.targets.contains(where: { $0.bundleID == HelperModel.defaultTargetBundleID }) {
                    Text("Tips (\(HelperModel.defaultTargetBundleID))").tag(HelperModel.defaultTargetBundleID)
                }
                if !model.targets.contains(where: { $0.bundleID == HelperModel.victimBundleID }) {
                    Text("Victim test app (\(HelperModel.victimBundleID))").tag(HelperModel.victimBundleID)
                }
                ForEach(model.targets) { app in
                    Text("\(app.name) (\(app.bundleID))\(app.isVictim ? " · Victim test app" : "")")
                        .tag(app.bundleID)
                }
            }
            .disabled(model.busy)
            TextField("Or enter bundle ID", text: $model.customTargetBundleID)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
                .font(.caption.monospaced())
            Button {
                model.refreshTargets()
            } label: {
                Label("Refresh installed apps", systemImage: "arrow.clockwise")
            }
            .font(.caption)
            .disabled(model.busy)
            if model.isTargetVictim {
                Label("Victim test app selected. Test the swap here first.", systemImage: "checkmark.circle")
                    .font(.caption)
                    .foregroundStyle(.green)
            } else if model.effectiveTargetBundleID == HelperModel.defaultTargetBundleID {
                Label("Default target: Tips. Test on the Victim app before replacing a real system app.", systemImage: "exclamationmark.triangle")
                    .font(.caption)
                    .foregroundStyle(.orange)
            } else if !model.effectiveTargetBundleID.isEmpty {
                Label("System app target. Make sure the Victim test passed first.", systemImage: "exclamationmark.triangle")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
        } header: {
            Text("Target app")
        } footer: {
            Text("The target's original bundle is backed up before any change. Default target: Tips (\(HelperModel.defaultTargetBundleID)).")
        }
    }

    // MARK: Replace

    @ViewBuilder
    private var replaceSection: some View {
        Section {
            Button {
                model.requestReplace()
            } label: {
                Label("Back up and replace \(model.targetDisplayName)", systemImage: "arrow.triangle.2.circlepath")
                    .font(.body.weight(.semibold))
            }
            .disabled(!model.canReplace)
            if model.busy && model.stage == .replacing {
                HStack(spacing: 8) {
                    ProgressView().scaleEffect(0.8)
                    Text(model.statusMessage).font(.caption).foregroundStyle(.secondary)
                }
            }
            if let error = model.errorMessage, model.stage == .failed, model.verified != nil {
                Text(error).font(.caption).foregroundStyle(.red)
            }
            if !model.busy && model.stage == .done && !model.statusMessage.isEmpty {
                Label(model.statusMessage, systemImage: "checkmark.circle.fill")
                    .font(.caption)
                    .foregroundStyle(.green)
            }
        } header: {
            Text("Confirm and replace")
        } footer: {
            Text("Steps: verify SHA-256 → inspect entitlements → validate bundle → back up target → sign (CoreTrust first, ad-hoc fallback) → replace and register. Every attempt writes its own JSON-lines log.")
        }
    }

    // MARK: Result

    @ViewBuilder
    private func resultSection(_ report: ReplacementReport) -> some View {
        Section("Result") {
            LabeledContent("Outcome", value: report.outcome.rawValue.capitalized)
            if let used = report.usedPath {
                LabeledContent("Install path", value: used.displayName)
            }
            if let record = report.record ?? model.lastRecord {
                LabeledContent("Target", value: record.targetBundleID)
                LabeledContent("Installed", value: "\(record.installedBundleID) \(record.installedVersion ?? "")")
                LabeledContent("State", value: record.state.rawValue.capitalized)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Backup").font(.caption).foregroundStyle(.secondary)
                    Text(record.backupPath).font(.caption2.monospaced()).foregroundStyle(.secondary)
                }
                if record.state == .active {
                    Button(role: .destructive) {
                        model.restoreLast()
                    } label: {
                        Label("Restore original from backup", systemImage: "arrow.uturn.backward.circle")
                    }
                    .disabled(model.busy)
                }
            }
            if let error = report.errorMessage {
                Text(error).font(.caption).foregroundStyle(.red)
            }
            if !report.warnings.isEmpty {
                ForEach(report.warnings, id: \.self) { warning in
                    Label(warning, systemImage: "exclamationmark.triangle")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            }
            DisclosureGroup("Steps (\(report.steps.count))") {
                ForEach(Array(report.steps.enumerated()), id: \.offset) { _, step in
                    HStack(alignment: .top, spacing: 6) {
                        Image(systemName: step.ok ? "checkmark.circle.fill" : "xmark.octagon.fill")
                            .foregroundStyle(step.ok ? .green : .red)
                            .font(.caption)
                        VStack(alignment: .leading, spacing: 1) {
                            Text(step.name).font(.caption.monospaced())
                            if let detail = step.detail, !detail.isEmpty {
                                Text(detail).font(.caption2).foregroundStyle(.secondary)
                            }
                            if let err = step.errorText, !err.isEmpty {
                                Text(err).font(.caption2).foregroundStyle(.red)
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: Logs

    @ViewBuilder
    private var logSection: some View {
        Section {
            if let logFile = model.lastLogFile {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Last attempt log").font(.caption).foregroundStyle(.secondary)
                    Text(logFile.path).font(.caption2.monospaced()).foregroundStyle(.secondary)
                }
            }
            Button {
                model.exportLogs()
            } label: {
                Label("Export all logs to one file", systemImage: "doc.text")
            }
            .font(.caption)
            if let url = model.exportedLog {
                ShareLink(item: url) {
                    Label("Share exported log", systemImage: "square.and.arrow.up")
                }
                .font(.caption)
            }
        } header: {
            Text("Logs")
        }
    }
}
#endif
