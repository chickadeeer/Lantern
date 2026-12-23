#if canImport(SwiftUI) && canImport(UIKit)
import SwiftUI
import LanternCore

/// Literal system-app swap. Back up the original bundle, then replace it.
/// The user picks the target app and the replacement IPA.
struct SwapsView: View {
    @EnvironmentObject var model: AppModel
    @State private var selectedTargetBundleID = ""
    @State private var customBundleID = ""
    @State private var selectedIPA = ""
    @State private var pendingUninstall: DetectedTarget?
    @State private var showUninstallConfirm = false

    private var allTargets: [DetectedTarget] {
        var list = model.targets
        if !customBundleID.trimmingCharacters(in: .whitespaces).isEmpty {
            list.append(DetectedTarget(bundleID: customBundleID.trimmingCharacters(in: .whitespaces), name: "Custom target", version: nil))
        }
        return list
    }

    private var effectiveBundleID: String {
        customBundleID.trimmingCharacters(in: .whitespaces).isEmpty
            ? selectedTargetBundleID
            : customBundleID.trimmingCharacters(in: .whitespaces)
    }

    private var canSwap: Bool {
        !effectiveBundleID.isEmpty && !selectedIPA.isEmpty
    }

    var body: some View {
        NavigationStack {
            List {
                if let helperStatus = model.helperStatus {
                    Section {
                        Label(helperStatus, systemImage: "exclamationmark.triangle.fill")
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
                Section {
                    if model.targets.isEmpty {
                        Text("No installed apps could be listed by the helper. Enter the target bundle ID below, for example com.apple.tips.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        Picker("Target app", selection: $selectedTargetBundleID) {
                            Text("Choose…").tag("")
                            ForEach(model.targets) { target in
                                Text("\(target.name) (\(target.bundleID))\(target.version.map { " v\($0)" } ?? "")\(target.isVictim ? " · Victim test app" : "")")
                                    .tag(target.bundleID)
                            }
                        }
                    }
                    TextField("Or enter bundle ID (default example: com.apple.tips)", text: $customBundleID)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .font(.caption)
                    Picker("Replacement IPA", selection: $selectedIPA) {
                        Text("Choose…").tag("")
                        ForEach(model.importedIPAs) { ipa in
                            Text(ipa.name).tag(ipa.id)
                        }
                    }
                    Button {
                        if let ipa = model.importedIPAs.first(where: { $0.id == selectedIPA }) {
                            model.performSwap(ipaURL: ipa.url, targetBundleID: effectiveBundleID)
                        }
                    } label: {
                        Label("Back up original and swap", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .disabled(!canSwap || model.busyMessage != nil)
                } header: {
                    Text("Replace a system app")
                } footer: {
                    Text("Swap runs last: verify checksum, unpack, check entitlements, validate the bundle, back up the original app bundle, then replace it. CoreTrust is tried first; ad-hoc is the fallback. Every swap keeps a backup for restore. Restart the app or respring after a swap.")
                }

                Section {
                    if model.targets.isEmpty {
                        Text("No apps listed.").font(.footnote).foregroundStyle(.secondary)
                    }
                    ForEach(model.targets) { target in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(target.name).font(.subheadline)
                                Text("\(target.bundleID)\(target.version.map { " · v\($0)" } ?? "")")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Clean uninstall", role: .destructive) {
                                pendingUninstall = target
                                showUninstallConfirm = true
                            }
                            .font(.caption)
                            .disabled(model.busyMessage != nil)
                        }
                    }
                } header: {
                    Text("Installed apps")
                } footer: {
                    Text("Clean uninstall removes the app and its data container. Use it only for apps you installed with Lantern.")
                }

                Section("Swapped apps") {
                    if model.swaps.isEmpty {
                        Text("No swaps yet.").font(.footnote).foregroundStyle(.secondary)
                    }
                    ForEach(model.swaps) { record in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(record.targetBundleID).font(.headline)
                                Spacer()
                                Text(record.state.rawValue.capitalized)
                                    .font(.caption)
                                    .foregroundStyle(record.state == .restored ? .green : (record.state == .failed ? .red : .blue))
                            }
                            Text("Installed: \(record.installedBundleID) \(record.installedVersion ?? "") · original \(record.originalVersion ?? "?")")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                            Text("Backup: \(record.backupPath)").font(.caption2.monospaced()).foregroundStyle(.secondary)
                            if let sha = record.replacementSHA256 {
                                Text("SHA-256: \(sha.prefix(16))…").font(.caption2).foregroundStyle(.secondary)
                            }
                            if record.state == .active {
                                Button("Restore original") { model.restoreSwap(record) }
                                    .font(.caption)
                                    .disabled(model.busyMessage != nil)
                            }
                        }
                    }
                }
            }
            .navigationTitle("Swaps")
            .onAppear {
                model.refreshTargets()
                if selectedTargetBundleID.isEmpty {
                    if model.targets.contains(where: { $0.bundleID == "com.apple.tips" }) {
                        selectedTargetBundleID = "com.apple.tips"
                    }
                }
            }
            .confirmationDialog(
                "Clean uninstall \(pendingUninstall?.name ?? "app")?",
                isPresented: $showUninstallConfirm,
                titleVisibility: .visible
            ) {
                Button("Uninstall and remove data", role: .destructive) {
                    if let target = pendingUninstall {
                        model.uninstallApp(bundleID: target.bundleID, name: target.name)
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("\(pendingUninstall?.bundleID ?? "") will be removed together with its data container. This cannot be undone.")
            }
        }
    }
}

#endif
