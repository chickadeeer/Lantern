#if canImport(SwiftUI) && canImport(UIKit)
import SwiftUI
import UniformTypeIdentifiers
import LanternCore

struct AppsView: View {
    @EnvironmentObject var model: AppModel
    @State private var showImporter = false
    @State private var selection = Set<String>()
    @State private var detailIPA: LocalIPA?
    @State private var showAbout = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    if model.importedIPAs.isEmpty {
                        Text("No IPAs yet. Import an IPA from Files, or download one from the Repos tab.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    ForEach(model.importedIPAs) { ipa in
                        HStack(alignment: .top, spacing: 12) {
                            Button {
                                toggle(ipa.id)
                            } label: {
                                Image(systemName: selection.contains(ipa.id) ? "checkmark.circle.fill" : "circle")
                            }
                            .buttonStyle(.plain)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(ipa.name).font(.headline)
                                if let info = model.inspections[ipa.id] {
                                    Text("\(info.displayName ?? info.bundleIdentifier ?? "?") · \(info.shortVersion ?? "?")")
                                        .font(.caption)
                                    Text("SHA-256 \(info.sha256.prefix(16))…")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                    if info.isNotInstallable {
                                        Label("Cannot install: \(info.errors.joined(separator: "; "))", systemImage: "exclamationmark.triangle.fill")
                                            .font(.caption)
                                            .foregroundStyle(.red)
                                    } else if info.multipleSigners {
                                        Label("Multiple signers detected", systemImage: "exclamationmark.triangle")
                                            .font(.caption)
                                            .foregroundStyle(.orange)
                                    }
                                } else if let err = model.inspectionErrors[ipa.id] {
                                    Text("Inspection failed: \(err)")
                                        .font(.caption)
                                        .foregroundStyle(.red)
                                } else {
                                    Text("Inspecting…").font(.caption).foregroundStyle(.secondary)
                                }
                            }
                            Spacer()
                            Button("Details") { detailIPA = ipa }
                                .font(.caption)
                        }
                    }
                } header: {
                    Text("Imported IPAs")
                } footer: {
                    Text("Lantern computes SHA-256, inspects the bundle, checks nested binaries and entitlements before any install. CoreTrust is tried first; ad-hoc is the backup.")
                }
            }
            .navigationTitle("Apps")
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarLeading) {
                    Button("Import") { showImporter = true }
                    Button("About") { showAbout = true }
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Queue selected") {
                        let urls = model.importedIPAs.filter { selection.contains($0.id) }.map(\.url)
                        model.enqueue(urls)
                        selection.removeAll()
                    }
                    .disabled(selection.isEmpty)
                }
            }
            .fileImporter(isPresented: $showImporter, allowedContentTypes: [.item], allowsMultipleSelection: true) { result in
                switch result {
                case .success(let urls): model.importFiles(urls)
                case .failure(let error): model.banner = "Import failed: \(error.localizedDescription)"
                }
            }
            .sheet(isPresented: $showAbout) {
                AboutView()
            }
            .sheet(item: $detailIPA) { ipa in
                IPAInspectView(ipa: ipa)
            }
        }
    }

    private func toggle(_ id: String) {
        if selection.contains(id) { selection.remove(id) } else { selection.insert(id) }
    }
}

extension IPAInspection {
    var isNotInstallable: Bool { !errors.isEmpty }
}

struct IPAInspectView: View {
    @EnvironmentObject var model: AppModel
    let ipa: LocalIPA
    @Environment(\.dismiss) private var dismiss
    @State private var showEditor = false

    var body: some View {
        NavigationStack {
            List {
                if let info = model.inspections[ipa.id] {
                    Section("App") {
                        LabeledContent("Bundle ID", value: info.bundleIdentifier ?? "—")
                        LabeledContent("Name", value: info.displayName ?? "—")
                        LabeledContent("Version", value: info.shortVersion ?? "—")
                        LabeledContent("Build", value: info.buildVersion ?? "—")
                        LabeledContent("Minimum iOS", value: info.minimumOSVersion ?? "—")
                        LabeledContent("Executable", value: info.mainExecutable ?? "—")
                        LabeledContent("SHA-256", value: info.sha256)
                    }
                    Section("Signing") {
                        LabeledContent("Binaries", value: "\(info.binaries.count)")
                        LabeledContent("Nested binaries", value: "\(info.nestedBinaries.count)")
                        LabeledContent("Extensions", value: "\(info.extensions.count)")
                        LabeledContent("Multiple signers", value: info.multipleSigners ? "Yes" : "No")
                        if let p = info.provisioning {
                            LabeledContent("Profile", value: p.name ?? "—")
                            LabeledContent("Team", value: p.teamName ?? p.teamID ?? "—")
                            if let exp = p.expirationDate {
                                LabeledContent("Profile expires", value: exp.formatted(date: .abbreviated, time: .omitted))
                            }
                        }
                    }
                    if !info.warnings.isEmpty {
                        Section("Warnings") {
                            ForEach(info.warnings, id: \.self) { warning in
                                Label(warning, systemImage: "exclamationmark.triangle")
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                            }
                        }
                    }
                    if !info.errors.isEmpty {
                        Section("Errors") {
                            ForEach(info.errors, id: \.self) { error in
                                Label(error, systemImage: "xmark.octagon")
                                    .font(.caption)
                                    .foregroundStyle(.red)
                            }
                        }
                    }
                    Section("Nested binaries") {
                        if info.nestedBinaries.isEmpty {
                            Text("None").foregroundStyle(.secondary)
                        }
                        ForEach(info.nestedBinaries, id: \.path) { bin in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(bin.path).font(.caption.monospaced())
                                Text("arch: \(bin.architectures.joined(separator: ", ")) · signer: \(bin.signerIdentifier ?? "unsigned")")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                    Section("Entitlements") {
                        let bundleID = info.bundleIdentifier ?? ""
                        if let override = model.overrides[bundleID] {
                            Label("Using saved override (\(override.count) keys)", systemImage: "pencil.circle.fill")
                                .font(.caption)
                                .foregroundStyle(.blue)
                        }
                        if info.entitlements.isEmpty {
                            Text("No entitlements found").foregroundStyle(.secondary)
                        }
                        ForEach(info.entitlements.keys.sorted(), id: \.self) { key in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(key).font(.caption.monospaced())
                                Text(info.entitlements[key]?.stringValue ?? info.entitlements[key]?.debugDescription ?? "")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        Button("View / edit entitlements") { showEditor = true }
                            .disabled(bundleID.isEmpty)
                    }
                    Section {
                        Button {
                            model.enqueue([ipa.url])
                            dismiss()
                        } label: {
                            Label("Install now (CoreTrust first, ad-hoc backup)", systemImage: "arrow.down.app")
                        }
                        .disabled(!info.errors.isEmpty)
                    }
                } else if let err = model.inspectionErrors[ipa.id] {
                    Section("Inspection failed") {
                        Text(err).foregroundStyle(.red)
                    }
                } else {
                    ProgressView("Inspecting…")
                }
            }
            .navigationTitle(ipa.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Close") { dismiss() }
                }
            }
            .sheet(isPresented: $showEditor) {
                if let info = model.inspections[ipa.id] {
                    EntitlementsEditorView(bundleID: info.bundleIdentifier ?? "", requested: info.entitlements)
                }
            }
        }
    }
}

extension PlistValue: CustomDebugStringConvertible {
    public var debugDescription: String {
        switch self {
        case .string(let v): return v
        case .bool(let v): return v ? "true" : "false"
        case .integer(let v): return String(v)
        case .real(let v): return String(v)
        case .date(let v): return ISO8601DateFormatter().string(from: v)
        case .data(let v): return "<data \(v.count) bytes>"
        case .array(let v): return "[" + v.map(\.debugDescription).joined(separator: ", ") + "]"
        case .dictionary(let v): return "{" + v.map { "\($0.key): \($0.value.debugDescription)" }.joined(separator: ", ") + "}"
        }
    }
}

#endif
