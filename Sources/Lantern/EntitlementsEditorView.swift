#if canImport(SwiftUI) && canImport(UIKit)
import SwiftUI
import LanternCore

/// Viewer and editor for the entitlements Lantern will grant when it signs an app.
/// Signed entitlements inside the IPA are read-only; edited entitlements are saved
/// as an override for that bundle ID and passed to the signing helper.
struct EntitlementsEditorView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let bundleID: String
    let requested: [String: PlistValue]

    @State private var draft: [String: PlistValue] = [:]
    @State private var newKey = ""
    @State private var newType = 0
    @State private var newValue = ""
    @State private var loaded = false

    var body: some View {
        NavigationStack {
            List {
                Section {
                    if draft.isEmpty {
                        Text("No entitlements. Add one below or reset to the app's requested set.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    ForEach(draft.keys.sorted(), id: \.self) { key in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(key).font(.caption.monospaced())
                            row(for: key)
                        }
                    }
                    .onDelete { offsets in
                        let keys = draft.keys.sorted()
                        for index in offsets where index < keys.count {
                            draft.removeValue(forKey: keys[index])
                        }
                    }
                } header: {
                    Text("Entitlements for \(bundleID)")
                } footer: {
                    Text("Ad-hoc signing drops TrollStore-only and risky keys. CoreTrust keeps what is listed here. Only add what the app needs.")
                }

                Section("Add entitlement") {
                    TextField("Key (e.g. com.apple.developer.team-identifier)", text: $newKey)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Picker("Type", selection: $newType) {
                        Text("String").tag(0)
                        Text("Boolean").tag(1)
                        Text("Integer").tag(2)
                    }
                    .pickerStyle(.segmented)
                    if newType == 1 {
                        Toggle("Value", isOn: Binding(
                            get: { newValue.lowercased() == "true" },
                            set: { newValue = $0 ? "true" : "false" }))
                    } else {
                        TextField("Value", text: $newValue)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                    }
                    Button("Add") { addEntry() }
                        .disabled(newKey.trimmingCharacters(in: .whitespaces).isEmpty)
                }

                Section {
                    Button("Save override") {
                        model.saveOverride(bundleID: bundleID, entitlements: draft)
                        dismiss()
                    }
                    Button("Reset to requested") {
                        draft = requested
                        model.clearOverride(bundleID: bundleID)
                    }
                    Button("Remove saved override", role: .destructive) {
                        model.clearOverride(bundleID: bundleID)
                        draft = requested
                    }
                }
            }
            .navigationTitle("Entitlements")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Cancel") { dismiss() }
                }
            }
            .onAppear {
                guard !loaded else { return }
                loaded = true
                draft = model.overrides[bundleID] ?? requested
            }
        }
    }

    @ViewBuilder
    private func row(for key: String) -> some View {
        let value = draft[key]
        if case .bool(let boolValue) = value {
            Toggle("Value", isOn: Binding(
                get: { boolValue },
                set: { draft[key] = .bool($0) }))
                .font(.caption)
        } else if case .string(let stringValue) = value {
            TextField("Value", text: Binding(
                get: { stringValue },
                set: { draft[key] = .string($0) }))
                .font(.caption.monospaced())
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
        } else if let value {
            Text(value.debugDescription)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
    }

    private func addEntry() {
        let key = newKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !key.isEmpty else { return }
        switch newType {
        case 0:
            draft[key] = .string(newValue)
        case 1:
            draft[key] = .bool(newValue.lowercased() == "true")
        default:
            draft[key] = .integer(Int64(newValue) ?? 0)
        }
        newKey = ""
        newValue = ""
    }
}

#endif
