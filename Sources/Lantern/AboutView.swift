#if canImport(SwiftUI) && canImport(UIKit)
import SwiftUI
import LanternCore

/// About screen with Lantern's credits, including the TrollInstallerX notice
/// for the ported stage 1 kernel step.
struct AboutView: View {
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section("Lantern") {
                    LabeledContent("Version", value: DeviceEnvironment.appVersion)
                    Text("TrollStore-style IPA installer for jailbroken iOS devices.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Section("Credits") {
                    Text(LanternCredits.stageOneNotice)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Link("TrollInstallerX by alfiecg24 (MIT License)", destination: LanternCredits.trollInstallerXURL)
                        .font(.caption)
                    Link("kfd by felix-pb (MIT License)", destination: LanternCredits.kfdURL)
                        .font(.caption)
                    Text("No code from SideStore is used (AGPL-3.0). Ported code keeps the TrollInstallerX copyright notice. See THIRD_PARTY_NOTICES.md in the source repository.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("About")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Close") { dismiss() }
                }
            }
        }
    }
}
#endif
