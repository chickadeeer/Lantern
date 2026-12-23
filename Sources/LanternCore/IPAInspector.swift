import Foundation

/// Inspects an IPA archive before any install attempt.
public enum IPAInspector {
    /// Never decompress a single entry larger than this (512 MiB).
    public static let maxEntryBytes = 512 * 1024 * 1024

    public static func inspect(ipaURL: URL) throws -> IPAInspection {
        let data = try Data(contentsOf: ipaURL)
        let sha = SHA256.hex(data)
        let zip = try ZipArchive(data: data)
        return try inspect(zip: zip, ipaPath: ipaURL.path, sha256: sha)
    }

    public static func inspect(zip: ZipArchive, ipaPath: String, sha256: String) throws -> IPAInspection {
        var warnings: [String] = []
        var errors: [String] = []

        let files = zip.entries.filter { !$0.isDirectory }
        let appRoots = Array(Set(files.compactMap { appBundleRoot(of: $0.path) })).sorted()

        guard let root = appRoots.first else {
            errors.append("No Payload/*.app bundle found in the IPA.")
            return IPAInspection(ipaPath: ipaPath, sha256: sha256, warnings: warnings, errors: errors, inspectedAt: Date())
        }
        if appRoots.count > 1 {
            errors.append("Multiple app bundles found (\(appRoots.joined(separator: ", "))); inspecting \(root).")
        }

        // Info.plist
        var info: [String: PlistValue] = [:]
        let infoPath = root + "/Info.plist"
        if let infoData = try? zip.data(for: infoPath), let parsed = try? PlistValue(plistData: infoData),
           let dict = parsed.dictionaryValue {
            info = dict
        } else {
            errors.append("Could not read \(infoPath).")
        }

        let bundleIdentifier = info["CFBundleIdentifier"]?.stringValue
        let displayName = info["CFBundleDisplayName"]?.stringValue ?? info["CFBundleName"]?.stringValue
        let shortVersion = info["CFBundleShortVersionString"]?.stringValue
        let buildVersion = info["CFBundleVersion"]?.stringValue
        let minimumOS = info["MinimumOSVersion"]?.stringValue
        let declaredExecutable = info["CFBundleExecutable"]?.stringValue

        // Every Mach-O file in the app bundle, read once each.
        var binaries: [BinaryInfo] = []
        let prefix = root + "/"
        for entry in files where entry.path.hasPrefix(prefix) && entry.path != infoPath {
            let data: Data
            do {
                data = try zip.data(for: entry.path)
            } catch {
                warnings.append("Could not read \(entry.path): \(error.localizedDescription)")
                continue
            }
            if data.count > maxEntryBytes {
                warnings.append("Skipped \(entry.path): larger than 512 MiB.")
                continue
            }
            guard isMachOMagic(data) else { continue }
            do {
                let binary = try MachOInspector.inspect(data: data, path: entry.path, isExecutable: false, isNestedCode: true)
                binaries.append(binary)
            } catch {
                warnings.append("Could not parse Mach-O \(entry.path): \(error.localizedDescription)")
                binaries.append(BinaryInfo(path: entry.path, architectures: [], isExecutable: false, isNestedCode: true, hasCodeSignature: false))
            }
        }

        // Mark the main executable.
        let rootDepth = root.split(separator: "/").count
        let declaredPath = declaredExecutable.map { root + "/" + $0 }
        var mainPath = declaredPath
        var mainIndex: Int?
        if let declaredPath, let idx = binaries.firstIndex(where: { $0.path == declaredPath }) {
            mainIndex = idx
        } else {
            let candidates = binaries.filter { $0.path.split(separator: "/").count == rootDepth + 1 }
                .map(\.path).sorted()
            let preferred = candidates.first { path in
                let lower = path.lowercased()
                return !lower.hasSuffix(".dylib")
            } ?? candidates.first
            if let fallback = preferred, let idx = binaries.firstIndex(where: { $0.path == fallback }) {
                mainIndex = idx
                mainPath = fallback
                if declaredExecutable != nil {
                    warnings.append("CFBundleExecutable (\(declaredExecutable!)) not found; using \(fallback) as the main executable.")
                }
            }
        }
        if let idx = mainIndex {
            binaries[idx].isExecutable = true
            binaries[idx].isNestedCode = false
        }

        // App extensions.
        var appexRoots = Set<String>()
        for entry in files {
            let comps = entry.path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
            guard comps.first == "Payload", comps.count >= 3 else { continue }
            if let idx = comps.firstIndex(where: { $0.hasSuffix(".appex") }), idx + 1 < comps.count {
                appexRoots.insert(comps[0...idx].joined(separator: "/"))
            }
        }

        var extensions: [AppExtensionInfo] = []
        var extensionEntitlements: [String: [String: PlistValue]] = [:]
        for appex in appexRoots.sorted() {
            var extBundleID: String?
            var extPoint: String?
            var extExecutable: String?
            if let data = try? zip.data(for: appex + "/Info.plist"),
               let parsed = try? PlistValue(plistData: data), let dict = parsed.dictionaryValue {
                extBundleID = dict["CFBundleIdentifier"]?.stringValue
                extExecutable = dict["CFBundleExecutable"]?.stringValue
                extPoint = dict["NSExtension"]?.dictionaryValue?["NSExtensionPointIdentifier"]?.stringValue
            } else {
                warnings.append("Could not read \(appex)/Info.plist.")
            }
            var ent: [String: PlistValue] = [:]
            if let exe = extExecutable, let binary = binaries.first(where: { $0.path == appex + "/" + exe }) {
                ent = binary.signedEntitlements
            }
            extensionEntitlements[appex] = ent
            extensions.append(AppExtensionInfo(path: appex, bundleIdentifier: extBundleID, extensionPoint: extPoint, executable: extExecutable))
        }

        // Provisioning profile.
        var provisioning: ProvisioningInfo?
        if let pdata = try? zip.data(for: root + "/embedded.mobileprovision") {
            do {
                provisioning = try ProvisioningProfile.parse(pdata)
            } catch {
                warnings.append("Could not parse embedded.mobileprovision: \(error.localizedDescription)")
            }
        } else {
            warnings.append("No embedded provisioning profile found.")
        }

        // Main entitlements: signed entitlements first, then provisioning.
        var mainEntitlements: [String: PlistValue] = [:]
        if let idx = mainIndex, !binaries[idx].signedEntitlements.isEmpty {
            mainEntitlements = binaries[idx].signedEntitlements
        } else if let prov = provisioning, !prov.entitlements.isEmpty {
            mainEntitlements = prov.entitlements
        }

        // Diagnostics.
        let nested = binaries.filter { $0.isNestedCode }
        if !nested.isEmpty {
            warnings.append("Contains \(nested.count) nested binaries: \(nested.map(\.path).joined(separator: ", "))")
        }
        let signerIDs = Array(Set(binaries.compactMap(\.signerIdentifier))).sorted()
        let multipleSigners = signerIDs.count >= 2
        if multipleSigners {
            warnings.append("Multiple signers detected across binaries: \(signerIDs.joined(separator: ", "))")
        }
        var allEntitlements = mainEntitlements
        for ent in extensionEntitlements.values {
            for (key, value) in ent { allEntitlements[key] = value }
        }
        let risky = Entitlements.riskyKeys(allEntitlements)
        if !risky.isEmpty {
            warnings.append("Requests sensitive entitlements: \(risky.joined(separator: ", "))")
        }
        if provisioning?.isExpired == true {
            warnings.append("Provisioning profile is expired.")
        }
        if let idx = mainIndex {
            if !binaries[idx].hasCodeSignature {
                warnings.append("Main executable has no code signature.")
            }
        } else {
            errors.append("No main executable binary found in \(root).")
        }

        return IPAInspection(
            ipaPath: ipaPath,
            sha256: sha256,
            appBundlePath: root,
            bundleIdentifier: bundleIdentifier,
            displayName: displayName,
            shortVersion: shortVersion,
            buildVersion: buildVersion,
            minimumOSVersion: minimumOS,
            mainExecutable: mainPath,
            binaries: binaries,
            extensions: extensions,
            entitlements: mainEntitlements,
            extensionEntitlements: extensionEntitlements,
            provisioning: provisioning,
            multipleSigners: multipleSigners,
            warnings: warnings,
            errors: errors,
            inspectedAt: Date()
        )
    }

    // MARK: - Helpers

    private static func appBundleRoot(of path: String) -> String? {
        let comps = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard comps.count >= 3, comps[0] == "Payload", comps[1].hasSuffix(".app") else { return nil }
        return comps[0] + "/" + comps[1]
    }

    /// True for thin or fat Mach-O magic at the start of the data.
    public static func isMachOMagic(_ data: Data) -> Bool {
        let b = [UInt8](data.prefix(4))
        guard b.count == 4 else { return false }
        switch (b[0], b[1], b[2], b[3]) {
        case (0xcf, 0xfa, 0xed, 0xfe), (0xfe, 0xed, 0xfa, 0xcf),
             (0xce, 0xfa, 0xed, 0xfe), (0xfe, 0xed, 0xfa, 0xce),
             (0xca, 0xfe, 0xba, 0xbe), (0xca, 0xfe, 0xba, 0xbf),
             (0xbe, 0xba, 0xfe, 0xca), (0xbf, 0xba, 0xfe, 0xca):
            return true
        default:
            return false
        }
    }
}
