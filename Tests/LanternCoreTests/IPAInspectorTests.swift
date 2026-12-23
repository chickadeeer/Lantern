import XCTest
@testable import LanternCore

final class IPAInspectorTests: XCTestCase {

    // MARK: - Byte helpers

    private func writeBE32(_ b: inout [UInt8], _ pos: Int, _ v: UInt32) {
        b[pos] = UInt8((v >> 24) & 0xff)
        b[pos + 1] = UInt8((v >> 16) & 0xff)
        b[pos + 2] = UInt8((v >> 8) & 0xff)
        b[pos + 3] = UInt8(v & 0xff)
    }

    private func writeLE32(_ b: inout [UInt8], _ pos: Int, _ v: UInt32) {
        b[pos] = UInt8(v & 0xff)
        b[pos + 1] = UInt8((v >> 8) & 0xff)
        b[pos + 2] = UInt8((v >> 16) & 0xff)
        b[pos + 3] = UInt8((v >> 24) & 0xff)
    }

    private func be32(_ v: UInt32) -> [UInt8] {
        [UInt8((v >> 24) & 0xff), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
    }

    // MARK: - Mach-O fixture builders

    private func codeDirectoryBlob(identifier: String, version: UInt32 = 0x20400) -> [UInt8] {
        let identBytes = Array(identifier.utf8) + [0]
        let pad = (4 - identBytes.count % 4) % 4
        let field = identBytes + [UInt8](repeating: 0, count: pad)
        var header = [UInt8](repeating: 0, count: 44)
        writeBE32(&header, 0, 0xfade0c02)
        writeBE32(&header, 4, UInt32(44 + field.count))
        writeBE32(&header, 8, version)
        writeBE32(&header, 20, 44)
        header[36] = 32 // hashSize
        header[37] = 2  // hashType
        header[39] = 12 // pageSize
        return header + field
    }

    private func entitlementsBlob(_ ent: [String: PlistValue]) throws -> [UInt8] {
        let payload = [UInt8](try Entitlements.xmlData(ent))
        var blob = [UInt8](repeating: 0, count: 8)
        writeBE32(&blob, 0, 0xfade7171)
        writeBE32(&blob, 4, UInt32(8 + payload.count))
        return blob + payload
    }

    private func superBlob(_ blobs: [(UInt32, [UInt8])]) -> [UInt8] {
        let headerLen = 12 + 8 * blobs.count
        var out = [UInt8](repeating: 0, count: headerLen)
        writeBE32(&out, 0, 0xfade0cc0)
        writeBE32(&out, 8, UInt32(blobs.count))
        var offset = headerLen
        for (i, item) in blobs.enumerated() {
            writeBE32(&out, 12 + i * 8, item.0)
            writeBE32(&out, 12 + i * 8 + 4, UInt32(offset))
            offset += item.1.count
        }
        writeBE32(&out, 4, UInt32(offset))
        for item in blobs { out += item.1 }
        return out
    }

    private func thinMachO(identifier: String,
                           entitlements: [String: PlistValue],
                           cputype: UInt32 = 0x0100000c,
                           cpusubtype: UInt32 = 0,
                           includeSignature: Bool = true) throws -> Data {
        var header = [UInt8](repeating: 0, count: 48)
        writeLE32(&header, 0, 0xfeedfacf)
        writeLE32(&header, 4, cputype)
        writeLE32(&header, 8, cpusubtype)
        writeLE32(&header, 12, 2) // MH_EXECUTE
        writeLE32(&header, 16, includeSignature ? 1 : 0) // ncmds
        writeLE32(&header, 20, includeSignature ? 16 : 0) // sizeofcmds
        guard includeSignature else { return Data(header) }
        let blobs: [(UInt32, [UInt8])] = [
            (0, codeDirectoryBlob(identifier: identifier)),
            (5, try entitlementsBlob(entitlements)),
        ]
        let sig = superBlob(blobs)
        writeLE32(&header, 32, 0x1d) // LC_CODE_SIGNATURE
        writeLE32(&header, 36, 16)
        writeLE32(&header, 40, 48)
        writeLE32(&header, 44, UInt32(sig.count))
        return Data(header + sig)
    }

    private func fatMachO(_ slices: [(UInt32, UInt32, Data)]) -> Data {
        let entrySize = 20
        let align = 16
        let headerLen = 8 + entrySize * slices.count
        var offsets: [Int] = []
        var cursor = headerLen
        for slice in slices {
            cursor = (cursor + align - 1) / align * align
            offsets.append(cursor)
            cursor += slice.2.count
        }
        var out = [UInt8](repeating: 0, count: cursor)
        writeBE32(&out, 0, 0xcafebabe)
        writeBE32(&out, 4, UInt32(slices.count))
        for (i, slice) in slices.enumerated() {
            let pos = 8 + i * entrySize
            writeBE32(&out, pos, slice.0)
            writeBE32(&out, pos + 4, slice.1)
            writeBE32(&out, pos + 8, UInt32(offsets[i]))
            writeBE32(&out, pos + 12, UInt32(slice.2.count))
            writeBE32(&out, pos + 16, 4) // 2^4 = 16
            let bytes = [UInt8](slice.2)
            out.replaceSubrange(offsets[i]..<(offsets[i] + bytes.count), with: bytes)
        }
        return Data(out)
    }

    // MARK: - Zip fixture builder (store method only)

    private static let crcTable: [UInt32] = {
        (0..<256).map { i -> UInt32 in
            var c = UInt32(i)
            for _ in 0..<8 {
                c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1)
            }
            return c
        }
    }()

    private func crc32(_ data: Data) -> UInt32 {
        var c: UInt32 = 0xFFFFFFFF
        for byte in data {
            c = Self.crcTable[Int((c ^ UInt32(byte)) & 0xff)] ^ (c >> 8)
        }
        return c ^ 0xFFFFFFFF
    }

    private func makeZip(_ files: [(String, Data)]) -> Data {
        var out = Data()
        var central = Data()
        func le16(_ v: UInt16) -> Data { Data([UInt8(v & 0xff), UInt8((v >> 8) & 0xff)]) }
        func le32(_ v: UInt32) -> Data {
            Data([UInt8(v & 0xff), UInt8((v >> 8) & 0xff), UInt8((v >> 16) & 0xff), UInt8((v >> 24) & 0xff)])
        }
        for (name, data) in files {
            let nameBytes = Array(name.utf8)
            let crc = crc32(data)
            let offset = out.count
            out.append(le32(0x04034b50))
            out.append(le16(20)); out.append(le16(0)); out.append(le16(0)) // version, flags, method store
            out.append(le16(0)); out.append(le16(0)) // time, date
            out.append(le32(crc)); out.append(le32(UInt32(data.count))); out.append(le32(UInt32(data.count)))
            out.append(le16(UInt16(nameBytes.count))); out.append(le16(0))
            out.append(contentsOf: nameBytes)
            out.append(data)

            central.append(le32(0x02014b50))
            central.append(le16(20)); central.append(le16(20)); central.append(le16(0)); central.append(le16(0))
            central.append(le16(0)); central.append(le16(0))
            central.append(le32(crc)); central.append(le32(UInt32(data.count))); central.append(le32(UInt32(data.count)))
            central.append(le16(UInt16(nameBytes.count))); central.append(le16(0)); central.append(le16(0))
            central.append(le16(0)); central.append(le16(0)); central.append(le32(0))
            central.append(le32(UInt32(offset)))
            central.append(contentsOf: nameBytes)
        }
        let cdOffset = out.count
        out.append(central)
        out.append(le32(0x06054b50)); out.append(le16(0)); out.append(le16(0))
        out.append(le16(UInt16(files.count))); out.append(le16(UInt16(files.count)))
        out.append(le32(UInt32(central.count))); out.append(le32(UInt32(cdOffset))); out.append(le16(0))
        return out
    }

    private func xmlPlist(_ dict: [String: Any]) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: dict, format: .xml, options: 0)
    }

    // MARK: - Entitlements

    func testEntitlementsHelpers() throws {
        let ent: [String: PlistValue] = [
            "platform-application": .bool(true),
            "get-task-allow": .bool(true),
            "aps-environment": .string("development"),
        ]
        XCTAssertEqual(Entitlements.containsTrollStoreOnlyKeys(ent), ["platform-application"])
        XCTAssertEqual(Entitlements.riskyKeys(ent), ["get-task-allow", "platform-application"])

        let xml = try Entitlements.xmlData(ent)
        let parsed = try Entitlements.parse(plistData: xml)
        XCTAssertEqual(parsed, ent)

        let comp = Entitlements.comparison(requested: ent, granted: ["aps-environment": .string("development")])
        XCTAssertEqual(Set(comp.dropped.keys), ["platform-application", "get-task-allow"])
        XCTAssertTrue(comp.added.isEmpty)
    }

    // MARK: - Mach-O

    func testThinMachOParsesIdentifierAndEntitlements() throws {
        let data = try thinMachO(identifier: "com.example.main", entitlements: ["platform-application": .bool(true)])
        let info = try MachOInspector.inspect(data: data, path: "Payload/A.app/A", isExecutable: true, isNestedCode: false)
        XCTAssertEqual(info.architectures, ["arm64"])
        XCTAssertTrue(info.hasCodeSignature)
        XCTAssertEqual(info.signerIdentifier, "com.example.main")
        XCTAssertEqual(info.signerIdentifiers, ["com.example.main"])
        XCTAssertEqual(info.signedEntitlements, ["platform-application": .bool(true)])
        XCTAssertTrue(info.isExecutable)
        XCTAssertFalse(info.isNestedCode)
    }

    func testFatMachOMergesArchitecturesAndSigners() throws {
        let arm64 = try thinMachO(identifier: "com.example.a", entitlements: ["aps-environment": .string("production")],
                                  cputype: 0x0100000c, cpusubtype: 0)
        let arm64e = try thinMachO(identifier: "com.example.b", entitlements: [:],
                                   cputype: 0x0100000c, cpusubtype: 2)
        let data = fatMachO([(0x0100000c, 0, arm64), (0x0100000c, 2, arm64e)])
        let info = try MachOInspector.inspect(data: data, path: "Payload/A.app/A", isExecutable: true, isNestedCode: false)
        XCTAssertEqual(info.architectures, ["arm64", "arm64e"])
        XCTAssertEqual(info.signerIdentifiers, ["com.example.a", "com.example.b"])
        XCTAssertEqual(info.signerIdentifier, "com.example.a")
        XCTAssertEqual(info.signedEntitlements, ["aps-environment": .string("production")])
    }

    func testNonMachOThrows() {
        XCTAssertThrowsError(try MachOInspector.inspect(data: Data("hello world".utf8), path: "x", isExecutable: false, isNestedCode: true))
    }

    // MARK: - Provisioning profile

    func testProvisioningProfileParsesXmlInsideCms() throws {
        let xml = try xmlPlist([
            "Name": "Test Profile",
            "TeamName": "Example Team",
            "TeamIdentifier": ["TEAMID1234"],
            "ExpirationDate": Date(timeIntervalSinceNow: 86400),
            "Platforms": ["iOS"],
            "Entitlements": [
                "application-identifier": "TEAMID1234.com.example.test",
                "get-task-allow": true,
            ],
        ])
        var blob = Data("MOCK-CMS-HEADER".utf8)
        blob.append(xml)
        blob.append(Data("MOCK-SIGNATURE".utf8))

        let info = try ProvisioningProfile.parse(blob)
        XCTAssertEqual(info.name, "Test Profile")
        XCTAssertEqual(info.teamID, "TEAMID1234")
        XCTAssertEqual(info.teamName, "Example Team")
        XCTAssertEqual(info.applicationIdentifier, "TEAMID1234.com.example.test")
        XCTAssertEqual(info.platforms, ["iOS"])
        XCTAssertEqual(info.entitlements["get-task-allow"], .bool(true))
        XCTAssertEqual(info.isExpired, false)

        let expiredXML = try xmlPlist([
            "Name": "Old",
            "ExpirationDate": Date(timeIntervalSinceNow: -86400),
        ])
        let expired = try ProvisioningProfile.parse(expiredXML)
        XCTAssertEqual(expired.isExpired, true)

        XCTAssertThrowsError(try ProvisioningProfile.parse(Data("not a profile".utf8)))
    }

    // MARK: - Full IPA inspection

    func testFullIPAInspection() throws {
        let mainBinary = try thinMachO(
            identifier: "com.example.test",
            entitlements: ["platform-application": .bool(true), "application-identifier": .string("TEAM.com.example.test")]
        )
        let nestedDylib = try thinMachO(identifier: "com.other.signer", entitlements: [:])
        let widgetBinary = try thinMachO(
            identifier: "com.example.test.widget",
            entitlements: ["aps-environment": .string("development")]
        )

        let appInfo = try xmlPlist([
            "CFBundleIdentifier": "com.example.test",
            "CFBundleDisplayName": "Test App",
            "CFBundleShortVersionString": "1.2.3",
            "CFBundleVersion": "45",
            "MinimumOSVersion": "16.0",
            "CFBundleExecutable": "Test",
        ])
        let widgetInfo = try xmlPlist([
            "CFBundleIdentifier": "com.example.test.widget",
            "CFBundleExecutable": "Widget",
            "NSExtension": ["NSExtensionPointIdentifier": "com.apple.widgetkit-extension"],
        ])
        let profileXML = try xmlPlist([
            "Name": "Test Profile",
            "TeamName": "Example Team",
            "TeamIdentifier": ["TEAMID1234"],
            "ExpirationDate": Date(timeIntervalSinceNow: 86400),
            "Platforms": ["iOS"],
            "Entitlements": ["application-identifier": "TEAMID1234.com.example.test"],
        ])
        var profile = Data("CMS-BEGIN".utf8)
        profile.append(profileXML)
        profile.append(Data("CMS-END".utf8))

        let ipa = makeZip([
            ("Payload/Test.app/Info.plist", appInfo),
            ("Payload/Test.app/Test", mainBinary),
            ("Payload/Test.app/Frameworks/Nested.dylib", nestedDylib),
            ("Payload/Test.app/PlugIns/Widget.appex/Info.plist", widgetInfo),
            ("Payload/Test.app/PlugIns/Widget.appex/Widget", widgetBinary),
            ("Payload/Test.app/embedded.mobileprovision", profile),
            ("Payload/Test.app/Assets.car", Data([0x01, 0x02, 0x03, 0x04])),
        ])

        let zip = try ZipArchive(data: ipa)
        let result = try IPAInspector.inspect(zip: zip, ipaPath: "/tmp/Test.ipa", sha256: "deadbeef")

        XCTAssertEqual(result.appBundlePath, "Payload/Test.app")
        XCTAssertEqual(result.bundleIdentifier, "com.example.test")
        XCTAssertEqual(result.displayName, "Test App")
        XCTAssertEqual(result.shortVersion, "1.2.3")
        XCTAssertEqual(result.buildVersion, "45")
        XCTAssertEqual(result.minimumOSVersion, "16.0")
        XCTAssertEqual(result.mainExecutable, "Payload/Test.app/Test")
        XCTAssertTrue(result.errors.isEmpty, "unexpected errors: \(result.errors)")

        XCTAssertEqual(result.binaries.count, 3)
        let main = try XCTUnwrap(result.binaries.first(where: { $0.path == "Payload/Test.app/Test" }))
        XCTAssertTrue(main.isExecutable)
        XCTAssertFalse(main.isNestedCode)
        XCTAssertTrue(main.hasCodeSignature)
        XCTAssertEqual(main.architectures, ["arm64"])
        XCTAssertEqual(result.nestedBinaries.map(\.path).sorted(), [
            "Payload/Test.app/Frameworks/Nested.dylib",
            "Payload/Test.app/PlugIns/Widget.appex/Widget",
        ])

        XCTAssertEqual(result.entitlements["platform-application"], .bool(true))
        XCTAssertEqual(result.extensions.count, 1)
        let ext = try XCTUnwrap(result.extensions.first)
        XCTAssertEqual(ext.path, "Payload/Test.app/PlugIns/Widget.appex")
        XCTAssertEqual(ext.bundleIdentifier, "com.example.test.widget")
        XCTAssertEqual(ext.extensionPoint, "com.apple.widgetkit-extension")
        XCTAssertEqual(ext.executable, "Widget")
        XCTAssertEqual(result.extensionEntitlements["Payload/Test.app/PlugIns/Widget.appex"]?["aps-environment"], .string("development"))

        XCTAssertEqual(result.provisioning?.teamID, "TEAMID1234")
        XCTAssertEqual(result.provisioning?.name, "Test Profile")
        XCTAssertEqual(result.provisioning?.isExpired, false)

        XCTAssertTrue(result.multipleSigners)
        XCTAssertTrue(result.warnings.contains { $0.contains("Multiple signers") }, "warnings: \(result.warnings)")
        XCTAssertTrue(result.warnings.contains { $0.contains("nested binaries") }, "warnings: \(result.warnings)")
        XCTAssertTrue(result.warnings.contains { $0.contains("sensitive entitlements") }, "warnings: \(result.warnings)")
        XCTAssertFalse(result.warnings.contains { $0.contains("expired") }, "warnings: \(result.warnings)")

        // inspect(ipaURL:) computes the SHA-256 and matches the data-based path.
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("lantern-test-\(UUID().uuidString).ipa")
        try ipa.write(to: tmp)
        defer { try? FileManager.default.removeItem(at: tmp) }
        let fromURL = try IPAInspector.inspect(ipaURL: tmp)
        XCTAssertEqual(fromURL.sha256, SHA256.hex(ipa))
        XCTAssertEqual(fromURL.bundleIdentifier, "com.example.test")
        XCTAssertEqual(fromURL.binaries.count, 3)
    }

    func testIPAWithoutAppBundleReportsError() throws {
        let ipa = makeZip([("README.txt", Data("no app here".utf8))])
        let zip = try ZipArchive(data: ipa)
        let result = try IPAInspector.inspect(zip: zip, ipaPath: "/tmp/Bad.ipa", sha256: "00")
        XCTAssertNil(result.appBundlePath)
        XCTAssertFalse(result.errors.isEmpty)
        XCTAssertTrue(result.binaries.isEmpty)
    }

    func testUnsignedMainBinaryWarns() throws {
        let unsigned = try thinMachO(identifier: "unused", entitlements: [:], includeSignature: false)
        let info = try xmlPlist([
            "CFBundleIdentifier": "com.example.unsigned",
            "CFBundleExecutable": "App",
        ])
        let ipa = makeZip([
            ("Payload/App.app/Info.plist", info),
            ("Payload/App.app/App", unsigned),
        ])
        let result = try IPAInspector.inspect(zip: try ZipArchive(data: ipa), ipaPath: "/tmp/App.ipa", sha256: "00")
        let main = try XCTUnwrap(result.binaries.first(where: { $0.isExecutable }))
        XCTAssertFalse(main.hasCodeSignature)
        XCTAssertTrue(result.warnings.contains { $0.contains("no code signature") }, "warnings: \(result.warnings)")
        XCTAssertTrue(result.entitlements.isEmpty)
    }
}
