import XCTest
import CLanternSign
@testable import LanternCore

/// Tests for the portable C signing core (Sources/CLanternSign).
/// Cryptographic fixtures (RSA key, certificate, CMS) are generated in a
/// temporary folder with openssl at test time. No keys or certificates are
/// stored in the repository; tests skip if openssl is not available.
final class SignerTests: XCTestCase {
    // MARK: - Fixtures

    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("lantern-sign-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// Minimal 64-bit Mach-O executable with __TEXT and LC_CODE_SIGNATURE
    /// pointing at a small dummy blob at the end of the file.
    private func makeFixtureMachO(filetype: UInt32 = 2,
                                  includeCodeSignature: Bool = true,
                                  textSize: UInt64 = 0x1000) -> Data {
        let page = 0x1000
        // Header (32) + __TEXT segment (72) + optional LC_CODE_SIGNATURE (16)
        var headerSize = 32 + 72
        if includeCodeSignature { headerSize += 16 }
        // Put real content in the first page: header followed by padding.
        var data = Data(count: page)
        func put32(_ offset: Int, _ v: UInt32) {
            data[offset] = UInt8(truncatingIfNeeded: v)
            data[offset + 1] = UInt8(truncatingIfNeeded: v >> 8)
            data[offset + 2] = UInt8(truncatingIfNeeded: v >> 16)
            data[offset + 3] = UInt8(truncatingIfNeeded: v >> 24)
        }
        func put64(_ offset: Int, _ v: UInt64) {
            for i in 0..<8 { data[offset + i] = UInt8(truncatingIfNeeded: v >> (8 * UInt64(i))) }
        }
        func putName(_ offset: Int, _ name: String) {
            let bytes = Array(name.utf8)
            for (i, b) in bytes.enumerated() where i < 16 { data[offset + i] = b }
        }
        // mach_header_64
        put32(0, 0xfeedfacf)
        put32(4, 0x0100000c) // CPU_TYPE_ARM64
        put32(8, 0)
        put32(12, filetype)
        put32(16, includeCodeSignature ? 2 : 1)
        put32(20, UInt32(headerSize - 32))
        put32(24, 0)
        put32(28, 0)

        // __TEXT segment (empty, just enough for execSegLimit)
        let seg = 32
        put32(seg, 0x19)
        put32(seg + 4, 72)
        putName(seg + 8, "__TEXT")
        put64(seg + 24, 0x100000000)
        put64(seg + 32, 0x4000)
        put64(seg + 40, 0)
        put64(seg + 48, textSize)

        if includeCodeSignature {
            let cmd = 32 + 72
            put32(cmd, 0x1d)
            put32(cmd + 4, 16)
            put32(cmd + 8, UInt32(page))
            put32(cmd + 12, 16)
        }
        // Append old dummy signature blob (16 bytes)
        var sig = Data(count: 16)
        sig[0] = 0xfa; sig[1] = 0xde; sig[2] = 0x0c; sig[3] = 0xc0
        sig[4] = 0; sig[5] = 0; sig[6] = 0; sig[7] = 16
        sig[8] = 0; sig[9] = 0; sig[10] = 0; sig[11] = 0
        data.append(sig)
        return data
    }

    private func makeEncryptedFixture() -> Data {
        // Header + __TEXT + LC_ENCRYPTION_INFO_64 + LC_CODE_SIGNATURE
        let page = 0x1000
        var data = Data(count: page)
        func put32(_ offset: Int, _ v: UInt32) {
            data[offset] = UInt8(truncatingIfNeeded: v)
            data[offset + 1] = UInt8(truncatingIfNeeded: v >> 8)
            data[offset + 2] = UInt8(truncatingIfNeeded: v >> 16)
            data[offset + 3] = UInt8(truncatingIfNeeded: v >> 24)
        }
        func put64(_ offset: Int, _ v: UInt64) {
            for i in 0..<8 { data[offset + i] = UInt8(truncatingIfNeeded: v >> (8 * UInt64(i))) }
        }
        for (i, b) in Array("__TEXT".utf8).enumerated() { data[32 + 8 + i] = b }
        put32(0, 0xfeedfacf)
        put32(4, 0x0100000c)
        put32(12, 2)
        put32(16, 3)
        put32(20, 72 + 24 + 16)
        // __TEXT
        put32(32, 0x19); put32(36, 72)
        put64(32 + 48, 0x1000)
        // LC_ENCRYPTION_INFO_64 (cmd 0x2c, cmdsize 24, cryptid at +16)
        let enc = 32 + 72
        put32(enc, 0x2c); put32(enc + 4, 24); put32(enc + 8, 0x1000); put32(enc + 12, 0x1000); put32(enc + 16, 1)
        // LC_CODE_SIGNATURE
        let cs = enc + 24
        put32(cs, 0x1d); put32(cs + 4, 16); put32(cs + 8, UInt32(page)); put32(cs + 12, 16)
        var sig = Data(count: 16)
        sig[0] = 0xfa; sig[1] = 0xde; sig[2] = 0x0c; sig[3] = 0xc0
        sig[7] = 16
        data.append(sig)
        return data
    }

    private func withErrorBuffer(_ body: (UnsafeMutablePointer<CChar>, Int) throws -> Int32) rethrows -> (Int32, String) {
        var buf = [CChar](repeating: 0, count: 512)
        let rc = try body(&buf, buf.count)
        return (rc, String(cString: buf))
    }

    private func signAdHoc(_ input: Data, entitlements: Data?, team: String? = nil) -> (rc: Int32, data: Data?, error: String) {
        let bytes = [UInt8](input)
        var outPtr: UnsafeMutablePointer<UInt8>?
        var outLen = 0
        var rc: Int32 = -1
        var err = ""
        if let entitlements {
            let ents = [UInt8](entitlements)
            let r = withErrorBuffer { eb, el in
                ents.withUnsafeBufferPointer { ebuf in
                    bytes.withUnsafeBufferPointer { ibuf in
                        lantern_sign_adhoc(ibuf.baseAddress, ibuf.count, ebuf.baseAddress, ebuf.count,
                                           nil, &outPtr, &outLen, eb, el)
                    }
                }
            }
            rc = r.0
            err = r.1
        } else {
            let r = withErrorBuffer { eb, el in
                bytes.withUnsafeBufferPointer { ibuf in
                    lantern_sign_adhoc(ibuf.baseAddress, ibuf.count, nil, 0,
                                       nil, &outPtr, &outLen, eb, el)
                }
            }
            rc = r.0
            err = r.1
        }
        if rc == 0, let p = outPtr {
            let result = Data(bytes: p, count: outLen)
            lantern_free(UnsafeMutableRawPointer(p))
            return (rc, result, err)
        }
        return (rc, nil, err)
    }

    private func makeEntitlementsXML(_ extra: String = "") -> Data {
        let xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict><key>application-identifier</key><string>TEST.com.example.app</string>\(extra)</dict></plist>
        """
        return Data(xml.utf8)
    }

    // MARK: - Ad-hoc signing tests

    func testAdHocSignProducesSuperblobAndRoundTripsEntitlements() throws {
        let fixture = makeFixtureMachO()
        let ents = makeEntitlementsXML()
        let result = signAdHoc(fixture, entitlements: ents)
        XCTAssertEqual(result.rc, 0, result.error)
        guard let signed = result.data else { return XCTFail("no output") }

        let csOff = 32 + 72 + 8
        let dataoff = Int(UInt32(signed[csOff]) | UInt32(signed[csOff + 1]) << 8 | UInt32(signed[csOff + 2]) << 16 | UInt32(signed[csOff + 3]) << 24)
        XCTAssertEqual(dataoff % 16, 0)
        let datasize = Int(UInt32(signed[csOff + 4]) | UInt32(signed[csOff + 5]) << 8 | UInt32(signed[csOff + 6]) << 16 | UInt32(signed[csOff + 7]) << 24)
        XCTAssertEqual(dataoff % 16, 0)
        XCTAssertEqual(dataoff + datasize, signed.count)
        // superblob magic
        XCTAssertEqual(Array(signed[dataoff..<dataoff + 4]), [0xfa, 0xde, 0x0c, 0xc0])
        // count = 2 (CD + entitlements)
        XCTAssertEqual(signed[dataoff + 11], 2)

        let bytes = [UInt8](signed)
        var outPtr: UnsafeMutablePointer<UInt8>?
        var outLen = 0
        let rc = bytes.withUnsafeBufferPointer { b in
            lantern_macho_entitlements(b.baseAddress, b.count, &outPtr, &outLen)
        }
        XCTAssertEqual(rc, 0)
        if let p = outPtr {
            XCTAssertEqual(Data(bytes: p, count: outLen), ents)
            lantern_free(UnsafeMutableRawPointer(p))
        }

        // Filetype and encryption helpers.
        bytes.withUnsafeBufferPointer { b in
            XCTAssertEqual(lantern_macho_filetype(b.baseAddress, b.count), 2)
            XCTAssertEqual(lantern_macho_is_encrypted(b.baseAddress, b.count), 0)
        }

        // CD hash helper (slot 0, SHA256) must match manual hashing of the CD blob.
        var hash = [UInt8](repeating: 0, count: 64)
        var hashLen = 0
        let hrc = bytes.withUnsafeBufferPointer { b in
            lantern_macho_cd_hash(b.baseAddress, b.count, 0, 2, &hash, &hashLen)
        }
        XCTAssertEqual(hrc, 0)
        XCTAssertEqual(hashLen, 32)
        // first index entry -> CD blob at dataoff + 12 + 8
        let entry = dataoff + 12 + 4
        let blobOff = Int(UInt32(signed[entry]) << 24 | UInt32(signed[entry + 1]) << 16 | UInt32(signed[entry + 2]) << 8 | UInt32(signed[entry + 3]))
        let blobLen = Int(UInt32(signed[dataoff + blobOff + 4]) << 24 | UInt32(signed[dataoff + blobOff + 5]) << 16 | UInt32(signed[dataoff + blobOff + 6]) << 8 | UInt32(signed[dataoff + blobOff + 7]))
        let manual = [UInt8](signed[(dataoff + blobOff)..<(dataoff + blobOff + blobLen)])
        let expected = [UInt8](SHA256.digest(Data(manual)))
        XCTAssertEqual(Array(hash.prefix(32)), expected)

        // CodeDirectory page hashes: verify page 0 hash at hashOffset.
        let cdStart = dataoff + blobOff
        let version = UInt32(signed[cdStart + 8]) << 24 | UInt32(signed[cdStart + 9]) << 16 | UInt32(signed[cdStart + 10]) << 8 | UInt32(signed[cdStart + 11])
        XCTAssertEqual(version, 0x20400)
        let hashOffset = Int(UInt32(signed[cdStart + 16]) << 24 | UInt32(signed[cdStart + 17]) << 16 | UInt32(signed[cdStart + 18]) << 8 | UInt32(signed[cdStart + 19]))
        let page0 = [UInt8](signed[0..<4096])
        let page0Hash = [UInt8](SHA256.digest(Data(page0)))
        XCTAssertEqual(Array(signed[(cdStart + hashOffset)..<(cdStart + hashOffset + 32)]), page0Hash)
        // entitlements hash in special slot -5 (the blob includes its 8-byte header)
        var entBlob = Data([0xfa, 0xde, 0x71, 0x71])
        let entBlobLen = UInt32(8 + ents.count)
        entBlob.append(contentsOf: [UInt8(truncatingIfNeeded: entBlobLen >> 24), UInt8(truncatingIfNeeded: entBlobLen >> 16), UInt8(truncatingIfNeeded: entBlobLen >> 8), UInt8(truncatingIfNeeded: entBlobLen)])
        entBlob.append(ents)
        let entBlobHash = [UInt8](SHA256.digest(entBlob))
        XCTAssertEqual(Array(signed[(cdStart + hashOffset - 5 * 32)..<(cdStart + hashOffset - 4 * 32)]), entBlobHash)
    }

    func testAdHocSignRejectsEncryptedBinary() {
        let fixture = makeEncryptedFixture()
        let result = signAdHoc(fixture, entitlements: nil)
        XCTAssertEqual(result.rc, Int32(LANTERN_SIGN_ERR_ENCRYPTED), result.error)
    }

    func testAdHocSignAddsCodeSignatureCommandWhenThereIsHeaderPadding() {
        let fixture = makeFixtureMachO(includeCodeSignature: false)
        let result = signAdHoc(fixture, entitlements: nil)
        XCTAssertEqual(result.rc, 0, result.error)
        guard let signed = result.data else { return XCTFail("no output") }
        let bytes = [UInt8](signed)
        // ncmds should have grown by one and the new LC should be findable.
        var cs: [UInt8] = []
        var cdLen = 0
        bytes.withUnsafeBufferPointer { b in
            // CDHash helper requires the signature slot to exist; success proves
            // LC_CODE_SIGNATURE was added and points at a real superblob.
            var h = [UInt8](repeating: 0, count: 64)
            let rc = lantern_macho_cd_hash(b.baseAddress, b.count, 0, 2, &h, &cdLen)
            XCTAssertEqual(rc, 0)
            cs = Array(h.prefix(32))
        }
        XCTAssertEqual(cdLen, 32)
        XCTAssertEqual(cs.count, 32)
    }

    func testAdHocSignRejectsMissingCodeSignatureWithoutHeaderPadding() {
        // Fill the header padding with non-zero bytes so LC cannot be added.
        var fixture = makeFixtureMachO(includeCodeSignature: false)
        let padStart = 32 + 72 // end of load commands
        for i in padStart..<(padStart + 16) { fixture[i] = 0xAA }
        let result = signAdHoc(fixture, entitlements: nil)
        XCTAssertEqual(result.rc, Int32(LANTERN_SIGN_ERR_UNSUPPORTED), result.error)
    }

    func testAdHocSignRejectsObjectFile() {
        let fixture = makeFixtureMachO(filetype: 1)
        let result = signAdHoc(fixture, entitlements: nil)
        XCTAssertEqual(result.rc, Int32(LANTERN_SIGN_ERR_UNSUPPORTED), result.error)
    }

    func testFatBinarySigningProducesThinArm64() {
        // Build a fat header around two slices: x86_64 dummy + arm64 fixture.
        let arm = makeFixtureMachO()
        var fat = Data()
        func be32(_ v: UInt32) -> [UInt8] {
            [UInt8(truncatingIfNeeded: v >> 24), UInt8(truncatingIfNeeded: v >> 16), UInt8(truncatingIfNeeded: v >> 8), UInt8(truncatingIfNeeded: v)]
        }
        fat.append(contentsOf: be32(0xcafebabe))
        fat.append(contentsOf: be32(1))
        fat.append(contentsOf: be32(0x0100000c)) // cputype arm64
        fat.append(contentsOf: be32(0)) // subtype
        let offset = 8 + 20
        fat.append(contentsOf: be32(UInt32(offset)))
        fat.append(contentsOf: be32(UInt32(arm.count)))
        fat.append(contentsOf: be32(0))
        fat.append(arm)
        let result = signAdHoc(fat, entitlements: nil)
        XCTAssertEqual(result.rc, 0, result.error)
        guard let signed = result.data else { return }
        XCTAssertEqual(Array(signed.prefix(4)), [0xcf, 0xfa, 0xed, 0xfe], "fat input should sign to a thin arm64 output")
    }

    // MARK: - openssl helpers

    private func run(_ launchPath: String, _ args: [String], cwd: URL? = nil) throws -> Data {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: launchPath)
        p.arguments = args
        if let cwd { p.currentDirectoryURL = cwd }
        let out = Pipe()
        let err = Pipe()
        p.standardOutput = out
        p.standardError = err
        try p.run()
        p.waitUntilExit()
        let data = out.fileHandleForReading.readDataToEndOfFile()
        if p.terminationStatus != 0 {
            let e = String(data: err.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            throw NSError(domain: "openssl", code: Int(p.terminationStatus), userInfo: [NSLocalizedDescriptionKey: e])
        }
        return data
    }

    private func opensslAvailable() -> Bool {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", "command -v openssl >/dev/null 2>&1"]
        try? p.run()
        p.waitUntilExit()
        return p.terminationStatus == 0
    }

    private struct CryptoFixtures {
        let dir: URL
        let certPEM: URL
        let certDER: URL
        let keyPEM: URL
        let keyPKCS1: Data
    }

    private func makeCryptoFixtures() throws -> CryptoFixtures {
        let dir = try makeTempDir()
        let keyPEM = dir.appendingPathComponent("key.pem")
        let certPEM = dir.appendingPathComponent("cert.pem")
        let certDER = dir.appendingPathComponent("cert.der")
        let keyDER = dir.appendingPathComponent("key.der")
        _ = try run("/usr/bin/openssl", ["genrsa", "-out", keyPEM.path, "2048"], cwd: dir)
        _ = try run("/usr/bin/openssl", ["req", "-x509", "-new", "-key", keyPEM.path, "-out", certPEM.path,
                                          "-days", "30", "-subj", "/CN=Lantern Test Signer"], cwd: dir)
        _ = try run("/usr/bin/openssl", ["x509", "-in", certPEM.path, "-outform", "DER", "-out", certDER.path], cwd: dir)
        _ = try run("/usr/bin/openssl", ["rsa", "-in", keyPEM.path, "-traditional", "-outform", "DER", "-out", keyDER.path], cwd: dir)
        let keyData = try Data(contentsOf: keyDER)
        return CryptoFixtures(dir: dir, certPEM: certPEM, certDER: certDER, keyPEM: keyPEM, keyPKCS1: keyData)
    }

    func testRSASignVerifiesWithOpenSSL() throws {
        try XCTSkipUnless(opensslAvailable(), "openssl not available")
        let fx = try makeCryptoFixtures()
        defer { try? FileManager.default.removeItem(at: fx.dir) }
        let message = Data("lantern rsa test message".utf8)
        let msgBytes = [UInt8](message)
        let keyBytes = [UInt8](fx.keyPKCS1)
        var sigPtr: UnsafeMutablePointer<UInt8>?
        var sigLen = 0
        let (rc, err): (Int32, String) = withErrorBuffer { eb, el in
            msgBytes.withUnsafeBufferPointer { mb in
                keyBytes.withUnsafeBufferPointer { kb in
                    lantern_rsa_sign_sha256(mb.baseAddress, mb.count, kb.baseAddress, kb.count,
                                            &sigPtr, &sigLen, eb, el)
                }
            }
        }
        XCTAssertEqual(rc, 0, err)
        guard let p = sigPtr else { return XCTFail("no signature") }
        let sig = Data(bytes: p, count: sigLen)
        lantern_free(UnsafeMutableRawPointer(p))
        XCTAssertEqual(sig.count, 256)

        let msgURL = fx.dir.appendingPathComponent("msg.bin")
        let sigURL = fx.dir.appendingPathComponent("sig.bin")
        try message.write(to: msgURL)
        try sig.write(to: sigURL)
        let pub = fx.dir.appendingPathComponent("pub.pem")
        _ = try run("/usr/bin/openssl", ["rsa", "-in", fx.keyPEM.path, "-pubout", "-out", pub.path], cwd: fx.dir)
        let verify = Process()
        verify.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        verify.arguments = ["dgst", "-sha256", "-verify", pub.path, "-signature", sigURL.path, msgURL.path]
        let pipe = Pipe()
        verify.standardOutput = pipe
        verify.standardError = pipe
        try verify.run()
        verify.waitUntilExit()
        let text = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        XCTAssertEqual(verify.terminationStatus, 0, "openssl verify failed: \(text)")
    }

    private func makeSyntheticTemplate(dir: URL) throws -> (cdBlob: Data, cmsDER: Data) {
        // Create a synthetic "App Store style" primary CodeDirectory blob.
        // It only needs the CodeDirectory magic, a TeamID, and a SHA1 hash type
        // for our signer; CoreTrust itself is not available in tests.
        let team = "TESTTEAM01"
        func be32(_ v: UInt32) -> [UInt8] { [UInt8(truncatingIfNeeded: v >> 24), UInt8(truncatingIfNeeded: v >> 16), UInt8(truncatingIfNeeded: v >> 8), UInt8(truncatingIfNeeded: v)] }
        let ident = "test.ident"
        let identOffset = 52
        let teamOffset = identOffset + ident.count + 1
        let total = teamOffset + team.count + 1
        var cd = Data()
        cd.append(contentsOf: be32(0xfade0c02))
        cd.append(contentsOf: be32(UInt32(total)))
        cd.append(contentsOf: be32(0x20100))
        cd.append(contentsOf: be32(0))
        cd.append(contentsOf: be32(52)) // hashOffset (unused here)
        cd.append(contentsOf: be32(UInt32(identOffset)))
        cd.append(contentsOf: be32(0)) // nSpecialSlots
        cd.append(contentsOf: be32(0)) // nCodeSlots
        cd.append(contentsOf: be32(0)) // codeLimit
        cd.append(1) // hashSize (SHA1)
        cd.append(1) // hashType SHA1
        cd.append(0) // platform
        cd.append(0) // pageSize
        cd.append(contentsOf: be32(0)) // spare2
        cd.append(contentsOf: be32(0)) // scatterOffset
        cd.append(contentsOf: be32(UInt32(teamOffset)))
        cd.append(contentsOf: Array(ident.utf8))
        cd.append(0)
        cd.append(contentsOf: Array(team.utf8))
        cd.append(0)
        XCTAssertEqual(cd.count, total)

        // Generate a template CMS with openssl cms -sign over the CD bytes.
        let cdURL = dir.appendingPathComponent("primary_cd.bin")
        try cd.write(to: cdURL)
        let keyPEM = dir.appendingPathComponent("key.pem")
        let certPEM = dir.appendingPathComponent("cert.pem")
        let cmsURL = dir.appendingPathComponent("template.cms")
        _ = try run("/usr/bin/openssl", ["cms", "-sign", "-binary", "-in", cdURL.path,
                                         "-signer", certPEM.path, "-inkey", keyPEM.path,
                                         "-outform", "DER", "-out", cmsURL.path, "-nosmimecap",
                                         "-md", "sha256", "-nodetach"], cwd: dir)
        let cms = try Data(contentsOf: cmsURL)
        return (cd, cms)
    }

    func testCMSSignerInjectionAddsSecondSigner() throws {
        try XCTSkipUnless(opensslAvailable(), "openssl not available")
        let fx = try makeCryptoFixtures()
        defer { try? FileManager.default.removeItem(at: fx.dir) }
        let (primaryCD, templateCMS) = try makeSyntheticTemplate(dir: fx.dir)
        let alternateCD = Data(repeating: 0xAB, count: 300)
        let certDER = [UInt8](try Data(contentsOf: fx.certDER))
        let key = [UInt8](fx.keyPKCS1)
        let primary = [UInt8](primaryCD)
        let alternate = [UInt8](alternateCD)
        let cms = [UInt8](templateCMS)

        var outPtr: UnsafeMutablePointer<UInt8>?
        var outLen = 0
        let (rc, err): (Int32, String) = withErrorBuffer { eb, el in
            lantern_cms_add_signer(cms, cms.count, primary, primary.count, alternate, alternate.count,
                                   certDER, certDER.count, key, key.count, &outPtr, &outLen, eb, el)
        }
        XCTAssertEqual(rc, 0, err)
        guard let p = outPtr else { return XCTFail("no blob") }
        let blob = Data(bytes: p, count: outLen)
        lantern_free(UnsafeMutableRawPointer(p))
        XCTAssertEqual(Array(blob.prefix(4)), [0xfa, 0xde, 0x0b, 0x01])
        let declared = Int(UInt32(blob[4]) << 24 | UInt32(blob[5]) << 16 | UInt32(blob[6]) << 8 | UInt32(blob[7]))
        XCTAssertEqual(declared, blob.count)
        let derURL = fx.dir.appendingPathComponent("out.cms")
        try blob.subdata(in: 8..<blob.count).write(to: derURL)
        let printed = try run("/usr/bin/openssl", ["cms", "-cmsout", "-print", "-inform", "DER", "-in", derURL.path], cwd: fx.dir)
        let text = String(data: printed, encoding: .utf8) ?? ""
        // Count signerInfo entries; openssl prints one "signerInfos:" block with
        // one "version:" per signer.
        let signerMatches = text.components(separatedBy: "d.issuerAndSerialNumber:").count - 1
        XCTAssertEqual(signerMatches, 2, "expected two signers in CMS:\n\(text.prefix(2000))")
        XCTAssertTrue(text.contains("1.2.840.113635.100.9.2"), "cdhashes DER attribute missing")
        XCTAssertTrue(text.contains("1.2.840.113635.100.9.1"), "cdhashes text attribute missing")
        // The raw XML CDHashes attribute should contain the alternate CD's first 20 hash bytes.
        let altHash = [UInt8](SHA256.digest(alternateCD))
        let base64 = Data(altHash.prefix(20)).base64EncodedString()
        XCTAssertNotNil(blob.range(of: Data(base64.utf8)),
                        "truncated alternate CD hash not present in attribute")
    }

    func testCoreTrustSigningStructure() throws {
        try XCTSkipUnless(opensslAvailable(), "openssl not available")
        let fx = try makeCryptoFixtures()
        defer { try? FileManager.default.removeItem(at: fx.dir) }
        let (primaryCD, templateCMS) = try makeSyntheticTemplate(dir: fx.dir)
        let fixture = makeFixtureMachO()
        let ents = makeEntitlementsXML()
        let certDER = [UInt8](try Data(contentsOf: fx.certDER))
        let key = [UInt8](fx.keyPKCS1)
        let inBytes = [UInt8](fixture)
        let entsBytes = [UInt8](ents)
        let primary = [UInt8](primaryCD)
        let cms = [UInt8](templateCMS)

        var outPtr: UnsafeMutablePointer<UInt8>?
        var outLen = 0
        let (rc, err): (Int32, String) = withErrorBuffer { eb, el in
            lantern_sign_coretrust(inBytes, inBytes.count, entsBytes, entsBytes.count,
                                   primary, primary.count, cms, cms.count,
                                   certDER, certDER.count, key, key.count,
                                   &outPtr, &outLen, eb, el)
        }
        XCTAssertEqual(rc, 0, err)
        guard let p = outPtr else { return XCTFail("no output") }
        let signed = Data(bytes: p, count: outLen)
        lantern_free(UnsafeMutableRawPointer(p))

        let bytes = [UInt8](signed)
        let csOff = 32 + 72 + 8
        let dataoff = Int(UInt32(bytes[csOff]) | UInt32(bytes[csOff + 1]) << 8 | UInt32(bytes[csOff + 2]) << 16 | UInt32(bytes[csOff + 3]) << 24)
        XCTAssertEqual(Array(bytes[dataoff..<dataoff + 4]), [0xfa, 0xde, 0x0c, 0xc0])
        let count = Int(UInt32(bytes[dataoff + 8]) << 24 | UInt32(bytes[dataoff + 9]) << 16 | UInt32(bytes[dataoff + 10]) << 8 | UInt32(bytes[dataoff + 11]))
        XCTAssertEqual(count, 4)
        var types: [UInt32] = []
        for i in 0..<count {
            let e = dataoff + 12 + i * 8
            let ty = UInt32(bytes[e]) << 24 | UInt32(bytes[e + 1]) << 16 | UInt32(bytes[e + 2]) << 8 | UInt32(bytes[e + 3])
            types.append(ty)
        }
        XCTAssertEqual(types, [0, 5, 0x1000, 0x10000])

        // Real CD (alternate slot) must have TeamID TESTTEAM01 and flags 0.
        let e2 = dataoff + 12 + 2 * 8 + 4
        let altOff = Int(UInt32(bytes[e2]) << 24 | UInt32(bytes[e2 + 1]) << 16 | UInt32(bytes[e2 + 2]) << 8 | UInt32(bytes[e2 + 3]))
        let cdStart = dataoff + altOff
        let rdBE: (Int) -> UInt32 = { o in
            UInt32(bytes[o]) << 24 | UInt32(bytes[o + 1]) << 16 | UInt32(bytes[o + 2]) << 8 | UInt32(bytes[o + 3])
        }
        XCTAssertEqual(rdBE(cdStart), 0xfade0c02)
        XCTAssertEqual(rdBE(cdStart + 8), 0x20400)
        XCTAssertEqual(rdBE(cdStart + 12), 0, "real CodeDirectory must not have the ad-hoc flag")
        let teamOff = Int(rdBE(cdStart + 48))
        XCTAssertGreaterThan(teamOff, 0)
        let teamStart = cdStart + teamOff
        let teamScanEnd = min(bytes.count, teamStart + 64)
        let teamEnd = bytes[teamStart..<teamScanEnd].firstIndex(of: 0) ?? teamStart
        let team = String(decoding: bytes[teamStart..<teamEnd], as: UTF8.self)
        XCTAssertEqual(team, "TESTTEAM01")

        // Primary slot must be the template CD.
        let e0 = dataoff + 12 + 4
        let primOff = Int(UInt32(bytes[e0]) << 24 | UInt32(bytes[e0 + 1]) << 16 | UInt32(bytes[e0 + 2]) << 8 | UInt32(bytes[e0 + 3]))
        XCTAssertEqual(Array(bytes[(dataoff + primOff)..<(dataoff + primOff + primary.count)]), primary)

        // CMS slot blob should hold a CMS with two signers.
        let e3 = dataoff + 12 + 3 * 8 + 4
        let cmsOff = Int(UInt32(bytes[e3]) << 24 | UInt32(bytes[e3 + 1]) << 16 | UInt32(bytes[e3 + 2]) << 8 | UInt32(bytes[e3 + 3]))
        XCTAssertEqual(rdBE(dataoff + cmsOff), 0xfade0b01)
        let cmsLen = Int(rdBE(dataoff + cmsOff + 4))
        let cmsDER = signed.subdata(in: (dataoff + cmsOff + 8)..<(dataoff + cmsOff + cmsLen))
        let cmsURL = fx.dir.appendingPathComponent("coretrust.cms")
        try cmsDER.write(to: cmsURL)
        let text = String(data: try run("/usr/bin/openssl", ["cms", "-cmsout", "-print", "-inform", "DER", "-in", cmsURL.path], cwd: fx.dir), encoding: .utf8) ?? ""
        XCTAssertEqual(text.components(separatedBy: "d.issuerAndSerialNumber:").count - 1, 2)

        // CDHash helpers: slot 0 -> SHA1 of primary, slot 1 -> SHA256 of real CD.
        var h1 = [UInt8](repeating: 0, count: 64)
        var h1len = 0
        bytes.withUnsafeBufferPointer { b in
            XCTAssertEqual(lantern_macho_cd_hash(b.baseAddress, b.count, 0, 1, &h1, &h1len), 0)
        }
        XCTAssertEqual(Array(h1.prefix(h1len)), [UInt8](SHA.sha1(primaryCD)))
        var h2 = [UInt8](repeating: 0, count: 64)
        var h2len = 0
        bytes.withUnsafeBufferPointer { b in
            XCTAssertEqual(lantern_macho_cd_hash(b.baseAddress, b.count, 1, 2, &h2, &h2len), 0)
        }
        XCTAssertEqual(Array(h2.prefix(32)), [UInt8](SHA256.digest(Data(bytes[cdStart..<(cdStart + Int(rdBE(cdStart + 4)))]))))
    }

    func testExtractTemplateAndAppleMarker() throws {
        try XCTSkipUnless(opensslAvailable(), "openssl not available")
        let fx = try makeCryptoFixtures()
        defer { try? FileManager.default.removeItem(at: fx.dir) }
        let (cd, cms) = try makeSyntheticTemplate(dir: fx.dir)
        // Wrap cd + cms in a superblob and point a fixture LC_CODE_SIGNATURE at it.
        func be32(_ v: UInt32) -> [UInt8] { [UInt8(truncatingIfNeeded: v >> 24), UInt8(truncatingIfNeeded: v >> 16), UInt8(truncatingIfNeeded: v >> 8), UInt8(truncatingIfNeeded: v)] }
        let sigBlob = Data([0xfa, 0xde, 0x0b, 0x01]) + Data(be32(UInt32(8 + cms.count))) + cms
        let headerSize = 12 + 2 * 8
        let off0 = headerSize
        let off1 = off0 + ((cd.count + 3) & ~3)
        let total = off1 + ((sigBlob.count + 3) & ~3)
        var superblob = Data()
        superblob.append(contentsOf: be32(0xfade0cc0))
        superblob.append(contentsOf: be32(UInt32(total)))
        superblob.append(contentsOf: be32(2))
        superblob.append(contentsOf: be32(0)); superblob.append(contentsOf: be32(UInt32(off0)))
        superblob.append(contentsOf: be32(0x10000)); superblob.append(contentsOf: be32(UInt32(off1)))
        superblob.append(cd)
        while superblob.count < off1 { superblob.append(0) }
        superblob.append(sigBlob)
        while superblob.count < total { superblob.append(0) }

        var fixture = makeFixtureMachO()
        let csOff = 32 + 72
        // datasize at csOff + 12
        let n = UInt32(superblob.count)
        let sizeBytes: [UInt8] = [UInt8(truncatingIfNeeded: n), UInt8(truncatingIfNeeded: n >> 8), UInt8(truncatingIfNeeded: n >> 16), UInt8(truncatingIfNeeded: n >> 24)]
        for i in 0..<4 { fixture[csOff + 12 + i] = sizeBytes[i] }
        fixture.replaceSubrange(0x1000..<fixture.count, with: superblob)
        let bytes = [UInt8](fixture)
        var cdPtr: UnsafeMutablePointer<UInt8>?
        var cdLen = 0
        var cmsPtr: UnsafeMutablePointer<UInt8>?
        var cmsLen = 0
        let (rc, err): (Int32, String) = withErrorBuffer { eb, el in
            bytes.withUnsafeBufferPointer { b in
                lantern_extract_appstore_template(b.baseAddress, b.count, &cdPtr, &cdLen, &cmsPtr, &cmsLen, eb, el)
            }
        }
        XCTAssertEqual(rc, 0, err)
        if let p = cdPtr {
            XCTAssertEqual(Data(bytes: p, count: cdLen), cd)
            lantern_free(UnsafeMutableRawPointer(p))
        }
        if let p = cmsPtr {
            XCTAssertEqual(Data(bytes: p, count: cmsLen), cms)
            lantern_free(UnsafeMutableRawPointer(p))
        }
        // Apple marker check works on raw CMS bytes.
        let marked = [UInt8](Data("xApple iPhone OS Application Signingx".utf8))
        let plain = [UInt8](cms)
        marked.withUnsafeBufferPointer { b in
            XCTAssertEqual(lantern_cms_looks_appstore(b.baseAddress, b.count), 1)
        }
        plain.withUnsafeBufferPointer { b in
            XCTAssertEqual(lantern_cms_looks_appstore(b.baseAddress, b.count), 0)
        }
    }

    func testCoreTrustMissingTemplateTeamFails() throws {
        try XCTSkipUnless(opensslAvailable(), "openssl not available")
        let fx = try makeCryptoFixtures()
        defer { try? FileManager.default.removeItem(at: fx.dir) }
        let (badCD, templateCMS) = try makeSyntheticTemplate(dir: fx.dir)
        // Clear teamOffset to simulate a template without TeamID.
        var cdBytes = [UInt8](badCD)
        cdBytes[48] = 0; cdBytes[49] = 0; cdBytes[50] = 0; cdBytes[51] = 0
        let fixture = makeFixtureMachO()
        let inBytes = [UInt8](fixture)
        let certDER = [UInt8](try Data(contentsOf: fx.certDER))
        let key = [UInt8](fx.keyPKCS1)
        let cms = [UInt8](templateCMS)
        var outPtr: UnsafeMutablePointer<UInt8>?
        var outLen = 0
        let (rc, err): (Int32, String) = withErrorBuffer { eb, el in
            lantern_sign_coretrust(inBytes, inBytes.count, nil, 0,
                                   cdBytes, cdBytes.count, cms, cms.count,
                                   certDER, certDER.count, key, key.count,
                                   &outPtr, &outLen, eb, el)
        }
        XCTAssertEqual(rc, Int32(LANTERN_SIGN_ERR_TEMPLATE), err)
        XCTAssertNil(outPtr)
    }
}

// Small test-local SHA1 for asserting CD hashes without CryptoKit.
enum SHA {
    static func sha1(_ data: Data) -> [UInt8] {
        var h: [UInt32] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]
        var msg = [UInt8](data)
        let bitLen = UInt64(msg.count) * 8
        msg.append(0x80)
        while msg.count % 64 != 56 { msg.append(0) }
        for i in (0..<8).reversed() { msg.append(UInt8(truncatingIfNeeded: bitLen >> (8 * UInt64(i)))) }
        func rol(_ v: UInt32, _ n: Int) -> UInt32 { (v << n) | (v >> (32 - n)) }
        for chunk in stride(from: 0, to: msg.count, by: 64) {
            var w = [UInt32](repeating: 0, count: 80)
            for i in 0..<16 {
                let o = chunk + i * 4
                w[i] = UInt32(msg[o]) << 24 | UInt32(msg[o + 1]) << 16 | UInt32(msg[o + 2]) << 8 | UInt32(msg[o + 3])
            }
            for i in 16..<80 { w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1) }
            var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4]
            for i in 0..<80 {
                var f: UInt32 = 0, k: UInt32 = 0
                if i < 20 { f = (b & c) | ((~b) & d); k = 0x5a827999 }
                else if i < 40 { f = b ^ c ^ d; k = 0x6ed9eba1 }
                else if i < 60 { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc }
                else { f = b ^ c ^ d; k = 0xca62c1d6 }
                let temp = rol(a, 5) &+ f &+ e &+ k &+ w[i]
                e = d; d = c; c = rol(b, 30); b = a; a = temp
            }
            h[0] = h[0] &+ a; h[1] = h[1] &+ b; h[2] = h[2] &+ c; h[3] = h[3] &+ d; h[4] = h[4] &+ e
        }
        var out: [UInt8] = []
        for v in h { out.append(UInt8(truncatingIfNeeded: v >> 24)); out.append(UInt8(truncatingIfNeeded: v >> 16)); out.append(UInt8(truncatingIfNeeded: v >> 8)); out.append(UInt8(truncatingIfNeeded: v)) }
        return out
    }
}
