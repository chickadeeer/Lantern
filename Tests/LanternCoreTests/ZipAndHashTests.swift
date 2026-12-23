import XCTest
@testable import LanternCore

final class ZipAndHashTests: XCTestCase {

    // MARK: SHA-256

    func testSHA256KnownVectors() {
        XCTAssertEqual(SHA256.hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        XCTAssertEqual(SHA256.hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        XCTAssertEqual(
            SHA256.hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        )
        XCTAssertEqual(
            SHA256.hex("The quick brown fox jumps over the lazy dog"),
            "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
        )
        // Exactly one block (64 bytes) and just past a block (65 bytes).
        let block = String(repeating: "a", count: 64)
        let blockIncremental = dataHex(SHA256.digest(Data(block.utf8)))
        XCTAssertEqual(blockIncremental.count, 64)
        var hasher = SHA256Hasher()
        hasher.update(Data(block.utf8))
        XCTAssertEqual(dataHex(hasher.finalize()), blockIncremental)
        let pastBlock = Data((0..<1000).map { UInt8($0 % 251) })
        var split = SHA256Hasher()
        for chunk in stride(from: 0, to: pastBlock.count, by: 7) {
            let end = min(chunk + 7, pastBlock.count)
            split.update(pastBlock.subdata(in: chunk..<end))
        }
        XCTAssertEqual(dataHex(split.finalize()), SHA256.hex(pastBlock))
    }

    func testSHA256FileStreaming() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let emptyURL = dir.appendingPathComponent("empty.bin")
        try Data().write(to: emptyURL)
        XCTAssertEqual(try SHA256.hex(ofFileAt: emptyURL), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")

        // Larger than the 1 MiB read chunk so the streaming loop runs more than once.
        var big = Data(count: 2 * 1024 * 1024 + 137)
        for i in 0..<big.count { big[i] = UInt8((i &* 31 &+ 7) % 256) }
        let bigURL = dir.appendingPathComponent("big.bin")
        try big.write(to: bigURL)
        XCTAssertEqual(try SHA256.hex(ofFileAt: bigURL), SHA256.hex(big))

        let abcURL = dir.appendingPathComponent("abc.txt")
        try Data("abc".utf8).write(to: abcURL)
        XCTAssertEqual(try SHA256.hex(ofFileAt: abcURL), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }

    // MARK: ZIP

    func testZipRoundTripStoredAndDeflated() throws {
        let writer = ZipWriter()
        let plist = Data(String(repeating: "<key>CFBundleIdentifier</key><string>com.example.demo</string>", count: 200).utf8)
        let random = Data((0..<512).map { UInt8(($0 &* 73 &+ 11) % 256) })
        try writer.add(path: "Payload/Demo.app/Info.plist", data: plist, compress: true)
        try writer.add(path: "Payload/Demo.app/raw.bin", data: random, compress: false)
        writer.addDirectory(path: "Payload/Demo.app/Frameworks")
        let archiveData = writer.finish()

        let archive = try ZipArchive(data: archiveData)
        let paths = Set(archive.entries.map(\.path))
        XCTAssertTrue(paths.contains("Payload/Demo.app/Info.plist"))
        XCTAssertTrue(paths.contains("Payload/Demo.app/raw.bin"))
        XCTAssertTrue(paths.contains("Payload/Demo.app/Frameworks/"))

        let plistEntry = try XCTUnwrap(archive.entry(at: "Payload/Demo.app/Info.plist"))
        XCTAssertEqual(plistEntry.compressionMethod, 8)
        XCTAssertEqual(plistEntry.uncompressedSize, UInt64(plist.count))
        XCTAssertEqual(try archive.data(for: "Payload/Demo.app/Info.plist"), plist)

        let rawEntry = try XCTUnwrap(archive.entry(at: "Payload/Demo.app/raw.bin"))
        XCTAssertEqual(rawEntry.compressionMethod, 0)
        XCTAssertEqual(try archive.data(for: "Payload/Demo.app/raw.bin"), random)

        let dirEntry = try XCTUnwrap(archive.entry(at: "Payload/Demo.app/Frameworks/"))
        XCTAssertTrue(dirEntry.isDirectory)
        XCTAssertEqual(try archive.data(for: dirEntry), Data())

        XCTAssertNil(archive.entry(at: "Payload/Missing.app"))
        XCTAssertThrowsError(try archive.data(for: "Payload/Missing.app"))
    }

    func testZipEmptyAndLargeCompressibleEntries() throws {
        let writer = ZipWriter()
        let empty = Data()
        let zeros = Data(count: 100_000)
        try writer.add(path: "empty.txt", data: empty, compress: true)
        try writer.add(path: "zeros.bin", data: zeros, compress: true)
        let archive = try ZipArchive(data: writer.finish())

        let emptyEntry = try XCTUnwrap(archive.entry(at: "empty.txt"))
        XCTAssertEqual(emptyEntry.compressionMethod, 0)
        XCTAssertEqual(try archive.data(for: emptyEntry), Data())

        let zerosEntry = try XCTUnwrap(archive.entry(at: "zeros.bin"))
        XCTAssertEqual(zerosEntry.compressionMethod, 8)
        XCTAssertLessThan(zerosEntry.compressedSize, zerosEntry.uncompressedSize)
        XCTAssertEqual(try archive.data(for: zerosEntry), zeros)
    }

    func testZipWriterFileRoundTripThroughUrl() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let source = dir.appendingPathComponent("payload.dat")
        let content = Data((0..<4096).map { UInt8($0 % 13) })
        try content.write(to: source)

        let writer = ZipWriter()
        try writer.add(contentsOf: source, path: "Payload/App.app/payload.dat", compress: true)
        let url = dir.appendingPathComponent("test.ipa")
        try writer.finish().write(to: url)

        let archive = try ZipArchive(url: url)
        XCTAssertEqual(try archive.data(for: "Payload/App.app/payload.dat"), content)
    }

    func testZipRejectsDuplicatePaths() throws {
        let writer = ZipWriter()
        try writer.add(path: "a.txt", data: Data("one".utf8))
        XCTAssertThrowsError(try writer.add(path: "a.txt", data: Data("two".utf8)))
    }

    func testHandBuiltStoredZip() throws {
        let content = Data("hello lantern".utf8)
        let zipData = makeHandBuiltZip(name: "Payload/Hello.app/hello.txt", content: content)
        let archive = try ZipArchive(data: zipData)
        XCTAssertEqual(archive.entries.count, 1)
        let entry = try XCTUnwrap(archive.entry(at: "Payload/Hello.app/hello.txt"))
        XCTAssertEqual(entry.compressionMethod, 0)
        XCTAssertEqual(entry.crc32, CRC32.checksum(content))
        XCTAssertEqual(try archive.data(for: entry), content)
    }

    func testCRCMismatchIsDetected() throws {
        let content = Data("hello lantern".utf8)
        let zipData = makeHandBuiltZip(name: "file.txt", content: content, overrideCRC: 0xDEADBEEF)
        let archive = try ZipArchive(data: zipData)
        XCTAssertThrowsError(try archive.data(for: "file.txt")) { error in
            guard case LanternError.zip(let message) = error else {
                return XCTFail("Expected LanternError.zip, got \(error)")
            }
            XCTAssertTrue(message.contains("CRC"), "Unexpected message: \(message)")
        }
    }

    func testEncryptedEntryIsRejected() throws {
        let zipData = makeHandBuiltZip(name: "secret.txt", content: Data("x".utf8), flags: 1)
        XCTAssertThrowsError(try ZipArchive(data: zipData)) { error in
            guard case LanternError.zip(let message) = error else {
                return XCTFail("Expected LanternError.zip, got \(error)")
            }
            XCTAssertTrue(message.contains("Encrypted"), "Unexpected message: \(message)")
        }
    }

    func testTruncatedAndGarbageDataIsRejected() throws {
        let writer = ZipWriter()
        try writer.add(path: "a.txt", data: Data("some content".utf8), compress: true)
        try writer.add(path: "b.txt", data: Data("more content".utf8), compress: false)
        let good = writer.finish()

        XCTAssertNoThrow(try ZipArchive(data: good))
        XCTAssertThrowsError(try ZipArchive(data: good.dropLast(10)))
        XCTAssertThrowsError(try ZipArchive(data: good.prefix(40)))
        XCTAssertThrowsError(try ZipArchive(data: Data()))
        XCTAssertThrowsError(try ZipArchive(data: Data("not a zip at all".utf8)))
    }

    func testZipBombEntryIsRejected() throws {
        let content = Data("tiny".utf8)
        let zipData = makeHandBuiltZip(name: "bomb.bin", content: content)
        let archive = try ZipArchive(data: zipData)
        let real = try XCTUnwrap(archive.entry(at: "bomb.bin"))
        var fake = real
        fake.uncompressedSize = 2 * 1024 * 1024 * 1024
        fake.compressionMethod = 8
        XCTAssertThrowsError(try archive.data(for: fake))
    }

    func testEntryWithBadLocalHeaderOffsetIsRejected() throws {
        let content = Data("data".utf8)
        let zipData = makeHandBuiltZip(name: "x.txt", content: content)
        let archive = try ZipArchive(data: zipData)
        let real = try XCTUnwrap(archive.entry(at: "x.txt"))
        var fake = real
        fake.localHeaderOffset = 5
        XCTAssertThrowsError(try archive.data(for: fake))
        fake.localHeaderOffset = UInt64.max - 4
        XCTAssertThrowsError(try archive.data(for: fake))
    }

    // MARK: Helpers

    private func dataHex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("lantern-zip-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    /// Build a minimal ZIP by hand, independent of ZipWriter.
    private func makeHandBuiltZip(name: String, content: Data, overrideCRC: UInt32? = nil, flags: UInt16 = 0) -> Data {
        let nameBytes = Array(name.utf8)
        let crc = overrideCRC ?? CRC32.checksum(content)
        var out = Data()

        func put16(_ v: UInt16) { out.append(UInt8(v & 0xFF)); out.append(UInt8((v >> 8) & 0xFF)) }
        func put32(_ v: UInt32) {
            for s in stride(from: 0, through: 24, by: 8) { out.append(UInt8((v >> s) & 0xFF)) }
        }

        let localOffset = UInt32(out.count)
        // Local file header.
        put32(0x04034b50)
        put16(20)
        put16(flags)
        put16(0) // stored
        put16(0)
        put16(0x5C21)
        put32(crc)
        put32(UInt32(content.count))
        put32(UInt32(content.count))
        put16(UInt16(nameBytes.count))
        put16(0)
        out.append(contentsOf: nameBytes)
        out.append(content)

        let cdOffset = UInt32(out.count)
        put32(0x02014b50)
        put16(20)
        put16(20)
        put16(flags)
        put16(0)
        put16(0)
        put16(0x5C21)
        put32(crc)
        put32(UInt32(content.count))
        put32(UInt32(content.count))
        put16(UInt16(nameBytes.count))
        put16(0)
        put16(0)
        put16(0)
        put16(0)
        put32(0)
        put32(localOffset)
        out.append(contentsOf: nameBytes)
        let cdSize = UInt32(out.count) - cdOffset

        put32(0x06054b50)
        put16(0)
        put16(0)
        put16(1)
        put16(1)
        put32(cdSize)
        put32(cdOffset)
        put16(0)
        return out
    }
}
