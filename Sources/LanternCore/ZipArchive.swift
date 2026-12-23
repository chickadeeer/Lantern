import Foundation
import CLanternZ

// MARK: - CRC32

enum CRC32 {
    private static let table: [UInt32] = {
        var table = [UInt32](repeating: 0, count: 256)
        for i in 0..<256 {
            var c = UInt32(i)
            for _ in 0..<8 {
                c = (c & 1) != 0 ? (0xEDB88320 ^ (c >> 1)) : (c >> 1)
            }
            table[i] = c
        }
        return table
    }()

    static func checksum(_ data: Data) -> UInt32 {
        data.withUnsafeBytes { raw in
            update(0xFFFFFFFF, raw.bindMemory(to: UInt8.self)) ^ 0xFFFFFFFF
        }
    }

    static func update(_ seed: UInt32, _ bytes: UnsafeBufferPointer<UInt8>) -> UInt32 {
        var c = seed
        for b in bytes {
            c = table[Int((c ^ UInt32(b)) & 0xFF)] ^ (c >> 8)
        }
        return c
    }
}

// MARK: - ZipEntry

public struct ZipEntry: Sendable, Hashable {
    public var path: String
    public var compressionMethod: UInt16
    public var crc32: UInt32
    public var compressedSize: UInt64
    public var uncompressedSize: UInt64
    public var localHeaderOffset: UInt64
    public var isDirectory: Bool
    public var flags: UInt16

    public init(path: String, compressionMethod: UInt16 = 0, crc32: UInt32 = 0,
                compressedSize: UInt64 = 0, uncompressedSize: UInt64 = 0,
                localHeaderOffset: UInt64 = 0, isDirectory: Bool = false, flags: UInt16 = 0) {
        self.path = path
        self.compressionMethod = compressionMethod
        self.crc32 = crc32
        self.compressedSize = compressedSize
        self.uncompressedSize = uncompressedSize
        self.localHeaderOffset = localHeaderOffset
        self.isDirectory = isDirectory
        self.flags = flags
    }
}

// MARK: - ZipArchive (reader)

/// Read-only ZIP reader. Supports stored (method 0) and deflated (method 8)
/// entries, ZIP64 central directories, and verifies CRC32 on read.
public struct ZipArchive: Sendable {
    private let data: Data
    public let entries: [ZipEntry]
    private let index: [String: ZipEntry]

    /// Upper limit for a single entry's uncompressed size (zip bomb guard).
    public static let maxEntrySize: UInt64 = 1 << 30

    public init(url: URL) throws {
        let loaded: Data
        do {
            loaded = try Data(contentsOf: url, options: .mappedIfSafe)
        } catch {
            throw LanternError.io("Cannot read archive \(url.lastPathComponent): \(error.localizedDescription)")
        }
        try self.init(data: loaded)
    }

    public init(data: Data) throws {
        let normalized = data.startIndex == 0 ? data : Data(data)
        let (entries, index) = try ZipArchive.parse(normalized)
        self.data = normalized
        self.entries = entries
        self.index = index
    }

    public func entry(at path: String) -> ZipEntry? {
        if let hit = index[path] { return hit }
        if path.hasPrefix("/"), let hit = index[String(path.dropFirst())] { return hit }
        return nil
    }

    public func data(for path: String) throws -> Data {
        guard let entry = entry(at: path) else {
            throw LanternError.zip("Entry not found: \(path)")
        }
        return try data(for: entry)
    }

    public func data(for entry: ZipEntry) throws -> Data {
        if entry.isDirectory { return Data() }
        guard entry.uncompressedSize <= ZipArchive.maxEntrySize else {
            throw LanternError.zip("Entry is too large (possible zip bomb): \(entry.path)")
        }
        let range = try ZipArchive.payloadRange(of: entry, in: data)
        let compressed = data.subdata(in: range.0..<range.1)
        let output: Data
        switch entry.compressionMethod {
        case 0:
            guard UInt64(compressed.count) == entry.uncompressedSize else {
                throw LanternError.zip("Stored entry size mismatch: \(entry.path)")
            }
            output = compressed
        case 8:
            output = try ZipArchive.inflate(compressed, expectedSize: entry.uncompressedSize, path: entry.path)
        default:
            throw LanternError.zip("Unsupported compression method \(entry.compressionMethod): \(entry.path)")
        }
        if entry.crc32 != 0 {
            let actual = CRC32.checksum(output)
            guard actual == entry.crc32 else {
                throw LanternError.zip(String(
                    format: "CRC mismatch for %@: expected %08x, got %08x",
                    entry.path, entry.crc32, actual
                ))
            }
        }
        return output
    }

    // MARK: Parsing

    private static func parse(_ data: Data) throws -> ([ZipEntry], [String: ZipEntry]) {
        let count = data.count
        guard count >= 22 else {
            throw LanternError.zip("File is too small to be a ZIP archive")
        }
        return try data.withUnsafeBytes { raw -> ([ZipEntry], [String: ZipEntry]) in
            let n = raw.count

            func u16(_ offset: Int) throws -> UInt16 {
                guard offset >= 0, offset + 2 <= n else {
                    throw LanternError.zip("Unexpected end of archive")
                }
                return UInt16(littleEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt16.self))
            }
            func u32(_ offset: Int) throws -> UInt32 {
                guard offset >= 0, offset + 4 <= n else {
                    throw LanternError.zip("Unexpected end of archive")
                }
                return UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
            }
            func u64(_ offset: Int) throws -> UInt64 {
                guard offset >= 0, offset + 8 <= n else {
                    throw LanternError.zip("Unexpected end of archive")
                }
                return UInt64(littleEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt64.self))
            }

            // Locate the end-of-central-directory record by scanning backwards.
            var eocd = -1
            let lowest = max(0, n - 22 - 65535)
            var scan = n - 22
            while scan >= lowest {
                if raw.loadUnaligned(fromByteOffset: scan, as: UInt32.self).littleEndian == 0x06054b50 {
                    eocd = scan
                    break
                }
                scan -= 1
            }
            guard eocd >= 0 else {
                throw LanternError.zip("End-of-central-directory record not found")
            }

            let disk = try u16(eocd + 4)
            let cdDisk = try u16(eocd + 6)
            var total = UInt64(try u16(eocd + 10))
            var cdSize = UInt64(try u32(eocd + 12))
            var cdOffset = UInt64(try u32(eocd + 16))

            if total == 0xFFFF || cdSize == 0xFFFFFFFF || cdOffset == 0xFFFFFFFF
                || disk == 0xFFFF || cdDisk == 0xFFFF {
                // ZIP64: find the locator just before the classic EOCD.
                let locator = eocd - 20
                guard locator >= 0, try u32(locator) == 0x07064b50 else {
                    throw LanternError.zip("ZIP64 end record is missing")
                }
                let z64 = Int(try u64(locator + 8))
                guard z64 >= 0, z64 + 56 <= n, try u32(z64) == 0x06064b50 else {
                    throw LanternError.zip("ZIP64 end record is damaged")
                }
                total = try u64(z64 + 32)
                cdSize = try u64(z64 + 40)
                cdOffset = try u64(z64 + 48)
            } else if disk != 0 || cdDisk != 0 {
                throw LanternError.zip("Multi-disk archives are not supported")
            }

            guard cdOffset <= UInt64(n), cdSize <= UInt64(n),
                  cdOffset + cdSize <= UInt64(n) else {
                throw LanternError.zip("Central directory is out of range")
            }
            guard total <= 1_000_000 else {
                throw LanternError.zip("Archive declares too many entries")
            }

            var entries: [ZipEntry] = []
            entries.reserveCapacity(Int(total))
            var index: [String: ZipEntry] = [:]
            let cdStart = Int(cdOffset)
            let cdEnd = Int(cdOffset + cdSize)
            var cursor = cdStart

            for _ in 0..<Int(total) {
                guard cursor + 46 <= cdEnd, try u32(cursor) == 0x02014b50 else {
                    throw LanternError.zip("Damaged central directory entry")
                }
                let flags = try u16(cursor + 8)
                let method = try u16(cursor + 10)
                let crc = try u32(cursor + 16)
                var compressedSize = UInt64(try u32(cursor + 20))
                var uncompressedSize = UInt64(try u32(cursor + 24))
                let nameLength = Int(try u16(cursor + 28))
                let extraLength = Int(try u16(cursor + 30))
                let commentLength = Int(try u16(cursor + 32))
                var localOffset = UInt64(try u32(cursor + 42))

                let nameStart = cursor + 46
                let extraStart = nameStart + nameLength
                let extraEnd = extraStart + extraLength
                let next = extraEnd + commentLength
                guard next <= cdEnd else {
                    throw LanternError.zip("Central directory entry runs past the directory")
                }

                let nameBytes = Array(raw[nameStart..<extraStart])
                let name: String
                if let s = String(bytes: nameBytes, encoding: .utf8) {
                    name = s
                } else if let s = String(bytes: nameBytes, encoding: .isoLatin1) {
                    name = s
                } else {
                    throw LanternError.zip("Entry name is not valid text")
                }

                // ZIP64 extended information extra field (0x0001).
                if uncompressedSize == 0xFFFFFFFF || compressedSize == 0xFFFFFFFF || localOffset == 0xFFFFFFFF {
                    var p = extraStart
                    var found = false
                    while p + 4 <= extraEnd {
                        let headerID = try u16(p)
                        let bodySize = Int(try u16(p + 2))
                        let body = p + 4
                        guard body + bodySize <= extraEnd else {
                            throw LanternError.zip("Damaged extra field in \(name)")
                        }
                        if headerID == 0x0001 {
                            var q = body
                            let qEnd = body + bodySize
                            if uncompressedSize == 0xFFFFFFFF {
                                guard q + 8 <= qEnd else { throw LanternError.zip("Damaged ZIP64 field in \(name)") }
                                uncompressedSize = try u64(q)
                                q += 8
                            }
                            if compressedSize == 0xFFFFFFFF {
                                guard q + 8 <= qEnd else { throw LanternError.zip("Damaged ZIP64 field in \(name)") }
                                compressedSize = try u64(q)
                                q += 8
                            }
                            if localOffset == 0xFFFFFFFF {
                                guard q + 8 <= qEnd else { throw LanternError.zip("Damaged ZIP64 field in \(name)") }
                                localOffset = try u64(q)
                                q += 8
                            }
                            found = true
                            break
                        }
                        p = body + bodySize
                    }
                    guard found else {
                        throw LanternError.zip("ZIP64 sizes are missing for \(name)")
                    }
                }

                guard flags & 1 == 0 else {
                    throw LanternError.zip("Encrypted entries are not supported: \(name)")
                }
                guard uncompressedSize <= maxEntrySize else {
                    throw LanternError.zip("Entry is too large (possible zip bomb): \(name)")
                }
                guard compressedSize <= UInt64(n) else {
                    throw LanternError.zip("Entry size is out of range: \(name)")
                }

                let entry = ZipEntry(
                    path: name,
                    compressionMethod: method,
                    crc32: crc,
                    compressedSize: compressedSize,
                    uncompressedSize: uncompressedSize,
                    localHeaderOffset: localOffset,
                    isDirectory: name.hasSuffix("/") || name.hasSuffix("\\"),
                    flags: flags
                )
                entries.append(entry)
                if index[name] == nil { index[name] = entry }
                cursor = next
            }

            return (entries, index)
        }
    }

    private static func payloadRange(of entry: ZipEntry, in data: Data) throws -> (Int, Int) {
        let n = data.count
        guard entry.localHeaderOffset <= UInt64(Int.max) else {
            throw LanternError.zip("Local header offset out of range for \(entry.path)")
        }
        let offset = Int(entry.localHeaderOffset)
        guard offset >= 0, offset + 30 <= n else {
            throw LanternError.zip("Local header out of range for \(entry.path)")
        }
        return try data.withUnsafeBytes { raw -> (Int, Int) in
            guard raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self).littleEndian == 0x04034b50 else {
                throw LanternError.zip("Bad local file header for \(entry.path)")
            }
            let nameLength = Int(raw.loadUnaligned(fromByteOffset: offset + 26, as: UInt16.self).littleEndian)
            let extraLength = Int(raw.loadUnaligned(fromByteOffset: offset + 28, as: UInt16.self).littleEndian)
            let start = offset + 30 + nameLength + extraLength
            guard entry.compressedSize <= UInt64(n) else {
                throw LanternError.zip("Compressed size out of range for \(entry.path)")
            }
            let end = start + Int(entry.compressedSize)
            guard start >= offset + 30, end >= start, end <= n else {
                throw LanternError.zip("Entry data out of range for \(entry.path)")
            }
            return (start, end)
        }
    }

    private static func inflate(_ input: Data, expectedSize: UInt64, path: String) throws -> Data {
        if input.isEmpty {
            if expectedSize == 0 { return Data() }
            throw LanternError.zip("Empty deflate stream for \(path)")
        }
        let capLimit = Int(ZipArchive.maxEntrySize)
        var capacity = Int(min(max(expectedSize, 16), UInt64(capLimit)))
        while true {
            var out = Data(count: capacity)
            var produced = 0
            let rc: Int32 = input.withUnsafeBytes { inRaw in
                out.withUnsafeMutableBytes { outRaw in
                    lantern_raw_inflate(
                        inRaw.bindMemory(to: UInt8.self).baseAddress,
                        input.count,
                        outRaw.bindMemory(to: UInt8.self).baseAddress,
                        capacity,
                        &produced
                    )
                }
            }
            if rc == 0 {
                guard produced <= capacity else {
                    throw LanternError.zip("Inflate overflow for \(path)")
                }
                out.removeSubrange(produced..<capacity)
                return out
            }
            if rc == -100 {
                let next = max(capacity * 2, produced)
                guard next > capacity, next <= capLimit else {
                    throw LanternError.zip("Entry expands beyond the size limit: \(path)")
                }
                capacity = next
                continue
            }
            throw LanternError.zip("Cannot inflate \(path) (zlib error \(rc))")
        }
    }
}

// MARK: - ZipWriter

/// Small in-memory ZIP writer for rebuilding an IPA after edits and for tests.
public final class ZipWriter {
    private var output = Data()
    private var central = Data()
    private var entryCount = 0
    private var seenPaths: Set<String> = []

    /// Latest local header offset allowed so all offsets fit in 32 bits.
    private static let maxOffset: Int = 0xFFFF_FF00

    public init() {}

    public func add(path rawPath: String, data: Data, compress: Bool = true) throws {
        var path = rawPath
        while path.hasPrefix("/") { path.removeFirst() }
        guard !path.isEmpty else {
            throw LanternError.zip("Entry path is empty")
        }
        guard !seenPaths.contains(path) else {
            throw LanternError.zip("Duplicate entry path: \(path)")
        }
        guard entryCount < 0xFFFF else {
            throw LanternError.zip("Too many entries for a non-ZIP64 archive")
        }
        let nameBytes = Array(path.utf8)
        guard nameBytes.count <= 0xFFFF else {
            throw LanternError.zip("Entry path is too long")
        }
        guard data.count <= 0xFFFF_FFFE else {
            throw LanternError.zip("Entry is too large for a non-ZIP64 archive: \(path)")
        }

        let crc = CRC32.checksum(data)
        var method: UInt16 = 0
        var payload = data
        if compress && !data.isEmpty {
            if let deflated = try ZipWriter.deflate(data), deflated.count < data.count {
                method = 8
                payload = deflated
            }
        }
        guard payload.count <= 0xFFFF_FFFE else {
            throw LanternError.zip("Compressed entry is too large: \(path)")
        }
        guard output.count <= ZipWriter.maxOffset else {
            throw LanternError.zip("Archive is too large for a non-ZIP64 archive")
        }
        let localOffset = UInt32(output.count)

        // Local file header.
        output.appendLE(UInt32(0x04034b50))
        output.appendLE(UInt16(20))            // version needed
        output.appendLE(UInt16(0x0800))        // UTF-8 names
        output.appendLE(method)
        output.appendLE(UInt16(0))             // mod time
        output.appendLE(UInt16(0x5C21))        // mod date: 2026-01-01
        output.appendLE(crc)
        output.appendLE(UInt32(payload.count))
        output.appendLE(UInt32(data.count))
        output.appendLE(UInt16(nameBytes.count))
        output.appendLE(UInt16(0))             // extra length
        output.append(contentsOf: nameBytes)
        output.append(payload)

        // Central directory record.
        central.appendLE(UInt32(0x02014b50))
        central.appendLE(UInt16(0x031E))       // made by: Unix, 3.0
        central.appendLE(UInt16(20))           // version needed
        central.appendLE(UInt16(0x0800))
        central.appendLE(method)
        central.appendLE(UInt16(0))
        central.appendLE(UInt16(0x5C21))
        central.appendLE(crc)
        central.appendLE(UInt32(payload.count))
        central.appendLE(UInt32(data.count))
        central.appendLE(UInt16(nameBytes.count))
        central.appendLE(UInt16(0))            // extra length
        central.appendLE(UInt16(0))            // comment length
        central.appendLE(UInt16(0))            // disk start
        central.appendLE(UInt16(0))            // internal attributes
        central.appendLE(UInt32(path.hasSuffix("/") ? 0x41ED_0010 : 0)) // external attributes
        central.appendLE(localOffset)
        central.append(contentsOf: nameBytes)

        seenPaths.insert(path)
        entryCount += 1
    }

    public func addDirectory(path: String) {
        let normalized = path.hasSuffix("/") ? path : path + "/"
        do {
            try add(path: normalized, data: Data(), compress: false)
        } catch {
            // If the directory already exists, adding it twice is harmless.
        }
    }

    public func add(contentsOf url: URL, path: String, compress: Bool = true) throws {
        let data: Data
        do {
            data = try Data(contentsOf: url, options: .mappedIfSafe)
        } catch {
            throw LanternError.io("Cannot read \(url.lastPathComponent): \(error.localizedDescription)")
        }
        try add(path: path, data: data, compress: compress)
    }

    public func finish() -> Data {
        let cdOffset = output.count
        let cdSize = central.count
        var result = output
        result.append(central)
        result.appendLE(UInt32(0x06054b50))
        result.appendLE(UInt16(0))             // this disk
        result.appendLE(UInt16(0))             // central directory disk
        result.appendLE(UInt16(entryCount))
        result.appendLE(UInt16(entryCount))
        result.appendLE(UInt32(cdSize))
        result.appendLE(UInt32(cdOffset))
        result.appendLE(UInt16(0))             // comment length
        return result
    }

    private static func deflate(_ data: Data) throws -> Data? {
        let bound = lantern_raw_deflate_bound(data.count)
        guard bound > 0, bound <= Int(UInt32.max) else { return nil }
        var out = Data(count: bound)
        var produced = 0
        let rc: Int32 = data.withUnsafeBytes { inRaw in
            out.withUnsafeMutableBytes { outRaw in
                lantern_raw_deflate(
                    inRaw.bindMemory(to: UInt8.self).baseAddress,
                    data.count,
                    outRaw.bindMemory(to: UInt8.self).baseAddress,
                    bound,
                    &produced
                )
            }
        }
        guard rc == 0, produced >= 0, produced <= bound else { return nil }
        out.removeSubrange(produced..<bound)
        return out
    }
}

private extension Data {
    mutating func appendLE(_ value: UInt16) {
        append(UInt8(value & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
    }

    mutating func appendLE(_ value: UInt32) {
        for shift in stride(from: 0, through: 24, by: 8) {
            append(UInt8((value >> shift) & 0xFF))
        }
    }
}
