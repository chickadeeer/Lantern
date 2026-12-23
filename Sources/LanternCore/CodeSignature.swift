import Foundation

/// Minimal Mach-O reader: architectures, code-signature presence, signer
/// identifiers (CodeDirectory) and embedded entitlements.
public enum MachOInspector {
    // Load command
    private static let lcCodeSignature: UInt32 = 0x1d
    // Code signature blob magics (big-endian on disk)
    private static let superBlobMagic: UInt32 = 0xfade0cc0
    private static let codeDirectoryMagic: UInt32 = 0xfade0c02
    private static let entitlementsMagic: UInt32 = 0xfade7171
    private static let csslotCodeDirectory: UInt32 = 0
    private static let csslotEntitlements: UInt32 = 5

    public static func inspect(data: Data, path: String, isExecutable: Bool, isNestedCode: Bool) throws -> BinaryInfo {
        let bytes = [UInt8](data)
        guard bytes.count >= 4 else {
            throw LanternError.machO("File too small to be Mach-O: \(path)")
        }

        var slices: [Slice] = []
        switch magicKind(bytes) {
        case .thin(let is64, let littleEndian):
            slices = [try parseThin(bytes, base: 0, size: bytes.count, is64: is64, littleEndian: littleEndian, path: path)]
        case .fat(let is64, let littleEndian):
            slices = try parseFat(bytes, is64: is64, littleEndian: littleEndian, path: path)
        case .unknown:
            throw LanternError.machO("Not a Mach-O file: \(path)")
        }

        guard !slices.isEmpty else {
            throw LanternError.machO("Mach-O file has no slices: \(path)")
        }

        var architectures: [String] = []
        for slice in slices where !architectures.contains(slice.architecture) {
            architectures.append(slice.architecture)
        }

        var identifiers: [String] = []
        var entitlements: [String: PlistValue] = [:]
        var hasSignature = false

        for slice in slices {
            guard let cs = slice.codeSignature else { continue }
            let parsed = parseCodeSignature(bytes, offset: cs.offset, size: cs.size)
            if !parsed.identifiers.isEmpty || parsed.foundBlob {
                hasSignature = true
            }
            for id in parsed.identifiers where !identifiers.contains(id) {
                identifiers.append(id)
            }
            if entitlements.isEmpty, !parsed.entitlements.isEmpty {
                entitlements = parsed.entitlements
            }
        }

        return BinaryInfo(
            path: path,
            architectures: architectures,
            isExecutable: isExecutable,
            isNestedCode: isNestedCode,
            hasCodeSignature: hasSignature,
            signedEntitlements: entitlements,
            signerIdentifier: identifiers.first,
            signerIdentifiers: identifiers
        )
    }

    // MARK: - Mach-O structure

    private struct Slice {
        var architecture: String
        var codeSignature: (offset: Int, size: Int)?
    }

    private enum MagicKind {
        case thin(is64: Bool, littleEndian: Bool)
        case fat(is64: Bool, littleEndian: Bool)
        case unknown
    }

    private static func magicKind(_ b: [UInt8]) -> MagicKind {
        switch (b[0], b[1], b[2], b[3]) {
        case (0xcf, 0xfa, 0xed, 0xfe): return .thin(is64: true, littleEndian: true)
        case (0xfe, 0xed, 0xfa, 0xcf): return .thin(is64: true, littleEndian: false)
        case (0xce, 0xfa, 0xed, 0xfe): return .thin(is64: false, littleEndian: true)
        case (0xfe, 0xed, 0xfa, 0xce): return .thin(is64: false, littleEndian: false)
        case (0xca, 0xfe, 0xba, 0xbe): return .fat(is64: false, littleEndian: false)
        case (0xca, 0xfe, 0xba, 0xbf): return .fat(is64: true, littleEndian: false)
        case (0xbe, 0xba, 0xfe, 0xca): return .fat(is64: false, littleEndian: true)
        case (0xbf, 0xba, 0xfe, 0xca): return .fat(is64: true, littleEndian: true)
        default: return .unknown
        }
    }

    private static func parseThin(_ b: [UInt8], base: Int, size: Int, is64: Bool, littleEndian: Bool, path: String) throws -> Slice {
        let headerSize = is64 ? 32 : 28
        guard size >= headerSize else {
            throw LanternError.machO("Truncated Mach-O header in \(path)")
        }
        let cputype = readU32(b, base + 4, littleEndian)
        let cpusubtype = readU32(b, base + 8, littleEndian)
        let ncmds = readU32(b, base + 16, littleEndian)
        let sizeofcmds = readU32(b, base + 20, littleEndian)

        let sliceEnd = base + size
        let cmdsStart = base + headerSize
        let cmdsEnd = min(cmdsStart + Int(min(sizeofcmds, UInt32(Int32.max))), sliceEnd)

        var codeSignature: (Int, Int)?
        var off = cmdsStart
        var index: UInt32 = 0
        while index < ncmds && off + 8 <= cmdsEnd {
            let cmd = readU32(b, off, littleEndian)
            let cmdsize = Int(readU32(b, off + 4, littleEndian))
            guard cmdsize >= 8, off + cmdsize <= sliceEnd else { break }
            if cmd == lcCodeSignature && cmdsize >= 16 {
                let dataoff = Int(readU32(b, off + 8, littleEndian))
                let datasize = Int(readU32(b, off + 12, littleEndian))
                if dataoff > 0, datasize > 8, base + dataoff + datasize <= sliceEnd {
                    codeSignature = (base + dataoff, datasize)
                }
            }
            off += cmdsize
            index += 1
        }

        return Slice(architecture: architectureName(cputype: cputype, cpusubtype: cpusubtype), codeSignature: codeSignature)
    }

    private static func parseFat(_ b: [UInt8], is64: Bool, littleEndian: Bool, path: String) throws -> [Slice] {
        guard b.count >= 8 else {
            throw LanternError.machO("Truncated fat header in \(path)")
        }
        let count = Int(readU32(b, 4, littleEndian))
        guard count >= 1, count <= 64 else {
            throw LanternError.machO("Unreasonable fat arch count \(count) in \(path)")
        }
        let entrySize = is64 ? 32 : 20
        var slices: [Slice] = []
        var cursor = 8
        for _ in 0..<count {
            guard cursor + entrySize <= b.count else {
                throw LanternError.machO("Truncated fat arch table in \(path)")
            }
            let cputype = readU32(b, cursor, littleEndian)
            let cpusubtype = readU32(b, cursor + 4, littleEndian)
            let offset: Int
            let size: Int
            if is64 {
                let o = readU64(b, cursor + 8, littleEndian)
                let s = readU64(b, cursor + 16, littleEndian)
                guard o <= UInt64(Int.max), s <= UInt64(Int.max) else {
                    throw LanternError.machO("Fat slice out of range in \(path)")
                }
                offset = Int(o)
                size = Int(s)
            } else {
                offset = Int(readU32(b, cursor + 8, littleEndian))
                size = Int(readU32(b, cursor + 12, littleEndian))
            }
            cursor += entrySize

            guard size >= 4, offset >= 0, offset + size <= b.count else {
                throw LanternError.machO("Fat slice out of bounds in \(path)")
            }
            switch magicKind(Array(b[offset..<(offset + 4)])) {
            case .thin(let slice64, let sliceLE):
                var slice = try parseThin(b, base: offset, size: size, is64: slice64, littleEndian: sliceLE, path: path)
                // Prefer the architecture from the fat table when the slice disagrees.
                if slice.architecture.isEmpty {
                    slice.architecture = architectureName(cputype: cputype, cpusubtype: cpusubtype)
                }
                slices.append(slice)
            default:
                throw LanternError.machO("Fat slice is not a thin Mach-O in \(path)")
            }
        }
        return slices
    }

    private static func architectureName(cputype: UInt32, cpusubtype: UInt32) -> String {
        let subtype = cpusubtype & 0x00ffffff
        switch cputype {
        case 0x0100000c: // CPU_TYPE_ARM64
            switch subtype {
            case 2: return "arm64e"
            default: return "arm64"
            }
        case 0x0200000c: return "arm64_32"
        case 12: // CPU_TYPE_ARM
            switch subtype {
            case 6: return "armv6"
            case 9: return "armv7"
            case 11: return "armv7s"
            case 12: return "armv7k"
            default: return "arm"
            }
        case 0x01000007: return "x86_64"
        case 7: return "i386"
        default: return "cpu_\(String(cputype, radix: 16))"
        }
    }

    // MARK: - Code signature

    private struct SignatureParse {
        var identifiers: [String] = []
        var entitlements: [String: PlistValue] = [:]
        var foundBlob: Bool = false
    }

    private static func parseCodeSignature(_ b: [UInt8], offset: Int, size: Int) -> SignatureParse {
        var result = SignatureParse()
        let end = min(offset + size, b.count)
        guard offset >= 0, offset + 12 <= end else { return result }
        guard readBE32(b, offset) == superBlobMagic else { return result }

        let blobLength = Int(readBE32(b, offset + 4))
        let count = Int(readBE32(b, offset + 8))
        guard count >= 0, count <= 1024 else { return result }
        let superEnd = min(end, offset + max(blobLength, 12))
        result.foundBlob = true

        for i in 0..<count {
            let entryPos = offset + 12 + i * 8
            guard entryPos + 8 <= superEnd else { break }
            let type = readBE32(b, entryPos)
            let blobOffset = Int(readBE32(b, entryPos + 4))
            let blobPos = offset + blobOffset
            guard blobPos >= offset, blobPos + 8 <= superEnd else { continue }
            let magic = readBE32(b, blobPos)
            let length = Int(readBE32(b, blobPos + 4))
            guard length >= 8, blobPos + length <= superEnd else { continue }
            let blobEnd = blobPos + length

            if type == csslotCodeDirectory && magic == codeDirectoryMagic {
                if let identifier = readIdentifier(b, blobPos: blobPos, blobEnd: blobEnd) {
                    result.identifiers.append(identifier)
                }
            } else if type == csslotEntitlements && magic == entitlementsMagic {
                let payload = Data(b[(blobPos + 8)..<blobEnd])
                if result.entitlements.isEmpty,
                   let parsed = try? Entitlements.parse(plistData: payload), !parsed.isEmpty {
                    result.entitlements = parsed
                }
            }
        }
        return result
    }

    private static func readIdentifier(_ b: [UInt8], blobPos: Int, blobEnd: Int) -> String? {
        guard blobPos + 12 <= blobEnd else { return nil }
        let version = readBE32(b, blobPos + 8)
        // IdentOffset lives at byte 20 for current layouts. Older layouts are
        // read at byte 16 per the original layout note.
        let fieldPos = blobPos + (version >= 0x20100 ? 20 : 16)
        guard fieldPos + 4 <= blobEnd else { return nil }
        let identOffset = Int(readBE32(b, fieldPos))
        let identPos = blobPos + identOffset
        guard identOffset >= 0, identPos >= blobPos, identPos < blobEnd else { return nil }
        var end = identPos
        while end < blobEnd && b[end] != 0 { end += 1 }
        guard end > identPos else { return nil }
        return String(decoding: b[identPos..<end], as: UTF8.self)
    }

    // MARK: - Byte readers

    private static func readU32(_ b: [UInt8], _ pos: Int, _ littleEndian: Bool) -> UInt32 {
        guard pos >= 0, pos + 4 <= b.count else { return 0 }
        let v0 = UInt32(b[pos]), v1 = UInt32(b[pos + 1]), v2 = UInt32(b[pos + 2]), v3 = UInt32(b[pos + 3])
        if littleEndian {
            return v0 | (v1 << 8) | (v2 << 16) | (v3 << 24)
        }
        return (v0 << 24) | (v1 << 16) | (v2 << 8) | v3
    }

    private static func readU64(_ b: [UInt8], _ pos: Int, _ littleEndian: Bool) -> UInt64 {
        guard pos >= 0, pos + 8 <= b.count else { return 0 }
        var value: UInt64 = 0
        if littleEndian {
            for i in (0..<8).reversed() {
                value = (value << 8) | UInt64(b[pos + i])
            }
        } else {
            for i in 0..<8 {
                value = (value << 8) | UInt64(b[pos + i])
            }
        }
        return value
    }

    private static func readBE32(_ b: [UInt8], _ pos: Int) -> UInt32 {
        readU32(b, pos, false)
    }
}
