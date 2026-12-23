import Foundation

/// Streaming SHA-256 (FIPS 180-4). Pure Swift so it runs on the device and in
/// Linux unit tests without CryptoKit.
public struct SHA256Hasher: Sendable {
    private var state: [UInt32] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]
    private var buffer: [UInt8] = []
    private var totalBytes: UInt64 = 0

    private static let k: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]

    public init() {}

    public mutating func update(_ data: Data) {
        data.withUnsafeBytes { raw in
            updateBytes(raw.bindMemory(to: UInt8.self))
        }
    }

    public mutating func update(_ bytes: [UInt8]) {
        bytes.withUnsafeBufferPointer { updateBytes($0) }
    }

    private mutating func updateBytes(_ ptr: UnsafeBufferPointer<UInt8>) {
        totalBytes &+= UInt64(ptr.count)
        var i = 0
        if !buffer.isEmpty {
            let need = 64 - buffer.count
            let take = min(need, ptr.count)
            buffer.append(contentsOf: ptr[0..<take])
            i = take
            if buffer.count == 64 {
                buffer.withUnsafeBufferPointer { SHA256Hasher.process($0, into: &state) }
                buffer.removeAll(keepingCapacity: true)
            } else {
                return
            }
        }
        while i + 64 <= ptr.count, let base = ptr.baseAddress {
            let block = UnsafeBufferPointer(start: base + i, count: 64)
            SHA256Hasher.process(block, into: &state)
            i += 64
        }
        if i < ptr.count {
            buffer.append(contentsOf: ptr[i..<ptr.count])
        }
    }

    public mutating func finalize() -> [UInt8] {
        var copy = self
        let bitLength = copy.totalBytes &* 8
        var pad: [UInt8] = [0x80]
        let remainder = (copy.buffer.count + 1) % 64
        let zeroCount = remainder <= 56 ? 56 - remainder : 120 - remainder
        pad.append(contentsOf: [UInt8](repeating: 0, count: zeroCount))
        for shift in stride(from: 56, through: 0, by: -8) {
            pad.append(UInt8((bitLength >> UInt64(shift)) & 0xff))
        }
        copy.update(pad)
        var out: [UInt8] = []
        out.reserveCapacity(32)
        for word in copy.state {
            out.append(UInt8((word >> 24) & 0xff))
            out.append(UInt8((word >> 16) & 0xff))
            out.append(UInt8((word >> 8) & 0xff))
            out.append(UInt8(word & 0xff))
        }
        return out
    }

    private static func process(_ block: UnsafeBufferPointer<UInt8>, into state: inout [UInt32]) {
        var w = [UInt32](repeating: 0, count: 64)
        for i in 0..<16 {
            let j = i * 4
            w[i] = (UInt32(block[j]) << 24) | (UInt32(block[j + 1]) << 16)
                | (UInt32(block[j + 2]) << 8) | UInt32(block[j + 3])
        }
        for i in 16..<64 {
            let s0 = rotateRight(w[i - 15], 7) ^ rotateRight(w[i - 15], 18) ^ (w[i - 15] >> 3)
            let s1 = rotateRight(w[i - 2], 17) ^ rotateRight(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
        }

        var a = state[0], b = state[1], c = state[2], d = state[3]
        var e = state[4], f = state[5], g = state[6], h = state[7]

        for i in 0..<64 {
            let s1 = rotateRight(e, 6) ^ rotateRight(e, 11) ^ rotateRight(e, 25)
            let ch = (e & f) ^ (~e & g)
            let temp1 = h &+ s1 &+ ch &+ k[i] &+ w[i]
            let s0 = rotateRight(a, 2) ^ rotateRight(a, 13) ^ rotateRight(a, 22)
            let maj = (a & b) ^ (a & c) ^ (b & c)
            let temp2 = s0 &+ maj

            h = g
            g = f
            f = e
            e = d &+ temp1
            d = c
            c = b
            b = a
            a = temp1 &+ temp2
        }

        state[0] = state[0] &+ a
        state[1] = state[1] &+ b
        state[2] = state[2] &+ c
        state[3] = state[3] &+ d
        state[4] = state[4] &+ e
        state[5] = state[5] &+ f
        state[6] = state[6] &+ g
        state[7] = state[7] &+ h
    }

    private static func rotateRight(_ value: UInt32, _ count: UInt32) -> UInt32 {
        (value >> count) | (value << (32 - count))
    }
}

public enum SHA256 {
    public static func digest(_ data: Data) -> [UInt8] {
        var hasher = SHA256Hasher()
        hasher.update(data)
        return hasher.finalize()
    }

    public static func hex(_ data: Data) -> String {
        hexString(digest(data))
    }

    public static func hex(_ string: String) -> String {
        hex(Data(string.utf8))
    }

    /// Hash a file in chunks. The file is never loaded whole.
    public static func hex(ofFileAt url: URL) throws -> String {
        let handle: FileHandle
        do {
            handle = try FileHandle(forReadingFrom: url)
        } catch {
            throw LanternError.io("Cannot open \(url.lastPathComponent): \(error.localizedDescription)")
        }
        defer { try? handle.close() }
        var hasher = SHA256Hasher()
        while true {
            let chunk: Data?
            do {
                chunk = try handle.read(upToCount: 1024 * 1024)
            } catch {
                throw LanternError.io("Cannot read \(url.lastPathComponent): \(error.localizedDescription)")
            }
            guard let chunk, !chunk.isEmpty else { break }
            hasher.update(chunk)
        }
        return hexString(hasher.finalize())
    }

    private static func hexString(_ bytes: [UInt8]) -> String {
        let digits = Array("0123456789abcdef")
        var out = ""
        out.reserveCapacity(bytes.count * 2)
        for byte in bytes {
            out.append(digits[Int(byte >> 4)])
            out.append(digits[Int(byte & 0x0f)])
        }
        return out
    }
}
