import Foundation

/// MD4 (RFC 1320). Needed for the NT password hash; not available in CryptoKit/CommonCrypto.
public enum MD4 {
    public static func hash(_ message: Data) -> Data {
        var a: UInt32 = 0x67452301, b: UInt32 = 0xefcdab89
        var c: UInt32 = 0x98badcfe, d: UInt32 = 0x10325476

        var msg = [UInt8](message)
        let bitLen = UInt64(msg.count) * 8
        msg.append(0x80)
        while msg.count % 64 != 56 { msg.append(0) }
        for i in 0..<8 { msg.append(UInt8((bitLen >> (8 * UInt64(i))) & 0xff)) }

        func rol(_ x: UInt32, _ n: UInt32) -> UInt32 { (x << n) | (x >> (32 - n)) }
        func f(_ x: UInt32, _ y: UInt32, _ z: UInt32) -> UInt32 { (x & y) | (~x & z) }
        func g(_ x: UInt32, _ y: UInt32, _ z: UInt32) -> UInt32 { (x & y) | (x & z) | (y & z) }
        func h(_ x: UInt32, _ y: UInt32, _ z: UInt32) -> UInt32 { x ^ y ^ z }

        for chunk in stride(from: 0, to: msg.count, by: 64) {
            var x = [UInt32](repeating: 0, count: 16)
            for i in 0..<16 {
                let o = chunk + i * 4
                x[i] = UInt32(msg[o]) | UInt32(msg[o + 1]) << 8 | UInt32(msg[o + 2]) << 16 | UInt32(msg[o + 3]) << 24
            }
            let (aa, bb, cc, dd) = (a, b, c, d)
            for i in stride(from: 0, to: 16, by: 4) {
                a = rol(a &+ f(b, c, d) &+ x[i], 3)
                d = rol(d &+ f(a, b, c) &+ x[i + 1], 7)
                c = rol(c &+ f(d, a, b) &+ x[i + 2], 11)
                b = rol(b &+ f(c, d, a) &+ x[i + 3], 19)
            }
            for i in 0..<4 {
                a = rol(a &+ g(b, c, d) &+ x[i] &+ 0x5a827999, 3)
                d = rol(d &+ g(a, b, c) &+ x[i + 4] &+ 0x5a827999, 5)
                c = rol(c &+ g(d, a, b) &+ x[i + 8] &+ 0x5a827999, 9)
                b = rol(b &+ g(c, d, a) &+ x[i + 12] &+ 0x5a827999, 13)
            }
            for i in [0, 2, 1, 3] {
                a = rol(a &+ h(b, c, d) &+ x[i] &+ 0x6ed9eba1, 3)
                d = rol(d &+ h(a, b, c) &+ x[i + 8] &+ 0x6ed9eba1, 9)
                c = rol(c &+ h(d, a, b) &+ x[i + 4] &+ 0x6ed9eba1, 11)
                b = rol(b &+ h(c, d, a) &+ x[i + 12] &+ 0x6ed9eba1, 15)
            }
            a = a &+ aa; b = b &+ bb; c = c &+ cc; d = d &+ dd
        }

        var out = Data()
        for v in [a, b, c, d] {
            for i in 0..<4 { out.append(UInt8((v >> (8 * UInt32(i))) & 0xff)) }
        }
        return out
    }
}
