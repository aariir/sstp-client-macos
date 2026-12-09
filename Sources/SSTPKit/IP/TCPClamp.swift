import Foundation

/// Clamps the TCP MSS option of SYN / SYN-ACK segments so full-size packets fit through the SSTP/PPP tunnel.
public enum TCPClamp {
    /// Returns the packet, rewritten if an MSS option larger than `maxMSS` was found. Non-TCP/non-SYN packets pass unchanged.
    public static func clampMSS(_ packet: Data, maxMSS: Int) -> Data {
        guard packet.count >= 40, packet[packet.startIndex] >> 4 == 4 else { return packet }
        var p = packet
        let s = p.startIndex
        let ihl = Int(p[s] & 0x0f) * 4
        guard ihl >= 20, p[s + 9] == 6, p.count >= ihl + 20 else { return packet }
        // Skip non-first fragments.
        guard (UInt16(p[s + 6] & 0x1f) << 8 | UInt16(p[s + 7])) == 0 else { return packet }
        let t = s + ihl
        let dataOff = Int(p[t + 12] >> 4) * 4
        guard p[t + 13] & 0x02 != 0, dataOff >= 20, p.count >= ihl + dataOff else { return packet }
        var i = t + 20, changed = false
        while i < t + dataOff {
            let kind = p[i]
            if kind == 0 { break }
            if kind == 1 { i += 1; continue }
            guard i + 1 < t + dataOff else { break }
            let len = Int(p[i + 1])
            guard len >= 2, i + len <= t + dataOff else { break }
            if kind == 2, len == 4 {
                let mss = Int(p[i + 2]) << 8 | Int(p[i + 3])
                if mss > maxMSS { p[i + 2] = UInt8(maxMSS >> 8); p[i + 3] = UInt8(maxMSS & 0xff); changed = true }
            }
            i += len
        }
        guard changed else { return packet }
        p[t + 16] = 0; p[t + 17] = 0
        let c = tcpChecksum(p, ipHeaderLength: ihl)
        p[t + 16] = UInt8(c >> 8); p[t + 17] = UInt8(c & 0xff)
        return p
    }

    static func tcpChecksum(_ p: Data, ipHeaderLength ihl: Int) -> UInt16 {
        let s = p.startIndex
        let total = min(p.count, Int(p[s + 2]) << 8 | Int(p[s + 3]))
        let seg = p[(s + ihl)..<(s + total)]
        var sum: UInt32 = 0
        for k in stride(from: 12, to: 20, by: 2) { sum += UInt32(p[s + k]) << 8 | UInt32(p[s + k + 1]) }
        sum += 6 + UInt32(seg.count)
        var j = seg.startIndex
        while j + 1 < seg.endIndex { sum += UInt32(seg[j]) << 8 | UInt32(seg[j + 1]); j += 2 }
        if j < seg.endIndex { sum += UInt32(seg[j]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return ~UInt16(sum & 0xffff)
    }
}
