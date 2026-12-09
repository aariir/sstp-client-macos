import Foundation
import Darwin

/// A macOS utun interface (kernel control socket "com.apple.net.utun_control"). Needs root.
public final class Utun {
    public let fd: Int32
    public let name: String
    private var source: DispatchSourceRead?

    public struct Failure: Error, CustomStringConvertible { public let description: String }

    /// Wraps a utun descriptor received from the root helper.
    public init(fd: Int32, name: String) {
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        self.fd = fd; self.name = name
    }

    public init() throws {
        let s = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)
        guard s >= 0 else { throw Failure(description: "socket(PF_SYSTEM): \(String(cString: strerror(errno))) (run with sudo)") }
        var info = ctl_info()
        let cname = "com.apple.net.utun_control"
        withUnsafeMutableBytes(of: &info.ctl_name) { buf in
            for (i, b) in cname.utf8.enumerated() { buf[i] = b }
        }
        // CTLIOCGINFO = _IOWR('N', 3, struct ctl_info)
        guard ioctl(s, 0xc0644e03, &info) == 0 else { Darwin.close(s); throw Failure(description: "CTLIOCGINFO: \(String(cString: strerror(errno)))") }
        var addr = sockaddr_ctl()
        addr.sc_len = UInt8(MemoryLayout<sockaddr_ctl>.size)
        addr.sc_family = UInt8(AF_SYSTEM)
        addr.ss_sysaddr = UInt16(AF_SYS_CONTROL)
        addr.sc_id = info.ctl_id
        addr.sc_unit = 0   // let the kernel pick the next free utunN
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(s, $0, socklen_t(MemoryLayout<sockaddr_ctl>.size)) }
        }
        guard rc == 0 else { Darwin.close(s); throw Failure(description: "connect utun: \(String(cString: strerror(errno))) (run with sudo)") }
        var ifname = [CChar](repeating: 0, count: 32)
        var len = socklen_t(ifname.count)
        guard getsockopt(s, SYSPROTO_CONTROL, 2 /* UTUN_OPT_IFNAME */, &ifname, &len) == 0 else {
            Darwin.close(s); throw Failure(description: "UTUN_OPT_IFNAME: \(String(cString: strerror(errno)))")
        }
        _ = fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK)
        fd = s
        name = String(cString: ifname)
    }

    /// Delivers IPv4 packets read from the interface (AF header stripped); other families are dropped.
    public func startReading(queue: DispatchQueue, _ handler: @escaping (Data) -> Void) {
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        var buf = [UInt8](repeating: 0, count: 65536)
        src.setEventHandler { [fd] in
            while true {
                let n = read(fd, &buf, buf.count)
                if n <= 4 { break }
                if buf[3] == UInt8(AF_INET) { handler(Data(buf[4..<n])) }
            }
        }
        src.resume()
        source = src
    }

    public func write(ipv4 packet: Data) {
        var out = Data([0, 0, 0, UInt8(AF_INET)])
        out.append(packet)
        out.withUnsafeBytes { _ = Darwin.write(fd, $0.baseAddress, $0.count) }
    }

    public func close() {
        source?.cancel(); source = nil
        Darwin.close(fd)
    }
}
