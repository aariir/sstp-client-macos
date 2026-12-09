import Foundation
import SSTPKit

func usage() -> Never {
    FileHandle.standardError.write(Data("""
    usage: sstp-cli <host> -u <user> [-p <password>] [--port 443] [--auth eap|mschapv2|any]
                    [--pin <sha256-hex>] [--insecure]
                    [--verbose] [--peap-cb on|off] [--peap-isk sendrecv|recvsend] [--tls-keylog file] [--hash sha1|sha256] [--hlak standard|swap16|swapped|second]
    Data path (needs root: build first, then `sudo .build/debug/sstp-cli ...`):
                    [--routes 10.0.0.0/8,192.168.5.0/24] [--default-route] [--dns 10.0.0.1,10.0.0.2]
                    [--dns-domain corp.example,...] [--no-dns] [--mtu 1400] [--no-tun]
    Password defaults to $SSTP_PASSWORD or an interactive prompt. As root it creates a utun interface, routes and
    DNS and removes them again on Ctrl-C/disconnect. Without root it only prints the negotiated settings.

    """.utf8))
    exit(2)
}

var args = Array(CommandLine.arguments.dropFirst())
guard !args.isEmpty, !args[0].hasPrefix("-") else { usage() }
let host = args.removeFirst()
var user = "", password = ProcessInfo.processInfo.environment["SSTP_PASSWORD"]
var port: UInt16 = 443, auth = "any", pin: String?, insecure = false, verbose = false
var peapCB = true, peapSwap = false
var netOpts = NetConfig.Options(), noTun = false
var tlsKeylog: String?
var hashOv: UInt8?, hlakVar = HLAKVariant.standard
while !args.isEmpty {
    let a = args.removeFirst()
    func val() -> String { if args.isEmpty { usage() }; return args.removeFirst() }
    switch a {
    case "-u": user = val()
    case "-p": password = val()
    case "--port": port = UInt16(val()) ?? 443
    case "--auth": auth = val()
    case "--pin": pin = val()
    case "--insecure": insecure = true
    case "--verbose": verbose = true
    case "--routes": netOpts.routes = val().split(separator: ",").map(String.init)
    case "--default-route": netOpts.defaultRoute = true
    case "--dns": netOpts.dns = val().split(separator: ",").map(String.init)
    case "--dns-domain": netOpts.dnsDomains = val().split(separator: ",").map(String.init)
    case "--no-dns": netOpts.noDNS = true
    case "--mtu": netOpts.mtu = Int(val()) ?? 1400
    case "--no-tun": noTun = true
    case "--peap-cb": peapCB = val() != "off"
    case "--tls-keylog": tlsKeylog = val()
    case "--peap-isk": peapSwap = val() == "recvsend"
    case "--hash": hashOv = val() == "sha1" ? 1 : 2
    case "--hlak": hlakVar = HLAKVariant(rawValue: val()) ?? HLAKVariant.standard
    default: usage()
    }
}
if user.isEmpty { usage() }
if password == nil { password = String(cString: getpass("Password: ")) }

func prompt(_ text: String) -> String? {
    print("\n\(text) ", terminator: "")
    fflush(stdout)
    return readLine()
}

var policy: ServerTrustPolicy = .system(hostname: nil)
if insecure { policy = .insecure }
else if let pin { policy = .pinned(sha256: Set([Data(hex: pin) ?? Data()])) }

let methods: [PPPAuthMethod] = auth == "eap" ? [.eap] : auth == "mschapv2" ? [.mschapv2] : [.eap, .mschapv2]
var ppp = PPPConfig(userName: user, password: password!, authMethods: methods, trustPolicy: policy,
                    challengeHandler: { p, done in DispatchQueue.global().async { done(prompt(p)) } },
                    notificationHandler: { print("server: \($0)") })
ppp.eapContext.peapCryptobinding = peapCB
ppp.eapContext.peapISKSwapped = peapSwap
if let keylog = tlsKeylog {
    ppp.eapContext.tlsKeyLog = { line in
        if let h = FileHandle(forWritingAtPath: keylog) ?? { FileManager.default.createFile(atPath: keylog, contents: nil); return FileHandle(forWritingAtPath: keylog) }() {
            h.seekToEndOfFile(); h.write(Data((line + "\n").utf8)); h.closeFile()
        }
    }
}
var cfg = SSTPConfiguration(host: host, port: port, ppp: ppp, trustPolicy: policy)
cfg.hashOverride = hashOv; cfg.hlakVariant = hlakVar
let conn = SSTPConnection(configuration: cfg)
conn.log = { msg in if verbose || !msg.hasPrefix("  ") && !msg.hasPrefix("CALL_") && !msg.hasPrefix("sending") && !msg.hasPrefix("received") { print("[log] \(msg)") } }
var utun: Utun?
var net: NetConfig?
let wantTun = !noTun && geteuid() == 0
if !noTun && !wantTun { print("note: not running as root, so no utun interface/routes/DNS will be created (use sudo, see --help)") }

func teardown() {
    net?.cleanup(); net = nil
    utun?.close(); utun = nil
}

conn.onState = { s in
    switch s {
    case .connected(let c):
        print("CONNECTED: address \(c.address), peer \(c.peerAddress), DNS \(c.dns.map { "\($0)" }.joined(separator: ",")), MTU \(c.mtu)")
        guard wantTun, utun == nil else { return }
        do {
            let u = try Utun()
            utun = u
            let n = NetConfig(utunName: u.name, log: { print("[net] \($0)") })
            net = n
            let mss = netOpts.mtu - 40
            n.apply(ip: c, serverHost: host, options: netOpts)
            u.startReading(queue: DispatchQueue(label: "sstp.utun")) { pkt in conn.send(ipPacket: TCPClamp.clampMSS(pkt, maxMSS: mss)) }
            print("tunnel up on \(u.name); Ctrl-C to disconnect")
        } catch { print("cannot create tunnel interface: \(error)"); conn.stop() }
    case .disconnected(let e): teardown(); print("DISCONNECTED: \(e ?? "clean")"); exit(e == nil ? 0 : 1)
    default: print("state: \(s)")
    }
}
var packets = 0
conn.onIPPacket = { pkt in
    packets += 1
    if let u = utun { u.write(ipv4: TCPClamp.clampMSS(pkt, maxMSS: netOpts.mtu - 40)) }
    else if packets % 100 == 1 { print("received \(packets) IP packets") }
}
signal(SIGINT, SIG_IGN)
let sig = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
sig.setEventHandler { conn.stop() }
sig.resume()
signal(SIGTERM, SIG_IGN)
let sigTerm = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
sigTerm.setEventHandler { conn.stop() }
sigTerm.resume()
conn.start()
dispatchMain()
