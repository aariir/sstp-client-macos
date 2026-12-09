import Foundation
import SSTPSupport

enum SupportTests {
    static func register() {
        test("Profile.validation") {
            var p = Profile()
            ok(!p.validate().isEmpty)
            p.name = "Corp"; p.server = "vpn.example.com"; p.username = "alice"; p.routes = ["10.0.0.0/8"]
            eq(p.validate(), [])
            p.routes = ["10.0.0.0/8; rm -rf /"]
            ok(!p.validate().isEmpty, "bad route")
            p.routes = []; p.defaultRoute = true
            eq(p.validate(), [])
            p.dns = ["not-an-ip"]; ok(!p.validate().isEmpty, "bad dns")
            p.dns = []; p.server = "a b"; ok(!p.validate().isEmpty, "bad server")
            p.server = "vpn.example.com"; p.pinSHA256 = "abcd"; ok(!p.validate().isEmpty, "bad pin")
            eq(Profile.parseList("10.0.0.0/8, 192.168.0.0/16;1.2.3.0/24"), ["10.0.0.0/8", "192.168.0.0/16", "1.2.3.0/24"])
        }

        test("ProfileStore.roundTripAndPermissions") {
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sstp-test-\(UUID().uuidString)")
            defer { try? FileManager.default.removeItem(at: dir) }
            let store = ProfileStore(directory: dir)
            eq(try store.load().count, 0)
            var p = Profile(); p.name = "A"; p.server = "h"; p.username = "u"; p.routes = ["10.0.0.0/8"]; p.dnsDomains = ["x.example"]
            try store.save([p])
            eq(try store.load(), [p])
            let mode = try FileManager.default.attributesOfItem(atPath: store.url.path)[.posixPermissions] as? Int
            eq(mode, 0o600)
        }

        test("HelperLocator.validate") {
            let dir = FileManager.default.temporaryDirectory.appendingPathComponent("sstp-test-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
            defer { try? FileManager.default.removeItem(at: dir) }
            let f = dir.appendingPathComponent("h").path
            FileManager.default.createFile(atPath: f, contents: Data("x".utf8), attributes: [.posixPermissions: 0o755])
            let w = try HelperLocator.validate(path: f)
            ok(w.count == 1, "warns that the helper is not root-owned")
            chmod(f, 0o775)
            ok((try? HelperLocator.validate(path: f)) == nil, "group-writable refused")
            chmod(f, 0o755)
            let link = dir.appendingPathComponent("l").path
            symlink(f, link)
            ok((try? HelperLocator.validate(path: link)) == nil, "symlink refused")
            chmod(f, 0o644)
            ok((try? HelperLocator.validate(path: f)) == nil, "non-executable refused")
            ok((try? HelperLocator.validate(path: f, uid: getuid() &+ 1)) == nil, "other owner refused")
        }
        test("Helper.shellQuote round trip") {
            for w in ["/Applications/SSTP Client.app/x", "it's", "a\"b$(id)`id`;&|\\", "tab\there", "''"] {
                let p = Process(); let pipe = Pipe()
                p.executableURL = URL(fileURLWithPath: "/bin/sh"); p.arguments = ["-c", "printf %s " + HelperClient.shellQuote(w)]
                p.standardOutput = pipe
                try p.run()
                let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                p.waitUntilExit()
                eq(out, w)
            }
        }
        test("Helper.elevationScript is a single do-shell-script with quoted values") {
            let path = "/Users/a b/it's \"x\"/sstp-helper"
            let s = HelperClient.elevationScript(helperPath: path, socketPath: "/tmp/s/h.sock", uid: 501, sha256: "ab", prompt: "p \"q\"")
            ok(s.hasPrefix("do shell script \""), "starts with do shell script")
            ok(s.hasSuffix("with administrator privileges"))
            ok(!s.contains("it's \"x\"/sstp"), "raw path never appears unquoted")
            // AppleScript parses it back to the exact shell text: evaluate the literal with osascript.
            let lit = HelperClient.appleScriptQuote("a\\b\"c'd e")
            let p = Process(); let pipe = Pipe()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript"); p.arguments = ["-e", "return " + lit]
            p.standardOutput = pipe
            if (try? p.run()) != nil {
                let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).trimmingCharacters(in: .newlines)
                p.waitUntilExit()
                if p.terminationStatus == 0 { eq(out, "a\\b\"c'd e") }
            }
        }
    }
}
