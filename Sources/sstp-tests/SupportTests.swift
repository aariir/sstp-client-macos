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
    }
}
