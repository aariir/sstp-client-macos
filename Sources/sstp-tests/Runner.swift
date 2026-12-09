import Foundation

// Minimal test runner: XCTest / swift-testing need a full Xcode install, this only needs the
// Command Line Tools. Run with `swift run sstp-tests`.
nonisolated(unsafe) var registry: [(String, () throws -> Void)] = []
nonisolated(unsafe) var failures: [String] = []
nonisolated(unsafe) var currentTest = ""

func test(_ name: String, _ body: @escaping () throws -> Void) { registry.append((name, body)) }

func eq<T: Equatable>(_ a: T, _ b: T, file: String = #fileID, line: Int = #line) {
    if a != b { failures.append("\(currentTest) \(file):\(line): \(a) != \(b)") }
}

func ok(_ c: Bool, _ msg: String = "", file: String = #fileID, line: Int = #line) {
    if !c { failures.append("\(currentTest) \(file):\(line): check failed \(msg)") }
}

func run() -> Int32 {
    for (name, body) in registry {
        currentTest = name
        let before = failures.count
        do { try body() } catch { failures.append("\(name): threw \(error)") }
        print(failures.count == before ? "PASS \(name)" : "FAIL \(name)")
    }
    for f in failures { print("  \(f)") }
    print("\(registry.count - Set(failures.map { $0.split(separator: " ")[0] }).count)/\(registry.count) passed")
    return failures.isEmpty ? 0 : 1
}
