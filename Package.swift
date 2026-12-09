// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "SSTPKit",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "SSTPKit", targets: ["SSTPKit"]),
        .library(name: "SSTPSupport", targets: ["SSTPSupport"]),
        .executable(name: "sstp-cli", targets: ["sstp-cli"]),
        .executable(name: "sstp-menu", targets: ["sstp-menu"]),
    ],
    targets: [
        .target(name: "SSTPKit"),
        .target(name: "SSTPSupport", dependencies: ["SSTPKit"]),
        .executableTarget(name: "sstp-cli", dependencies: ["SSTPKit", "SSTPSupport"]),
        .executableTarget(name: "sstp-menu", dependencies: ["SSTPKit", "SSTPSupport"]),
        .executableTarget(name: "sstp-tests", dependencies: ["SSTPKit", "SSTPSupport"]),
    ]
)
