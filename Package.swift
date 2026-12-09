// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "SSTPKit",
    platforms: [.macOS(.v13)],
    products: [
        .library(name: "SSTPKit", targets: ["SSTPKit"]),
        .executable(name: "sstp-cli", targets: ["sstp-cli"]),
    ],
    targets: [
        .target(name: "SSTPKit"),
        .executableTarget(name: "sstp-cli", dependencies: ["SSTPKit"]),
        .executableTarget(name: "sstp-tests", dependencies: ["SSTPKit"]),
    ]
)
