// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "OkProxyClient",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .executable(name: "OkProxyClient", targets: ["OkProxyClient"]),
        .executable(name: "OkProxyMenuTests", targets: ["OkProxyMenuTests"])
    ],
    targets: [
        .target(
            name: "OkProxyMenuCore"
        ),
        .executableTarget(
            name: "OkProxyClient",
            dependencies: ["OkProxyMenuCore"]
        ),
        .executableTarget(
            name: "OkProxyMenuTests",
            dependencies: ["OkProxyMenuCore"],
            path: "Tests/OkProxyMenuTests"
        )
    ]
)
