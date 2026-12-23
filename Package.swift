// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "Lantern",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        // An xtool project contains exactly one library product: the main app.
        .library(
            name: "Lantern",
            targets: ["Lantern"]
        ),
        .library(
            name: "LanternCore",
            targets: ["LanternCore"]
        ),
    ],
    targets: [
        .target(
            name: "CLanternZ",
            path: "Sources/CLanternZ",
            publicHeadersPath: "include",
            linkerSettings: [.linkedLibrary("z")]
        ),
        .target(
            name: "CLanternSign",
            path: "Sources/CLanternSign",
            publicHeadersPath: "include"
        ),
        .target(
            name: "LanternCore",
            dependencies: ["CLanternZ", "CLanternSign"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .target(
            name: "Lantern",
            dependencies: ["LanternCore"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .testTarget(
            name: "LanternCoreTests",
            dependencies: ["LanternCore", "CLanternSign"],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
    ]
)
