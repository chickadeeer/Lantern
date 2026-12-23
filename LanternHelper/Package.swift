// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "LanternHelper",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        // An xtool project contains exactly one library product: the main app.
        .library(
            name: "LanternHelper",
            targets: ["LanternHelper"]
        ),
    ],
    dependencies: [
        .package(path: ".."),
    ],
    targets: [
        .target(
            name: "LanternHelper",
            dependencies: [
                .product(name: "LanternCore", package: "Lantern"),
            ],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
        .testTarget(
            name: "LanternHelperTests",
            dependencies: [
                "LanternHelper",
                .product(name: "LanternCore", package: "Lantern"),
            ],
            swiftSettings: [.swiftLanguageMode(.v5)]
        ),
    ]
)
