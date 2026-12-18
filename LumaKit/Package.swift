// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "LumaKit",
    platforms: [
        .iOS("17.5"),
    ],
    products: [
        .library(
            name: "LumaCore",
            targets: ["LumaCore"]
        ),
    ],
    targets: [
        .binaryTarget(
            name: "LumaFFI",
            path: "LumaFFI.xcframework"
        ),
        .target(
            name: "LumaCore",
            dependencies: ["LumaFFI"],
            swiftSettings: [
                .swiftLanguageMode(.v5),
            ],
            linkerSettings: [
                .linkedFramework("SystemConfiguration"),
                .linkedFramework("Security"),
                .linkedLibrary("resolv"),
            ]
        ),
    ]
)
