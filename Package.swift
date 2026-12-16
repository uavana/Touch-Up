// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "TouchUp",
    platforms: [
        .macOS(.v12)
    ],
    products: [
        .library(name: "TouchUpCore", targets: ["TouchUpCore"]),
        .library(name: "TouchUpNativeTouch", targets: ["TouchUpNativeTouch"]),
        .executable(name: "TouchUp", targets: ["TouchUp"])
    ],
    targets: [
        .target(
            name: "TouchUpCore",
            path: "TouchUpCore",
            exclude: [
                "Touch.h",
                "Touch.m"
            ],
            publicHeadersPath: ".",
            cSettings: [
                .headerSearchPath("..")
            ],
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("Cocoa"),
                .linkedFramework("CoreGraphics"),
                .linkedFramework("IOKit")
            ]
        ),
        .target(
            name: "TouchUpNativeTouch",
            path: "Touch Up/NativeTouch",
            swiftSettings: [
                .swiftLanguageMode(.v5)
            ],
            linkerSettings: [
                .linkedFramework("Security")
            ]
        ),
        .executableTarget(
            name: "TouchUp",
            dependencies: [
                "TouchUpCore",
                "TouchUpNativeTouch"
            ],
            path: "Touch Up",
            exclude: [
                "NativeTouch",
                "Assets.xcassets",
                "Base.lproj",
                "Icon.icon",
                "Touch_Up.entitlements"
            ],
            swiftSettings: [
                .swiftLanguageMode(.v5),
                .unsafeFlags(["-Xcc", "-I\(Context.packageDirectory)"])
            ]
        ),
        .testTarget(
            name: "TouchUpNativeTouchTests",
            dependencies: [
                "TouchUpCore",
                "TouchUpNativeTouch"
            ],
            path: "Tests/TouchUpNativeTouchTests",
            swiftSettings: [
                .swiftLanguageMode(.v5),
                .unsafeFlags(["-Xcc", "-I\(Context.packageDirectory)"])
            ]
        )
    ]
)
