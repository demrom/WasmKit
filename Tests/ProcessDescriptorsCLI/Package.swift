// swift-tools-version: 6.3
import PackageDescription

let package = Package(
    name: "ProcessDescriptorProbe",
    platforms: [.macOS(.v15), .iOS(.v18)],
    dependencies: [
        .package(name: "WasmKit", path: Context.environment["WASMKIT_SOURCE"] ?? "../..")
    ],
    targets: [
        .executableTarget(
            name: "ProcessDescriptorProbe",
            dependencies: [
                .product(name: "WasmKit", package: "WasmKit"),
                .product(name: "WasmKitWASI", package: "WasmKit"),
                .product(name: "WASI", package: "WasmKit"),
            ]
        )
    ]
)
