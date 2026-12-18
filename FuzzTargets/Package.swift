// swift-tools-version: 6.0
// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// The SDK's libFuzzer targets - the apple/swift-protobuf FuzzTesting pattern.
//
// Each executable declares `@_cdecl("LLVMFuzzerTestOneInput")` and is built
// with the libFuzzer runtime (`swift build --sanitize=fuzzer`, which the
// Xcode-bundled toolchain does NOT ship - use a swift.org toolchain on macOS,
// see fuzz.yml / FuzzTargets/README.md). Corpus seeds live in
// `Corpus/<Name>/`, crash regressions in `FailCases/<Name>/` (replayed by the
// plain-toolchain regression tests in the main package's test targets), and
// fuzzing dictionaries in `Dictionaries/`.
import PackageDescription

let harnesses: [(String, [String])] = [
    // name, products-under-test
    ("MdocQrEngagementFuzzer", ["SirosVerifier"]),
    ("MdocNfcHandoverFuzzer", ["SirosVerifier"]),
    ("MdocCborFuzzer", ["SirosCredentials"]),
    ("StrictJsonFuzzer", ["SirosCredentials"]),
    ("CredentialResponseJweFuzzer", ["SirosCredentials"]),
    ("DeviceRequestParserFuzzer", ["SirosKeystore"]),
    ("MdocCoseFuzzer", ["SirosKeystore"]),
    ("WmpCodecFuzzer", ["SirosTransport"]),
    ("SseEventParserFuzzer", ["SirosTransport"]),
    ("DCAPIRequestParserFuzzer", ["SirosWallet"]),
]

let package = Package(
    name: "FuzzTargets",
    platforms: [.macOS(.v15)],
    // The root package: builds exactly as the macOS CI host job builds it
    // (the FFI-backed targets are platform-conditioned to iOS and compile
    // out here). SPM's identity for a path dependency is the directory
    // name, not the package's declared name.
    dependencies: [
        .package(path: "../"),
    ],
    targets: harnesses.map { name, products in
        .executableTarget(
            name: name,
            dependencies: products.map { .product(name: $0, package: "siros-sdk-swift") },
            path: "Sources/\(name)",
            // libFuzzer supplies main(): parse-as-library keeps @_cdecl
            // declarations from being treated as top-level executable code.
            swiftSettings: [.unsafeFlags(["-parse-as-library"])]
        )
    }
)
