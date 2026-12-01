// swift-tools-version: 6.0
// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import PackageDescription

// Optional, locally built SirosVerifierCore.xcframework from the matching core
// checkout. There is intentionally no guessed remote artifact URL or checksum.
// With no path, Linux/macOS tests compile against the internal CoreReader fakes.
let sirosVerifierCoreXCFrameworkPath = Context.environment["SIROS_VERIFIER_CORE_XCFRAMEWORK_PATH"]
    .flatMap { $0.isEmpty ? nil : $0 }
var sirosVerifierDependencies: [Target.Dependency] = [
    .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
]
if sirosVerifierCoreXCFrameworkPath != nil {
    sirosVerifierDependencies.append(
        .target(name: "siros_verifier_core_ffiFFI", condition: .when(platforms: [.iOS]))
    )
}
let sirosVerifierCoreBinaryTargets: [Target] = sirosVerifierCoreXCFrameworkPath.map {
    [.binaryTarget(name: "siros_verifier_core_ffiFFI", path: $0)]
} ?? []

let package = Package(
    name: "SirosSDK",
    platforms: [
        // iOS 18 is the real floor: the wallet's key material is derived from
        // the WebAuthn PRF output of the login passkey, and Apple's PRF
        // extension (ASAuthorizationPublicKeyCredentialPRFAssertionInput)
        // exists from iOS 18 / macOS 15. On 16 and 17 the package compiled and
        // ran, and login then could not unlock anything. Security-key PRF is
        // gated higher still (26.4) and stays a runtime check.
        .iOS("18.0"),
        // macOS is a CI/test platform only: the native XCFrameworks ship iOS
        // slices, and everything FFI-backed is iOS-gated. Nothing here is a
        // macOS wallet.
        .macOS("15.0"),
    ],
    products: [
        .library(name: "EngineAdapterSdk", targets: ["EngineAdapterSdk"]),
        .library(name: "SirosCredentials", targets: ["SirosCredentials"]),
        .library(name: "SirosTransport", targets: ["SirosTransport"]),
        .library(name: "SirosVerifier", targets: ["SirosVerifier"]),
        .library(name: "SirosAuth", targets: ["SirosAuth"]),
        .library(name: "SirosKeystore", targets: ["SirosKeystore"]),
        .library(name: "SirosFlow", targets: ["SirosFlow"]),
        .library(name: "SirosWallet", targets: ["SirosWallet"]),
    ],
    dependencies: [
        .package(url: "https://github.com/swiftlang/swift-docc-plugin", from: "1.4.3"),
        .package(url: "https://github.com/valpackett/SwiftCBOR", from: "0.5.0"),
        // Cross-platform SHA-256 for ZkCircuitClient's artifact hash
        // verification. On Apple platforms CryptoKit is used directly (see
        // ZkCircuitClient.swift's `#if canImport(CryptoKit)`); swift-crypto's
        // `Crypto` module is only actually compiled/linked in on Linux,
        // where CryptoKit doesn't exist at all.
        //
        // Pinned below 5.1.0: that release's HPKE enums use the Swift 6.3
        // `@nonexhaustive` attribute, above this package's 6.2 toolchain
        // floor (swift-crypto 5 declares tools 6.2 - the floor's origin).
        // Breaks every fresh resolve under 6.2 with "unknown attribute
        // 'nonexhaustive'" (5.1.0 and 5.1.1 both carry it). Lift the pin
        // with the floor, together.
        .package(url: "https://github.com/apple/swift-crypto.git", "5.0.0"..<"6.0.0"),
        // Circuits fetched from go-zk-circuits (see ZkCircuitClient,
        // SirosCredentials) are zstd-compressed; zk-cred-longfellow's
        // initializeProver expects already-decompressed bytes (confirmed
        // against wallet-frontend's feat/longfellow-zk reference
        // implementation) - decompression is the caller's responsibility,
        // not the native crate's. facebook/zstd ships its own SPM manifest
        // (a plain C target, no Swift wrapper) exposing this as `libzstd`.
        .package(url: "https://github.com/facebook/zstd.git", from: "1.5.6"),
        // VegaProofSystem's ECDSA witness needs a real modular inverse
        // (s^-1 mod the P-256 curve order) - the same operation Kotlin's
        // port does via java.math.BigInteger.modInverse, a trusted
        // platform bignum facility rather than a hand-rolled one. Swift/
        // CryptoKit has no arbitrary-precision integer type at all; this is
        // the de facto standard pure-Swift BigInt (no dependencies of its
        // own), for the same reason: use a well-tested library for this
        // rather than hand-rolling extended-Euclidean-algorithm code in a
        // cryptographic path.
        .package(url: "https://github.com/attaswift/BigInt.git", from: "6.0.1"),
        // SVG logo rasterization (pure Swift, zlib licence). Exact pin: it
        // parses untrusted issuer-supplied SVG, so upgrades are deliberate.
        // The refusal guard in SvgLogoRenderer.swift runs BEFORE it.
        .package(url: "https://github.com/swhitty/SwiftDraw.git", exact: "0.29.0"),
    ],
    targets: [
        // --- zk-cred-longfellow UniFFI bindings (XCFramework) ---
        // Built by `make xcframework` in the zk-cred-longfellow crate; the
        // module name is the crate name + "FFI" (`zk_cred_longfellowFFI`),
        // matching siros_wscd_managerFFI's own naming convention below -
        // confirmed by inspecting the real published XCFramework's
        // module.modulemap.
        .binaryTarget(
            name: "zk_cred_longfellowFFI",
            url: "https://github.com/sirosfoundation/zk-cred-longfellow/releases/download/v0.1.1/zk_cred_longfellow.xcframework.zip",
            checksum: "dcbbaaeb5b1075d9794e1c2be830218742558a62aa19276b7b789dd05c6727f6"
        ),

        // --- zk-cred-bbs UniFFI bindings (XCFramework) ---
        // Built by `make xcframework` in the zk-cred-bbs crate. Same naming
        // convention as the two above: crate name + "FFI". Its headers are
        // nested under zk_cred_bbsFFI/ inside the XCFramework precisely so
        // that linking it alongside those two does not collide on a shared
        // include/module.modulemap - see that crate's Makefile.
        .binaryTarget(
            name: "zk_cred_bbsFFI",
            url: "https://github.com/sirosfoundation/zk-cred-bbs/releases/download/v0.0.6/zk_cred_bbs.xcframework.zip",
            checksum: "cfa8afea27c2e2d9b671193ce2a923cef462dc185a953dda5ba5c518f749bac9"
        ),

        // --- siros-dc-matcher UniFFI bindings (XCFramework) ---
        // The shared DCQL engine: the same Rust code the Android credential
        // picker runs as matcher.wasm, so the wallet's own answer and the
        // picker's cannot drift apart. Built by `make xcframework` in that
        // crate; module name is the crate name + "FFI", as with the three
        // below. Headers nest under siros_dc_matcher_ffiFFI/ so that linking
        // it alongside the others does not collide on a shared
        // Headers/module.modulemap.
        .binaryTarget(
            name: "siros_dc_matcher_ffiFFI",
            url: "https://github.com/sirosfoundation/siros-dc-matcher/releases/download/v0.11.0/siros_dc_matcher_ffi.xcframework.zip",
            checksum: "7f7a1050eb645265830dd0fa3962c351ba1553ea04d8456612982cbb5b8c6c7b"
        ),

        // --- zk-cred-vega UniFFI bindings (XCFramework) ---
        // Built by `make xcframework` in the zk-cred-vega crate (Swift/iOS
        // support added there as a prerequisite - sirosfoundation/zk-cred-vega#9,
        // merged, released as v0.0.6). Same naming convention as the three
        // above: crate name + "FFI", headers nested under zk_cred_vegaFFI/
        // to avoid the same module.modulemap collision.
        .binaryTarget(
            name: "zk_cred_vegaFFI",
            url: "https://github.com/sirosfoundation/zk-cred-vega/releases/download/v0.0.6/zk_cred_vega.xcframework.zip",
            checksum: "f95cf6d304862e1b3ba7274bda654ed19d99ff3dd30d03cb97109863606779a0"
        ),

        // --- siros-wallet-core engine (UniFFI bindings, XCFramework) ---
        // The WMP engine core the SDK's LOCAL mode runs in-process
        // (WalletEngineAskHandler over the Host port): built by siros-wallet-core's
        // release workflow (`Release — XCFramework + AAR + bindings`), released
        // as v0.2.9. iOS slices only (device + simulator) - the same gate as the
        // zk-cred frameworks above: the FFI-dependent code is wrapped in
        // `#if canImport(engine_adapter_sdkFFI)` (WmpUniFFITransport,
        // WmpEngineAskHandler, the Generated bindings' FFI half, the sample
        // app's LocalEngine), so macOS/Linux build with the whole local mode
        // compiled out until slices exist for them.
        // v0.2.9: the zkp_req policy inputs on the presentation ask, the PDP
        // context relay on the match ask (VerifierInfo.trust_context), and the
        // RFC 9207 iss gate — all JSON through the Host port, the FFI surface
        // unchanged from v0.2.2.
        .binaryTarget(
            name: "engine_adapter_sdkFFI",
            // v0.2.20 (2026-11-17): the OID4VCI proof fix (7ef64ae - every
            // proof 401'd invalid_proof "JWT signature validation failed"
            // since the engine regression) and the #45 realeyes ZkpPresenter
            // surface, on top of 0.2.17's (the UA fix, the frontend-shaped
            // DID resolve, the two #11 merge-sweep regressions restored).
            // The npm package @sirosfoundation/siros-wallet-core republished
            // at the same version. The vendored bindings regenerated from
            // the release's bindings.zip: MatchParams gained clientMetadata
            // (the verifier's vp_formats_supported and the consent's
            // client_name/logo_uri).
            // v0.2.24 (2026-11-18): #55 — the encrypted batch fill with the
            // §7.1 plain-secret gate scoped to plain answers (the realeyes
            // demo's 604-char-completion "no credential" repro's fix); #56 —
            // every configuration's sign/signing-key ask names its
            // credential_configuration_id (go-wallet-backend#558's twin), on
            // top of v0.2.22's session-loss era. The vendored bindings
            // regenerated from the v0.3.7 release: the full MLS surface
            // (WmpMls + the Mls* records — v0.3.7 is the first release whose
            // XCFramework carries the MLS symbols, per wallet-core #96/#98:
            // the binary AND the bindings are feature-symmetric at last).
            // v0.3.8 (2026-11-24): the FULL artifact symmetry — the
            // XCFramework's headers carry the MLS declarations alongside the
            // binary's symbols (wallet-core #98: the bindgen's LIBRARY builds
            // with mls; v0.3.7's binary had the symbols but its headers came
            // from the MLS-less bindgen — the iOS compile error's cause).
            // v0.3.9 (2026-11-24): wallet-core #106 (closes #105) — the
            // authorization answer's state correlation: an EBW-OID issuance
            // with PID authentication died at the credential step with
            // `Method not found` because the openid4vp login is its own flow
            // and the oid4vp family refused every action; the state now
            // routes the answer to the stashed grant's owner flow. The
            // change is engine-core only — the FFI surface is identical to
            // v0.3.8's, so the vendored bindings stay untouched and only
            // the pin's url and checksum move.
            // v0.7.0 (2026-11-27): the consolidated line — the jose-rs
            // upstream re-pin (the fork ride retired; the 4 MiB token cap
            // stays), the x509 SAN binding fix, the signed well-known +
            // participant_id (CS-15 §7.2), the participant credential
            // port with the PKCS#11 home, and the wmp-mls Welcome
            // hardening (refuse-before-commit joins, certificate-bound
            // KeyPackages). The FFI surface gains exactly one method
            // since v0.3.9 — exportGroupInfo (wallet-core #118, issue
            // #108): the vendored bindings regenerate from the release's
            // bindings.zip; everything else in the span is engine-internal.
            // v0.7.8 (2026-12-01): the presenter-refusal event
            // (wallet-core #164) and the 0.7.x fix line the SDK
            // validated on-device — the expired-credential match (#162,
            // the #451/#452 twins), the poisoned-instance retry (#147),
            // the card metadata + TS11 client (#154/#157/#159). All of
            // it TypeScript + wasm-side: the engine FFI is identical to
            // v0.7.1's (the vendored bindings diff clean across the
            // span), so the bindings stay and only the pin's url and
            // checksum move.
            url: "https://github.com/sirosfoundation/siros-wallet-core/releases/download/v0.7.8/engine_adapter_sdk.xcframework.zip",
            checksum: "dd314b48175af8fad2441618346e6dc3d5df3835f13cd5127503f98b58ab2737"
        ),

        // --- Credentials: data models, DCQL matcher, VCTM types ---
        .target(
            name: "SirosCredentials",
            dependencies: [
                .product(name: "SwiftCBOR", package: "SwiftCBOR"),
                .product(name: "SwiftDraw", package: "SwiftDraw"),
                // AnyCodable (for ZkCircuitDescriptor.params' generic
                // map[string]any) already exists in SirosTransport - reused
                // here rather than duplicated. SirosTransport has no
                // dependencies of its own, so this doesn't introduce a cycle.
                "SirosTransport",
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
                // zk_cred_longfellowFFI's XCFramework only ships iOS slices
                // (device + simulator) - no macOS slice exists, and this
                // package's CI builds/tests the whole thing on bare macOS
                // too, so this dependency must be scoped to iOS only.
                // FFI-dependent code in this target is correspondingly
                // wrapped in `#if os(iOS)` (see Generated/zk_cred_longfellow.swift).
                .target(name: "zk_cred_longfellowFFI", condition: .when(platforms: [.iOS])),
                // Same story, same gate: zk_cred_bbsFFI ships iOS slices
                // only, and BbsProofSystem.swift plus
                // Generated/zk_cred_bbs.swift are wrapped in `#if os(iOS)`
                // to match.
                .target(name: "zk_cred_bbsFFI", condition: .when(platforms: [.iOS])),
                // Same story, same gate: iOS slices only, and both
                // SharedDcqlMatcher.swift and
                // Generated/siros_dc_matcher_ffi.swift are `#if os(iOS)` to
                // match. On macOS CredentialMatcher keeps its own parsing
                // path, which is what it used everywhere until now.
                .target(name: "siros_dc_matcher_ffiFFI", condition: .when(platforms: [.iOS])),
                // Same story, same gate: zk_cred_vegaFFI ships iOS slices
                // only (zk-cred-vega's own halo2curves dependency can't
                // cross-compile for the legacy x86_64 iOS simulator, so
                // only aarch64 device + simulator slices exist at all -
                // see that crate's Makefile), and VegaProofSystem.swift
                // plus Generated/zk_cred_vega.swift are `#if os(iOS)` to
                // match.
                .target(name: "zk_cred_vegaFFI", condition: .when(platforms: [.iOS])),
            ],
            path: "Sources/SirosCredentials"
        ),
        .testTarget(
            name: "SirosCredentialsTests",
            dependencies: [
                "SirosCredentials",
                "SirosTransport",
                .product(name: "SwiftCBOR", package: "SwiftCBOR"),
            ],
            path: "Tests/SirosCredentialsTests",
            // The BBS fixture, generated by `make sdk-fixture` in the
            // zk-cred-bbs crate and read through `Bundle.module`. The zkp_req
            // conformance vectors keep their directories (several share file names).
            resources: [.process("Resources"), .copy("ZkpReqVectors")]
        ),

        // --- Transport: WebSocket + WMP protocol ---
        // The engine core's Swift bindings: the generated UniFFI file, its
        // own module so the engine's types (MatchResult, VpSelection...)
        // never collide with the SDK's own of the same name - the gated
        // code qualifies them as `EngineAdapterSdk.`. The FFI dependency
        // is iOS-conditioned (the XCFramework ships iOS slices only) and
        // the file self-gates on canImport, so the module compiles empty
        // everywhere the framework is absent.
        .target(
            name: "EngineAdapterSdk",
            dependencies: [
                .target(name: "engine_adapter_sdkFFI", condition: .when(platforms: [.iOS])),
            ],
            path: "Sources/EngineAdapterSdk"
        ),

        .target(
            name: "SirosTransport",
            dependencies: [
                // The engine bindings (the LOCAL mode's in-process engine):
                // iOS slices only - the FFI-dependent code in this target
                // (WmpUniFFITransport, WmpEngineAskHandler) is
                // `#if canImport(EngineAdapterSdk)`-gated, so macOS and
                // Linux compile the local mode out, same as the zk-cred
                // gates in SirosCredentials.
                .target(name: "EngineAdapterSdk", condition: .when(platforms: [.iOS])),
            ],
            path: "Sources/SirosTransport"
        ),
        .testTarget(
            name: "SirosTransportTests",
            dependencies: ["SirosTransport"],
            path: "Tests/SirosTransportTests"
        ),

        // --- Verifier: standalone trust evaluation + mdoc QR engagement ---
        // Deliberately independent of SirosAuth and SirosWallet: a verifier
        // needs no account, login, wallet session or wallet authentication.
        .target(
            name: "SirosVerifier",
            dependencies: sirosVerifierDependencies,
            path: "Sources/SirosVerifier"
        ),
        .testTarget(
            name: "SirosVerifierTests",
            dependencies: ["SirosVerifier"],
            path: "Tests/SirosVerifierTests"
        ),

        // --- Auth: WebAuthn / passkey authentication ---
        .target(
            name: "SirosAuth",
            dependencies: ["SirosTransport", "SirosCredentials", "SirosKeystore"],
            path: "Sources/SirosAuth"
        ),
        .testTarget(
            name: "SirosAuthTests",
            dependencies: ["SirosAuth"],
            path: "Tests/SirosAuthTests"
        ),

        // --- siros-wscd-manager UniFFI bindings (XCFramework) ---
        // Built by `make xcframework` in the siros-wscd-manager crate;
        // the module name is the crate name + "FFI"
        // (`siros_wscd_managerFFI`, NOT a friendlier name like
        // "SirosWscdFFI" - confirmed by inspecting the real published
        // XCFramework's module.modulemap).
        .binaryTarget(
            name: "siros_wscd_managerFFI",
            // v0.14.2 (2026-11-16): the softkey write-through security fix -
            // KeyBackingStore + FileKeyBackingStore, every generated key
            // durable BEFORE generate_key returns (the 2026-11-14 on-device
            // orphaned-key class). Also the softkey_keys_file config surface.
            url: "https://github.com/sirosfoundation/siros-wscd-manager/releases/download/v0.14.2/siros_wscd_manager.xcframework.zip",
            checksum: "82d74db009ace62495cae414457172491f41e73943fac4508693ea60fa1cd6db"
        ),

        // --- Keystore: JWE-encrypted key management ---
        .target(
            name: "SirosKeystore",
            dependencies: [
                "SirosCredentials",
                // siros_wscd_managerFFI's XCFramework only ships iOS slices
                // (device + simulator) - no macOS slice exists, and this
                // package's CI builds/tests the whole thing on bare macOS
                // too (swift.yml's test-macos job), so this dependency must
                // be scoped to iOS only. FFI-dependent code in this target
                // is correspondingly wrapped in `#if os(iOS)`.
                .target(name: "siros_wscd_managerFFI", condition: .when(platforms: [.iOS])),
                .product(name: "SwiftCBOR", package: "SwiftCBOR"),
                // Only used by LongfellowZkProofSystem.swift and
                // VegaProofSystem.swift, both themselves `#if os(iOS)`-gated
                // (see those files) since the native FFI they each wrap is
                // iOS-only.
                .product(name: "libzstd", package: "zstd", condition: .when(platforms: [.iOS])),
                // Only used by VegaProofSystem.swift's ECDSA witness
                // (a real modular inverse mod the P-256 curve order) -
                // itself `#if os(iOS)`-gated, same reason as libzstd above.
                .product(name: "BigInt", package: "BigInt", condition: .when(platforms: [.iOS])),
            ],
            path: "Sources/SirosKeystore"
        ),
        .testTarget(
            name: "SirosKeystoreTests",
            dependencies: [
                "SirosKeystore",
                // Needed by LongfellowZkVectorTests for the vendored
                // zk_cred_longfellow UniFFI bindings (initializeProver,
                // proveWithPpid, CircuitVersion), which live in
                // SirosCredentials's own module, not SirosKeystore's.
                "SirosCredentials",
                .product(name: "SwiftCBOR", package: "SwiftCBOR"),
                .product(name: "libzstd", package: "zstd", condition: .when(platforms: [.iOS])),
            ],
            path: "Tests/SirosKeystoreTests",
            resources: [.copy("Resources")]
        ),

        // --- Flow: OID4VCI / OID4VP flow orchestration ---
        .target(
            name: "SirosFlow",
            dependencies: ["SirosTransport", "SirosKeystore", "SirosAuth"],
            path: "Sources/SirosFlow"
        ),
        .testTarget(
            name: "SirosFlowTests",
            dependencies: ["SirosFlow"],
            path: "Tests/SirosFlowTests"
        ),

        // --- Wallet: main facade ---
        .target(
            name: "SirosWallet",
            dependencies: [
                "SirosTransport",
                "SirosAuth",
                "SirosKeystore",
                "SirosFlow",
                "SirosCredentials",
                // Same arrangement as SirosCredentials: CryptoKit on Apple
                // platforms, swift-crypto's API-identical `Crypto` on Linux,
                // so the certificate hashes the trust evaluation sends are
                // real SHA-256 digests on every platform the tests run on.
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
            ],
            path: "Sources/SirosWallet"
        ),
        .testTarget(
            name: "SirosWalletTests",
            dependencies: [
                "SirosWallet",
                // Needed to build a realistic mdoc StoredCredential fixture
                // for SirosWalletCredentialStatusRaceTests (a claims-free
                // MSO - neither validityInfo nor status - the one shape
                // `credentialStatus(of:)`'s own parsing can produce nil
                // claims for).
                .product(name: "SwiftCBOR", package: "SwiftCBOR"),
            ],
            path: "Tests/SirosWalletTests"
        ),
    ] + sirosVerifierCoreBinaryTargets,
    // Tools 6.0 (needed to depend on SwiftDraw, whose manifest is 6.0) would switch every target to
    // the Swift 6 language mode; the package is not migrated, so it stays in Swift 5 mode.
    swiftLanguageModes: [.v5]
)
