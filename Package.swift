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
        .package(url: "https://github.com/valpackett/SwiftCBOR", from: "0.7.1"),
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
        // SVG logo rasterization (pure Swift, zlib licence). Exact pin: it
        // parses untrusted issuer-supplied SVG, so upgrades are deliberate.
        // The refusal guard in SvgLogoRenderer.swift runs BEFORE it.
        .package(url: "https://github.com/swhitty/SwiftDraw.git", exact: "0.31.0"),
    ],
    targets: [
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
            // v0.13.1 (2026-12-15): the wallet-core v0.18.5 security-audit
            // re-pin over v0.13.0 — #62 (breaking) the presentation-engine
            // switch (the matcher's semantics became wallet-core's; one
            // matching implementation for every platform) and #64 the
            // algorithm range (the verifier's per-format algorithm lists per
            // OpenID4VP 1.0 App. B.2.2, the per-algorithm blob fields +
            // `set_algorithms`). The vendored
            // Sources/SirosCredentials/Generated/siros_dc_matcher_ffi.swift
            // regenerates from the tag's bindings/ (the `#if os(iOS)` gate
            // re-applied): `FfiCredential` gains `credentialId`/`instanceId`
            // (K3: the picker's pick round-trips — the SDK registers the real
            // wallet-state ids), `SirosBlobBuilder.setAlgorithms` arrives,
            // and `matchDcqlWithContext` is retired (the SDK only ever
            // called `matchDcql`). Adopting the per-algorithm blob fields is
            // #330's presentation work, not this pin.
            url: "https://github.com/sirosfoundation/siros-dc-matcher/releases/download/v0.13.1/siros_dc_matcher_ffi.xcframework.zip",
            checksum: "0ffc9975696bc29632daa0b0d8a83a4079e65353db3724acb9e70cae37eee885"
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
            // v0.18.1 (2026-12-09): the generic key-handling order
            // (wallet-core #353, issue #270) — the OKP (Ed448) and AKP
            // (ML-DSA-44/65/87) public-key forms in the engine's key
            // module (JWK and COSE_Key encode/decode, sizes checked at
            // construction); the ONE RFC 7638 thumbprint helper,
            // kty-switched over the member table every same-line
            // reference agrees on (EC/RSA/oct per RFC 7638 §3.2, OKP over
            // crv/kty/x per RFC 8037 §2, AKP over alg/kty/pub per
            // RFC 9964 §6 — every member of the set required, a JWK
            // missing one has no thumbprint at all); and the §5.4a
            // registry-identifier plumbing (fully-specified RFC 9864
            // identifiers; no fixed-size buffers on any surface that can
            // carry a registry signature — an ML-DSA-87 signature is
            // 4,627 bytes). Engine-core only — the FFI surface is
            // identical to v0.18.0's (verified by a diff of the release's
            // bindings against the vendored file), so the vendored
            // bindings stay untouched and only the pin's url and
            // checksum move.
            // v0.18.5 (2026-12-14): the security-audit fix line the #358
            // ask-algorithm order rides on. The FFI surface moves with it
            // (regenerated from the release's bindings.zip,
            // byte-verified): wmp #102's selection_handle retirement lands
            // (`MatchResult` loses `handle`, `VpParams` loses
            // `selection_handle` — this bump is the "wallet-core bump
            // carries its side" the transport kept the inert pass-throughs
            // for), `ResponseEncryptionKeyParams` gains `required` (WMP
            // OpenID4x §3.1.5.1, spec #32 — threaded to the wallet's
            // blind-issuance offer instead of the hardcoded true), and
            // `ConsentParams` gains the verified `verifier` (the consent
            // UI's verifier subject keeps coming from the wallet's own
            // trust context, the match ask's `verifier` member).
            // v0.19.0 (2026-12-16): the client-held DPoP round (#404/#405)
            // + the algorithm-agility fixes (#403: #397 Ed448's COSE alg,
            // #398 the response keys' curves, #399 the PKCS#11 key's
            // algorithm — engine-internal) and #401/#402 (CI/build), all
            // engine-side. The FFI surface moves with it (regenerated
            // from the release's bindings.zip, byte-verified):
            // `AttestationParams` and `DpopProofParams` gain `algorithms`
            // (the JWS algorithms the PoP may use, most preferred first —
            // the intersection of the authorization server's
            // `client_attestation_pop_signing_alg_values_supported` /
            // `dpop_signing_alg_values_supported` (RFC 9449 §5.1) and the
            // wallet's preference; empty = unconstrained — a host whose
            // device key matches none of them refuses) — the FFI side of
            // wallet-core #404, closing the gap #360's
            // EngineDpopProofParams/EngineAttestationParams left "null
            // until the next wallet-core release pin" (the local carrier
            // reads the real lists now).
            // v0.18.0 (2026-12-09): the algorithm-agility engine wave —
            // the generic signature/public-key types that carry their
            // algorithm (SigningKeyParams gains `algorithm`: the JWS
            // algorithm the key signs with, ES256/P-256 or ES384/P-384 —
            // a host without a key of the asked algorithm refuses, never
            // answers another); the key algorithm negotiated from what
            // the peer advertises (never unlisted, never a silent
            // fallback); the circuit catalog's issuerAlg/deviceAlg read
            // as fully-specified RFC 9864 identifiers; the headless side
            // on siros-wscd-manager 0.15.0 (keys sign in their own
            // algorithm). A fields-only FFI change — the vendored
            // bindings regenerate from the v0.18.0 release's
            // bindings.zip. The pin jumps from v0.16.0 directly
            // (v0.17.0 carried no FFI change).
            // v0.16.0 (2026-12-07): the #198 generalization's order
            // complete (G1 the feature library, G8 the seed-path binding,
            // G9 the UX descriptors) on v0.15.0's TS12 wallet fixes
            // (W1-W3). The FFI surface gains the TS12 W2: VpParams
            // carries dcqlQuery (the raw DCQL query the presenter's
            // transaction-data binding validates the entries'
            // credential_ids against, wmp-openid4x §3.2.5) — the vendored
            // bindings regenerate from the release's bindings.zip.
            // v0.7.8 (2026-12-01): the presenter-refusal event
            // (wallet-core #164) and the 0.7.x fix line the SDK
            // validated on-device — the expired-credential match (#162,
            // the #451/#452 twins), the poisoned-instance retry (#147),
            // the card metadata + TS11 client (#154/#157/#159). All of
            // it TypeScript + wasm-side: the engine FFI is identical to
            // v0.7.1's (the vendored bindings diff clean across the
            // span), so the bindings stay and only the pin's url and
            // checksum move.
            // v0.19.1 (2026-12-22): wallet-core #409/#410 — the OID4VCI
            // response/request encryption negotiates the RFC 7518 §4.6
            // ECDH-ES composite family (ECDH-ES+A128/A192/A256KW) and
            // stamps the negotiated `alg` on the offered JWK
            // (OpenID4VCI 1.0 §10), against issuers advertising the
            // composite alone (tecca's shape). Engine-internal: the FFI
            // surface is identical to v0.19.0's (the vendored bindings
            // byte-verified against the release's bindings.zip), so the
            // bindings stay and only the pin's url and checksum move.
            // v0.20.0 (#406, replacing #366): ONE shared wallet core
            // across native, browser and headless presentations. The FFI
            // is ADDITIVE to v0.19.1's (verified against the v0.19.1
            // bindings): createEngine gains an OPTIONAL
            // issuance: IssuanceHost? = nil, FetchPurpose gains AS_JWKS,
            // and zero functions/records/types are removed — the new
            // surface (Wallet/WalletMatcher, the IssuanceHost/
            // PresentationHost/ProofHost/CircuitDownload ports, the
            // Review* consent vocabulary, ~90 new types) is untouched by
            // this SDK's hand-written code. The vendored bindings
            // regenerate from the release's bindings.zip (byte-verified,
            // and byte-identical to a local generation from the merge
            // commit).
            url: "https://github.com/sirosfoundation/siros-wallet-core/releases/download/v0.20.0/engine_adapter_sdk.xcframework.zip",
            checksum: "04ddb240f21a827aa2fcb066570f1fff47283731a606ac84e0e9baccf2aaa05e"
        ),

        // --- Credentials: data models, DCQL matcher, VCTM types ---
        .target(
            name: "SirosCredentials",
            dependencies: [
                .product(name: "SwiftCBOR", package: "SwiftCBOR"),
                .product(name: "SwiftDraw", package: "SwiftDraw"),
                // AnyCodable (for the generic map[string]any of request/
                // credential metadata) already exists in SirosTransport - reused
                // here rather than duplicated. SirosTransport has no
                // dependencies of its own, so this doesn't introduce a cycle.
                "SirosTransport",
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
                // zk_cred_bbsFFI ships iOS slices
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
            // zk-cred-bbs crate and read through `Bundle.module`.
            resources: [.process("Resources")]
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
            path: "Tests/SirosTransportTests",
            // The shared WMP vectors this SDK's flow surfaces obey — verbatim
            // copies of sirosfoundation/wmp's `vectors/`, pinned by sha256 in
            // `wmp-vectors/PROVENANCE.txt` (the published-vector discipline).
            resources: [.copy("Resources/wmp-vectors")]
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
            // v0.16.0 (2026-12-18): authenticated, encrypted hardware-plugin
            // state. Export/restore calls take the caller-owned 32-byte state
            // key; legacy unauthenticated plaintext is refused. The softkey
            // plaintext file requires an explicit development opt-in, and the
            // Secure Enclave callback gains public-key/App-Attest assertions.
            // v0.15.1 (2026-12-09): the generic key-handling pair —
            // #177 the preview-sign refusal of an unstated algorithm,
            // and #178 the generic FFI public key: `FfiEcPublicKey` (x/y
            // only) is REPLACED by the tagged `FfiPublicKey` enum of the
            // three registry key forms (`Ec2`/`Okp`/`Akp`, whose variant
            // fields are the JWK/COSE members under their registered
            // names), `decodeCoseEc2PublicKey` by the form-reading
            // `decodeCosePublicKey` (a breaking FFI change; the vendored
            // bindings regenerate from the release's bindings.zip), the
            // plugin key-form report `supportedKeyForms` arrives
            // alongside `FfiKeyForm`, and `FfiAlgorithm` gains the
            // fully-specified `.ed25519` and `.ed448` (the legacy
            // `EdDSA` alias stays Ed25519; Ed448 is refused by every
            // plugin — fail closed). AKP thumbprints (`alg`/`kty`/`pub`,
            // RFC 9964 §6, verified against the appendix A.1 published
            // kid) round out #341's key forms on this side.
            // v0.15.0 (2026-12-09): ES384 keys alongside ES256
            // (`FfiAlgorithm.es384`, served by softkey and the Android
            // Keystore TEE; the Secure Enclave stays P-256), and the lifecycle
            // requests carry the key algorithm.
            // v0.17.0 (2026-12-23): the host's key policy (siros-wscd-manager
            // #183) — the android-keystore FFI gained the required
            // FfiKeyPolicy and the callback's validity window; the
            // Swift-facing surface (apple-se + softkey + fido2 + r2ps) is
            // unchanged, so this is the release-alignment pin: the version the
            // SDK is tested against, one release line with the Kotlin twin.
            // v0.19.0 (2026-12-25): the apple-se policy (siros-wscd-manager
            // #185, #183's twin) — the apple-se generation is POLICY-CARRYING
            // and required: FfiSecureEnclaveCallback.generateKey gains
            // requireUserPresence (SecureEnclaveKeystoreBackend bakes it into
            // the SecAccessControl instead of the hard-coded .userPresence),
            // the new generateSecureEnclaveKey(policy) manager entry is WIA's
            // iOS instance-key path, and the generic policy-less generate
            // refuses for the plugin (the Swift wallet routes its instance
            // key through the policy entry). The vendored bindings regenerate
            // from the release's bindings.zip, byte-verified.
            url: "https://github.com/sirosfoundation/siros-wscd-manager/releases/download/v0.19.0/siros_wscd_manager.xcframework.zip",
            checksum: "232d294541682f53b9b09e50c99dd00d2c41b14a19a8edd0ab377596554de447"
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
                // No swift-crypto product here since #341: the RFC 7638
                // thumbprint this module's identity-naming half used to
                // hash with moved to `SirosCredentials`'s cross-platform
                // `JwkThumbprint` (the one helper), which carries its own
                // SHA-256; everything genuinely CryptoKit in this target
                // (the keystore itself, Secure Enclave, mdoc COSE) stays
                // `#if canImport(CryptoKit)`-gated and Apple-only.
            ],
            path: "Sources/SirosKeystore"
        ),
        .testTarget(
            name: "SirosKeystoreTests",
            dependencies: [
                "SirosKeystore",
                // The vendored UniFFI bindings the iOS-only keystore tests
                // exercise live in SirosCredentials's own module, not
                // SirosKeystore's.
                "SirosCredentials",
                .product(name: "SwiftCBOR", package: "SwiftCBOR"),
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
