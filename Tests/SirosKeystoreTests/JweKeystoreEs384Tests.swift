// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import SirosCredentials
@testable import SirosKeystore

#if canImport(CryptoKit)
import CryptoKit

/// ES384 holder keys in the software keystore, side by side with ES256 ones.
final class JweKeystoreEs384Tests: XCTestCase {

    private let prfOutput = Data(0..<32)
    private let hkdfSalt = Data((0..<32).map { UInt8($0 + 0x10) })
    private let hkdfInfo = Data("SIROS Wallet PRF".utf8)

    private func freshKeystore() async throws -> JweKeystore {
        let keystore = JweKeystore()
        try await keystore.unlock(prfOutput: prfOutput, encryptedContainer: Data(), hkdfSalt: hkdfSalt, hkdfInfo: hkdfInfo)
        return keystore
    }

    private func keystore(keypairs: [Any]) async throws -> (JweKeystore, Data) {
        let state: [String: Any] = [
            "S": [
                "schemaVersion": 4,
                "keypairs": keypairs,
                "credentials": [] as [Any],
                "presentations": [] as [Any],
            ] as [String: Any],
        ]
        let container = try ContainerTestSupport.buildContainer(
            prfOutput: prfOutput, hkdfSalt: hkdfSalt, hkdfInfo: hkdfInfo, plaintextState: state
        )
        return (try await reopen(container), container)
    }

    private func reopen(_ container: Data) async throws -> JweKeystore {
        let keystore = JweKeystore()
        try await keystore.unlock(prfOutput: prfOutput, encryptedContainer: container, hkdfSalt: hkdfSalt, hkdfInfo: hkdfInfo)
        return keystore
    }

    private func keypairs(of container: Data) throws -> [Any] {
        let plaintext = try ContainerTestSupport.plaintext(of: container, prfOutput: prfOutput, hkdfSalt: hkdfSalt)
        return ((plaintext["S"] as? [String: Any])?["keypairs"] as? [Any]) ?? []
    }

    /// Whether a compact JWS verifies under the `alg` its own header names, with `jwk`.
    private func verifies(_ jws: String, jwk: [String: Any]) throws -> (alg: String?, valid: Bool) {
        let parts = jws.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        let header = JwtHelpers.parseJwtHeader(jws)
        let alg = header?["alg"] as? String
        guard parts.count == 3, let curve = JoseEcCurve(jwsAlgorithm: alg),
              let point = JoseEcdsa.x963(fromJwk: jwk, curve: curve) else { return (alg, false) }
        let valid = try JoseEcdsa.verify(
            alg: alg, publicKeyX963: point,
            signature: EncryptedContainer.base64UrlDecode(parts[2]),
            signingInput: Data("\(parts[0]).\(parts[1])".utf8)
        )
        return (alg, valid)
    }

    // MARK: - Generation and signing

    func testAnEs384KeySignsEveryJwtWithEs384() async throws {
        let keystore = try await freshKeystore()
        let kid = try await keystore.generateKey(algorithm: "ES384")
        let jwk = try XCTUnwrap(keystore.publicKeyJwk(forKid: kid))
        XCTAssertEqual(jwk["crv"], "P-384")
        XCTAssertEqual(keystore.listKeys().map(\.algorithm), ["ES384"])

        let signed = String(decoding: try await keystore.sign(keyId: kid, payload: Data("{}".utf8), algorithm: "ES384"), as: UTF8.self)
        let keyProof = try await keystore.generateKeyProof(keyId: kid, typ: "t", issuer: "i", audience: "a", extraClaims: [:])
        let dpop = try await keystore.generateDPoPProof(keyId: kid, htm: "POST", htu: "https://a.example", nonce: nil, accessTokenHash: nil)
        for jws in [signed, keyProof, dpop] {
            let result = try verifies(jws, jwk: jwk)
            XCTAssertEqual(result.alg, "ES384", jws)
            XCTAssertTrue(result.valid, jws)
        }
    }

    func testEs256AndEs384KeysWorkSideBySide() async throws {
        let keystore = try await freshKeystore()
        let p256 = try await keystore.generateKey(algorithm: "ES256")
        let p384 = try await keystore.generateKey(algorithm: "ES384")
        XCTAssertEqual(Dictionary(uniqueKeysWithValues: keystore.listKeys().map { ($0.keyId, $0.algorithm) }), [p256: "ES256", p384: "ES384"])
        let es256 = try await keystore.signJwsSignature(keyId: p256, signingInput: Data("a.b".utf8), algorithm: "ES256")
        let es384 = try await keystore.signJwsSignature(keyId: p384, signingInput: Data("a.b".utf8), algorithm: "ES384")
        XCTAssertEqual(es256?.count, 64)
        XCTAssertEqual(es384?.count, 96)
    }

    func testAnUnsupportedAlgorithmIsRefusedAtGeneration() async throws {
        let keystore = try await freshKeystore()
        for algorithm in ["ES512", "EdDSA", "es384", ""] {
            do {
                _ = try await keystore.generateKey(algorithm: algorithm)
                XCTFail("\(algorithm) must be refused")
            } catch KeystoreError.invalidParameter {}
        }
        XCTAssertTrue(keystore.listKeys().isEmpty)
    }

    func testARequestedAlgorithmTheKeyDoesNotSignIsRefused() async throws {
        let keystore = try await freshKeystore()
        let p256 = try await keystore.generateKey(algorithm: "ES256")
        let p384 = try await keystore.generateKey(algorithm: "ES384")
        for (kid, algorithm) in [(p256, "ES384"), (p384, "ES256"), (p256, "EdDSA")] {
            do {
                _ = try await keystore.signJwsSignature(keyId: kid, signingInput: Data("a.b".utf8), algorithm: algorithm)
                XCTFail("signJwsSignature: \(algorithm) on \(kid) must be refused")
            } catch KeystoreError.invalidParameter {}
            do {
                _ = try await keystore.sign(keyId: kid, payload: Data("{}".utf8), algorithm: algorithm)
                XCTFail("sign: \(algorithm) on \(kid) must be refused")
            } catch KeystoreError.invalidParameter {}
        }
    }

    // MARK: - signJwsSignature / publicKeyJwk(keyId:)

    func testSignJwsSignatureSignsTheInputAsGiven() async throws {
        let keystore = try await freshKeystore()
        for algorithm in ["ES256", "ES384"] {
            let kid = try await keystore.generateKey(algorithm: algorithm)
            let jwk = try XCTUnwrap(keystore.publicKeyJwk(forKid: kid))
            let input = Data("eyJhbGciOiJFUzM4NCJ9.eyJub25jZSI6Im4ifQ".utf8)
            let signed = try await keystore.signJwsSignature(keyId: kid, signingInput: input, algorithm: algorithm)
            let signature = try XCTUnwrap(signed)
            let curve = try XCTUnwrap(JoseEcCurve(jwsAlgorithm: algorithm))
            let point = try XCTUnwrap(JoseEcdsa.x963(fromJwk: jwk, curve: curve))
            XCTAssertTrue(try JoseEcdsa.verify(alg: algorithm, publicKeyX963: point, signature: signature, signingInput: input))
        }
    }

    func testTheUnnamedSigningKeyIsTheKeyThatSigns() async throws {
        let keystore = try await freshKeystore()
        let named = try await keystore.publicKeyJwk(keyId: nil)
        let (kid, jwk) = try XCTUnwrap(named)
        XCTAssertEqual(keystore.listKeys().map(\.keyId), [kid], "an unnamed ask creates the default proof key")
        let again = try await keystore.publicKeyJwk(keyId: nil)
        XCTAssertEqual(again?.keyId, kid)
        let input = Data("a.b".utf8)
        let signed = try await keystore.signJwsSignature(keyId: kid, signingInput: input, algorithm: "ES256")
        let signature = try XCTUnwrap(signed)
        let point = try XCTUnwrap(JoseEcdsa.x963(fromJwk: jwk, curve: .p256))
        XCTAssertTrue(try JoseEcdsa.verify(alg: "ES256", publicKeyX963: point, signature: signature, signingInput: input))
        let unknown = try await keystore.publicKeyJwk(keyId: "no-such-key")
        XCTAssertNil(unknown)
    }

    func testTheUnnamedKeyStaysTheSameWhileKeysAreAdded() async throws {
        let keystore = try await freshKeystore()
        let first = try await keystore.publicKeyJwk(keyId: nil)
        for _ in 0..<16 { _ = try await keystore.generateKey(algorithm: "ES384") }
        let again = try await keystore.publicKeyJwk(keyId: nil)
        XCTAssertEqual(again?.keyId, first?.keyId)
        XCTAssertEqual(again?.jwk, first?.jwk)
    }

    // MARK: - The engine signing_key ask (#358, wallet-core #270)

    /// The ask's algorithm drives the selection: an ES384 ask answers a P-384
    /// key - created when the keystore holds none of that algorithm - never
    /// the P-256 default, and the published key is the key that signs (an
    /// unnamed `sign` ask of the same algorithm resolves it).
    func testASigningKeyAskHonoursTheAskedAlgorithmNotTheDefaultP256Key() async throws {
        let keystore = try await freshKeystore()
        // The legacy no-algorithm ask keeps the default resolution (P-256).
        let legacy = try await keystore.publicKeyJwk(keyId: nil)
        XCTAssertEqual("P-256", legacy?.jwk["crv"])

        let es384 = try await keystore.publicKeyJwk(keyId: nil, algorithm: "ES384", fresh: false)
        XCTAssertEqual("P-384", es384?.jwk["crv"])
        let input = Data("a.b".utf8)
        let signature = try await keystore.signJwsSignature(keyId: es384!.keyId, signingInput: input, algorithm: "ES384")
        let rawSignature = try XCTUnwrap(signature)
        let point = try XCTUnwrap(JoseEcdsa.x963(fromJwk: es384!.jwk, curve: .p384))
        XCTAssertTrue(try JoseEcdsa.verify(alg: "ES384", publicKeyX963: point, signature: rawSignature, signingInput: input))

        // A named key of another algorithm is refused, never substituted -
        // the proof header the engine builds names the ask's algorithm.
        let p256 = try await keystore.generateKey(algorithm: "ES256")
        let wrongAlgorithm = try await keystore.publicKeyJwk(keyId: p256, algorithm: "ES384", fresh: false)
        XCTAssertNil(wrongAlgorithm)
        let missing = try await keystore.publicKeyJwk(keyId: "missing", algorithm: "ES384", fresh: false)
        XCTAssertNil(missing)
    }

    /// The OID4VCI batch rule: `fresh` answers ONE new key per ask - two asks
    /// never share a key, so the credentials of a batch cannot be linked by
    /// one. A fresh key is a real key: the engine's later `sign` ask with its
    /// kid and the asked algorithm signs with it.
    func testAFreshSigningKeyAskGeneratesANewKeyPerAsk() async throws {
        let keystore = try await freshKeystore()
        let first = try await keystore.publicKeyJwk(keyId: nil, algorithm: "ES384", fresh: true)
        let second = try await keystore.publicKeyJwk(keyId: nil, algorithm: "ES384", fresh: true)
        XCTAssertNotEqual(first?.keyId, second?.keyId)
        XCTAssertNotEqual(first?.jwk, second?.jwk)
        var rawSignatureCounts: [Int] = []
        for key in [first, second] {
            let kid = try XCTUnwrap(key?.keyId)
            let signature = try await keystore.signJwsSignature(keyId: kid, signingInput: Data("a.b".utf8), algorithm: "ES384")
            let rawSignature = try XCTUnwrap(signature)
            rawSignatureCounts.append(rawSignature.count)
        }
        XCTAssertEqual([96, 96], rawSignatureCounts, "an ES384 raw signature is 96 bytes (r and s, 48 each)")
    }

    func testProofPresentationAndKbJwtFollowTheSigningKeysAlgorithm() async throws {
        let keystore = try await freshKeystore()
        let p384 = try await keystore.generateKey(algorithm: "ES384")
        _ = try await keystore.generateKey(algorithm: "ES256")
        let jwk384 = try XCTUnwrap(keystore.publicKeyJwk(forKid: p384))

        // An SD-JWT bound to the P-384 key by `cnf.jwk`, with an ES256 key also present.
        let payload = EncryptedContainer.base64UrlEncode(try JSONSerialization.data(withJSONObject: ["cnf": ["jwk": jwk384]]))
        let credential = "eyJhbGciOiJFUzI1NiJ9.\(payload).c2ln~"
        let presentation = try await keystore.signVpToken(
            credential: credential, disclosedClaims: nil, nonce: "n", audience: "https://v.example", kid: nil
        )
        let kbJwt = try XCTUnwrap(presentation.split(separator: "~", omittingEmptySubsequences: false).last.map(String.init))
        let kb = try verifies(kbJwt, jwk: jwk384)
        XCTAssertEqual(kb.alg, "ES384")
        XCTAssertTrue(kb.valid, "the KB-JWT must be signed by the credential's cnf key")

        let vp = try await keystore.signPresentation(nonce: "n", audience: "a", credentialIds: [], kid: p384)
        let vpResult = try verifies(vp, jwk: jwk384)
        XCTAssertEqual(vpResult.alg, "ES384")
        XCTAssertTrue(vpResult.valid)

        let proofKeystore = try await freshKeystore()
        let proofKid = try await proofKeystore.generateKey(algorithm: "ES384")
        let proofJwk = try XCTUnwrap(proofKeystore.publicKeyJwk(forKid: proofKid))
        let proof = try await proofKeystore.generateProof(audience: "https://i.example", nonce: "n", freshKey: false, holderBinding: nil)
        let proofResult = try verifies(proof, jwk: proofJwk)
        XCTAssertEqual(proofResult.alg, "ES384")
        XCTAssertTrue(proofResult.valid)
    }

    // MARK: - privatedata

    func testAnEs384KeyIsWrittenWithItsRealAlgAndCrvAndReadBack() async throws {
        let keystore = try await freshKeystore()
        let kid = try await keystore.generateKey(algorithm: "ES384")
        let exported = try await keystore.exportEncryptedContainer()
        let entry = try XCTUnwrap(try keypairs(of: exported).first as? [String: Any])
        let keypair = try XCTUnwrap(entry["keypair"] as? [String: Any])
        XCTAssertEqual(keypair["alg"] as? String, "ES384")
        XCTAssertEqual((keypair["publicKey"] as? [String: Any])?["crv"] as? String, "P-384")
        XCTAssertEqual((keypair["privateKey"] as? [String: Any])?["crv"] as? String, "P-384")
        XCTAssertEqual(EncryptedContainer.base64UrlDecode((keypair["privateKey"] as? [String: Any])?["d"] as? String ?? "").count, 48)

        let reopened = try await reopen(exported)
        XCTAssertEqual(reopened.listKeys().map(\.algorithm), ["ES384"])
        XCTAssertEqual(reopened.publicKeyJwk(forKid: kid), keystore.publicKeyJwk(forKid: kid))
    }

    private func keypairEntry(kid: String, _ key: HolderKey) -> [String: Any] {
        var privateJwk: [String: Any] = key.publicJwk
        privateJwk["d"] = EncryptedContainer.base64UrlEncode(key.rawRepresentation)
        return ["kid": kid, "keypair": [
            "kid": kid, "did": "", "alg": key.jwsAlgorithm, "publicKey": key.publicJwk, "privateKey": privateJwk,
        ] as [String: Any]]
    }

    func testP256AndP384KeypairsAreEachReadOnTheirOwnCurve() async throws {
        let p256 = HolderKey(curve: .p256), p384 = HolderKey(curve: .p384)
        let entries: [Any] = [keypairEntry(kid: "kp-256", p256), keypairEntry(kid: "kp-384", p384)]
        let (keystore, _) = try await keystore(keypairs: entries)
        XCTAssertEqual(
            Dictionary(uniqueKeysWithValues: keystore.listKeys().map { ($0.keyId, $0.algorithm) }),
            ["kp-256": "ES256", "kp-384": "ES384"]
        )
        XCTAssertEqual(keystore.publicKeyJwk(forKid: "kp-384"), p384.publicJwk)
        let es384 = try await keystore.signJwsSignature(keyId: "kp-384", signingInput: Data("a.b".utf8), algorithm: "ES384")
        XCTAssertEqual(es384?.count, 96)
        let exported = try await keystore.exportEncryptedContainer()
        XCTAssertTrue(ContainerTestSupport.jsonEqual(entries, try keypairs(of: exported)))
    }

    func testAKeypairOnAnUnsupportedCurveIsNotLoadedAndIsCarriedVerbatim() async throws {
        let p521: [String: Any] = ["kid": "kp-521", "keypair": [
            "kid": "kp-521", "alg": "ES512",
            "publicKey": ["kty": "EC", "crv": "P-521", "x": "AA", "y": "AA"],
            "privateKey": ["kty": "EC", "crv": "P-521", "x": "AA", "y": "AA", "d": "AA"],
        ] as [String: Any]]
        let (keystore, _) = try await keystore(keypairs: [p521])
        XCTAssertTrue(keystore.listKeys().isEmpty)
        let exported = try await keystore.exportEncryptedContainer()
        XCTAssertTrue(ContainerTestSupport.jsonEqual([p521], try keypairs(of: exported)))
    }

    // MARK: - did:key

    /// The did:key spec's P-384 example (p384-pub, multicodec 0x1201).
    func testDidKeyOfAP384KeyMatchesTheDidKeySpecExample() {
        let jwk = [
            "kty": "EC", "crv": "P-384",
            "x": "CA-iNoHDg1lL8pvX3d1uvExzVfCz7Rn6tW781Ub8K5MrDf2IMPyL0RTDiaLHC1JT",
            "y": "Kpnrn8DkXUD3ge4mFxi-DKr0DYO2KuJdwNBrhzLRtfMa3WFMZBiPKUPfJj8dYNl_",
        ]
        XCTAssertEqual(
            HolderIdentity.didKey(publicJwk: jwk),
            "did:key:z82LkvCwHNreneWpsgPEbV3gu1C6NFJEBg4srfJ5gdxEsMGRJUz2sG9FE42shbn2xkZJh54"
        )
    }

    func testDidKeyRefusesAnUnsupportedCurveOrAWrongWidth() {
        XCTAssertEqual(HolderIdentity.didKey(publicJwk: ["kty": "EC", "crv": "P-521", "x": "AA", "y": "AA"]), "")
        let p256 = HolderKey(curve: .p256).publicJwk
        var labelledP384 = p256
        labelledP384["crv"] = "P-384"
        XCTAssertEqual(HolderIdentity.didKey(publicJwk: labelledP384), "")
        XCTAssertTrue(HolderIdentity.didKey(publicJwk: p256).hasPrefix("did:key:zDn"), "P-256 keeps the p256-pub prefix")
    }
}
#endif
