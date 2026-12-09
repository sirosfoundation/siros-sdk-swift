// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import SirosCredentials
@testable import SirosKeystore

#if canImport(CryptoKit)
import CryptoKit

/// ES384 holder keys in the software keystore, side by side with ES256 ones, and privatedata-spec 3.1's keypair
/// `alg` rule.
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

    private func json(_ text: String) -> Any { try! JSONSerialization.jsonObject(with: Data(text.utf8)) }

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

    /// privatedata-spec #15 vector `keypair-mixed-alg-001`.
    private lazy var mixedAlgKeypairs = json(#"[{"kid":"kp-es256","keypair":{"kid":"kp-es256","did":"did:key:z6MkhaXgBZDvotzL8V6YfRLDJwZyWW9RjYstV5mAfsUkLCQg","alg":"ES256","publicKey":{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},"privateKey":{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}}},{"kid":"kp-es384","keypair":{"kid":"kp-es384","did":"did:jwk:eyJrdHkiOiJFQyIsImNydiI6IlAtMzg0IiwieCI6IkprNFQwWGxFUnZtQ0lIWDhXaHp6UEtKRDFoZTMzME9tMlYzZTByQXEzWktZMnZwNk1MWVp3dlJVbWhSempuY2MiLCJ5IjoiLTZGU1JsdDJKVFQ5S1VmUHNvak56dEFMOV9ZSDFQT3RobEhoN1g5eGxMekJhVnNkb0liZEJsM1l3SEdIcjFETSJ9","alg":"ES384","publicKey":{"kty":"EC","crv":"P-384","x":"Jk4T0XlERvmCIHX8WhzzPKJD1he330Om2V3e0rAq3ZKY2vp6MLYZwvRUmhRzjncc","y":"-6FSRlt2JTT9KUfPsojNztAL9_YH1POthlHh7X9xlLzBaVsdoIbdBl3YwHGHr1DM"},"privateKey":{"kty":"EC","crv":"P-384","x":"Jk4T0XlERvmCIHX8WhzzPKJD1he330Om2V3e0rAq3ZKY2vp6MLYZwvRUmhRzjncc","y":"-6FSRlt2JTT9KUfPsojNztAL9_YH1POthlHh7X9xlLzBaVsdoIbdBl3YwHGHr1DM","d":"ZlKgRJq8U9gQwKvx8AIEGzM4a2orISqXB5Zj_NCWV8VG1UbgKbxLq8LM8F9NbleY"}}}]"#) as! [Any]

    /// privatedata-spec #15 vector `keypair-alg-mismatch-001`: alg ES384 on a P-256 key.
    private lazy var algMismatchKeypairs = json(#"[{"kid":"kp-mismatch","keypair":{"kid":"kp-mismatch","did":"did:key:z6MkhaXgBZDvotzL8V6YfRLDJwZyWW9RjYstV5mAfsUkLCQg","alg":"ES384","publicKey":{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},"privateKey":{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}}}]"#) as! [Any]

    func testMixedAlgorithmKeypairsAreEachUsedUnderTheirOwnAlgAndRewrittenUnchanged() async throws {
        let (keystore, _) = try await keystore(keypairs: mixedAlgKeypairs)
        XCTAssertEqual(
            Dictionary(uniqueKeysWithValues: keystore.listKeys().map { ($0.keyId, $0.algorithm) }),
            ["kp-es256": "ES256", "kp-es384": "ES384"]
        )
        let es256 = try await keystore.signJwsSignature(keyId: "kp-es256", signingInput: Data("a.b".utf8), algorithm: "ES256")
        let es384 = try await keystore.signJwsSignature(keyId: "kp-es384", signingInput: Data("a.b".utf8), algorithm: "ES384")
        XCTAssertEqual(es256?.count, 64)
        XCTAssertEqual(es384?.count, 96)
        let exported = try await keystore.exportEncryptedContainer()
        XCTAssertTrue(ContainerTestSupport.jsonEqual(mixedAlgKeypairs, try keypairs(of: exported)))
    }

    func testAKeypairWhoseAlgDoesNotMatchItsKeyIsNotUsedAndIsPreservedVerbatim() async throws {
        let (keystore, _) = try await keystore(keypairs: algMismatchKeypairs)
        XCTAssertTrue(keystore.listKeys().isEmpty)
        let exported = try await keystore.exportEncryptedContainer()
        XCTAssertTrue(ContainerTestSupport.jsonEqual(algMismatchKeypairs, try keypairs(of: exported)))
    }

    func testUsableKeyRefusesWhatSection6Refuses() throws {
        let good = try XCTUnwrap((mixedAlgKeypairs[1] as? [String: Any])?["keypair"] as? [String: Any])
        XCTAssertNotNil(WalletStateEntries.usableKey(good))
        func with(_ change: (inout [String: Any]) -> Void) -> [String: Any] { var copy = good; change(&copy); return copy }
        func jwk(_ member: String, _ change: @escaping (inout [String: Any]) -> Void) -> [String: Any] {
            with { keypair in
                var inner = keypair[member] as! [String: Any]
                change(&inner)
                keypair[member] = inner
            }
        }
        let publicY = (good["publicKey"] as! [String: Any])["y"]!
        let es256D = ((mixedAlgKeypairs[0] as! [String: Any])["keypair"] as! [String: Any])["privateKey"] as! [String: Any]
        let refused: [[String: Any]] = [
            with { $0["alg"] = nil },
            with { $0["alg"] = "ES512" },
            with { $0["alg"] = "ES256" },
            with { $0["alg"] = 384 },
            with { $0["publicKey"] = nil },
            jwk("privateKey") { $0["d"] = nil },
            jwk("publicKey") { $0["x"] = publicY },
            jwk("privateKey") { $0["d"] = "AAAAAAAAAAAAAAAA" + (es256D["d"] as! String) },
        ]
        for keypair in refused {
            XCTAssertNil(WalletStateEntries.usableKey(keypair), "\(keypair)")
        }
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
