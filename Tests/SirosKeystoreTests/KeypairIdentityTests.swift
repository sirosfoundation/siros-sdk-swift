// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import SirosCredentials
@testable import SirosKeystore

/// Naming a key pair (`HolderIdentity.derive`): the DID and kid a key is
/// addressed by must be DERIVED from the key itself, never fabricated. This
/// file is deliberately not CryptoKit-gated - it needs only JWK fixtures,
/// not generated keys - so the naming rules run (and are tested) on Linux
/// exactly as on Apple platforms, where the keystore that calls them runs.
final class KeypairIdentityTests: XCTestCase {

    private let p256Jwk: [String: String] = [
        "kty": "EC",
        "crv": "P-256",
        "x": "acbIQiuMs3i8_uszEjJ2tpTtRM4EU3yz91PH6CdH2V0",
        "y": "_KcyLj9vWMptnmKtm46GqDz8wf74I5LKgrl2GzH3nSE",
    ]

    private let p384Jwk: [String: String] = [
        "kty": "EC",
        "crv": "P-384",
        "x": "B0Vd2V_aC6I5eQhcRn9rBHNYz6NUtcMdcf0c1B5tAusAdhmTBBJwLyNPuFy_tWHo",
        "y": "7hCt0Jd6r2pL_9-4XOiA1uKCWGLLNfEVW9FdT4jJZ8oXtfHh7U6Or16CBOzF9N0m",
    ]

    /// An AKP (ML-DSA, RFC 9964) public JWK - the key shape whose thumbprint
    /// is not defined here (RFC 7638 names EC's members and no others) and
    /// whose kty has no required-member set on the DID side either.
    private let akpJwk: [String: String] = [
        "kty": "AKP",
        "alg": "ML-DSA-65",
        "pub": "rHODQ5McAbFcdRzXhdF2h-RcgPcVwS1t7Xw2yXnLpV8B",
    ]

    // MARK: - the identities that must keep working

    func testALegacyNamedEcKeyKeepsItsThumbprintKid() {
        // The pre-DIIP versions name a key by its RFC 7638 thumbprint - an
        // ES256 (HAIP) wallet's stored key id, and what an mdoc deviceKey or
        // an SD-JWT `cnf.jwk` names it by.
        let identity = HolderIdentity.derive(publicJwk: p256Jwk, version: .p256Pub)
        XCTAssertEqual(identity?.kid, JwtHelpers.jwkThumbprint(p256Jwk))
        XCTAssertEqual(identity?.did, HolderIdentity.didKey(publicJwk: p256Jwk))
        XCTAssertTrue(identity?.did.hasPrefix("did:key:z") ?? false)

        let other = HolderIdentity.derive(publicJwk: p256Jwk, version: .jwkJcsPub)
        XCTAssertEqual(other?.kid, JwtHelpers.jwkThumbprint(p256Jwk))
    }

    func testADidJwkNamedKeyKeepsItsDidUrlKid() {
        // DIIP names a key by the only verification method of its did:jwk.
        guard let did = Did.createDidJwk(p256Jwk) else {
            return XCTFail("a usable EC JWK must mint a did:jwk")
        }
        let identity = HolderIdentity.derive(publicJwk: p256Jwk, version: .jwk)
        XCTAssertEqual(identity?.did, did)
        XCTAssertEqual(identity?.kid, Did.didJwkKeyId(did))
        XCTAssertEqual(identity?.kid, "\(did)#0")
    }

    func testAnEcKidIsStableAcrossCallsAndDistinctPerKey() {
        // The stability is the identity: two derivations of the SAME key
        // must agree (the old random fallback named it differently on every
        // launch, and a verifier bound to the first kid never matched the
        // second), and two DIFFERENT keys must never share one.
        let first = HolderIdentity.derive(publicJwk: p256Jwk, version: .p256Pub)
        let second = HolderIdentity.derive(publicJwk: p256Jwk, version: .p256Pub)
        XCTAssertEqual(first?.kid, second?.kid)

        let p384 = HolderIdentity.derive(publicJwk: p384Jwk, version: .p256Pub)
        XCTAssertNotEqual(first?.kid, p384?.kid)
        XCTAssertNotEqual(
            HolderIdentity.derive(publicJwk: p256Jwk, version: .jwk)?.kid,
            HolderIdentity.derive(publicJwk: p384Jwk, version: .jwk)?.kid
        )
    }

    // MARK: - the refusals (#339)

    /// Regression (#339): a JWK whose thumbprint is nil - any `kty` but EC,
    /// since RFC 7638 defines the thumbprint's members for EC alone - used
    /// to fall back to a RANDOM UUID kid. Two launches then named the same
    /// key with two different kids: a verifier that bound a credential to
    /// the first never matched the second, and no rule could ever re-derive
    /// the first again. The identity must FAIL instead, so the caller can
    /// surface it; a key that cannot be named is never given an invented
    /// name. (An AKP kid is TODO for when ML-DSA lands, RFC 9964 §6.)
    func testAKeyTypeWithoutAThumbprintFailsTheIdentityRatherThanInventingAKid() {
        XCTAssertNil(JwtHelpers.jwkThumbprint(akpJwk), "fixture premise: this SDK defines no AKP thumbprint")

        XCTAssertNil(HolderIdentity.derive(publicJwk: akpJwk, version: .p256Pub))
        XCTAssertNil(HolderIdentity.derive(publicJwk: akpJwk, version: .jwkJcsPub))
        // Both legacy versions take the same thumbprint path; deriving
        // twice must agree - on nil, not on two different invented kids.
        XCTAssertNil(HolderIdentity.derive(publicJwk: akpJwk, version: .p256Pub))

        // An EC key missing a coordinate has no thumbprint either, and gets
        // the same refusal - the failure is about the thumbprint being
        // undefined, not about the kty being exotic.
        XCTAssertNil(HolderIdentity.derive(
            publicJwk: ["kty": "EC", "crv": "P-256", "x": "acbIQiuMs3i8_uszEjJ2tpTtRM4EU3yz91PH6CdH2V0"],
            version: .p256Pub
        ))
    }

    /// Regression (#339): `didKeyVersion` `.jwk` names a key by a did:jwk, so
    /// an unusable JWK - one ``Did/createDidJwk(_:)`` refuses - names
    /// nothing under it either. The refusal is the shared rule: no version
    /// of the identity mints a name for a key this SDK cannot canonicalize.
    func testAnUnusableJwkNamesNoKeyUnderTheDidJwkVersionEither() {
        XCTAssertNil(HolderIdentity.derive(publicJwk: akpJwk, version: .jwk))
        XCTAssertNil(HolderIdentity.derive(publicJwk: ["kty": "oct", "k": "shared-secret"], version: .jwk))
        XCTAssertNil(HolderIdentity.derive(publicJwk: ["kty": "EC"], version: .jwk))
    }
}
