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

    /// An AKP (ML-DSA, RFC 9964) public JWK of the ML-DSA-65 parameter
    /// set's own size (1,952 bytes of `pub`, RFC 9964 §5 Table 1) - a key
    /// form #341 gave its thumbprint (`alg`/`kty`/`pub`, §6) and its DID
    /// member set, so it derives an identity like an EC key always has.
    private var akpMlDsa65Jwk: [String: String] {
        let pub = EncryptedContainer.base64UrlEncode(Data((0..<1952).map { UInt8($0 % 256) }))
        return ["kty": "AKP", "alg": "ML-DSA-65", "pub": pub]
    }

    /// The thumbprint of ``akpMlDsa65Jwk`` - computed by hand over the
    /// canonical form `{"alg":"ML-DSA-65","kty":"AKP","pub":...}` with an
    /// independent tool (Python hashlib), never a run of this SDK.
    private let akpMlDsa65Thumbprint = "u0JcdAyiIOVlMstYWc-w2n2RJ437Y3-WbE4QfBHG35U"

    /// An OKP Ed448 public JWK (RFC 8037 §2: `crv` `Ed448`, 57-byte `x`
    /// per RFC 8032 §5.2.1) - the other key form #341 added.
    private var okpEd448Jwk: [String: String] {
        let x = EncryptedContainer.base64UrlEncode(Data((0..<57).map { UInt8($0 % 256) }))
        return ["kty": "OKP", "crv": "Ed448", "x": x]
    }

    /// The thumbprint of ``okpEd448Jwk``, computed the same independent way
    /// (cross-checked against `sha256sum` over the canonical form).
    private let okpEd448Thumbprint = "ZyNtjb3e9X0TeCv0RpLBOXI5pIAYmbpjGNo9u-J97u0"

    // MARK: - the identities that must keep working

    func testALegacyNamedEcKeyKeepsItsThumbprintKid() {
        // The pre-DIIP versions name a key by its RFC 7638 thumbprint - an
        // ES256 (HAIP) wallet's stored key id, and what an mdoc deviceKey or
        // an SD-JWT `cnf.jwk` names it by.
        let identity = HolderIdentity.derive(publicJwk: p256Jwk, version: .p256Pub)
        XCTAssertEqual(identity?.kid, JwkThumbprint.of(p256Jwk))
        XCTAssertEqual(identity?.did, HolderIdentity.didKey(publicJwk: p256Jwk))
        XCTAssertTrue(identity?.did.hasPrefix("did:key:z") ?? false)

        let other = HolderIdentity.derive(publicJwk: p256Jwk, version: .jwkJcsPub)
        XCTAssertEqual(other?.kid, JwkThumbprint.of(p256Jwk))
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

    // MARK: - the AKP/OKP keys derive (#341, closing #339's TODO)

    /// #341: the thumbprint now covers the RFC 7638 member table - OKP
    /// per RFC 8037 §2, AKP per RFC 9964 §6 - so an Ed448 or ML-DSA
    /// holder key derives its kid from its own thumbprint under the
    /// legacy versions, exactly as an EC key always has: no invented
    /// fallback ever again, but no refusal for a key form the table
    /// names either. (`didKey` stays the EC-only multicodec form it has
    /// always been - empty for other forms - so only the kid is
    /// asserted here.)
    func testAkpAndOkpKeysDeriveTheirThumbprintKids() {
        let akp = HolderIdentity.derive(publicJwk: akpMlDsa65Jwk, version: .p256Pub)
        XCTAssertEqual(akp?.kid, akpMlDsa65Thumbprint)
        XCTAssertEqual(HolderIdentity.derive(publicJwk: akpMlDsa65Jwk, version: .jwkJcsPub)?.kid,
                       akpMlDsa65Thumbprint)

        let okp = HolderIdentity.derive(publicJwk: okpEd448Jwk, version: .p256Pub)
        XCTAssertEqual(okp?.kid, okpEd448Thumbprint)

        // And the two key forms never share a kid with each other or an
        // EC key.
        XCTAssertNotEqual(akp?.kid, okp?.kid)
        XCTAssertNotEqual(okp?.kid, HolderIdentity.derive(publicJwk: p256Jwk, version: .p256Pub)?.kid)
    }

    /// #341: AKP gained its required-member set on the DID side
    /// (`alg`/`kty`/`pub`, RFC 9964 §6), so a did:jwk mints for an
    /// ML-DSA key and resolves back to the same key - the invariant
    /// `createDidJwk` exists for. An OKP key did already; the pair is
    /// pinned together now that both are holder-key forms this SDK can
    /// name by DID.
    func testAkpAndOkpKeysMintDidJwksThatResolveBackToThem() {
        for jwk in [akpMlDsa65Jwk, okpEd448Jwk] {
            guard let did = Did.createDidJwk(jwk) else {
                return XCTFail("a key form with a required-member set mints: \(jwk["kty"] ?? "?")")
            }
            let identity = HolderIdentity.derive(publicJwk: jwk, version: .jwk)
            XCTAssertEqual(identity?.did, did)
            XCTAssertEqual(identity?.kid, "\(did)#0")
            let resolved = Did.resolveDidJwk(did).document?
                .findPublicKey(kid: Did.didJwkKeyId(did), relationship: .authentication)
            XCTAssertEqual((resolved?["kty"] as? String), jwk["kty"])
        }
    }

    // MARK: - the refusals (#339)

    /// Regression (#339): a JWK with no thumbprint used to fall back to a
    /// RANDOM UUID kid. Two launches then named the same key with two
    /// different kids: a verifier that bound a credential to the first
    /// never matched the second, and no rule could ever re-derive the
    /// first again. The identity must FAIL instead, so the caller can
    /// surface it; a key that cannot be named is never given an invented
    /// name. Since #341 the refusal is exactly the keys the RFC 7638
    /// member table cannot name: an unknown `kty`, or a known one
    /// missing a member of its set - not a key form the table covers.
    func testAKeyTypeWithoutAThumbprintFailsTheIdentityRatherThanInventingAKid() {
        XCTAssertNil(JwkThumbprint.of(["kty": "XYZ", "x": "x"]),
                     "fixture premise: no member set, so no thumbprint")

        XCTAssertNil(HolderIdentity.derive(publicJwk: ["kty": "XYZ", "x": "x"], version: .p256Pub))
        XCTAssertNil(HolderIdentity.derive(publicJwk: ["kty": "XYZ", "x": "x"], version: .jwkJcsPub))
        // Both legacy versions take the same thumbprint path; deriving
        // twice must agree - on nil, not on two different invented kids.
        XCTAssertNil(HolderIdentity.derive(publicJwk: ["kty": "XYZ", "x": "x"], version: .p256Pub))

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
    /// (Since #341 AKP is canonicalizable, so it moved OUT of this list and
    /// into its own minting test above; `oct` stays - secret material is
    /// never a public key, member set or no member set.)
    func testAnUnusableJwkNamesNoKeyUnderTheDidJwkVersionEither() {
        XCTAssertNil(HolderIdentity.derive(publicJwk: ["kty": "oct", "k": "shared-secret"], version: .jwk))
        XCTAssertNil(HolderIdentity.derive(publicJwk: ["kty": "EC"], version: .jwk))
        XCTAssertNil(HolderIdentity.derive(publicJwk: ["kty": "AKP", "alg": "ML-DSA-44"], version: .jwk),
                     "AKP missing `pub` is still an unusable key - the member set is what made it usable")
    }
}
