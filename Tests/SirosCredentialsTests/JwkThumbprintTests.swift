// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosCredentials

/// The one RFC 7638 thumbprint helper (#341): kty-switched over the member
/// table every same-line reference agrees on — EC/RSA/`oct` per RFC 7638
/// §3.2, OKP per RFC 8037 §2, AKP per RFC 9964 §6. Every expected value
/// below comes from a published vector or an independent computation
/// (noted per test), never from a run of this implementation; the AKP
/// and OKP-Ed448 digests are anchored the same way wallet-core #353's
/// were (the canonical form built by hand over a published key, its
/// SHA-256 computed with an independent tool), and the AKP value is the
/// RFC 9964 §A.1 example's own published `kid`.
final class JwkThumbprintTests: XCTestCase {

    // MARK: - the published vectors

    /// RFC 7638 §3.1's own worked example: the RSA key WITH its optional
    /// members (`alg`, `kid`) still present — the thumbprint covers only
    /// the required ones — and the digest the RFC publishes for it.
    func testTheRfc7638RsaExampleDigest() {
        let jwk: [String: String] = [
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29",
        ]
        XCTAssertEqual(JwkThumbprint.of(jwk), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
    }

    /// RFC 8037 §A.2's Ed25519 public JWK and §A.3's published thumbprint
    /// of it — the OKP row of the table (`crv`/`kty`/`x`, RFC 8037 §2).
    func testTheRfc8037Ed25519OkpThumbprint() {
        let jwk = ["kty": "OKP", "crv": "Ed25519",
                   "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"]
        XCTAssertEqual(JwkThumbprint.of(jwk), "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k")
    }

    /// RFC 8032 §7.4's first Ed448 test vector's public key (the blank
    /// message's 57-octet key), as the OKP JWK an Ed448 key takes (`crv`
    /// `Ed448`, RFC 8037 §2 — the curve is a REQUIRED member, never a
    /// bare `x`). The expected digest was computed by hand over the
    /// canonical form `{"crv":"Ed448","kty":"OKP","x":...}` with an
    /// independent tool (sha256sum + base64url), the same anchoring
    /// wallet-core #353 used for its Ed448 digest.
    func testAnEd448PublicKeyThumbprintsOverItsRfc8032VectorKey() {
        let jwk = ["kty": "OKP", "crv": "Ed448",
                   "x": "X9dEm1m0Yf0s54fsYWrUah2hNCSFpw4fig6nXYDpZ3jt8SR2m0bHBhvWeD3x5Q9s0foavq_oJWGA"]
        XCTAssertEqual(JwkThumbprint.of(jwk), "zQstisLFDWZb-FiVsZl6490ATVgxw_63L-xYldKyuUY")
    }

    /// RFC 9964 §A.1's all-zeros-seed ML-DSA-44 worked example: the
    /// appendix's own published `kid` IS the RFC 7638 thumbprint over
    /// `alg`/`kty`/`pub` (§6), and the appendix's JWK display truncates
    /// `pub` for readability, so ``TestVectors/mlDsa44Jwk`` builds the
    /// member from the appendix's own `raw_public_key` hex — the
    /// published `kid` is the oracle that proves both the transcription
    /// and the thumbprint right (the same pin wmp-js #64 carries).
    func testTheRfc9964MlDsa44KidIsTheAkpThumbprint() {
        XCTAssertEqual(JwkThumbprint.of(TestVectors.mlDsa44Jwk), TestVectors.mlDsa44Kid)
    }

    /// The EC digest this test suite has always pinned (moved from
    /// `JarmResponseTests` when the helper became the one thumbprint):
    /// computed independently (Python hashlib), not from a run of this
    /// implementation.
    func testAnEcJwkThumbprintMatchesAnIndependentComputation() {
        let jwk = ["kty": "EC", "crv": "P-256", "kid": "ignored",
                   "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU", "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"]
        XCTAssertEqual(JwkThumbprint.of(jwk), "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U")
    }

    /// `oct` per RFC 7638 §3.2 (`k`/`kty`): covered because the RFC
    /// defines it — and kept concealed by the caller, since it digests
    /// secret material (RFC 7638 §7). The expected value was computed
    /// independently (Python hashlib).
    func testAnOctKeysThumbprintIsTheRfc7638SymmetricOne() {
        XCTAssertEqual(
            JwkThumbprint.of(["kty": "oct", "k": "c29tZS1zaGFyZWQtc2VjcmV0"]),
            "h-rAySHSwdgK26WyKjqzdASeZOs0KetzHTIt_kDjSSc"
        )
    }

    // MARK: - every member of the set is required

    /// #341's rule, inherited from #350 on the wallet-core line: a JWK
    /// that misses one of its type's members has NO thumbprint, never one
    /// over the members that remain — for every row of the table.
    func testAJwkMissingOneOfItsTypesMembersHasNoThumbprintAtAll() {
        XCTAssertNil(JwkThumbprint.of(["kty": "EC", "crv": "P-256", "x": "x"]), "EC missing y")
        XCTAssertNil(JwkThumbprint.of(["kty": "EC", "crv": "P-256"]), "EC missing both coordinates")
        XCTAssertNil(JwkThumbprint.of(["kty": "OKP", "x": "x"]), "OKP missing crv")
        XCTAssertNil(JwkThumbprint.of(["kty": "OKP", "crv": "Ed25519"]), "OKP missing x")
        XCTAssertNil(JwkThumbprint.of(["kty": "RSA", "e": "AQAB"]), "RSA missing n")
        XCTAssertNil(JwkThumbprint.of(["kty": "AKP", "alg": "ML-DSA-44"]), "AKP missing pub")
        XCTAssertNil(JwkThumbprint.of(["kty": "AKP", "pub": "cHVi"]), "AKP missing alg - REQUIRED (RFC 9964 §3)")
        XCTAssertNil(JwkThumbprint.of(["kty": "oct"]), "oct missing k")
        XCTAssertNil(JwkThumbprint.of([:]), "no kty at all")
        XCTAssertNil(JwkThumbprint.of(["kty": "XYZ", "x": "x"]), "an unknown key type has no member set")
    }

    /// A member that is not a string cannot be canonicalized, so through
    /// the `[String: Any]` entry point it is exactly as absent as one
    /// that is missing — the thumbprint is nil for the same reason.
    func testANonStringMemberIsAsAbsentAsAMissingOne() {
        XCTAssertNil(JwkThumbprint.of(["kty": "EC", "crv": "P-256",
                                      "x": 42, "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"] as [String: Any]))
        XCTAssertNil(JwkThumbprint.of(["kty": "AKP", "alg": "ML-DSA-44", "pub": ["bytes"]] as [String: Any]))
        // The string-membered equivalent of the first JWK does have one.
        let usable: [String: Any] = ["kty": "EC", "crv": "P-256",
                                     "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
                                     "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"]
        XCTAssertEqual(JwkThumbprint.of(usable), "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U")
    }

    // MARK: - the member table itself

    /// The table is the cross-repo observable: these are exactly the
    /// members each key type's thumbprint covers, in the order they are
    /// hashed — including AKP's `alg`-leading order (RFC 9964 §6).
    func testTheRequiredMemberTable() {
        XCTAssertEqual(JwkThumbprint.requiredMembers(ofKty: "EC"), ["crv", "kty", "x", "y"])
        XCTAssertEqual(JwkThumbprint.requiredMembers(ofKty: "OKP"), ["crv", "kty", "x"])
        XCTAssertEqual(JwkThumbprint.requiredMembers(ofKty: "RSA"), ["e", "kty", "n"])
        XCTAssertEqual(JwkThumbprint.requiredMembers(ofKty: "AKP"), ["alg", "kty", "pub"])
        XCTAssertEqual(JwkThumbprint.requiredMembers(ofKty: "oct"), ["k", "kty"])
        XCTAssertNil(JwkThumbprint.requiredMembers(ofKty: "XYZ"))
    }
}
