// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosCredentials

/// The key abstraction (#341): a public key in one of the three registry
/// key forms — EC2/OKP/AKP — the Swift counterpart of the wallet-core
/// key module and the type the wscd-manager FFI's `FfiPublicKey` feeds.
/// The key type is data (never a reshaped EC key): each case carries its
/// form's own members, and a key that is not the size of the identifier
/// it names is refused, not shrugged at.
final class PublicKeyTests: XCTestCase {

    // MARK: - the published vectors, through the typed form

    /// RFC 8037 §A.2's Ed25519 key: an OKP key with its published
    /// thumbprint (§A.3), through the typed form and back.
    func testAnEd25519JwkTakesTheOkpFormAndKeepsItsPublishedThumbprint() {
        let key = PublicKey(jwk: TestVectors.ed25519Jwk)
        XCTAssertEqual(key?.form, .okp)
        XCTAssertEqual(key?.publicJwk, TestVectors.ed25519Jwk)
        XCTAssertEqual(key?.thumbprint, TestVectors.ed25519Thumbprint)
        if case .okp(let crv, let x)? = key {
            XCTAssertEqual(crv, "Ed25519")
            XCTAssertEqual(x.count, 32, "RFC 8032 §5.1.1: an Ed25519 public key is 32 octets")
        } else {
            XCTFail("the fixture must parse as OKP")
        }
    }

    /// RFC 8032 §7.4's Ed448 public key (57 octets) as the OKP JWK an
    /// Ed448 key takes — `crv` `Ed448`, never a bare `x` (RFC 8037 §2).
    func testAnEd448JwkTakesTheOkpFormAndThumbprints() {
        let key = PublicKey(jwk: TestVectors.ed448Jwk)
        XCTAssertEqual(key?.form, .okp)
        XCTAssertEqual(key?.publicJwk, TestVectors.ed448Jwk)
        XCTAssertEqual(key?.thumbprint, TestVectors.ed448Thumbprint)
        if case .okp(let crv, let x)? = key {
            XCTAssertEqual(crv, "Ed448")
            XCTAssertEqual(x.count, 57, "RFC 8032 §5.2.1: an Ed448 public key is 57 octets")
        } else {
            XCTFail("the fixture must parse as OKP")
        }
    }

    /// RFC 9964 §A.1's ML-DSA-44 worked example: an AKP key whose
    /// published `kid` comes out of ``thumbprint`` — over `alg`/`kty`/
    /// `pub`, the members RFC 9964 §6 pins.
    func testTheMlDsa44JwkTakesTheAkpFormAndKeepsItsPublishedKid() {
        let key = PublicKey(jwk: TestVectors.mlDsa44Jwk)
        XCTAssertEqual(key?.form, .akp)
        XCTAssertEqual(key?.publicJwk, TestVectors.mlDsa44Jwk)
        XCTAssertEqual(key?.thumbprint, TestVectors.mlDsa44Kid)
        if case .akp(let alg, let pub)? = key {
            XCTAssertEqual(alg, "ML-DSA-44")
            XCTAssertEqual(pub.count, 1312, "RFC 9964 §5 Table 1: an ML-DSA-44 public key is 1,312 bytes")
        } else {
            XCTFail("the fixture must parse as AKP")
        }
    }

    /// An EC key keeps its form and members — the WSCD vocabulary carries
    /// curves beyond the JOSE pair (`BLS12381G1`), so EC2 holds the
    /// curve as data rather than guessing a coordinate size for it.
    func testAnEcJwkTakesTheEc2Form() {
        let jwk: [String: String] = [
            "kty": "EC", "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
        ]
        let key = PublicKey(jwk: jwk)
        XCTAssertEqual(key?.form, .ec2)
        XCTAssertEqual(key?.publicJwk, jwk)
        XCTAssertEqual(key?.thumbprint, "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U")
    }

    // MARK: - the refusals (§5.4a: fail closed)

    /// A key that is not the size of the identifier it names is not that
    /// key: the identifier plus the key parameters determine the
    /// operations (wmp-core §5.4a), so the size is checked at
    /// construction — the same rule the wallet-core key module applies.
    func testAKeyWhoseBytesAreNotItsIdentifiersSizeIsRefused() {
        // Ed448's 57-octet key mislabelled Ed25519 (32 octets), and a
        // 32-octet key mislabelled Ed448: both wrong, both refused.
        XCTAssertNil(PublicKey(jwk: ["kty": "OKP", "crv": "Ed25519",
                                     "x": TestVectors.ed448Jwk["x"]!]))
        XCTAssertNil(PublicKey(jwk: ["kty": "OKP", "crv": "Ed448",
                                     "x": TestVectors.ed25519Jwk["x"]!]))
        // A pub one byte short of ML-DSA-44's 1,312 (RFC 9964 §5
        // Table 1), and a token-sized pub: neither is the parameter
        // set's key.
        let shortPub = String(TestVectors.mlDsa44Jwk["pub"]!.dropLast(2))
        XCTAssertNil(PublicKey(jwk: ["kty": "AKP", "alg": "ML-DSA-44", "pub": shortPub]))
        XCTAssertNil(PublicKey(jwk: ["kty": "AKP", "alg": "ML-DSA-44", "pub": "cHVi"]))
    }

    /// The OKP agreement curves are not signing keys: RFC 8037 §3.2's
    /// X25519/X448 "MUST NOT be used for signing", and this type is the
    /// signing-key abstraction the WSCD feeds — the same refusal go-wmp
    /// #81 and the wscd-manager decoder make.
    func testAnOkpAgreementCurveIsRefused() {
        XCTAssertNil(PublicKey(jwk: ["kty": "OKP", "crv": "X25519",
                                     "x": "3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"]))
        XCTAssertNil(PublicKey(jwk: ["kty": "OKP", "crv": "X448",
                                     "x": "PreoKbDNIPW8_AtZm2_sz22kYnEHvbDU80W0MCfYuXL8PjT7QjKhPKcG3LV67D2uB73BxnvzNgk"]))
        XCTAssertNil(PublicKey(jwk: ["kty": "OKP", "crv": "Ed448goldilocks", "x": "x"]),
                     "an OKP curve outside the registry vocabulary, likewise")
    }

    /// A key naming an algorithm outside the registry's ML-DSA sets is
    /// refused — `pub`'s meaning is fixed only by `alg` (RFC 9964 §7.4),
    /// and an `alg` this SDK cannot name fixes nothing.
    func testAnAkpAlgorithmOutsideTheRegistryIsRefused() {
        let pub = TestVectors.mlDsa44Jwk["pub"]!
        XCTAssertNil(PublicKey(jwk: ["kty": "AKP", "alg": "ML-DSA-99", "pub": pub]))
        XCTAssertNil(PublicKey(jwk: ["kty": "AKP", "pub": pub]), "no alg at all - REQUIRED (RFC 9964 §3)")
    }

    /// A public key never arrives with its private half (RFC 8037 §2's
    /// `d`, RFC 9964 §3's `priv`) — the same rule go-wmp #81 and wmp-js
    /// #64 apply at their JWK imports.
    func testAPrivateMemberIsRefused() {
        var ed25519 = TestVectors.ed25519Jwk
        ed25519["d"] = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"
        XCTAssertNil(PublicKey(jwk: ed25519))
        var mlDsa = TestVectors.mlDsa44Jwk
        mlDsa["priv"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        XCTAssertNil(PublicKey(jwk: mlDsa))
    }

    /// The forms this type does not take: RSA and `oct` are keys this
    /// SDK thumbprints (``JwkThumbprint`` covers both) but keys the
    /// wscd-manager FFI cannot hand over, and an unknown `kty` names no
    /// form at all. Nil here is "not one of the three registry forms",
    /// not a judgement that the key is unusable in the DID sense
    /// (``Did/isUsablePublicJwk(_:)`` answers that).
    func testKeysOutsideTheThreeFormsAreNotThisType() {
        XCTAssertNil(PublicKey(jwk: ["kty": "RSA", "e": "AQAB", "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM"]))
        XCTAssertNil(PublicKey(jwk: ["kty": "oct", "k": "c29tZS1zaGFyZWQtc2VjcmV0"]))
        XCTAssertNil(PublicKey(jwk: ["kty": "XYZ", "x": "x"]))
        XCTAssertNil(PublicKey(jwk: [:]))
        XCTAssertNil(PublicKey(jwk: ["kty": "EC", "crv": "P-256", "x": "x"]), "EC missing y")
        XCTAssertNil(PublicKey(jwk: ["kty": "EC", "crv": "P-256", "x": "x", "y": ""]),
                     "an empty coordinate is no key material")
    }

    // MARK: - the registry vocabulary

    /// The §5.4a registry plumbing this type carries: the OKP signing
    /// curves and AKP algorithms it names, with the key size each
    /// identifier fixes — the vocabulary the FFI bridge checks against.
    func testTheRegistryVocabulary() {
        XCTAssertEqual(PublicKey.okpSigningCurves, ["Ed25519": 32, "Ed448": 57])
        XCTAssertEqual(PublicKey.akpAlgorithms,
                       ["ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592])
    }
}
