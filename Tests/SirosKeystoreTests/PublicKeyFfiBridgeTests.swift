// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import SirosCredentials
@testable import SirosKeystore
#if os(iOS)
import siros_wscd_managerFFI
@preconcurrency import SwiftCBOR

/// The FFI half of the key abstraction (#341): a COSE_Key through the
/// wscd-manager's `decodeCosePublicKey` (siros-wscd-manager #178) and the
/// `PublicKey(ffi:)` bridge becomes the typed registry key form — with its
/// JWK and thumbprint one call away. This file runs only where the FFI
/// exists (the iOS Simulator CI job); the published-vector half of the
/// same assertions runs everywhere in `SirosCredentialsTests`.
///
/// The COSE shapes are the registered ones: EC2 kty 2 with crv/-2/-3
/// (RFC 9053 §7.1), OKP kty 1 with crv/-2 (§7.2, curve 6/7 per the issue),
/// AKP kty 7 with alg 3 (REQUIRED, RFC 9964 §3) and `pub` at -1 (§8.1.3),
/// the ML-DSA alg values -48/-49/-50 (§8.1.1).
final class PublicKeyFfiBridgeTests: XCTestCase {

    private func cose(_ pairs: [(CBOR, CBOR)]) -> Data {
        var map: [CBOR: CBOR] = [:]
        for (key, value) in pairs { map[key] = value }
        return Data(CBOR.map(map).encode())
    }

    private func bytes(_ base64Url: String) -> [UInt8] {
        [UInt8](EncryptedContainer.base64UrlDecode(base64Url))
    }

    // MARK: - each form, COSE to typed key

    /// RFC 8037 §A.2's Ed25519 key as a COSE_Key (kty 1, crv 6, x at
    /// -2) comes back as the OKP form with its published thumbprint
    /// (§A.3).
    func testAnEd25519CoseKeyBecomesTheOkpForm() throws {
        let cose = cose([
            (1, .unsignedInt(1)),       // kty: OKP
            (.negativeInt(0), .unsignedInt(6)),  // crv: Ed25519
            (.negativeInt(1), .byteString(bytes("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"))),  // x
        ])
        let key = try PublicKey.decodeCose(cose)
        XCTAssertEqual(key.form, .okp)
        XCTAssertEqual(key.publicJwk, ["kty": "OKP", "crv": "Ed25519",
                                       "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"])
        XCTAssertEqual(key.thumbprint, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k")
    }

    /// RFC 8032 §7.4's Ed448 public key as a COSE_Key (kty 1, crv 7 — the
    /// issue's "COSE kty 1 / crv 7" — x at -2) comes back as the OKP form
    /// an Ed448 key takes.
    func testAnEd448CoseKeyBecomesTheOkpForm() throws {
        let x = "X9dEm1m0Yf0s54fsYWrUah2hNCSFpw4fig6nXYDpZ3jt8SR2m0bHBhvWeD3x5Q9s0foavq_oJWGA"
        let cose = cose([
            (1, .unsignedInt(1)),       // kty: OKP
            (.negativeInt(0), .unsignedInt(7)),  // crv: Ed448
            (.negativeInt(1), .byteString(bytes(x))),
        ])
        let key = try PublicKey.decodeCose(cose)
        XCTAssertEqual(key.form, .okp)
        XCTAssertEqual(key.publicJwk, ["kty": "OKP", "crv": "Ed448", "x": x])
        XCTAssertEqual(key.thumbprint, "zQstisLFDWZb-FiVsZl6490ATVgxw_63L-xYldKyuUY")
    }

    /// An ML-DSA COSE_Key (kty 7, alg -49 for ML-DSA-65, pub at -1)
    /// becomes the AKP form — `alg` and `pub` travel together, because
    /// the raw bytes' meaning is fixed only by the algorithm (RFC 9964
    /// §7.4). The `pub` here is synthetic (1,952 bytes — the parameter
    /// set's size, §5 Table 1) with its thumbprint computed
    /// independently; the published ML-DSA-44 oracle is pinned in
    /// `SirosCredentialsTests`.
    func testAnMlDsaCoseKeyBecomesTheAkpForm() throws {
        let pub = [UInt8](Data((0..<1952).map { UInt8($0 % 256) }))
        let cose = cose([
            (1, .unsignedInt(7)),       // kty: AKP
            (3, .negativeInt(48)),     // alg: ML-DSA-65 (-49)
            (.negativeInt(0), .byteString(pub)),  // pub at -1
        ])
        let key = try PublicKey.decodeCose(cose)
        XCTAssertEqual(key.form, .akp)
        XCTAssertEqual(key.publicJwk["kty"], "AKP")
        XCTAssertEqual(key.publicJwk["alg"], "ML-DSA-65")
        XCTAssertEqual(key.thumbprint, "u0JcdAyiIOVlMstYWc-w2n2RJ437Y3-WbE4QfBHG35U")
    }

    /// An EC2 COSE_Key (kty 2, crv 1 for P-256, x at -2, y at -3) keeps
    /// its two coordinates and its curve name.
    func testAnEc2CoseKeyKeepsItsForm() throws {
        let x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
        let y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
        let cose = cose([
            (1, .unsignedInt(2)),       // kty: EC2
            (.negativeInt(0), .unsignedInt(1)),  // crv: P-256
            (.negativeInt(1), .byteString(bytes(x))),
            (.negativeInt(2), .byteString(bytes(y))),
        ])
        let key = try PublicKey.decodeCose(cose)
        XCTAssertEqual(key.form, .ec2)
        XCTAssertEqual(key.publicJwk, ["kty": "EC", "crv": "P-256", "x": x, "y": y])
        XCTAssertEqual(key.thumbprint, "oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U")
    }

    // MARK: - the fail-closed rules, layer by layer

    /// The WSCD decoder fails closed on everything it cannot name (its
    /// own rules, siros-wscd-manager #178): an unknown `kty`, an OKP
    /// curve that is not a signing curve, an AKP key stating no `alg`.
    func testTheWscdRefusesCoseKeysItCannotName() {
        XCTAssertThrowsError(try decodeCosePublicKey(coseBytes: cose([
            (1, .unsignedInt(3)),  // kty 3: not a key type this crate names
            (.negativeInt(1), .byteString([0x01])),
        ])))
        // X25519 (COSE crv 4) is an agreement curve: RFC 8037 §3.2's
        // "MUST NOT be used for signing".
        XCTAssertThrowsError(try decodeCosePublicKey(coseBytes: cose([
            (1, .unsignedInt(1)),
            (.negativeInt(0), .unsignedInt(4)),
            (.negativeInt(1), .byteString(bytes("3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08"))),
        ])))
        // AKP with no alg member at all (REQUIRED, RFC 9964 §3).
        XCTAssertThrowsError(try decodeCosePublicKey(coseBytes: cose([
            (1, .unsignedInt(7)),
            (.negativeInt(0), .byteString([0x01])),
        ])))
    }

    /// The bridge's own layer: the FFI checks the COSE shape (and passes
    /// a 57-octet `x` labelled Ed25519 through — it checks only that the
    /// members are present and non-empty), and this side refuses a key
    /// whose bytes are not the size of the curve or algorithm it names
    /// (wmp-core §5.4a) — with the refusal coming from the SDK, named as
    /// such.
    func testABridgeSizedRefusalIsNamedAsSuch() throws {
        let ed448X = "X9dEm1m0Yf0s54fsYWrUah2hNCSFpw4fig6nXYDpZ3jt8SR2m0bHBhvWeD3x5Q9s0foavq_oJWGA"
        let mislabelled = cose([
            (1, .unsignedInt(1)),
            (.negativeInt(0), .unsignedInt(6)),  // crv: Ed25519 (32 octets)
            (.negativeInt(1), .byteString(bytes(ed448X))),  // ...with a 57-octet x
        ])
        XCTAssertThrowsError(try PublicKey.decodeCose(mislabelled)) { error in
            guard case KeystoreError.cryptoError(let message) = error else {
                return XCTFail("the size refusal is a KeystoreError, got \(error)")
            }
            XCTAssertTrue(message.contains("size"), "the refusal names the size rule: \(message)")
        }
    }
}

#endif // os(iOS)
