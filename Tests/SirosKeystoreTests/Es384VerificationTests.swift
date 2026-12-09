// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@preconcurrency import SwiftCBOR
import SirosCredentials
@testable import SirosKeystore

#if canImport(CryptoKit)
import CryptoKit

/// ES384 / P-384 in the keystore module: COSE -35 verification and DC API response encryption to a P-384 verifier key.
final class Es384VerificationTests: XCTestCase {

    private func hex(_ s: String) -> [UInt8] {
        var bytes = [UInt8]()
        var index = s.startIndex
        while index < s.endIndex {
            let next = s.index(index, offsetBy: 2)
            bytes.append(UInt8(s[index..<next], radix: 16)!)
            index = next
        }
        return bytes
    }

    private func b64url(_ s: String) -> Data {
        var base64 = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        return Data(base64Encoded: base64)!
    }

    /// cose-wg/Examples `ecdsa-examples/ecdsa-sig-02.json`: ECDSA P-384 (alg -35) COSE_Sign1 over
    /// "This is the content.", kid "P384".
    func testVerify1AcceptsTheCoseWgEs384Sign1Example() throws {
        let tagged = try XCTUnwrap(try CBOR.decode(hex(
            "D28444A1013822A104445033383454546869732069732074686520636F6E74656E742E58605F150ABD1C7D25B32065A14E05D6CB1F"
                + "665D10769FF455EA9A2E0ADAB5DE63838DB257F0949C41E13330E110EBA7B912F34E1546FB1366A2568FAA91EC3E6C8D42F4A6"
                + "7A0EDF731D88C9AEAD52258B2E2C4740EF614F02E9D91E9B7B59622A3C"
        )))
        guard case .tagged(_, let sign1) = tagged else { return XCTFail("not tag 18") }
        let key = [UInt8]([0x04]
            + b64url("kTJyP2KSsBBhnb4kjWmMF7WHVsY55xUPgb7k64rDcjatChoZ1nvjKmYmPh5STRKc")
            + b64url("mM0weMVU2DKsYDxDJkEP9hZiRZtB8fPfXbzINZj_fF7YQRynNWedHEyzAJOX2e8s"))
        let content = Array("This is the content.".utf8)

        XCTAssertTrue(MdocCose.verify1(sign1, payload: content, publicKeyX963: key))
        XCTAssertFalse(MdocCose.verify1(sign1, payload: Array("This is the content!".utf8), publicKeyX963: key))
        let p256Key = Array(P256.Signing.PrivateKey().publicKey.x963Representation)
        XCTAssertFalse(MdocCose.verify1(sign1, payload: content, publicKeyX963: p256Key))
    }

    func testDcApiResponseIsEncryptedToAP384VerifierKeyOnItsCurve() throws {
        let verifier = JoseEcdhPrivateKey(curve: .p384)
        var verifierJwk: [String: Any] = verifier.publicJwk
        verifierJwk["kid"] = "v-384"

        let jwe = try DCAPIResponseEncryption.encryptResponse(responseJson: #"{"vp_token":"t"}"#, verifierJwk: verifierJwk)

        let header = try XCTUnwrap(try JSONSerialization.jsonObject(
            with: b64url(String(jwe.split(separator: ".", omittingEmptySubsequences: false)[0]))
        ) as? [String: Any])
        XCTAssertEqual((header["epk"] as? [String: Any])?["crv"] as? String, "P-384")
        XCTAssertEqual(header["kid"] as? String, "v-384")
        let plaintext = try CredentialResponseJwe.decrypt(jwe, recipient: verifier)
        XCTAssertEqual(String(decoding: plaintext, as: UTF8.self), #"{"vp_token":"t"}"#)
    }

    func testDcApiResponseEncryptionRefusesAnUnsupportedCurve() {
        let p521: [String: Any] = ["kty": "EC", "crv": "P-521", "x": "AA", "y": "AA"]
        XCTAssertThrowsError(try DCAPIResponseEncryption.encryptResponse(responseJson: "{}", verifierJwk: p521))
    }
}
#endif
