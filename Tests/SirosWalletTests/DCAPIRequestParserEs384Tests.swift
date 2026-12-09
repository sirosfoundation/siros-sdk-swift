// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosWallet

#if canImport(CryptoKit) && canImport(Security)
import CryptoKit

/// Signed DC API requests with ES384 (P-384): the JWS's own `alg` picks the curve and the header key must be on it.
final class DCAPIRequestParserEs384Tests: XCTestCase {

    private func b64(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func jwk(_ x963: Data, crv: String, width: Int) -> [String: Any] {
        ["kty": "EC", "crv": crv, "x": b64(x963[1..<(1 + width)]), "y": b64(x963[(1 + width)..<(1 + 2 * width)])]
    }

    private func request(header: [String: Any], sign: (Data) throws -> Data) throws -> String {
        let headerB64 = b64(try JSONSerialization.data(withJSONObject: header))
        let payload = ["client_id": "x509_san_dns:verifier.example.com", "nonce": "n", "response_mode": "dc_api.jwt"]
        let payloadB64 = b64(try JSONSerialization.data(withJSONObject: payload))
        let signature = try sign(Data("\(headerB64).\(payloadB64)".utf8))
        let jwt = "\(headerB64).\(payloadB64).\(b64(signature))"
        let outer: [String: Any] = ["requests": [["protocol": "openid4vp-v1-signed", "data": ["request": jwt]]]]
        return String(decoding: try JSONSerialization.data(withJSONObject: outer), as: UTF8.self)
    }

    func testAnEs384RequestSignedWithAP384KeyIsVerified() throws {
        let key = P384.Signing.PrivateKey()
        let raw = try request(header: ["alg": "ES384", "jwk": jwk(key.publicKey.x963Representation, crv: "P-384", width: 48)]) {
            try key.signature(for: $0).rawRepresentation
        }

        let parsed = try DCAPIRequestParser.parse(raw)

        XCTAssertEqual(parsed.clientId, "x509_san_dns:verifier.example.com")
        XCTAssertEqual(parsed.nonce, "n")
    }

    func testAnEs384SignatureUnderAnotherP384KeyIsRefused() throws {
        let key = P384.Signing.PrivateKey()
        let other = P384.Signing.PrivateKey()
        let raw = try request(header: ["alg": "ES384", "jwk": jwk(other.publicKey.x963Representation, crv: "P-384", width: 48)]) {
            try key.signature(for: $0).rawRepresentation
        }
        XCTAssertThrowsError(try DCAPIRequestParser.parse(raw)) { XCTAssertTrue($0 is DCAPIRequestException) }
    }

    func testAnEs384SignatureClaimingEs256IsRefused() throws {
        let key = P384.Signing.PrivateKey()
        let raw = try request(header: ["alg": "ES256", "jwk": jwk(key.publicKey.x963Representation, crv: "P-384", width: 48)]) {
            try key.signature(for: $0).rawRepresentation
        }
        XCTAssertThrowsError(try DCAPIRequestParser.parse(raw)) { XCTAssertTrue($0 is DCAPIRequestException) }
    }

    func testAMissingOrUnsupportedAlgIsRefused() throws {
        let key = P256.Signing.PrivateKey()
        for header: [String: Any] in [
            ["jwk": jwk(key.publicKey.x963Representation, crv: "P-256", width: 32)],
            ["alg": "ES512", "jwk": jwk(key.publicKey.x963Representation, crv: "P-256", width: 32)],
        ] {
            let raw = try request(header: header) { try key.signature(for: $0).rawRepresentation }
            XCTAssertThrowsError(try DCAPIRequestParser.parse(raw)) {
                XCTAssertTrue(($0 as? DCAPIRequestException)?.message.hasPrefix("Unsupported DC API request signing algorithm") == true, "\($0)")
            }
        }
    }
}
#endif
