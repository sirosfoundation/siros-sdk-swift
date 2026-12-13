// Copyright 2026 SIROS Foundation. BSD-2-Clause License.

import XCTest
@testable import SirosWallet

final class DCAPIOriginBindingTests: XCTestCase {
    func testRedirectUriClientIdMustShareTheAttestedOrigin() throws {
        XCTAssertNoThrow(try DCAPIOriginBinding.validate(
            request: request(clientId: "https://verifier.example", scheme: "redirect_uri"),
            origin: "https://verifier.example"
        ))
        XCTAssertThrowsError(try DCAPIOriginBinding.validate(
            request: request(clientId: "https://verifier.example", scheme: "redirect_uri"),
            origin: "https://attacker.example"
        ))
    }

    func testX509SanDnsMustMatchBothOriginAndCertificate() throws {
        let certificate = "MIIB3DCCAYKgAwIBAgIUdrAPSFpxJ10hoChpRZXk6iBs5BowCgYIKoZIzj0EAwIwLDEXMBUGA1UECgwORml4dHVyZSBJc3N1ZXIxETAPBgNVBAMMCGRuc19vbmx5MB4XDTI2MDkwODEyMzczOFoXDTM2MDkwNTEyMzczOFowLDEXMBUGA1UECgwORml4dHVyZSBJc3N1ZXIxETAPBgNVBAMMCGRuc19vbmx5MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWoK0HJW6uuWJAiv9G9wXEGuFP3tLEK/grFOUulXBNc3KcLQO4+zxGs72RqU2k/+XtuLlcEMInF2nurcqyC7Gc6OBgTB/MB0GA1UdDgQWBBTj+akt5nPYVMo0RnKDLifaQLa2IDAfBgNVHSMEGDAWgBTj+akt5nPYVMo0RnKDLifaQLa2IDAPBgNVHRMBAf8EBTADAQH/MCwGA1UdEQQlMCOCDSouZXhhbXBsZS5vcmeCEmlzc3Vlci5leGFtcGxlLm9yZzAKBggqhkjOPQQDAgNIADBFAiAvfFpdmYfFsGdnuDOnRgQT7x9NQsrJcwkoE5ApyhtibAIhALC4XE4jkCRm2rQlQo4H/GSPOlJLJjE+W3lLPvlzRhR8"
        let req = request(clientId: "issuer.example.org", scheme: "x509_san_dns", x5c: [certificate])
        XCTAssertNoThrow(try DCAPIOriginBinding.validate(request: req, origin: "https://issuer.example.org"))
        XCTAssertThrowsError(try DCAPIOriginBinding.validate(request: req, origin: "https://attacker.example"))
        XCTAssertThrowsError(try DCAPIOriginBinding.validate(
            request: request(clientId: "attacker.example", scheme: "x509_san_dns", x5c: [certificate]),
            origin: "https://attacker.example"
        ), "an origin matching only the client_id, not the certificate SAN, is refused")
    }

    func testSignedRequestWithoutSchemeOrDelegationIsRefused() {
        XCTAssertThrowsError(try DCAPIOriginBinding.validate(
            request: request(clientId: "https://verifier.example", scheme: nil),
            origin: "https://verifier.example"
        ))
        XCTAssertThrowsError(try DCAPIOriginBinding.validate(
            request: request(clientId: "preregistered-verifier", scheme: "pre_registered"),
            origin: "https://verifier.example"
        ))
    }

    private func request(clientId: String, scheme: String?, x5c: [String]? = nil) -> DCAPIRequest {
        DCAPIRequest(
            clientId: clientId,
            clientIdScheme: scheme,
            responseMode: "dc_api",
            nonce: "n",
            dcqlQuery: nil,
            clientMetadata: nil,
            keyMaterial: DCAPIRequestKeyMaterial(x5c: x5c, jwk: x5c == nil ? [:] : nil),
            protocolIdentifier: "openid4vp-v1-signed",
            state: nil
        )
    }
}
