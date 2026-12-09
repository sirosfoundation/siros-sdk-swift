// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
@testable import SirosCredentials

/// ES384 (P-384) Status List Tokens: the token's own `alg` picks the curve, and the issuer key must be on it.
final class TokenStatusListEs384Tests: XCTestCase {

    private static let uri = "https://x.example/es384"

    private static func b64(_ object: [String: Any]) -> String {
        // swiftlint:disable:next force_try
        EncryptedContainerBase64.urlEncode(try! JSONSerialization.data(withJSONObject: object, options: .sortedKeys))
    }

    /// A one-bit list of the bytes 0..7 (zlib), so index 8 is 1 and index 0 is 0.
    private static func signingInput(alg: String) -> String {
        let header: [String: Any] = ["alg": alg, "typ": "statuslist+jwt"]
        let statusList: [String: Any] = ["bits": 1, "lst": "eJxjYGRiZmFlYwcAAFwAHQ=="]
        let payload: [String: Any] = ["iss": "https://issuer.example", "sub": uri, "status_list": statusList]
        return "\(b64(header)).\(b64(payload))"
    }

    private static func es384Token(_ key: P384.Signing.PrivateKey) throws -> String {
        let input = signingInput(alg: "ES384")
        let signature = try key.signature(for: Data(input.utf8)).rawRepresentation
        XCTAssertEqual(signature.count, 96)
        return "\(input).\(EncryptedContainerBase64.urlEncode(signature))"
    }

    private static func jwk(_ x963: Data, crv: String, width: Int) -> [String: String] {
        [
            "kty": "EC", "crv": crv,
            "x": EncryptedContainerBase64.urlEncode(Data(x963[1..<(1 + width)])),
            "y": EncryptedContainerBase64.urlEncode(Data(x963[(1 + width)..<(1 + 2 * width)])),
        ]
    }

    private func resolve(_ token: String, key: [String: String], idx: Int) async -> TokenStatusList.Resolution {
        let client = TokenStatusListClient(
            httpGet: { _, _ in .success(Data(token.utf8)) },
            resolveIssuerKey: { _, _ in key }
        )
        return await client.resolve(TokenStatusList.Reference(idx: idx, uri: Self.uri))
    }

    func testAnEs384TokenSignedWithAP384IssuerKeyIsRead() async throws {
        let key = P384.Signing.PrivateKey()
        let token = try Self.es384Token(key)
        let issuer = Self.jwk(key.publicKey.x963Representation, crv: "P-384", width: 48)

        guard case .found(let revoked) = await resolve(token, key: issuer, idx: 8),
              case .found(let valid) = await resolve(token, key: issuer, idx: 0) else {
            return XCTFail("an ES384 token was not read")
        }
        XCTAssertEqual(revoked, 1)
        XCTAssertEqual(valid, 0)
    }

    func testAnEs384TokenIsRefusedUnderAP256IssuerKey() async throws {
        let token = try Self.es384Token(P384.Signing.PrivateKey())
        let p256 = Self.jwk(P256.Signing.PrivateKey().publicKey.x963Representation, crv: "P-256", width: 32)

        guard case .unavailable(let reason) = await resolve(token, key: p256, idx: 0) else {
            return XCTFail("an ES384 token verified under a P-256 key")
        }
        XCTAssertTrue(reason.contains("not an EC P-384 public key"), reason)
    }

    func testAnEs384SignatureRelabelledAsEs256IsRefused() async throws {
        let key = P384.Signing.PrivateKey()
        let parts = try Self.es384Token(key).split(separator: ".").map(String.init)
        let relabelled = "\(Self.signingInput(alg: "ES256").split(separator: ".")[0]).\(parts[1]).\(parts[2])"
        let issuer = Self.jwk(key.publicKey.x963Representation, crv: "P-384", width: 48)

        guard case .unavailable = await resolve(relabelled, key: issuer, idx: 0) else {
            return XCTFail("an ES384 signature verified as ES256")
        }
    }

    func testAnUnsupportedAlgorithmIsRefused() async throws {
        let input = Self.signingInput(alg: "ES512")
        let token = "\(input).AAAA"
        let issuer = Self.jwk(P384.Signing.PrivateKey().publicKey.x963Representation, crv: "P-384", width: 48)

        guard case .unavailable(let reason) = await resolve(token, key: issuer, idx: 0) else {
            return XCTFail("an ES512 token was accepted")
        }
        XCTAssertTrue(reason.contains("Unsupported Status List Token algorithm: ES512"), reason)
    }
}
