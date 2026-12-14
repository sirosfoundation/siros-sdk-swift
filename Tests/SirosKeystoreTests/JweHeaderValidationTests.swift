// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosKeystore
@testable import SirosCredentials

#if canImport(CryptoKit)
import CryptoKit

final class JweHeaderValidationTests: XCTestCase {
    private func sealedContainer(header: [String: Any], mainKey: SymmetricKey) throws -> String {
        let cek = SymmetricKey(size: .bits256)
        let cekData = cek.withUnsafeBytes { Data($0) }
        let wrapped = try AES.GCM.seal(cekData, using: mainKey)
        var header = header
        header["iv"] = EncryptedContainer.base64UrlEncode(Data(wrapped.nonce))
        header["tag"] = EncryptedContainer.base64UrlEncode(wrapped.tag)
        let encodedHeader = EncryptedContainer.base64UrlEncode(try JSONSerialization.data(withJSONObject: header))
        let sealed = try AES.GCM.seal(Data("{}".utf8), using: cek, authenticating: Data(encodedHeader.utf8))
        return [
            encodedHeader,
            EncryptedContainer.base64UrlEncode(wrapped.ciphertext),
            EncryptedContainer.base64UrlEncode(Data(sealed.nonce)),
            EncryptedContainer.base64UrlEncode(sealed.ciphertext),
            EncryptedContainer.base64UrlEncode(sealed.tag),
        ].joined(separator: ".")
    }

    func testRejectsAlgorithmLabelsExtensionsAndMalformedBase64Url() throws {
        let key = SymmetricKey(size: .bits256)
        let keystore = JweKeystore()
        let valid: [String: Any] = ["alg": "A256GCMKW", "enc": "A256GCM"]
        XCTAssertNoThrow(try keystore.decryptJwe(sealedContainer(header: valid, mainKey: key), mainKey: key))

        let refusedHeaders: [[String: Any]] = [
            ["alg": "none", "enc": "A256GCM"],
            ["alg": "A256GCMKW", "enc": "none"],
            ["alg": "A128GCMKW", "enc": "A256GCM"],
            ["alg": "A256GCMKW", "enc": "A128GCM"],
            ["alg": "A256GCMKW", "enc": "A256GCM", "zip": "DEF"],
            ["alg": "A256GCMKW", "enc": "A256GCM", "crit": ["exp"]],
        ]
        for header in refusedHeaders {
            let container = try sealedContainer(header: header, mainKey: key)
            XCTAssertThrowsError(try keystore.decryptJwe(container, mainKey: key), "accepted header \(header)")
        }

        let malformed = try sealedContainer(header: valid, mainKey: key)
        var parts = malformed.split(separator: ".").map(String.init)
        parts[2] = "***not-base64url***"
        XCTAssertThrowsError(try keystore.decryptJwe(parts.joined(separator: "."), mainKey: key))
    }
}
#endif
