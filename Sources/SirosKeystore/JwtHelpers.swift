// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
// CryptoKit for `publicKeyJwk`'s P256 type below; nothing else here needs
// a crypto module since #341 moved the RFC 7638 thumbprint to
// `SirosCredentials`'s cross-platform `JwkThumbprint` (the one helper),
// so this file has no `#else import Crypto` arm anymore.
#if canImport(CryptoKit)
import CryptoKit
#endif

/// Helpers for building minimal JWTs (header.payload.signature).
enum JwtHelpers {

    /// Encode a JSON dictionary as a base64url string.
    static func jsonBase64Url(_ dict: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: dict, options: .sortedKeys) else {
            return ""
        }
        return EncryptedContainer.base64UrlEncode(data)
    }

    #if canImport(CryptoKit)

    /// Export a P256.Signing.PrivateKey's public key as a JWK dictionary.
    /// Holder keys on any curve use ``HolderKey/publicJwk``.
    static func publicKeyJwk(_ privateKey: P256.Signing.PrivateKey) -> [String: String] {
        HolderKey.p256(privateKey).publicJwk
    }

    #endif

    /// Parse JWT claims from a compact JWT string.
    static func parseJwtPayload(_ jwt: String) -> [String: Any]? {
        let parts = jwt.split(separator: ".").map(String.init)
        guard parts.count >= 2 else { return nil }
        let payloadData = EncryptedContainer.base64UrlDecode(parts[1])
        return try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any]
    }

    /// Parse JWT header from a compact JWT string.
    static func parseJwtHeader(_ jwt: String) -> [String: Any]? {
        let parts = jwt.split(separator: ".").map(String.init)
        guard !parts.isEmpty else { return nil }
        let headerData = EncryptedContainer.base64UrlDecode(parts[0])
        return try? JSONSerialization.jsonObject(with: headerData) as? [String: Any]
    }
}
