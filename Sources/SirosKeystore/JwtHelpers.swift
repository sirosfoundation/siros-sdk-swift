// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
// swift-crypto's `Crypto` module mirrors CryptoKit's API 1:1, including the
// SHA256 the thumbprint below is computed with - same convention as
// `SirosCredentials` (see Integrity.swift), so the identity-naming half of
// this module tests on Linux too.
import Crypto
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

    /// Compute the RFC 7638 JWK Thumbprint of an EC public JWK: SHA-256 over
    /// `{"crv":...,"kty":...,"x":...,"y":...}` in lexicographic member order
    /// with no insignificant whitespace, base64url-encoded.
    ///
    /// Nil for any JWK that is not that EC shape - including EC keys missing
    /// a member and every other `kty`. RFC 7638 defines required members per
    /// key type and this SDK's keys are all EC (see ``HolderKey``); a caller
    /// holding a key of some other type gets nil and must treat it as "this
    /// key has no thumbprint here", never substitute something else for an
    /// id (see ``HolderIdentity/derive(publicJwk:version:)``).
    static func jwkThumbprint(_ jwk: [String: Any]) -> String? {
        guard let crv = jwk["crv"] as? String,
              let kty = jwk["kty"] as? String,
              let x = jwk["x"] as? String,
              let y = jwk["y"] as? String else {
            return nil
        }
        let canonical = "{\"crv\":\"\(crv)\",\"kty\":\"\(kty)\",\"x\":\"\(x)\",\"y\":\"\(y)\"}"
        let digest = SHA256.hash(data: Data(canonical.utf8))
        return EncryptedContainer.base64UrlEncode(Data(digest))
    }
}
