// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
// swift-crypto's `Crypto` module mirrors CryptoKit's API 1:1, including
// the SHA-256 below, so the one thumbprint helper works (and is tested)
// on Linux exactly as on Apple platforms — same convention as
// `JarmResponse` in this module.
import Crypto
#endif

/// The RFC 7638 JWK Thumbprint — the one thumbprint helper for every key
/// type this SDK handles (#341: the three EC-only copies are gone).
///
/// The thumbprint is the unpadded base64url of the SHA-256 over the JWK's
/// required members, in lexicographic member order with no insignificant
/// whitespace (RFC 7638 §3). Which members those are is the key type's
/// required-member table:
///
/// - EC: `crv`, `kty`, `x`, `y` — RFC 7638 §3.2
/// - RSA: `e`, `kty`, `n` — RFC 7638 §3.2
/// - `oct`: `k`, `kty` — RFC 7638 §3.2
/// - OKP: `crv`, `kty`, `x` — RFC 8037 §2
/// - AKP: `alg`, `kty`, `pub` — RFC 9964 §6
///
/// That table is the cross-repo observable of the generic-key-handling
/// family: it agrees with the wallet-core engine's one helper
/// (`siros-codec`'s `rfc7638_thumbprint`, wallet-core #353), go-wmp #81
/// and wmp-js #64, so the same key yields the same `kid` everywhere.
/// Note AKP's `alg` LEADS the order: an AKP public key is raw bytes whose
/// meaning only `alg` fixes (RFC 9964 §3/§7.4), and the lexicographic
/// order RFC 7638 §3.3 demands puts `alg` first for that key type alone.
///
/// Every member of the type's set is required: a JWK that misses one has
/// NO thumbprint here, never one over the members that remain. Nil is
/// "this JWK has no thumbprint" and must never be answered with a
/// substitute id — see ``HolderIdentity/derive(publicJwk:version:)`` in
/// `SirosKeystore`, which fails the identity rather than inventing a kid.
///
/// `oct` is covered because RFC 7638 §3.2 defines its members; its
/// thumbprint is a digest of secret material, so a caller keeping one
/// concealed is the RFC's own requirement (RFC 7638 §7). `oct` is still
/// never a USABLE public key on the DID side — ``Did/isUsablePublicJwk(_:)``
/// refuses it regardless of this table.
public enum JwkThumbprint {

    /// The required members the thumbprint of a `kty` covers, in
    /// lexicographic order — RFC 7638 §3.2's table extended with OKP
    /// (RFC 8037 §2) and AKP (RFC 9964 §6). Nil for a key type with no
    /// defined required members: such a key has no thumbprint here.
    public static func requiredMembers(ofKty kty: String) -> [String]? {
        switch kty {
        case "EC": return ["crv", "kty", "x", "y"]
        case "OKP": return ["crv", "kty", "x"]
        case "RSA": return ["e", "kty", "n"]
        case "AKP": return ["alg", "kty", "pub"]
        case "oct": return ["k", "kty"]
        default: return nil
        }
    }

    /// The RFC 7638 thumbprint of a JWK, or nil when the JWK's key type
    /// has no defined required members here or the JWK misses one of
    /// them (either way there is no thumbprint, never one over the
    /// members that remain).
    ///
    /// Only the required members of the key type are hashed, so optional
    /// members (`kid`, `alg` for a non-AKP type, `use`, WebCrypto
    /// bookkeeping) do not change the value — the same key always yields
    /// the same thumbprint (RFC 7638 §3.2.2).
    public static func of(_ jwk: [String: String]) -> String? {
        guard let kty = jwk["kty"], let required = requiredMembers(ofKty: kty),
              required.allSatisfy({ jwk[$0] != nil }) else {
            return nil
        }
        let canonical = "{" + required.compactMap { member in
            jwk[member].map { "\"\(member)\":\(quote($0))" }
        }.joined(separator: ",") + "}"
        return CredentialResponseJwe.encode(Data(SHA256.hash(data: Data(canonical.utf8))))
    }

    /// ``of(_:)`` over a JWK parsed from JSON (`[String: Any]`): a member
    /// that is not a string cannot be canonicalized, so it is exactly as
    /// absent as one that is missing — and the thumbprint is nil for the
    /// same reason.
    public static func of(_ jwk: [String: Any]) -> String? {
        var members: [String: String] = [:]
        for (name, value) in jwk {
            if let text = value as? String { members[name] = text }
        }
        return of(members)
    }

    /// One member's value as a JSON string, escaped the way the platform's
    /// JSON encoder escapes (RFC 7638 §3.3): only the characters JSON
    /// requires escaping are escaped, so a member value needing none
    /// round-trips byte-for-byte and the canonical form stays the one
    /// every implementation hashes.
    private static func quote(_ text: String) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        return String(decoding: (try? encoder.encode(text)) ?? Data(), as: UTF8.self)
    }
}
