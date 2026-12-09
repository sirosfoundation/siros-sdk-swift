// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// The EC curves this SDK verifies and agrees keys on, and what depends on the curve: the JWK `crv`, the JWS `alg`
/// (RFC 7518 §3.4) and the coordinate width. This is the single place the curve picks a CryptoKit type: callers pass
/// the curve the data names (a JWS `alg`, a JWK `crv`) and never assume P-256.
///
/// A curve or algorithm not listed here has no case, so it is refused rather than mapped to a default.
public enum JoseEcCurve: String, CaseIterable, Sendable {
    case p256 = "P-256"
    case p384 = "P-384"

    /// The JWK `crv`.
    public var jwkCrv: String { rawValue }

    /// The JWS `alg` of ECDSA on this curve with its matching hash.
    public var jwsAlgorithm: String {
        switch self {
        case .p256: return "ES256"
        case .p384: return "ES384"
        }
    }

    /// The byte length of one affine coordinate, and of `r` and of `s` in a raw signature.
    public var coordinateBytes: Int {
        switch self {
        case .p256: return 32
        case .p384: return 48
        }
    }

    /// The curve a JWK `crv` names, or nil when it is not supported.
    public init?(jwkCrv: String?) {
        guard let curve = Self.allCases.first(where: { $0.jwkCrv == jwkCrv }) else { return nil }
        self = curve
    }

    /// The curve an ECDSA JWS `alg` names, or nil when it is not supported (including a missing `alg`).
    public init?(jwsAlgorithm: String?) {
        guard let curve = Self.allCases.first(where: { $0.jwsAlgorithm == jwsAlgorithm }) else { return nil }
        self = curve
    }

    /// The curve of an uncompressed SEC1 point (`0x04 || x || y`), read from its length.
    public init?(x963PointLength length: Int) {
        guard let curve = Self.allCases.first(where: { 1 + 2 * $0.coordinateBytes == length }) else { return nil }
        self = curve
    }
}

/// ECDSA JWS verification (RFC 7518 §3.4) for every `JoseEcCurve`.
public enum JoseEcdsa {

    /// The uncompressed SEC1 point (`0x04 || x || y`) of an EC public JWK on `curve`: `kty` must be `EC`, `crv` must
    /// name `curve`, and `x`/`y` must be exactly the curve's coordinate width. Nil otherwise, so a key labelled with one
    /// curve is never read as another.
    public static func x963(fromJwk jwk: [String: Any], curve: JoseEcCurve) -> Data? {
        guard jwk["kty"] as? String == "EC", jwk["crv"] as? String == curve.jwkCrv,
              let x = (jwk["x"] as? String).flatMap(base64UrlDecode),
              let y = (jwk["y"] as? String).flatMap(base64UrlDecode),
              x.count == curve.coordinateBytes, y.count == curve.coordinateBytes else {
            return nil
        }
        return Data([0x04]) + x + y
    }

    /// Whether `signature` (raw `r || s`) is a valid `alg` signature over `signingInput` by `publicKeyX963`.
    ///
    /// The curve comes from the JWS's own `alg`, never from the key: a key on another curve, or a signature of the
    /// wrong length, does not verify.
    ///
    /// - Returns: false for a key or signature that does not verify.
    /// - Throws: `JoseEcError.unsupportedAlgorithm` when `alg` is not an ECDSA algorithm this SDK verifies.
    public static func verify(alg: String?, publicKeyX963: Data, signature: Data, signingInput: Data) throws -> Bool {
        guard let curve = JoseEcCurve(jwsAlgorithm: alg) else {
            throw JoseEcError.unsupportedAlgorithm(alg ?? "<missing>")
        }
        switch curve {
        case .p256:
            guard let key = try? P256.Signing.PublicKey(x963Representation: publicKeyX963),
                  let sig = try? P256.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
            return key.isValidSignature(sig, for: signingInput)
        case .p384:
            guard let key = try? P384.Signing.PublicKey(x963Representation: publicKeyX963),
                  let sig = try? P384.Signing.ECDSASignature(rawRepresentation: signature) else { return false }
            return key.isValidSignature(sig, for: signingInput)
        }
    }

    static func base64UrlDecode(_ text: String) -> Data? {
        var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard !base64.contains("=") else { return nil }
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        return Data(base64Encoded: base64)
    }

    static func base64UrlEncode(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

/// ECDH-ES key agreement (RFC 7518 §4.6) on the recipient's own curve.
public enum JoseEcdh {

    /// One sender-side agreement: the ephemeral public JWK for the JWE header's `epk`, and the shared secret Z.
    public struct Agreement: Sendable {
        public let curve: JoseEcCurve
        public let epk: [String: String]
        public let sharedSecret: [UInt8]
    }

    /// A fresh ephemeral key on `recipientJwk`'s curve, agreed with it. The ephemeral key is never reused.
    ///
    /// - Throws: `JoseEcError.unsupportedKey` when the JWK is not an EC public key on a supported curve.
    public static func agree(withRecipient recipientJwk: [String: Any]) throws -> Agreement {
        guard recipientJwk["kty"] as? String == "EC" else { throw JoseEcError.unsupportedKey("not an EC key") }
        guard let curve = JoseEcCurve(jwkCrv: recipientJwk["crv"] as? String) else {
            throw JoseEcError.unsupportedKey("unsupported curve \(recipientJwk["crv"] as? String ?? "<missing>")")
        }
        guard let point = JoseEcdsa.x963(fromJwk: recipientJwk, curve: curve) else {
            throw JoseEcError.unsupportedKey("not a \(curve.jwkCrv) public key")
        }
        let ephemeralPoint: Data
        let secret: SharedSecret
        do {
            switch curve {
            case .p256:
                let recipient = try P256.KeyAgreement.PublicKey(x963Representation: point)
                let ephemeral = P256.KeyAgreement.PrivateKey()
                ephemeralPoint = ephemeral.publicKey.x963Representation
                secret = try ephemeral.sharedSecretFromKeyAgreement(with: recipient)
            case .p384:
                let recipient = try P384.KeyAgreement.PublicKey(x963Representation: point)
                let ephemeral = P384.KeyAgreement.PrivateKey()
                ephemeralPoint = ephemeral.publicKey.x963Representation
                secret = try ephemeral.sharedSecretFromKeyAgreement(with: recipient)
            }
        } catch {
            throw JoseEcError.unsupportedKey("not a point on \(curve.jwkCrv)")
        }
        return Agreement(curve: curve, epk: publicJwk(x963: ephemeralPoint, curve: curve),
                         sharedSecret: secret.withUnsafeBytes { Array($0) })
    }

    /// The public JWK (`kty`, `crv`, `x`, `y`) of an uncompressed point on `curve`.
    public static func publicJwk(x963 point: Data, curve: JoseEcCurve) -> [String: String] {
        let n = curve.coordinateBytes
        let bytes = [UInt8](point)
        return [
            "kty": "EC",
            "crv": curve.jwkCrv,
            "x": JoseEcdsa.base64UrlEncode(Data(bytes[1..<(1 + n)])),
            "y": JoseEcdsa.base64UrlEncode(Data(bytes[(1 + n)..<(1 + 2 * n)])),
        ]
    }
}

/// A recipient's ECDH private key on any `JoseEcCurve`, for opening ECDH-ES JWEs.
public enum JoseEcdhPrivateKey: Sendable {
    case p256(P256.KeyAgreement.PrivateKey)
    case p384(P384.KeyAgreement.PrivateKey)

    /// A fresh key on `curve`.
    public init(curve: JoseEcCurve) {
        switch curve {
        case .p256: self = .p256(P256.KeyAgreement.PrivateKey())
        case .p384: self = .p384(P384.KeyAgreement.PrivateKey())
        }
    }

    public var curve: JoseEcCurve {
        switch self {
        case .p256: return .p256
        case .p384: return .p384
        }
    }

    /// The public JWK (`kty`, `crv`, `x`, `y`).
    public var publicJwk: [String: String] {
        switch self {
        case .p256(let key): return JoseEcdh.publicJwk(x963: key.publicKey.x963Representation, curve: .p256)
        case .p384(let key): return JoseEcdh.publicJwk(x963: key.publicKey.x963Representation, curve: .p384)
        }
    }

    /// The shared secret Z with a sender's ephemeral public point, which must be on this key's curve.
    /// - Throws: when the point is not on this key's curve.
    public func sharedSecret(withEphemeralX963 point: Data) throws -> [UInt8] {
        let secret: SharedSecret
        switch self {
        case .p256(let key):
            secret = try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: point))
        case .p384(let key):
            secret = try key.sharedSecretFromKeyAgreement(with: P384.KeyAgreement.PublicKey(x963Representation: point))
        }
        return secret.withUnsafeBytes { Array($0) }
    }
}

/// Why an EC operation was refused.
public enum JoseEcError: Error, Sendable, Equatable {
    case unsupportedAlgorithm(String)
    case unsupportedKey(String)
}
