// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import SirosCredentials
#if canImport(CryptoKit)
import CryptoKit

/// A software holder key. The curve, and so the JWS `alg`, is part of the key: every JWT this keystore signs takes its
/// `alg` from the key, never from a constant. A curve without a case is not supported and cannot be loaded or
/// generated.
enum HolderKey {
    case p256(P256.Signing.PrivateKey)
    case p384(P384.Signing.PrivateKey)

    /// A fresh key on `curve`.
    init(curve: JoseEcCurve) {
        switch curve {
        case .p256: self = .p256(P256.Signing.PrivateKey())
        case .p384: self = .p384(P384.Signing.PrivateKey())
        }
    }

    /// The key whose private scalar is `d` on `curve`, or nil when `d` is not a valid scalar for that curve.
    init?(curve: JoseEcCurve, d: Data) {
        guard d.count == curve.coordinateBytes else { return nil }
        switch curve {
        case .p256: guard let key = try? P256.Signing.PrivateKey(rawRepresentation: d) else { return nil }; self = .p256(key)
        case .p384: guard let key = try? P384.Signing.PrivateKey(rawRepresentation: d) else { return nil }; self = .p384(key)
        }
    }

    var curve: JoseEcCurve {
        switch self {
        case .p256: return .p256
        case .p384: return .p384
        }
    }

    /// The JWS `alg` this key signs with.
    var jwsAlgorithm: String { curve.jwsAlgorithm }

    /// The private scalar, `curve.coordinateBytes` long.
    var rawRepresentation: Data {
        switch self {
        case .p256(let key): return key.rawRepresentation
        case .p384(let key): return key.rawRepresentation
        }
    }

    /// The public key as an uncompressed SEC1 point (`0x04 || x || y`).
    var publicX963: Data {
        switch self {
        case .p256(let key): return key.publicKey.x963Representation
        case .p384(let key): return key.publicKey.x963Representation
        }
    }

    /// The public JWK: `kty`, `crv`, `x`, `y`.
    var publicJwk: [String: String] {
        let point = publicX963
        let width = curve.coordinateBytes
        return [
            "kty": "EC",
            "crv": curve.jwkCrv,
            "x": EncryptedContainer.base64UrlEncode(Data(point[1..<(1 + width)])),
            "y": EncryptedContainer.base64UrlEncode(Data(point[(1 + width)...])),
        ]
    }

    /// The JWS signature over `signingInput` (RFC 7518 §3.4: raw `r || s`, each `curve.coordinateBytes` long), hashed
    /// with the curve's own hash.
    func jwsSignature(for signingInput: Data) throws -> Data {
        switch self {
        case .p256(let key): return try key.signature(for: signingInput).rawRepresentation
        case .p384(let key): return try key.signature(for: signingInput).rawRepresentation
        }
    }
}
#endif
