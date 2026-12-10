// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// A public key in one of the three key forms the algorithm registry
/// names (wmp-core §5.4a) — the Swift counterpart of the wallet-core
/// engine's key module (`siros-codec`'s `PublicKey`, wallet-core #353)
/// and of the wscd-manager FFI's `FfiPublicKey` (siros-wscd-manager
/// #178), which feeds it.
///
/// The key type is data, never a reshaped EC key (wallet-core #270's
/// rule): an OKP key is not an EC key missing `y`, and an AKP key's raw
/// `pub` bytes mean nothing without the `alg` that fixes them (RFC 9964
/// §3/§7.4) — which is why AKP carries the two together.
///
/// The members are the raw key bytes plus their registered name member
/// (`crv` for EC2/OKP, `alg` for AKP); ``publicJwk`` renders them as the
/// JWK, ``thumbprint`` names the key the RFC 7638 way, and the
/// iOS-side bridge in `SirosKeystore` builds one from the FFI's decoded
/// key (`FfiPublicKey`), so a COSE key the WSCD holds becomes a JWK
/// this SDK can mint DIDs and proofs with — with no fixed-size
/// assumption anywhere (§5.4a: an ML-DSA-87 public key is 2,592 bytes,
/// its signature 4,627 — carried whole or refused, never truncated).
public enum PublicKey: Sendable, Equatable {

    /// The key *form* — which JWK `kty`/COSE `kty` vocabulary a key's
    /// members come from, and the mirror of the wscd-manager FFI's
    /// `FfiKeyForm` (the report its plugins give, so a host can order
    /// candidates before generating):
    ///
    /// - `ec2`: JWK `kty` `EC` (RFC 7518 §6.2), COSE kty 2 (RFC 9053 §7.1)
    /// - `okp`: JWK `kty` `OKP` (RFC 8037 §2), COSE kty 1 (RFC 9053 §7.2)
    /// - `akp`: JWK `kty` `AKP` (RFC 9964 §3), COSE kty 7 with `pub` at
    ///   label -1 (RFC 9964 §8.1.3)
    public enum Form: String, Sendable, CaseIterable {
        case ec2
        case okp
        case akp
    }

    /// A two-coordinate EC point — JWK `kty` `EC` (RFC 7518 §6.2), COSE
    /// kty 2. `crv` is the JWK curve name (`P-256`, `P-384`,
    /// `BLS12381G1` — the wscd-manager vocabulary); `x`/`y` are the raw
    /// coordinates.
    case ec2(crv: String, x: Data, y: Data)

    /// An octet key pair — JWK `kty` `OKP` (RFC 8037 §2: the curve is a
    /// REQUIRED member, the public key is `x`), COSE kty 1. Ed448 is
    /// `crv` `Ed448` with a 57-byte `x` (RFC 8032 §5.2.1), never a bare
    /// `x`.
    case okp(crv: String, x: Data)

    /// An algorithm key pair — JWK `kty` `AKP` (RFC 9964 §3), COSE kty
    /// 7. `alg` is the JOSE algorithm name (`ML-DSA-44`/`-65`/`-87`,
    /// RFC 9964 §8.1.4) and `pub` the raw public key bytes — the two
    /// must travel together because `pub`'s meaning is fixed only by
    /// `alg` (RFC 9964 §7.4).
    case akp(alg: String, pub: Data)

    /// Which of the three registry key forms this key takes.
    public var form: Form {
        switch self {
        case .ec2: return .ec2
        case .okp: return .okp
        case .akp: return .akp
        }
    }

    /// The public JWK: exactly the members the key's form requires — the
    /// key, and no bookkeeping (`kid`, `use`, `key_ops`) and no private
    /// material, which this type cannot even hold.
    public var publicJwk: [String: String] {
        switch self {
        case .ec2(let crv, let x, let y):
            return ["kty": "EC", "crv": crv,
                    "x": EncryptedContainerBase64.urlEncode(x),
                    "y": EncryptedContainerBase64.urlEncode(y)]
        case .okp(let crv, let x):
            return ["kty": "OKP", "crv": crv,
                    "x": EncryptedContainerBase64.urlEncode(x)]
        case .akp(let alg, let pub):
            return ["kty": "AKP", "alg": alg,
                    "pub": EncryptedContainerBase64.urlEncode(pub)]
        }
    }

    /// The RFC 7638 thumbprint of this key (see ``JwkThumbprint``), or
    /// nil for a form whose members this SDK's thumbprint table does not
    /// cover — never a substitute id (see ``JwkThumbprint/of(_:)``).
    public var thumbprint: String? {
        JwkThumbprint.of(publicJwk)
    }

    /// The typed form of a public JWK, or nil for a JWK this type cannot
    /// name.
    ///
    /// Nil is a refusal, each arm for its own reason:
    ///
    /// - a `kty` outside the three registry forms (`RSA`, `oct`, or an
    ///   unknown one) — this type is the FFI-fed key abstraction, and
    ///   the wscd-manager FFI names exactly three forms; an RSA key
    ///   still thumbprints through ``JwkThumbprint`` directly;
    /// - a private member (`d`, `priv`) — a public key never arrives
    ///   with its private half (RFC 8037 §2, RFC 9964 §3);
    /// - a missing or non-string member of the form's required set;
    /// - an OKP curve that is not a signing curve, or the wrong key
    ///   size for the named curve — the agreement curves `X25519`/`X448`
    ///   are refused per RFC 8037 §3.2 ("MUST NOT be used for
    ///   signing"), the same fail-closed rule the wscd-manager decoder
    ///   and go-wmp #81 apply; an `Ed25519` key is 32 bytes and an
    ///   `Ed448` key 57 (RFC 8032 §5.1.1/§5.2.1);
    /// - an AKP `alg` outside the registry's ML-DSA sets, or a `pub`
    ///   whose size is not the parameter set's (RFC 9964 §5 Table 1:
    ///   1,312 / 1,952 / 2,592 bytes) — the key's size is checked at
    ///   construction, the same rule the wallet-core key module applies.
    ///
    /// EC2 carries the curve as data (the WSCD vocabulary includes
    /// `BLS12381G1`, whose coordinates are not the JOSE curves' width):
    /// no coordinate size is guessed for a curve this SDK does not
    /// itself use to sign.
    public init?(jwk: [String: String]) {
        guard jwk["d"] == nil, jwk["priv"] == nil else { return nil }
        guard let kty = jwk["kty"] else { return nil }
        switch kty {
        case "EC":
            guard let crv = jwk["crv"],
                  let x = jwk["x"].flatMap(Self.decodeJwkBytes),
                  let y = jwk["y"].flatMap(Self.decodeJwkBytes),
                  !x.isEmpty, !y.isEmpty else { return nil }
            self = .ec2(crv: crv, x: x, y: y)
        case "OKP":
            guard let crv = jwk["crv"], let size = Self.okpSigningCurves[crv],
                  let x = jwk["x"].flatMap(Self.decodeJwkBytes),
                  x.count == size else { return nil }
            self = .okp(crv: crv, x: x)
        case "AKP":
            guard let alg = jwk["alg"], let size = Self.akpAlgorithms[alg],
                  let pub = jwk["pub"].flatMap(Self.decodeJwkBytes),
                  pub.count == size else { return nil }
            self = .akp(alg: alg, pub: pub)
        default:
            return nil
        }
    }

    /// The OKP curves this SDK names for SIGNING keys, with the public
    /// key size each carries (wmp-core §5.4a; RFC 9864 §4.1.1's
    /// fully-specified identifiers; sizes per RFC 8032 §5.1.1/§5.2.1) —
    /// the registry vocabulary an OKP key is named against, in this SDK
    /// and in the FFI bridge that feeds it. The agreement curves
    /// `X25519`/`X448` are deliberately absent (RFC 8037 §3.2: they
    /// "MUST NOT be used for signing").
    public static let okpSigningCurves: [String: Int] = ["Ed25519": 32, "Ed448": 57]

    /// The AKP algorithms this SDK names, with the raw public-key size of
    /// each parameter set (wmp-core §5.4a; RFC 9964 §5 Table 1 — the same
    /// sizes FIPS 204 Table 2 gives) — the registry vocabulary an AKP key
    /// is named against, in this SDK and in the FFI bridge that feeds it.
    public static let akpAlgorithms: [String: Int] = [
        "ML-DSA-44": 1312,
        "ML-DSA-65": 1952,
        "ML-DSA-87": 2592,
    ]

    /// Decode a base64url JWK member to raw bytes; nil for anything that
    /// is not the base64url encoding RFC 7515 mandates (unpadded).
    private static func decodeJwkBytes(_ member: String) -> Data? {
        let data = EncryptedContainerBase64.urlDecode(member)
        // urlDecode of a non-base64url string can still "succeed" with
        // garbage bytes; the encoding's own alphabet is the check.
        return EncryptedContainerBase64.urlEncode(data) == member ? data : nil
    }
}
