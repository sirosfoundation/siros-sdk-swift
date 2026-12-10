// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import SirosCredentials

/// How a holder key pair is turned into a DID and a local key id.
///
/// The value is shared with wallet-frontend's `DID_KEY_VERSION` config, and it
/// has to be: both clients read the same encrypted `privatedata` container, so
/// a key written by one is looked up by the other under whatever id it was
/// stored with.
public enum DidKeyVersion: String, Sendable, CaseIterable {
    /// `did:jwk`, with the key id being the DID's only verification method,
    /// `<did>#0`. What DIIP requires of a Holder, and the default.
    case jwk

    /// `did:key` with the key's curve multicodec, key id being the JWK thumbprint.
    /// Predates DIIP; kept so a wallet already holding credentials bound to
    /// one keeps working.
    case p256Pub = "p256-pub"

    /// `did:key` with a JCS-canonicalized JWK, key id being the JWK
    /// thumbprint. wallet-frontend's other legacy option.
    case jwkJcsPub = "jwk_jcs-pub"

    /// Whether keys of this version are named by a DID URL rather than by a
    /// JWK thumbprint. This is the branch that matters at every call site: a
    /// DID URL can be resolved by a relying party, a thumbprint cannot.
    public var namesKeysByDidUrl: Bool { self == .jwk }

    /// How a wallet speaking `profile` names its keys.
    ///
    /// DIIP identifies a Holder by `did:jwk`, so its keys are named by the DID
    /// URL. HAIP identifies the Holder by the key itself, so there is no DID
    /// to name one with and the JWK thumbprint - what this SDK has always used
    /// on the Kotlin side, and an improvement on the random ids it used here -
    /// stands.
    public static func forProfile(_ profile: InteropProfile) -> DidKeyVersion {
        switch profile {
        case .diip: return .jwk
        case .haip: return .p256Pub
        }
    }

    /// Parse the value as written in configuration. Unknown or absent values
    /// fall back to ``jwk``, the DIIP identifier, rather than silently
    /// dropping to a legacy one - a caller that wants the HAIP naming asks for
    /// it through ``forProfile(_:)``.
    public static func from(_ value: String?) -> DidKeyVersion {
        guard let value = value?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              let match = DidKeyVersion(rawValue: value)
        else { return .jwk }
        return match
    }
}

/// A key pair's DID and the local id it is addressed by.
public struct KeypairIdentity: Sendable, Equatable {
    public let did: String
    public let kid: String

    public init(did: String, kid: String) {
        self.did = did
        self.kid = kid
    }
}

// HolderIdentity needs no crypto module of its own since #341 moved the
// RFC 7638 thumbprint into `SirosCredentials`'s `JwkThumbprint` (the one
// helper, cross-platform; the digest it hashes with is that module's
// concern) - only Foundation, SirosCredentials and JwtHelpers - so the
// old "CryptoKit or swift-crypto" gate is gone and naming a key pair is
// compiled and tested identically on every platform this SDK builds for.
enum HolderIdentity {

    /// Derive a key pair's identity from its public JWK, or nil when the JWK
    /// cannot name a key here.
    ///
    /// For ``DidKeyVersion/jwk`` the key id is a DID URL - DIIP binds the
    /// Holder with a `cnf.kid` naming a verification method of their DID
    /// document, and `#0` is the only one a `did:jwk` document has; a JWK
    /// ``Did/createDidJwk(_:)`` refuses names no key. The legacy versions
    /// keep the JWK thumbprint they have always used - their ONLY stable
    /// id, now over the full RFC 7638 member table (#341): EC and RSA per
    /// RFC 7638 §3.2, OKP per RFC 8037 §2, AKP per RFC 9964 §6, so an
    /// Ed448 or ML-DSA holder key derives its thumbprint kid like an EC
    /// one always has. A key type the table does not name - or a key
    /// missing one of its type's members - still has no deterministic id
    /// here at all.
    ///
    /// That nil is a refusal, never a cue to invent one (#339): the random
    /// UUID this path used to fall back to named the same key pair
    /// DIFFERENTLY on every launch, so a verifier that bound a credential
    /// to the first launch's kid never matched the second launch's - an
    /// identity has to be derived from the key or not exist, and a caller
    /// that cannot name a key must fail and say so.
    static func derive(publicJwk: [String: String], version: DidKeyVersion) -> KeypairIdentity? {
        switch version {
        case .jwk:
            guard let did = Did.createDidJwk(publicJwk) else { return nil }
            return KeypairIdentity(did: did, kid: Did.didJwkKeyId(did))
        case .p256Pub, .jwkJcsPub:
            // did:key for the legacy versions; the thumbprint is the id.
            guard let thumbprint = JwkThumbprint.of(publicJwk) else { return nil }
            return KeypairIdentity(did: didKey(publicJwk: publicJwk), kid: thumbprint)
        }
    }

    /// `did:key` of an EC public JWK, base58btc-encoded - the pre-DIIP
    /// identifier this SDK and wallet-frontend used. The multicodec follows the
    /// JWK's `crv`: `p256-pub` (0x1200) or `p384-pub` (0x1201). Empty for any
    /// other curve, or for coordinates that are not the curve's width.
    static func didKey(publicJwk: [String: String]) -> String {
        guard let curve = JoseEcCurve(jwkCrv: publicJwk["crv"]),
              let x = publicJwk["x"], let y = publicJwk["y"] else { return "" }
        let xData = [UInt8](EncryptedContainer.base64UrlDecode(x))
        let yData = [UInt8](EncryptedContainer.base64UrlDecode(y))
        guard xData.count == curve.coordinateBytes, yData.count == curve.coordinateBytes,
              let last = yData.last else { return "" }
        // The multicodec code as an unsigned varint.
        let codec: [UInt8]
        switch curve {
        case .p256: codec = [0x80, 0x24]
        case .p384: codec = [0x81, 0x24]
        }
        // Compressed point: 0x02/0x03 by the parity of y, then x.
        let prefix: UInt8 = (last & 1) == 1 ? 0x03 : 0x02
        return "did:key:z" + base58btc(codec + [prefix] + xData)
    }

    private static let base58Alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")

    static func base58btc(_ input: [UInt8]) -> String {
        var digits: [UInt8] = [0]
        for byte in input {
            var carry = Int(byte)
            for index in 0..<digits.count {
                carry += Int(digits[index]) << 8
                digits[index] = UInt8(carry % 58)
                carry /= 58
            }
            while carry > 0 {
                digits.append(UInt8(carry % 58))
                carry /= 58
            }
        }
        // The value, most significant digit first, with the big-number
        // representation's own leading zeros dropped - `digits` is seeded with
        // a zero, and that is not a digit of the value.
        var numeric = ""
        for digit in digits.reversed() where !(numeric.isEmpty && digit == 0) {
            numeric.append(base58Alphabet[Int(digit)])
        }
        // Each leading zero byte is one '1', and they are not part of the
        // value. An all-zero input therefore has no numeric part at all: its
        // encoding is exactly those '1's, which is why the zero digit above
        // has to be skipped against `numeric` rather than against the whole
        // result - skipping against the whole result never fires once the
        // prefix is in it, and `[0x00]` came out as "11".
        return String(repeating: "1", count: input.prefix { $0 == 0 }.count) + numeric
    }

    /// Whether a stored key pair is the one a credential means by `kid`.
    ///
    /// A key pair's id depends on ``DidKeyVersion``: a DID URL for `did:jwk`,
    /// a JWK thumbprint for the `did:key` versions. Some credentials can only
    /// ever name the holder key by value, and so can only produce a
    /// thumbprint - an mdoc's `deviceKeyInfo.deviceKey`, and an SD-JWT
    /// `cnf.jwk`. Without the fallback, a wallet configured for `did:jwk`
    /// could not present the mdoc credentials it already holds, which is
    /// exactly the regression this guards.
    static func matches(storedKid: String, publicJwk: [String: String], kid: String) -> Bool {
        if storedKid == kid { return true }
        let thumbprint = JwkThumbprint.of(publicJwk)
        if thumbprint == kid { return true }
        // A `did:jwk` embeds the key it names, so comparing the two is an
        // exact answer rather than a guess: a credential bound to
        // `did:jwk:...#0` is bound to this key pair exactly when the embedded
        // key is this one. This is what lets a wallet whose keys are named by
        // thumbprint still present a credential it was issued under DIIP.
        return thumbprint != nil && thumbprintOfDidJwk(kid) == thumbprint
    }

    /// The JWK thumbprint of the key a `did:jwk` embeds, or nil when `kid` is
    /// not one of its verification methods.
    ///
    /// A `did:jwk` document has exactly one verification method, `#0`, so the
    /// only DID URLs that name a key here are the bare DID and `<did>#0`.
    /// Anything else names nothing: accepting `did:jwk:<key>#anything` would
    /// let a malformed or hostile `cnf.kid` bind a credential to a key it
    /// never named, which is the DID URL binding this exists to enforce.
    static func thumbprintOfDidJwk(_ kid: String) -> String? {
        guard kid.hasPrefix("did:jwk:") else { return nil }
        let did = String(kid.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)[0])
        guard kid == did || kid == Did.didJwkKeyId(did) else { return nil }
        // kid is now known to name `#0`, so look that method up by its own id
        // rather than by whatever spelling the credential used.
        guard let jwk = Did.resolveDidJwk(did).document?
            .findPublicKey(kid: Did.didJwkKeyId(did), relationship: .authentication)
        else { return nil }
        return JwkThumbprint.of(jwk)
    }

    /// The `kid` a credential's `cnf` claim binds it to - `cnf.kid` as written
    /// (what DIIP requires), else the thumbprint of `cnf.jwk`.
    static func resolveCnfKid(_ cnf: [String: Any]?) -> String? {
        Did.resolveCnfKid(cnf) { JwkThumbprint.of($0) }
    }

    /// The `cnf` claim of an SD-JWT credential, or nil if it has none.
    static func cnf(of credential: String) -> [String: Any]? {
        let jwt = credential.split(separator: "~", omittingEmptySubsequences: false).first.map(String.init) ?? credential
        return JwtHelpers.parseJwtPayload(jwt)?["cnf"] as? [String: Any]
    }

    /// Whether a credential's payload carries a `cnf` MEMBER at all, even one
    /// not shaped like an object - distinguishes "no cnf claim" from "cnf
    /// present but malformed" the way `cnf(of:)` alone cannot (review
    /// finding): `{"cnf":"malformed"}` and an entirely absent `cnf` both
    /// make `cnf(of:)` return nil, but only the first is a credential whose
    /// binding this wallet failed to parse - the second genuinely has none,
    /// which is the ordinary, fine case `signVpToken`'s legacy `kid`
    /// fallback exists for.
    static func hasCnfClaim(of credential: String) -> Bool {
        let jwt = credential.split(separator: "~", omittingEmptySubsequences: false).first.map(String.init) ?? credential
        return JwtHelpers.parseJwtPayload(jwt)?["cnf"] != nil
    }
}
