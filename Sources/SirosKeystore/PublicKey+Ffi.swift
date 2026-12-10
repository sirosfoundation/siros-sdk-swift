// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import SirosCredentials

#if os(iOS)
import siros_wscd_managerFFI

extension PublicKey {

    /// The typed form of the wscd-manager FFI's decoded public key — the
    /// FFI key form this abstraction is fed by (#341).
    ///
    /// The FFI's `FfiPublicKey` (siros-wscd-manager #178) is a tagged enum
    /// of the three registry key forms — `Ec2`/`Okp`/`Akp`, whose variant
    /// fields ARE the JWK/COSE members under their registered names — so
    /// this side gets a typed pattern match instead of a second parse of
    /// serialized JWK bytes, and the x/y-only `FfiEcPublicKey` it
    /// replaced cannot be missed for anything a host could feed it.
    ///
    /// The FFI decoder has already failed closed on everything it cannot
    /// name (an unknown `kty`, an OKP agreement curve, an AKP key
    /// stating no `alg`) and checked the COSE members of the form; the
    /// registry's key-size knowledge stays on this side, so this init
    /// still refuses a key whose bytes are not the size the curve or
    /// algorithm it names carries (wmp-core §5.4a: the identifier plus
    /// the key parameters determine the operations — a key that is not
    /// its identifier's size is not that key).
    public init?(ffi key: FfiPublicKey) {
        switch key {
        case .ec2(let crv, let x, let y):
            guard !x.isEmpty, !y.isEmpty else { return nil }
            self = .ec2(crv: crv, x: x, y: y)
        case .okp(let crv, let x):
            guard let size = PublicKey.okpSigningCurves[crv], x.count == size else { return nil }
            self = .okp(crv: crv, x: x)
        case .akp(let alg, let pub):
            guard let size = PublicKey.akpAlgorithms[alg], pub.count == size else { return nil }
            self = .akp(alg: alg, pub: pub)
        }
    }

    /// Decode a COSE_Key the way the WSCD does and return it as this
    /// SDK's typed key — the convenience over the FFI's
    /// `decodeCosePublicKey` export (siros-wscd-manager #178), which a
    /// `FfiCtap2Transport` implementation or any host holding a COSE_Key
    /// feeds: the crate's COSE parsing stays the one parser, and the key
    /// arrives here already in its registry form, with its JWK, DID and
    /// thumbprint one call away.
    ///
    /// Throws when the WSCD refuses the COSE key (its own fail-closed
    /// rules) or when a key it accepts is not the size of the curve or
    /// algorithm it names — the FFI checks shape, this side checks size.
    public static func decodeCose(_ coseBytes: Data) throws -> PublicKey {
        let decoded = try decodeCosePublicKey(coseBytes: coseBytes)
        guard let key = PublicKey(ffi: decoded) else {
            throw KeystoreError.cryptoError(
                "the WSCD decoded a public key whose bytes are not the size of the "
                    + "curve or algorithm it names (wmp-core §5.4a)"
            )
        }
        return key
    }
}

#endif // os(iOS)
