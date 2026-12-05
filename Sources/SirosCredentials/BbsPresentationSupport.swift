// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

// The value types the blind-BBS presentation and issuance surface is shaped
// around. Until the ZKP retirement these were the vocabulary of the SDK's
// own mdoc-ZK proof-system stack (`ZkProofSystem`, the registry, the PPID
// pseudonym deriver) - the stack the Rust wallet-core replaces, retired with
// this change (see CHANGELOG). What stays here is exactly the subset
// `BbsProofSystem`/`BbsIssuanceParticipant` still use: BBS is not a nym_auth
// flow and the core has no BBS-CD system yet, so the SDK keeps its frozen
// BBS surface (the architecture review's item 9: it stays until the core
// lands BBS-CD, then retires with the rest). The `VerifierIdentity` fields
// that existed only for the retired PPID `verifier_context` binding
// (`ppidContext`, `sessionId`) are gone with it.

/// What a credential *is*: a format plus the type identifier that format
/// uses - an mdoc's doctype, an SD-JWT VC's `vct`.
///
/// Reuses `CredentialFormat`, the enum the credential store already keys
/// on, rather than introducing a second notion of "format" alongside it.
public struct CredentialTypeRef: Hashable, Sendable {
    public let format: CredentialFormat
    public let typeId: String

    public init(format: CredentialFormat, typeId: String) {
        self.format = format
        self.typeId = typeId
    }
}

/// A credential's stored bytes, tagged with how to read them.
///
/// Deliberately still bytes rather than a parsed model. The bytes are a
/// private witness fed to a local prover and never sent to the verifier
/// (see `BbsProofSystem.generateProof`), and the native crate parses them
/// itself - so a shared parsed representation here would be a translation
/// layer that every implementation immediately undoes.
public enum CredentialDocument: Sendable {
    /// A DeviceResponse-shaped CBOR envelope, matching
    /// `MdocDeviceResponseBuilder`'s own constructor input.
    case mdoc([UInt8])

    /// A `~`-delimited SD-JWT VC, as issued.
    case sdJwtVc([UInt8])

    /// A JWP in Compact Serialization, issued form - the UTF-8 bytes of
    /// the three dot-separated parts.
    ///
    /// Bytes for consistency with the other cases even though this one is
    /// always ASCII; `compact` is the form the native crate takes.
    case jwp([UInt8])

    public var bytes: [UInt8] {
        switch self {
        case let .mdoc(b): return b
        case let .sdJwtVc(b): return b
        case let .jwp(b): return b
        }
    }

    /// Builds a JWP case from its compact serialization.
    public static func jwp(_ compact: String) -> CredentialDocument {
        .jwp(Array(compact.utf8))
    }

    /// This document's bytes as a compact JWP string, or `nil` if it is not
    /// a JWP or is not valid UTF-8.
    public var jwpCompact: String? {
        guard case let .jwp(b) = self else { return nil }
        return String(bytes: b, encoding: .utf8)
    }

    /// The case name alone, for diagnostics.
    ///
    /// Interpolating the enum itself would print the associated `[UInt8]`
    /// too - and those bytes are the credential, so an error message about
    /// the wrong format would spill the whole thing into logs and crash
    /// reports. Always use this in anything user- or log-facing.
    public var formatName: String {
        switch self {
        case .mdoc: return "mdoc"
        case .sdJwtVc: return "sdJwtVc"
        case .jwp: return "jwp"
        }
    }
}

/// A verifier's request for one proof system: a generic id/system/params
/// bag rather than a fixed typed shape, so a system defines its own
/// matching semantics without forcing every other system to understand its
/// parameters.
public struct ZkSystemSpec: Sendable, Equatable {
    public let id: String
    public let system: String
    public let params: [String: String]

    public init(id: String, system: String, params: [String: String] = [:]) {
        self.id = id
        self.system = system
        self.params = params
    }

    public func getParam(_ key: String) -> String? { params[key] }
}

/// Who a BBS presentation is for: the verifier's `client_id`, the value the
/// presentation's `aud` falls back to when the verifier's own params did not
/// name one.
public struct VerifierIdentity: Sendable, Equatable {
    /// The verifier's OpenID4VP `client_id` (e.g.
    /// `x509_san_dns:verifier.example.com`).
    public let clientId: String

    public init(clientId: String) {
        self.clientId = clientId
    }
}

/// Whether a proof system honored a pseudonym request. BBS has a pseudonym
/// construction (`draft-irtf-cfrg-bbs-per-verifier-linkability`) but it is
/// not implemented - the honest answer is `.notSupportedBySystem`, never a
/// fabricated value that is not actually bound to anything.
public enum PseudonymOutcome: Sendable {
    case provided
    case notSupportedBySystem
}

/// The result of `BbsProofSystem.generateProof`.
public struct ZkProofResult: Sendable {
    /// The opaque proof, in whatever encoding the issuing system uses -
    /// never interpreted outside that system's own verifier.
    public let proofBytes: [UInt8]
    /// Reserved for systems with a rerandomizable-witness reuse path; BBS
    /// has none (re-randomising afresh is what keeps presentations
    /// unlinkable), so it is always `nil`.
    public let nextState: [UInt8]?
    /// The derived pseudonym bytes, present only when `pseudonymOutcome` is
    /// `.provided`.
    public let pseudonym: [UInt8]?
    public let pseudonymOutcome: PseudonymOutcome
    /// Whatever output values this system's verify-equivalent asserts.
    public let publicValues: [String: String]

    public init(
        proofBytes: [UInt8],
        nextState: [UInt8]? = nil,
        pseudonym: [UInt8]? = nil,
        pseudonymOutcome: PseudonymOutcome = .notSupportedBySystem,
        publicValues: [String: String] = [:]
    ) {
        self.proofBytes = proofBytes
        self.nextState = nextState
        self.pseudonym = pseudonym
        self.pseudonymOutcome = pseudonymOutcome
        self.publicValues = publicValues
    }
}

/// COSE algorithm identifier for Schnorr over BLS12-381 G1, the signature a
/// BBS key binding key produces.
///
/// **A placeholder.** `-65609` is what the YubiKey 5.8 prototype firmware
/// reports for `EcsdsaBls12_381_BP1_Sha256_SEC1`; the construction is
/// pre-standardisation and this identifier is expected to change when it
/// reaches a registry. Named here rather than inlined so that when it does,
/// there is one place to change.
public let coseAlgBls12381G1Schnorr: Int64 = -65609

/// Signs raw bytes with a credential's device key, mid-proof-generation.
///
/// Implementations must return a raw (not DER) signature, and must throw
/// rather than substitute another algorithm - a wallet that quietly signs
/// with the wrong key produces a credential that cannot be presented. The
/// algorithm parameter exists because a BBS key binding key signs with
/// Schnorr over BLS12-381 G1 - a different key, on a different curve, that
/// only some authenticators can produce at all.
public typealias ZkWitnessSigner = @Sendable (Int64, [UInt8]) async throws -> [UInt8]

/// A proof system that must take part in ISSUANCE, not only presentation.
///
/// Blind BBS is the one such system: the wallet commits to messages the
/// issuer never sees, and to the public key of a device-held key binding
/// key, and the issuer signs that commitment - so a credential that was not
/// issued this way can never be presented this way, and an issuer cannot
/// bolt it on afterwards.
///
/// Deliberately narrow: only the parts every such system would share are
/// here - what goes into the credential request, and the fact that something
/// must happen at all. Everything a specific system needs afterwards belongs
/// on that system's own preparation type.
public protocol ZkIssuanceParticipant: Sendable {
    /// The owning system's identifier, for diagnostics.
    var systemId: String { get }

    /// Do whatever this system requires before a credential can be
    /// requested, and return what the request must carry.
    ///
    /// - Parameters:
    ///   - holderClaimsJson: a JSON object of claims the holder contributes
    ///     and the issuer never sees. Systems with no such concept ignore
    ///     it.
    ///   - keybindPublicKeys: device-held key binding public keys to bind
    ///     the credential to, in whatever encoding the system defines.
    ///     Empty for an unbound credential.
    ///   - signer: signs whatever challenge the system produces - for BBS
    ///     the authenticator signs a commit challenge, which is why this is
    ///     async and why it carries an algorithm (see `ZkWitnessSigner`).
    func prepare(
        holderClaimsJson: String,
        keybindPublicKeys: [[UInt8]],
        signer: @escaping ZkWitnessSigner
    ) async throws -> ZkIssuancePreparation
}

/// The wallet-facing half of what `ZkIssuanceParticipant.prepare` produced.
///
/// Implementations carry their own follow-up alongside this - see
/// `BbsIssuancePreparation.accept`, which validates the issued credential
/// and yields the state to store next to it.
public protocol ZkIssuancePreparation: Sendable {
    /// Members to merge into the OID4VCI credential request object, as
    /// already-encoded JSON values keyed by member name.
    ///
    /// Pre-encoded rather than typed because this crosses into whatever
    /// JSON encoder the request builder uses, and re-encoding a value that
    /// a signature covers is how the two ends stop agreeing.
    var credentialRequestFields: [String: String] { get }
}
