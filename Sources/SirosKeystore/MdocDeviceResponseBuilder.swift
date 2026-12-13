// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
@preconcurrency import SwiftCBOR
import SirosCredentials
#if canImport(CryptoKit)
import CryptoKit
#endif

/// Builds an ISO 18013-5 DeviceResponse for mDoc credential presentation
/// via OID4VP (OpenID for Verifiable Presentations).
///
/// The credential's raw bytes are a full DeviceResponse-shaped envelope as
/// issued (`{documents: [{docType, issuerSigned}], ...}` - confirmed via
/// `sirosfoundation/wallet-frontend#191`), not a bare IssuerSigned blob; this
/// builder parses that envelope with `MdocCbor`, applies real selective
/// disclosure by filtering `issuerSigned.nameSpaces` down to `disclosedClaims`
/// (preserving each kept item's original tag-24-wrapped bytes so the issuer's
/// MSO digests remain valid - disclosure selects a subset of already-digested
/// items, it never re-hashes), and signs a fresh device authentication over
/// the OpenID4VPHandover session transcript.
public final class MdocDeviceResponseBuilder: @unchecked Sendable {

    /// Raw credential bytes: a full DeviceResponse-shaped envelope as issued.
    private let credentialBytes: [UInt8]
    /// Algorithm for signing (ES256, ES384, or EdDSA).
    private let algorithm: String

    public init(credentialBytes: [UInt8], algorithm: String = "ES256") {
        self.credentialBytes = credentialBytes
        self.algorithm = algorithm
    }

    public convenience init(issuerSignedBytes: Data, algorithm: String = "ES256") {
        self.init(credentialBytes: [UInt8](issuerSignedBytes), algorithm: algorithm)
    }

    /// Build the CBOR-encoded DeviceResponse.
    ///
    /// - Parameters:
    ///   - nonce: Verifier nonce from the sign request.
    ///   - audience: Verifier client ID.
    ///   - responseUri: Response endpoint URI.
    ///   - verifierJwkThumbprint: Optional JWK thumbprint of the verifier key.
    ///   - disclosedClaims: Element identifiers to disclose (nil = disclose all namespaces/elements).
    ///   - signer: Function that signs raw bytes with the device key; must return a raw (not DER) signature.
    /// - Returns: CBOR-encoded DeviceResponse bytes.
    public func build(
        nonce: String,
        audience: String,
        responseUri: String,
        verifierJwkThumbprint: String?,
        disclosedClaims: [String]?,
        signer: @Sendable @escaping (Data) async throws -> Data
    ) async throws -> Data {
        let disclosedDocument = try parseAndFilter(disclosedClaims)
        let sessionTranscript = buildSessionTranscript(
            clientId: audience,
            nonce: nonce,
            responseUri: responseUri,
            verifierJwkThumbprint: verifierJwkThumbprint
        )
        let deviceAuthBytes = buildDeviceAuthentication(docType: disclosedDocument.docType, sessionTranscript: sessionTranscript)
        let coseSign1 = try await MdocCose.sign1Detached(algorithm: algorithm, payload: deviceAuthBytes) { bytes in
            try await Array(signer(Data(bytes)))
        }
        return Data(assembleFinalResponse(document: disclosedDocument, coseSign1: coseSign1))
    }

    /// Build the CBOR-encoded DeviceResponse for a W3C Digital Credentials API
    /// (DC API) presentation, using the `OpenID4VPDCAPIHandover` session
    /// transcript (OpenID4VP 1.0 Appendix B.2.6) instead of the redirect
    /// flow's `OpenID4VPHandover` - there is no `responseUri`/`clientId` in
    /// this flow (the response is returned via the browser's synchronous
    /// `navigator.credentials.get()` callback, not an HTTP POST), and the
    /// handover binds to the verified browser origin instead.
    ///
    /// - Parameters:
    ///   - nonce: Verifier nonce from the request.
    ///   - origin: The verified browser/page origin that called `navigator.credentials.get()`.
    ///   - encryptionPublicJwkThumbprint: JWK thumbprint of the verifier's
    ///     response-encryption key (present when `response_mode=dc_api.jwt`), nil otherwise.
    ///   - disclosedClaims: Element identifiers to disclose (nil = disclose all namespaces/elements).
    ///   - signer: Function that signs raw bytes with the device key; must return a raw (not DER) signature.
    /// - Returns: CBOR-encoded DeviceResponse bytes.
    public func buildForDCAPI(
        nonce: String,
        origin: String,
        encryptionPublicJwkThumbprint: String?,
        disclosedClaims: [String]?,
        signer: @Sendable @escaping (Data) async throws -> Data
    ) async throws -> Data {
        let disclosedDocument = try parseAndFilter(disclosedClaims)
        let sessionTranscript = Self.buildDCAPISessionTranscript(
            origin: origin,
            nonce: nonce,
            encryptionPublicJwkThumbprint: encryptionPublicJwkThumbprint
        )
        let deviceAuthBytes = buildDeviceAuthentication(docType: disclosedDocument.docType, sessionTranscript: sessionTranscript)
        let coseSign1 = try await MdocCose.sign1Detached(algorithm: algorithm, payload: deviceAuthBytes) { bytes in
            try await Array(signer(Data(bytes)))
        }
        return Data(assembleFinalResponse(document: disclosedDocument, coseSign1: coseSign1))
    }

    /// Build the CBOR-encoded DeviceResponse for an ISO 18013-5 proximity
    /// (BLE) presentation, using the caller-supplied proximity
    /// `SessionTranscript` bytes (§9.1.5.1: `[DeviceEngagementBytes,
    /// EReaderKeyBytes, Handover]`) instead of building an
    /// `OpenID4VPHandover`/`OpenID4VPDCAPIHandover` transcript here - unlike
    /// those two remote-presentation flows, this transcript depends on
    /// BLE-session-specific context (the engagement and reader key) that
    /// lives in the proximity transport layer, not this builder (see
    /// `ProximitySessionTranscript`).
    ///
    /// - Parameters:
    ///   - sessionTranscriptBytes: CBOR-encoded `SessionTranscript`, from `ProximitySessionTranscript.build`.
    ///   - disclosedClaims: Element identifiers to disclose (nil = disclose all namespaces/elements).
    ///   - signer: Function that signs raw bytes with the device key; must return a raw (not DER) signature.
    /// - Returns: CBOR-encoded DeviceResponse bytes.
    public func buildForProximity(
        sessionTranscriptBytes: Data,
        disclosedClaims: [String]?,
        signer: @Sendable @escaping (Data) async throws -> Data
    ) async throws -> Data {
        let disclosedDocument = try parseAndFilter(disclosedClaims)
        let deviceAuthBytes = buildDeviceAuthentication(docType: disclosedDocument.docType, sessionTranscript: [UInt8](sessionTranscriptBytes))
        let coseSign1 = try await MdocCose.sign1Detached(algorithm: algorithm, payload: deviceAuthBytes) { bytes in
            try await Array(signer(Data(bytes)))
        }
        return Data(assembleFinalResponse(document: disclosedDocument, coseSign1: coseSign1))
    }

    private func parseAndFilter(_ disclosedClaims: [String]?) throws -> DocumentMdoc {
        let document = try MdocCbor.parseStoredCredential(credentialBytes)
        var effectiveClaims = disclosedClaims
        if document.docType.lowercased().contains("nym_auth") {
            let prohibited: Set<String> = ["ssc", "psc", "secret_seed", "birth_date"]
            if let disclosedClaims {
                for path in try disclosedClaims.map(DcqlClaimPath.decode) {
                    if case .name(let leaf)? = path.components.last, prohibited.contains(leaf) {
                        throw KeystoreError.invalidParameter("nym_auth secrets are not disclosable in a raw mdoc presentation")
                    }
                }
            } else {
                // An unrestricted query excludes the prohibited fields instead
                // of defaulting to the raw credential's whole contents.
                effectiveClaims = try document.issuerSigned.nameSpaces.flatMap { namespace, items in
                    try items.filter { !prohibited.contains($0.item.elementIdentifier) }.map {
                        try DcqlClaimPath(names: [namespace, $0.item.elementIdentifier]).encoded
                    }
                }
            }
        }
        guard let effectiveClaims else { return document }
        let filteredNameSpaces = try filterNamespaces(document.issuerSigned.nameSpaces, disclosedClaims: effectiveClaims)
        return DocumentMdoc(
            docType: document.docType,
            issuerSigned: IssuerSignedMdoc(nameSpaces: filteredNameSpaces, issuerAuth: document.issuerSigned.issuerAuth)
        )
    }

    /// Filter each namespace's items down to those whose `elementIdentifier`
    /// is in `disclosedClaims`, preserving each kept item's ORIGINAL
    /// tag-24-wrapped `CBOR` (never re-encoded from the parsed model - the
    /// issuer's MSO digests were computed over those exact bytes). Namespaces
    /// with no disclosed elements are dropped entirely.
    private func filterNamespaces(
        _ nameSpaces: [String: [NamespaceItem]],
        disclosedClaims: [String]
    ) throws -> [String: [NamespaceItem]] {
        let paths = try disclosedClaims.map(DcqlClaimPath.decode)
        guard paths.allSatisfy({ path in
            guard path.components.count == 1 || path.components.count == 2,
                  case .name = path.components[0] else { return false }
            if path.components.count == 2, case .name = path.components[1] { return true }
            return path.components.count == 1
        }) else {
            throw KeystoreError.invalidParameter("An mdoc disclosure path must be [namespace, elementIdentifier]")
        }
        let legacyLeaves = Set(paths.compactMap { path -> String? in
            guard path.components.count == 1, case .name(let name) = path.components[0] else { return nil }
            return name
        })
        // A legacy one-component signing call is safe only while that element
        // identifier is globally unique. Consent-produced paths always carry
        // both components and never take this compatibility branch.
        for leaf in legacyLeaves {
            let namespaces = nameSpaces.filter { _, items in
                items.contains { $0.item.elementIdentifier == leaf }
            }
            guard namespaces.count <= 1 else {
                throw KeystoreError.invalidParameter("Ambiguous mdoc claim '\(leaf)': a full namespace path is required")
            }
        }
        var result: [String: [NamespaceItem]] = [:]
        for (namespace, items) in nameSpaces {
            let kept = items.filter { item in
                paths.contains { path in
                    if path.components.count == 1, case .name(let leaf) = path.components[0] {
                        return legacyLeaves.contains(leaf) && item.item.elementIdentifier == leaf
                    }
                    guard path.components.count == 2,
                          case .name(let requestedNamespace) = path.components[0],
                          case .name(let element) = path.components[1] else { return false }
                    return requestedNamespace == namespace && item.item.elementIdentifier == element
                }
            }
            if !kept.isEmpty { result[namespace] = kept }
        }
        return result
    }

    /// Build the OpenID4VPHandover session transcript per OID4VP mdoc profile.
    ///
    /// SessionTranscript = [
    ///   null,  // reserved
    ///   null,  // reserved
    ///   [
    ///     "OpenID4VPHandover",
    ///     SHA-256([clientId, nonce, verifierJwkThumbprint, responseUri])
    ///   ]
    /// ]
    private func buildSessionTranscript(
        clientId: String,
        nonce: String,
        responseUri: String,
        verifierJwkThumbprint: String?
    ) -> [UInt8] {
        Self.buildOpenID4VPSessionTranscript(
            clientId: clientId,
            nonce: nonce,
            responseUri: responseUri,
            verifierJwkThumbprint: verifierJwkThumbprint
        )
    }

    /// Builds the `OpenID4VPHandover` session transcript (the redirect
    /// flow's handover, OID4VP mdoc profile) from just the request
    /// parameters - a pure function of `clientId`/`nonce`/`responseUri`/
    /// `verifierJwkThumbprint`, with no dependency on any particular
    /// credential's bytes. Exposed as a static function (not only via the
    /// instance `build` method) so callers that need this exact transcript
    /// for something OTHER than building a normal signed DeviceResponse can
    /// compute it without constructing an unrelated
    /// `MdocDeviceResponseBuilder` instance.
    public static func buildOpenID4VPSessionTranscript(
        clientId: String,
        nonce: String,
        responseUri: String,
        verifierJwkThumbprint: String?
    ) -> [UInt8] {
        let handoverInfo: CBOR = .array([
            .utf8String(clientId),
            .utf8String(nonce),
            // Per OpenID4VP's mdoc profile, this element MUST be a CBOR Byte
            // String of the raw thumbprint digest, not a text string of its
            // base64url form (a real bug: encoding it as text made the
            // wallet's handover hash disagree with any spec-conformant
            // verifier's - see the matching Kotlin fix).
            verifierJwkThumbprint.map { .byteString([UInt8](EncryptedContainer.base64UrlDecode($0))) } ?? .null,
            .utf8String(responseUri),
        ])
        let handoverHash = sha256(handoverInfo.encode())

        let handover: CBOR = .array([
            .utf8String("OpenID4VPHandover"),
            .byteString(handoverHash),
        ])

        return CBOR.array([.null, .null, handover]).encode()
    }

    /// Build the OpenID4VPDCAPIHandover session transcript per OID4VP 1.0
    /// Appendix B.2.6 (Digital Credentials API).
    ///
    /// SessionTranscript = [
    ///   null,  // reserved
    ///   null,  // reserved
    ///   [
    ///     "OpenID4VPDCAPIHandover",
    ///     SHA-256([origin, nonce, encryptionPublicJwkThumbprint])
    ///   ]
    /// ]
    ///
    /// Unlike `buildSessionTranscript` (the redirect flow's OpenID4VPHandover),
    /// there is no clientId or responseUri here - the handover binds to the
    /// browser-verified origin instead, since the response never travels over
    /// HTTP to a responseUri.
    ///
    /// `public static` (like `buildOpenID4VPSessionTranscript`) so callers
    /// that need this exact transcript for something other than a normal
    /// signed DeviceResponse - e.g. a ZK proof's `sessionTranscript` for a
    /// DC API presentation - can compute it without constructing an
    /// unrelated `MdocDeviceResponseBuilder` instance.
    public static func buildDCAPISessionTranscript(
        origin: String,
        nonce: String,
        encryptionPublicJwkThumbprint: String?
    ) -> [UInt8] {
        let handoverInfo: CBOR = .array([
            .utf8String(origin),
            .utf8String(nonce),
            // Same fix as `buildSessionTranscript` above: OpenID4VP 1.0
            // Appendix B.2.6.2 requires the JWK thumbprint as a raw-digest
            // CBOR byte string, not a text string of its base64url form.
            // This sibling call site had the original bug independently.
            encryptionPublicJwkThumbprint.map { .byteString([UInt8](EncryptedContainer.base64UrlDecode($0))) } ?? .null,
        ])
        let handoverHash = Self.sha256(handoverInfo.encode())

        let handover: CBOR = .array([
            .utf8String("OpenID4VPDCAPIHandover"),
            .byteString(handoverHash),
        ])

        return CBOR.array([.null, .null, handover]).encode()
    }

    /// DeviceAuthentication = ["DeviceAuthentication", SessionTranscript,
    /// DocType, DeviceNameSpacesBytes], the whole 4-element array itself
    /// tag-24-wrapped (an "encoded CBOR data item"), per ISO 18013-5 §9.1.3.4
    /// and matching Google's reference wallet's `generateDeviceResponse()`
    /// (https://github.com/digitalcredentialsdev/CMWallet). This was
    /// previously a bare, untagged 3-element array (missing the namespaces
    /// element entirely and never tag-24-wrapped) - since deviceAuth's
    /// signature is computed over these exact bytes, a verifier
    /// reconstructing the correct 4-element tag-24 form (as Google's own
    /// https://digital-credentials.dev/ demo does) would always disagree
    /// with a signature computed over the old, different bytes.
    private func buildDeviceAuthentication(docType: String, sessionTranscript: [UInt8]) -> [UInt8] {
        // sessionTranscript is already CBOR-encoded; decode it back to embed
        // as a nested CBOR item rather than a byte string.
        let decodedTranscript: CBOR = (try? CBOR.decode(sessionTranscript)).flatMap { $0 } ?? .null
        let deviceAuth: CBOR = .array([
            .utf8String("DeviceAuthentication"),
            decodedTranscript,
            .utf8String(docType),
            emptyDeviceNameSpacesTag(),
        ])
        let tagged: CBOR = .tagged(.encodedCBORDataItem, .byteString(deviceAuth.encode()))
        return tagged.encode()
    }

    /// Tag-24-wrapped empty map: this SDK never discloses claims via
    /// `deviceSigned.nameSpaces` (everything comes from `issuerSigned`
    /// instead), so this is always empty - but it must be the SAME bytes
    /// both here (embedded in the signed DeviceAuthentication) and in
    /// `assembleFinalResponse`'s actual `deviceSigned.nameSpaces` field,
    /// since a verifier reconstructs DeviceAuthentication from the latter.
    private func emptyDeviceNameSpacesTag() -> CBOR {
        .tagged(.encodedCBORDataItem, .byteString(CBOR.map([:]).encode()))
    }

    /// Assemble the final DeviceResponse CBOR structure.
    ///
    /// DeviceResponse = { "version": "1.0", "documents": [Document], "status": 0 }
    /// Document = { "docType", "issuerSigned" (filtered), "deviceSigned" }
    private func assembleFinalResponse(document: DocumentMdoc, coseSign1: CBOR) -> [UInt8] {
        guard case .map(var documentMap) = MdocCbor.encodeDocument(document) else {
            preconditionFailure("MdocCbor.encodeDocument always returns a map")
        }

        let deviceSignatureMap: CBOR = .map([.utf8String("deviceSignature"): coseSign1])
        let deviceSignedMap: CBOR = .map([
            .utf8String("nameSpaces"): emptyDeviceNameSpacesTag(),
            .utf8String("deviceAuth"): deviceSignatureMap,
        ])
        documentMap[.utf8String("deviceSigned")] = deviceSignedMap

        let response: CBOR = .map([
            .utf8String("version"): .utf8String("1.0"),
            .utf8String("documents"): .array([.map(documentMap)]),
            .utf8String("status"): .unsignedInt(0),
        ])
        return response.encode()
    }

    static func sha256(_ data: [UInt8]) -> [UInt8] {
        #if canImport(CryptoKit)
        return Array(SHA256.hash(data: data))
        #else
        fatalError("CryptoKit required for mDoc DeviceResponse. Not available on this platform.")
        #endif
    }

}
