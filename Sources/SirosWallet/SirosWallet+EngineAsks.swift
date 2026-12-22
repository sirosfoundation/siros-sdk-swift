// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

// The engine's asks, by surface: siros-wallet-core's typed asks over the
// remote transports (httpSSE - the child flows the profile answers) and
// the same asks over the LOCAL engine's Host port (the UniFFI callbacks).
// Split out of SirosWallet+Engine.swift for swiftlint's file length: the
// connect/mint plumbing and the flow handling stay there; the ask
// handlers - one per ask type, both surfaces - live here.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
// swift-crypto's `Crypto` module mirrors CryptoKit's API 1:1, including
// P256 ECDSA and Curve25519 - see Package.swift's SirosWallet dependencies
// and SirosWallet+MdocTrust.swift's identical fallback.
import Crypto
#endif
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import SirosCredentials
import SirosTransport
import SirosAuth
import SirosKeystore
import SirosFlow
@preconcurrency import SwiftCBOR
#if canImport(os)
// The os module the moved ask handlers' `os.Logger` calls need (the same
// import SirosWallet+Engine.swift carries).
import os
#endif

// The engine's asks, by surface: siros-wallet-core's typed asks over the
// remote transports (httpSSE - the child flows the profile answers) and
// the same asks over the LOCAL engine's Host port (the UniFFI callbacks).
// Split out of SirosWallet+Engine.swift for swiftlint's file length: the
// connect/mint plumbing and the flow handling stay there; the ask
// handlers - one per ask type, both surfaces - live here.

extension SirosWallet {
    // MARK: - siros-wallet-core's typed asks and progress (httpSSE/local)

    /// A flow progress on the WMP path: carries the `authorization_required` step (the
    /// OAuth browser hand-over) — the context is saved BEFORE the listener is told,
    /// the legacy path's identical sequence. The tx_code variant rides a child flow
    /// in that engine's dialect (handled below), never this step.
    func handleWmpProgress(flowId: String, step: String, payload: AnyCodable?) async {
        guard step == "authorization_required" else {
            #if canImport(os)
            os.Logger(subsystem: "org.siros.sdk", category: "SirosWallet").debug("WMP progress flow=\(flowId) step=\(step)")
            #endif
            return
        }
        let members = payload?.objectValue ?? [:]
        guard let authUrl = members["authorization_url"]?.stringValue, !authUrl.isEmpty else { return }
        let redirectUri = members["expected_redirect_uri"]?.stringValue
        let state = members["state"]?.stringValue ?? ""
        let rewritten = config.urlRewriter?(authUrl) ?? authUrl
        if let redirectUri {
            pendingAuthorizations[flowId] = PendingAuthorization(
                offer: nil,
                credentialOfferUri: nil,
                redirectUri: redirectUri,
                codeVerifier: members["code_verifier"]?.stringValue,
                state: state,
                authorizationContext: members["authorization_context"]?.stringValue,
                startEpoch: nil
            )
        }
        await eventListener?.onAuthorizationRequired(
            flowId: flowId, authorizationUrl: rewritten, redirectUri: redirectUri ?? "", state: state
        )
    }

    /// The bare `sign` ask: one raw signature over the engine-built proof input, with
    /// the named key - or the wallet's default proof key when unnamed, which MUST be
    /// the key whose JWK `handleWmpSigningKey` published (the engine puts that JWK in
    /// the proof header).
    func handleWmpProofSign(parentId: String, params: SirosTransport.EngineSignParams) async throws -> Data {
        var resolved = params.keyId
        // The engine's client-auth key is a VIRTUAL name (wallet-core's token.rs
        // `CLIENT_AUTH_KEY_ID` = "client-auth", the fallback when the flow
        // carries no explicit `client_key_kid`): the wallet maps it to its
        // OAuth Client Attestation instance key — the very key the
        // `sign_client_auth` ask signs with internally (wallet-core #72; the
        // Kotlin twin's d1b5658a). Without this mapping the literal name misses
        // every key in the keystore and the token step's client assertion dies
        // "Key not found: client-auth".
        if resolved == "client-auth" {
            resolved = try await ensureInstanceKeyId()
        }
        // #358: the unnamed-key resolution honours the ask's own algorithm -
        // the same algorithm `handleWmpSigningKey` published the default key
        // of, so the pair of asks stays consistent on ONE key per algorithm.
        if resolved == nil, let named = try? await keystore.publicKeyJwk(
            keyId: nil, algorithm: params.algorithm, fresh: false
        ) {
            resolved = named.keyId
        }
        guard let keyId = resolved else {
            throw SirosError.wallet(message: "This keystore cannot name its default proof key for an unnamed sign ask")
        }
        guard let signature = try await keystore.signJwsSignature(
            keyId: keyId, signingInput: params.toSignBytes, algorithm: params.algorithm ?? "ES256"
        ) else {
            throw SirosError.wallet(message: "This keystore cannot sign an engine proof's signing input")
        }
        return signature
    }

    /// The `signing_key` ask: the named key's public JWK, or the default proof
    /// key's - with the ask's own algorithm and the OID4VCI batch rule's
    /// `fresh` driving the keystore's selection (#358, wallet-core #270): a
    /// key of another algorithm is never published (the proof header the
    /// engine builds names the ask's algorithm), and a fresh ask is a NEW
    /// key per ask - batch issuance's credentials each bind to their own
    /// key, so the same key across them would link them.
    func handleWmpSigningKey(
        parentId: String,
        keyId: String?,
        algorithm: String?,
        fresh: Bool
    ) async throws -> SirosTransport.EngineSigningKeyResult {
        guard let key = try await keystore.publicKeyJwk(keyId: keyId, algorithm: algorithm, fresh: fresh) else {
            return SirosTransport.EngineSigningKeyResult(jwk: nil)
        }
        return SirosTransport.EngineSigningKeyResult(
            jwk: SirosTransport.AnyCodable.object_(key.jwk.mapValues { SirosTransport.AnyCodable.string($0) }).objectValue
        )
    }

    /// The `consent` ask: the user's YES/NO. The listener's default declines (fail closed).
    func handleWmpConsent(parentId: String, params: SirosTransport.EngineConsentParams) async -> Bool {
        // The verifier's display name (the trust evaluation's entityName -
        // client_name, else the domain the engine extracted, else the
        // client_id) and its raw identifier, so the consent sentence has a
        // subject and the details view has its material (found on-device:
        // the dialog read "is asking you to share…" with no subject).
        let trust = lastTrustResults[parentId]
        // The per-credential selections this ask covers (the match step's
        // record), so a consent UI can group claims under their credentials
        // (two matched credentials both carrying a claim otherwise read as
        // a duplicated bare list - found on-device).
        // Per-credential selection records, under the wallet's own lock (the
        // same `lock` every other consent-record mutation takes).
        let selections: [WmpConsentSelection] = lock.withLock {
            (pendingMatchResultsByFlow[parentId] ?? []).flatMap { result in
                result.candidates.map { candidate in (candidate, result) }
            }.compactMap { candidate, result in
                let id = candidate.id
                var seen = Set<String>()
                let claims = result.requestedClaims.flatMap { $0 }.filter { seen.insert($0).inserted }
                return WmpConsentSelection(
                    credentialId: id,
                    credentialName: CredentialUtils.credentialTitle(credential: candidate, typeHint: result.queryId),
                    claims: claims.isEmpty ? nil : claims,
                    claimPaths: result.requestedClaimPaths
                )
            }
        }
        let decision = await eventListener?.onConsentRequested(
            flowId: parentId,
            purpose: params.purpose,
            requestedClaims: params.requestedClaims,
            verifierName: trust?.entityName,
            verifierId: trust?.identifier,
            selections: selections
        ) ?? .declined
        guard case .consented(let consented) = decision, !consented.isEmpty else { return false }
        let matchResults = lock.withLock { pendingMatchResultsByFlow[parentId] ?? [] }
        let converted = Self.consentedSelections(
            matchResults: matchResults,
            userSelections: consented.map {
                PresentationSelection(credentialId: $0.credentialId, claimPaths: $0.claimPaths)
            }
        )
        guard converted.valid else { return false }
        lock.withLock {
            consentRecordsByFlow[parentId] = ConsentRecord(selections: converted.selections)
        }
        return true
    }

    /// The `tx_code` ask: the transaction code from the user. The listener's nil (its
    /// default) cancels: a refused ask rather than an invented code.
    func handleWmpTxCode(parentId: String) async throws -> String {
        guard let code = eventListener?.onTxCodeRequired(flowId: parentId, description: nil) else {
            throw SirosError.wallet(message: "No tx_code provided for flow \(parentId)")
        }
        return code
    }

    /// The `authorization` ask: the context was saved and the listener told by the
    /// `authorization_required` progress that precedes it, so this only completes the
    /// ask. The fallback (a progress that never arrived) still hands the URL over.
    func handleWmpAuthorizationAsk(parentId: String, url: String) async throws {
        guard pendingAuthorizations[parentId] == nil else { return }
        let rewritten = config.urlRewriter?(url) ?? url
        let comps = URLComponents(string: rewritten)
        let state = comps?.queryItems?.first(where: { $0.name == "state" })?.value ?? ""
        await eventListener?.onAuthorizationRequired(
            flowId: parentId, authorizationUrl: rewritten, redirectUri: "", state: state
        )
    }

    /// The `presentation` ask: build and sign the VP token for the flow's
    /// RECORDED selection — through the SAME `handleWmpSignRequest` path the
    /// go-wmp dialect drives (a synthesized `sign_presentation`), so the two
    /// dialects share one implementation. The ask's `selections` relay of
    /// the wallet's own match answer is NOT the answer's basis (WMP OpenID4x
    /// profile Section 3.2.5 after spec #102: a sign_presentation carries no
    /// selection; the wallet answers from the selection it recorded for the
    /// parent flow, which `handleWmpMatchRequest` wrote) - it is read by
    /// nothing here. A thrown failure is answered by the profile as a plain
    /// flow error; a DELIBERATE refusal (`WmpSignRefused`) is answered with
    /// `data.reason` `rejected`, which the engine turns into `access_denied`.
    func handleWmpVpRequest(parentId: String, params: SirosTransport.EngineVpParams) async throws -> SirosTransport.EngineVpResult {
        var members: [String: AnyCodable] = [
            "action": .string("sign_presentation"),
            "nonce": .string(params.nonce ?? ""),
            "audience": .string(params.audience ?? ""),
            "parent_flow_id": .string(parentId),
        ]
        if let thumbprint = params.verifierJwkThumbprint { members["verifier_jwk_thumbprint"] = .string(thumbprint) }
        if !params.transactionData.isEmpty {
            // The raw base64url entry is the only trustworthy member - the TS12 pipeline
            // decodes it itself.
            members["transaction_data"] = .array(params.transactionData.map { raw in
                AnyCodable.object_(["type": AnyCodable.string(""), "raw": AnyCodable.string(raw)])
            })
        }
        let signParams: SignSubFlowParams
        do {
            signParams = try JSONDecoder().decode(SignSubFlowParams.self, from: try JSONEncoder().encode(AnyCodable.object_(members)))
        } catch {
            throw SirosError.wallet(message: "The presentation ask could not be decoded")
        }
        let signed = try await handleWmpSignRequest(flowId: parentId, params: signParams)
        guard let vpToken = signed.vpToken else {
            throw SirosError.wallet(message: "The presentation ask produced no vp_token")
        }
        return SirosTransport.EngineVpResult(vpToken: vpToken)
    }

    /// The `dpop_proof` ask: a proof with the CLIENT-held key the flow named (a null
    /// key asks for "unavailable" - the engine falls back to its own key). The ask's
    /// `accessToken` is the raw token; RFC 9449's `ath` is its SHA-256, hashed here.
    ///
    /// The ask's `algorithms` (RFC 9449 §5.1 - wallet-core #404) are the algorithms
    /// the authorization server's `dpop_signing_alg_values_supported` and the
    /// wallet's preference share, most preferred first; nil/empty constrains
    /// nothing (a legacy engine, an AS that publishes no list). A named key that
    /// signs none of them answers "unavailable" - the engine falls back to its own
    /// key on the negotiated curve - never a proof the AS would reject the request over.
    func handleWmpDpopProof(parentId: String, params: SirosTransport.EngineDpopProofParams) async throws -> SirosTransport.EngineDpopProofResult {
        guard let keyId = params.keyId,
              let htm = params.htm, !htm.isEmpty,
              let htu = params.htu, !htu.isEmpty else {
            return SirosTransport.EngineDpopProofResult(proof: nil)
        }
        let ath = params.accessToken.flatMap { token -> String? in
            var hasher = SHA256()
            hasher.update(data: Data(token.utf8))
            let digest = hasher.finalize()
            var b64 = Data(digest).base64EncodedString()
            b64 = b64.replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
            while b64.hasSuffix("=") { b64.removeLast() }
            return b64
        }
        do {
            // RFC 9449 §5.1 (wallet-core #404): the key must sign one of the
            // algorithms the ask names - the AS rejects any other `alg`.
            let algorithms = (params.algorithms ?? []).filter { !$0.isEmpty }
            if !algorithms.isEmpty {
                let keyAlgorithm = keystore.listKeys().first(where: { $0.keyId == keyId })?.algorithm
                guard let keyAlgorithm, algorithms.contains(keyAlgorithm) else {
                    #if canImport(os)
                    os.Logger(subsystem: "org.siros.sdk", category: "SirosWallet")
                        .warning("The client-held DPoP key \(keyId, privacy: .public) signs none of the algorithms the flow \(parentId, privacy: .public) negotiated (\(algorithms, privacy: .public)); answering unavailable")
                    #endif
                    return SirosTransport.EngineDpopProofResult(proof: nil)
                }
            }
            let proof = try await keystore.generateDPoPProof(
                keyId: keyId, htm: htm, htu: htu,
                nonce: params.nonce.flatMap { $0.isEmpty ? nil : $0 },
                accessTokenHash: ath
            )
            return SirosTransport.EngineDpopProofResult(proof: proof)
        } catch {
            #if canImport(os)
            os.Logger(subsystem: "org.siros.sdk", category: "SirosWallet")
                .warning("The client-held DPoP proof for flow \(parentId) failed; answering unavailable")
            #endif
            return SirosTransport.EngineDpopProofResult(proof: nil)
        }
    }

    /// The `attestation` ask: the OAuth client attestation (WIA + PoP) — the same
    /// `buildClientAuth` the legacy `request_attestation` drives. The ask's
    /// `algorithms` (`client_attestation_pop_signing_alg_values_supported`,
    /// wallet-core #404) constrain the PoP: a key that signs none of them omits
    /// the whole pair.
    func handleWmpAttestation(parentId: String, params: SirosTransport.EngineAttestationParams) async throws -> SirosTransport.EngineAttestationResult {
        let material = await buildClientAuth(
            flowId: parentId, keyIdHint: nil, audience: params.audience, issuer: params.clientId,
            htm: nil, htu: nil, dpopNonce: nil, ath: nil,
            popAlgorithms: params.algorithms
        )
        return SirosTransport.EngineAttestationResult(wia: material.wia, pop: material.pop)
    }

    // MARK: - The LOCAL engine's asks (the Host port carrier)

    /// The wallet's answers to the LOCAL engine's asks - the same handlers the
    /// remote engine reaches through the profile's typed-ask callbacks, carried
    /// over the SDK's ask port (engine-switching.md: "the SDK's Host is the native
    /// UI"). Built per `connectViaWmp` with THIS connection's own ask generation: an
    /// ask that arrives from an engine the wallet has since replaced is refused before
    /// it allocates anything (the same liveness rule every remote WMP callback follows).
    final class WalletEngineAskHandler: WmpEngineAskHandler, @unchecked Sendable {
        private weak var wallet: SirosWallet?
        /// THIS connection's own ask generation, from connectViaWmp - never a
        /// fresh `wmpAskGeneration` read afterward.
        private let lifetime: Int

        init(wallet: SirosWallet, lifetime: Int) {
            self.wallet = wallet
            self.lifetime = lifetime
        }

        private func requireLive() throws {
            guard let wallet, !wallet.isDestroyed else {
                throw SirosError.wallet(message: "This wallet session has ended")
            }
            wallet.lock.lock(); let current = wallet.wmpAskGeneration; wallet.lock.unlock()
            guard current == lifetime else {
                throw SirosError.wallet(message: "This wallet session has ended")
            }
        }

        public func requestSign(flowId: String, toSign: Data, keyId: String?, algorithm: String) async throws -> Data {
            try requireLive()
            return try await wallet!.handleWmpProofSign(
                parentId: flowId,
                params: SirosTransport.EngineSignParams(
                    flowId: flowId,
                    toSign: [UInt8](toSign),
                    keyId: keyId,
                    algorithm: algorithm
                )
            )
        }

        public func requestSigningKey(flowId: String, keyId: String?, algorithm: String, fresh: Bool) async throws -> EngineSigningKeyResult {
            try requireLive()
            return try await wallet!.handleWmpSigningKey(
                parentId: flowId, keyId: keyId, algorithm: algorithm, fresh: fresh
            )
        }

        public func requestMatch(flowId: String, params: [String: AnyCodable]?) async throws -> MatchResult {
            try requireLive()
            return await wallet!.handleWmpMatchRequest(flowId: flowId, payload: params.map { AnyCodable.object_($0) })
        }

        public func requestConsent(flowId: String, params: EngineConsentParams) async throws -> Bool {
            try requireLive()
            return await wallet!.handleWmpConsent(parentId: flowId, params: params)
        }

        public func requestTxCode(flowId: String) async throws -> String {
            try requireLive()
            return try await wallet!.handleWmpTxCode(parentId: flowId)
        }

        public func openAuthorization(flowId: String, url: String) async throws {
            try requireLive()
            try await wallet!.handleWmpAuthorizationAsk(parentId: flowId, url: url)
        }

        public func requestVp(flowId: String, params: EngineVpParams) async throws -> EngineVpResult {
            try requireLive()
            return try await wallet!.handleWmpVpRequest(parentId: flowId, params: params)
        }

        public func requestDpopProof(flowId: String, params: EngineDpopProofParams) async throws -> EngineDpopProofResult {
            try requireLive()
            return try await wallet!.handleWmpDpopProof(parentId: flowId, params: params)
        }

        public func requestAttestation(flowId: String, params: EngineAttestationParams) async throws -> EngineAttestationResult {
            try requireLive()
            return try await wallet!.handleWmpAttestation(parentId: flowId, params: params)
        }

        // Issue #59 (wallet-core): the LOCAL engine's Host-port form of the same
        // client-held response keys the remote profile's
        // onResponseEncryptionKey/onDecryptCredentialResponse answer. Without
        // these overrides the protocol's nil default made the in-process
        // engine fall back to its OWN ephemeral pair: the engine decrypted
        // the issuer's JWE itself, flagged the completion
        // credential_response_encrypted, and the delivered-metadata gate
        // refused what the wallet never opened (RESPONSE_UNAVAILABLE — the
        // Kotlin twin's GDC diploma refusal, 2026-12-22). The carrier
        // differs; the handlers behind it are the same wallet code.
        public func requestResponseEncryptionKey(flowId: String, params: SirosTransport.EngineResponseEncryptionKeyParams) async throws -> SirosTransport.EngineResponseEncryptionKeyResult {
            try requireLive()
            return try await wallet!.handleEngineResponseEncryptionKey(parentId: flowId, params: params)
        }

        public func requestDecryptCredentialResponse(flowId: String, params: SirosTransport.EngineDecryptCredentialResponseParams) async throws -> SirosTransport.EngineDecryptCredentialResponseResult {
            try requireLive()
            return try await wallet!.handleEngineDecryptCredentialResponse(parentId: flowId, params: params)
        }

        public func requestCredentialSelection(flowId: String, available: [EngineAvailableCredential]) async throws -> String? {
            // Legacy pick-one remains unimplemented and therefore fails closed.
            nil
        }

        public func requestCredentialSelections(flowId: String, available: [EngineAvailableCredential]) async throws -> [String]? {
            try requireLive()
            // WMP's selection is made at offer acceptance. If an older engine
            // still asks here, IssueAll is the only answer consistent with
            // that consent: never silently pick just the first configuration.
            return available.map(\.id)
        }

        public func onProgress(flowId: String, step: String, detail: String?) {
            guard let wallet, !wallet.isDestroyed else { return }
            wallet.lock.lock(); let current = wallet.wmpAskGeneration; wallet.lock.unlock()
            guard current == lifetime else { return }
            // The local carrier has no SSE stream for the wallet's own UI: the Host's
            // progress relay feeds the same progress handling.
            Task { [wallet] in
                await wallet.handleWmpProgress(
                    flowId: flowId,
                    step: step,
                    payload: detail.map { msg -> AnyCodable in AnyCodable.object_(["message": .string(msg)]) }
                )
            }
        }
    }

    // MARK: - Base64 helpers

    /// Convert AnyCodable dict to [String: Any] for internal use.
    func anyCodableDictToAny(_ dict: [String: AnyCodable]?) -> [String: Any] {
        guard let dict else { return [:] }
        var result: [String: Any] = [:]
        for (k, v) in dict { result[k] = anyCodableToAny(v) }
        return result
    }

    // Internal (not private): `SirosWallet+Engine.swift`'s trust-evaluation
    // path reaches it through `anyCodableDictToAny` from its own file - the
    // pair lived together before the asks split.
    func anyCodableToAny(_ value: AnyCodable) -> Any {
        switch value {
        case .string(let s): return s
        case .int(let i): return i
        case .double(let d): return d
        case .bool(let b): return b
        case .object_(let obj): return anyCodableDictToAny(obj)
        case .array(let arr): return arr.map { anyCodableToAny($0) }
        case .null_: return NSNull()
        }
    }

    static func randomBytes(_ count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        _ = SecRandomCopyBuffer(&bytes, count)
        return Data(bytes)
    }

    static func b64Encode(_ data: Data) -> String {
        data.base64EncodedString()
    }

    static func b64Decode(_ string: String) -> Data? {
        Data(base64Encoded: string)
    }

    static func b64UrlEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func b64UrlDecode(_ string: String) -> Data? {
        var s = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s += "=" }
        return Data(base64Encoded: s)
    }

    /// Cross-platform secure random bytes.
    // swiftlint:disable:next identifier_name
    private static func SecRandomCopyBuffer(_ buffer: inout [UInt8], _ count: Int) -> Int32 {
        #if canImport(Security)
        return SecRandomCopyBytes(kSecRandomDefault, count, &buffer)
        #else
        // Linux fallback
        guard let f = fopen("/dev/urandom", "r") else { return -1 }
        let read = fread(&buffer, 1, count, f)
        fclose(f)
        return read == count ? 0 : -1
        #endif
    }
}
