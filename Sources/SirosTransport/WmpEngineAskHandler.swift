// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// The SDK-level port for the LOCAL engine's asks - the one seam the wallet's
/// handlers plug into for the in-process engine (docs/engine-switching.md: "the
/// SDK's `Host` is the native UI").
///
/// The ask VOCABULARY is the engine's own (engine-ports' `Host`), the same one
/// the REMOTE engine bridges onto the wire as typed child flows - so a wallet
/// implements its asks ONCE:
///
/// - remote (httpSSE): the asks arrive as `wmp.flow.start` children and are
///   answered through the ``OpenID4xProfile`` callbacks;
/// - local (local): the asks arrive through this port - the app hands the
///   engine a `Host` built from it (``UniFfiEngineAskHost``) when it constructs
///   ``WmpUniFFITransport``.
///
/// The carrier differs; the handlers behind it are the same wallet code.
///
/// A nil/absent answer is the same "unavailable" the engine defines per ask (no
/// key, no DPoP proof, no attestation); `requestCredentialSelection`'s nil is
/// the engine-ports default REFUSAL. A thrown error is a generic refusal (the
/// flow fails closed) - exactly what a `wmp.flow.error` on a remote ask means.
public protocol WmpEngineAskHandler: AnyObject, Sendable {
    /// The bare `sign` ask: sign the raw bytes with the named key (nil = the wallet's default proof key).
    func requestSign(flowId: String, toSign: Data, keyId: String?, algorithm: String) async throws -> Data

    /// The `signing_key` ask: the named key's public JWK, or nil for "no such key".
    ///
    /// `algorithm` is the JWS algorithm the engine negotiated (`ES256`/P-256 or
    /// `ES384`/P-384): the answered key MUST sign with it — a key of another
    /// algorithm is a refusal (nil), never an answer, whatever the engine does
    /// with a proof header naming a key that cannot produce the flow's
    /// signature. `fresh` is the OID4VCI batch rule (each credential in a
    /// batch binds to its own key — SDJWT-10.1 — so the same key across
    /// credentials makes them linkable): the answer is a freshly generated
    /// key per ask, never one a previous credential already binds to.
    func requestSigningKey(flowId: String, keyId: String?, algorithm: String, fresh: Bool) async throws -> EngineSigningKeyResult

    /// The `match` ask: the wallet's DCQL match. The payload is the profile-shaped
    /// object (the `dcql_query` member among others) so one matcher serves both carriers.
    func requestMatch(flowId: String, params: [String: AnyCodable]?) async throws -> MatchResult

    /// The `consent` ask: the user's YES/NO. `false` is the decline path, never an error.
    func requestConsent(flowId: String, params: EngineConsentParams) async throws -> Bool

    /// The `tx_code` ask: the transaction code the user entered.
    func requestTxCode(flowId: String) async throws -> String

    /// The `authorization` ask: hand the user to the URL (open the browser).
    func openAuthorization(flowId: String, url: String) async throws

    /// The `presentation` ask: build and sign the VP token, or answer the structured refusal.
    func requestVp(flowId: String, params: EngineVpParams) async throws -> EngineVpResult

    /// The `dpop_proof` ask: the client-held DPoP proof, or nil for "unavailable" (the engine falls back).
    func requestDpopProof(flowId: String, params: EngineDpopProofParams) async throws -> EngineDpopProofResult

    /// The `attestation` ask: the WIA + PoP pair, or nils for "no attestation".
    func requestAttestation(flowId: String, params: EngineAttestationParams) async throws -> EngineAttestationResult

    /// The credential-selection ask: the configuration id the user chose, or nil to
    /// refuse (the engine-ports default: the flow fails closed rather than guessing).
    func requestCredentialSelection(flowId: String, available: [EngineAvailableCredential]) async throws -> String?

    /// The plural WMP answer: every configuration the user accepted, or nil
    /// to refuse. The default bridges a legacy pick-one implementation.
    func requestCredentialSelections(flowId: String, available: [EngineAvailableCredential]) async throws -> [String]?

    /// Issue #59 (wallet-core): the `response_encryption_key` ask — generate the
    /// P-256 pair for one credential request's encryption offer and answer with
    /// the PUBLIC JWK only (the private half stays on the wallet; the issuer's
    /// encrypted response opens through `requestDecryptCredentialResponse`).
    /// Returning nil (the default) keeps the engine-held legacy pair — the
    /// engine falls back on the refusal.
    func requestResponseEncryptionKey(flowId: String, params: EngineResponseEncryptionKeyParams) async throws -> EngineResponseEncryptionKeyResult?

    /// Issue #59 (wallet-core): the `decrypt_credential_response` ask — open the
    /// engine-relayed JWE with the wallet-held private half of the pair
    /// `requestResponseEncryptionKey` generated. Returning nil (the default)
    /// keeps the engine's in-process decrypt — the engine falls back on the
    /// refusal.
    func requestDecryptCredentialResponse(flowId: String, params: EngineDecryptCredentialResponseParams) async throws -> EngineDecryptCredentialResponseResult?

    /// The engine's progress relay (the local carrier has no SSE stream for the wallet's
    /// own UI - the Host port is the only channel). Non-throwing: the engine calls it
    /// synchronously and expects nothing back.
    func onProgress(flowId: String, step: String, detail: String?)
}

extension WmpEngineAskHandler {
    public func requestCredentialSelections(flowId: String, available: [EngineAvailableCredential]) async throws -> [String]? {
        guard let chosen = try await requestCredentialSelection(flowId: flowId, available: available) else { return nil }
        return [chosen]
    }

    /// The Kotlin twin declares #59's two asks with `= null` interface defaults;
    /// this extension carries the same "no answer" for wallets that keep their
    /// response-encryption keys engine-held — the engine falls back on the
    /// refusal (negotiate_with_host keeps the legacy ephemeral pair and the
    /// in-process decrypt).
    public func requestResponseEncryptionKey(flowId: String, params: EngineResponseEncryptionKeyParams) async throws -> EngineResponseEncryptionKeyResult? { nil }

    public func requestDecryptCredentialResponse(flowId: String, params: EngineDecryptCredentialResponseParams) async throws -> EngineDecryptCredentialResponseResult? { nil }
}

/// `EngineAdapterSdk.Host` over a ``WmpEngineAskHandler``: the class the app hands
/// `WmpUniFFITransport` in local mode, so the wallet's ask handlers answer the in-process
/// engine exactly as they answer the remote one.
///
/// Gate: `#if canImport(EngineAdapterSdk)` - the XCFramework links where the
/// local mode activates; the package builds everywhere else.
#if canImport(EngineAdapterSdk)
import EngineAdapterSdk

public final class UniFfiEngineAskHost: EngineAdapterSdk.Host, @unchecked Sendable {
    private let handler: WmpEngineAskHandler

    public init(handler: WmpEngineAskHandler) {
        self.handler = handler
    }

    public func requestSign(params: EngineAdapterSdk.SignParams) async throws -> EngineAdapterSdk.SignResult {
        EngineAdapterSdk.SignResult(
            signature: try await handler.requestSign(
                flowId: params.flowId, toSign: params.toSign, keyId: params.keyId, algorithm: params.algorithm
            )
        )
    }

    public func requestMatch(params: EngineAdapterSdk.MatchParams) async throws -> EngineAdapterSdk.MatchResult {
        // The profile-shaped payload: the wallet's one matcher reads `dcql_query`
        // (and the verifier members, informational) whatever the carrier.
        var verifierObject: [String: AnyCodable] = [
            "name": .string(params.verifier.name),
            "client_id": .string(params.verifier.clientId),
            "trusted": .bool(params.verifier.trusted),
        ]
        // engine-ports' VerifierInfo carries framework/reason as non-optional
        // strings (empty when the PDP published none) - the members ride
        // only when they carry something.
        if !params.verifier.framework.isEmpty {
            verifierObject["framework"] = .string(params.verifier.framework)
        }
        if !params.verifier.reason.isEmpty {
            verifierObject["reason"] = .string(params.verifier.reason)
        }
        var payload: [String: AnyCodable] = [
            "scope": .string(params.scope),
            "transaction_data": .array(params.transactionData.map { .string($0) }),
            "verifier": .object_(verifierObject),
        ]
        if let raw = params.dcqlQuery {
            // A query the wallet cannot read is one it cannot match: an explicit null
            // (the "offer every credential" branch), never a crash on the engine's
            // callback thread.
            payload["dcql_query"] = (try? JSONSerialization.jsonObject(with: Data(raw.utf8)))
                .flatMap { AnyCodable($0) } ?? AnyCodable.null_
        }
        let result = try await handler.requestMatch(flowId: params.flowId, params: payload)
        // wmp #102: `handle` is gone from the engine's MatchResult (the
        // selection the wallet returned IS the answer; nothing echoes back).
        return EngineAdapterSdk.MatchResult(
            selections: result.matches.map { match in
                EngineAdapterSdk.VpSelection(
                    credentialQueryId: match.credentialQueryId ?? "",
                    credentialId: match.credentialId,
                    disclosedClaims: match.availableClaims ?? []
                )
            }
        )
    }

    public func requestVp(params: EngineAdapterSdk.VpParams) async throws -> EngineAdapterSdk.VpResult {
        let result = try await handler.requestVp(
            flowId: params.flowId,
            params: EngineVpParams(
                flowId: params.flowId,
                audience: params.audience,
                nonce: params.nonce,
                selections: params.selections.map {
                    EngineVpSelection(
                        credentialQueryId: $0.credentialQueryId,
                        credentialId: $0.credentialId,
                        disclosedClaims: $0.disclosedClaims
                    )
                },
                responseUri: params.responseUri,
                verifierJwkThumbprint: params.verifierJwkThumbprint,
                transactionData: params.transactionData
                // wmp #102: the engine retired `selection_handle` (the wallet
                // answers from the selection IT recorded for the parent
                // flow), and v0.18.5's bindings carry the retirement — nothing
                // to pass through any more.
            )
        )
        return EngineAdapterSdk.VpResult(
            vpToken: result.vpToken ?? "",
            refusal: result.refusalCode.map { EngineAdapterSdk.SignRefusal(code: $0) }
        )
    }

    public func requestDpopProof(params: EngineAdapterSdk.DpopProofParams) async throws -> EngineAdapterSdk.DpopProofResult {
        EngineAdapterSdk.DpopProofResult(
            proof: try await handler.requestDpopProof(
                flowId: params.flowId,
                // v0.19.0's DpopProofParams carries the negotiated
                // algorithms (wallet-core #404/#405 — the field #360's
                // typed ask threaded ahead of the bindings): the list
                // passes through now, so the wallet's DPoP key check
                // sees the engine's negotiation in local mode too.
                // Empty = unconstrained, same as nil (a legacy engine,
                // an AS that publishes no list).
                params: EngineDpopProofParams(
                    flowId: params.flowId, keyId: params.keyId, htm: params.htm,
                    htu: params.htu, accessToken: params.accessToken, nonce: params.nonce,
                    algorithms: params.algorithms
                )
            ).proof ?? ""
        )
    }

    public func requestConsent(params: EngineAdapterSdk.ConsentParams) async throws -> EngineAdapterSdk.ConsentResult {
        EngineAdapterSdk.ConsentResult(
            consented: try await handler.requestConsent(
                flowId: params.flowId,
                // v0.18.5's ConsentParams carries the VERIFIED verifier this
                // disclosure is for; the SDK's consent ask keeps the wallet's
                // own trust context (the match ask's `verifier` member, the
                // same engine data one step earlier) as the consent UI's
                // subject, so the member is not re-threaded here.
                params: EngineConsentParams(
                    flowId: params.flowId, purpose: params.purpose,
                    requestedClaims: params.requestedClaims, transactionData: params.transactionData
                )
            )
        )
    }

    public func requestTxCode(flowId: String) async throws -> String {
        try await handler.requestTxCode(flowId: flowId)
    }

    public func openAuthorization(flowId: String, url: String) async throws {
        try await handler.openAuthorization(flowId: flowId, url: url)
    }

    public func requestSigningKey(params: EngineAdapterSdk.SigningKeyParams) async throws -> EngineAdapterSdk.SigningKeyResult {
        // The ask's own algorithm and freshness travel with it (#270): the
        // engine negotiated ES384 and marks the batch-issuance asks fresh,
        // and the wallet honours both — a P-256 default key is never answered
        // to an ES384 ask, and a fresh ask never reuses a key a previous
        // credential already binds to.
        let result = try await handler.requestSigningKey(
            flowId: params.flowId, keyId: params.keyId, algorithm: params.algorithm, fresh: params.fresh
        )
        // The JWK travels as a JSON string over UniFFI; "no key" is the empty string.
        if let jwk = result.jwk,
           let codable = AnyCodable.object_(jwk).any,
           JSONSerialization.isValidJSONObject(codable),
           let data = try? JSONSerialization.data(withJSONObject: codable),
           let json = String(data: data, encoding: .utf8) {
            return EngineAdapterSdk.SigningKeyResult(jwk: json)
        }
        return EngineAdapterSdk.SigningKeyResult(jwk: "")
    }

    public func requestAttestation(params: EngineAdapterSdk.AttestationParams) async throws -> EngineAdapterSdk.AttestationResult {
        let result = try await handler.requestAttestation(
            flowId: params.flowId,
            // v0.19.0's AttestationParams carries the negotiated PoP
            // algorithms (wallet-core #404/#405 — the field #360's typed
            // ask threaded ahead of the bindings): the list passes
            // through now, so the wallet's PoP pair check sees the
            // engine's negotiation in local mode too. Empty =
            // unconstrained, same as nil.
            params: EngineAttestationParams(
                flowId: params.flowId, audience: params.audience,
                clientId: params.clientId, challenge: params.challenge,
                algorithms: params.algorithms
            )
        )
        return EngineAdapterSdk.AttestationResult(wia: result.wia ?? "", pop: result.pop ?? "")
    }

    public func requestCredentialSelection(params: EngineAdapterSdk.CredentialSelectionParams) async throws -> EngineAdapterSdk.CredentialSelectionResult {
        let chosen = try await handler.requestCredentialSelections(
            flowId: params.flowId,
            available: params.available.map {
                EngineAvailableCredential(id: $0.id, display: $0.display, format: $0.format, vct: $0.vct)
            }
        )
        guard let chosen, !chosen.isEmpty, Set(chosen).count == chosen.count,
              chosen.allSatisfy({ id in params.available.contains(where: { $0.id == id }) }) else {
            throw EngineAdapterSdk.SdkError.Cannot("credential selection is not supported by this wallet")
        }
        return EngineAdapterSdk.CredentialSelectionResult(
            credentialConfigurationId: chosen.first,
            credentialConfigurationIds: chosen
        )
    }

    public func requestResponseEncryptionKey(params: EngineAdapterSdk.ResponseEncryptionKeyParams) async throws -> EngineAdapterSdk.ResponseEncryptionKeyResult {
        // Issue #59: the nil answer (the handler's default) maps to the
        // engine-ports refusal — negotiate_with_host falls back to the
        // engine-held ephemeral pair. A JSON-object answer's wire form is a
        // JSON string (the uniffi-Record text shape).
        guard let result = try await handler.requestResponseEncryptionKey(
            flowId: params.flowId,
            params: EngineResponseEncryptionKeyParams(
                flowId: params.flowId,
                credentialConfigurationId: params.credentialConfigurationId,
                alg: params.alg,
                enc: params.enc,
                // Spec #32 (WMP OpenID4x §3.1.5.1, since the v0.18.5
                // bindings): the engine says whether the pair is required.
                required: params.required
            )
        ),
              let codable = AnyCodable.object_(result.publicJwk).any,
              JSONSerialization.isValidJSONObject(codable),
              let data = try? JSONSerialization.data(withJSONObject: codable),
              let json = String(data: data, encoding: .utf8) else {
            throw EngineAdapterSdk.SdkError.Cannot("response-encryption keys are engine-held on this wallet")
        }
        return EngineAdapterSdk.ResponseEncryptionKeyResult(publicJwk: json)
    }

    public func requestDecryptCredentialResponse(params: EngineAdapterSdk.DecryptCredentialResponseParams) async throws -> EngineAdapterSdk.DecryptCredentialResponseResult {
        guard let result = try await handler.requestDecryptCredentialResponse(
            flowId: params.flowId,
            params: EngineDecryptCredentialResponseParams(
                flowId: params.flowId,
                credentialConfigurationId: params.credentialConfigurationId,
                deferred: params.deferred,
                jwe: params.jwe
            )
        ),
              let codable = AnyCodable.object_(result.response).any,
              JSONSerialization.isValidJSONObject(codable),
              let data = try? JSONSerialization.data(withJSONObject: codable),
              let json = String(data: data, encoding: .utf8) else {
            throw EngineAdapterSdk.SdkError.Cannot("credential responses are engine-decrypted on this wallet")
        }
        return EngineAdapterSdk.DecryptCredentialResponseResult(response: json)
    }

    public func progress(flowId: String, step: String, detail: String?) {
        handler.onProgress(flowId: flowId, step: step, detail: detail)
    }
}
#endif