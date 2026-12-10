// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import SirosTransport
import SirosKeystore
import SirosAuth

/// Proof type precedence order (attestation preferred over jwt).
private let proofTypePrecedence = ["attestation", "jwt"]

/// Manages OID4VCI and OID4VP flows over a WMP session.
///
/// Translates WMP flow notifications into `FlowEvent`s for the SDK consumer.
/// When `autoSign` is enabled, automatically handles sign_request events
/// using the provided `KeystoreManager`. When disabled, the consumer must
/// call `respondToSignRequest` manually.
///
/// A `sign_presentation` is ALWAYS the consumer's to answer (autoSign or
/// not): it carries no selection on the wire (WMP OpenID4x profile Section
/// 3.2.5 after spec #102), so the answer comes from the selection the WALLET
/// itself recorded for the parent flow, and this thin client holds no such
/// record.
public final class FlowClient: CredentialNotifier, @unchecked Sendable {

    private let session: WmpSession
    private let keystore: KeystoreManager
    private let apiClient: BackendApiClient?
    private let autoSign: Bool
    private let lock = NSLock()
    private var continuations: [String: AsyncStream<FlowEvent>.Continuation] = [:]

    public init(session: WmpSession, keystore: KeystoreManager, apiClient: BackendApiClient? = nil, autoSign: Bool = true) {
        self.session = session
        self.keystore = keystore
        self.apiClient = apiClient
        self.autoSign = autoSign
    }

    /// Flow events stream.
    public func events() -> AsyncStream<FlowEvent> {
        let id = UUID().uuidString
        return AsyncStream<FlowEvent> { continuation in
            lock.lock()
            continuations[id] = continuation
            lock.unlock()
            continuation.onTermination = { [weak self] _ in
                self?.lock.lock()
                self?.continuations.removeValue(forKey: id)
                self?.lock.unlock()
            }
        }
    }

    /// Start listening for flow notifications from the WMP session.
    public func start() {
        Task { [weak self] in
            guard let self else { return }
            for await notification in self.session.notifications() {
                await self.handleNotification(notification)
            }
        }
    }

    /// Start an OID4VCI credential issuance flow.
    public func startIssuance(params: OID4VCIFlowParams) async throws -> String {
        let flowId = UUID().uuidString.lowercased()
        var flowParams: [String: AnyCodable] = [
            "flow_type": "issuance",
            "flow_id": .string(flowId),
        ]
        if let uri = params.credentialOfferUri {
            flowParams["credential_offer_uri"] = .string(uri)
        }
        if let url = params.issuerUrl {
            flowParams["issuer_url"] = .string(url)
        }
        _ = try await session.sendRequest(method: "wmp.flow.start", params: flowParams)
        return flowId
    }

    /// Start an OID4VP verifiable presentation flow.
    public func startPresentation(params: OID4VPFlowParams) async throws -> String {
        let flowId = UUID().uuidString.lowercased()
        var flowParams: [String: AnyCodable] = [
            "flow_type": "presentation",
            "flow_id": .string(flowId),
        ]
        if let uri = params.requestUri {
            flowParams["request_uri"] = .string(uri)
        }
        _ = try await session.sendRequest(method: "wmp.flow.start", params: flowParams)
        return flowId
    }

    /// Send a flow action (e.g., user consent, credential selection).
    public func sendAction(flowId: String, action: String, payload: [String: AnyCodable]? = nil) async throws {
        var params: [String: AnyCodable] = [
            "flow_id": .string(flowId),
            "action": .string(action),
        ]
        if let payload { params["params"] = .object_(payload) }
        _ = try await session.sendRequest(method: "wmp.flow.action", params: params)
    }

    /// Respond to a sign request (when autoSign is disabled).
    public func respondToSignRequest(flowId: String, messageId: String, response: SignResponse) async throws {
        var params: [String: AnyCodable] = [
            "flow_id": .string(flowId),
            "message_id": .string(messageId),
        ]
        if let jwt = response.proofJwt { params["proof_jwt"] = .string(jwt) }
        if let vp = response.vpToken { params["vp_token"] = .string(vp) }
        if let attestation = response.attestation { params["attestation"] = .string(attestation) }
        if let proofType = response.proofType { params["proof_type"] = .string(proofType) }
        try await session.sendNotification(method: "wmp.flow.action", params: params)
    }

    /// Respond to a match request.
    public func respondToMatchRequest(flowId: String, messageId: String, response: MatchResponse) async throws {
        let params: [String: AnyCodable] = [
            "flow_id": .string(flowId),
            "message_id": .string(messageId),
            "credential_ids": .array(response.credentialIds.map { .string($0) }),
        ]
        try await session.sendNotification(method: "wmp.flow.action", params: params)
    }

    // MARK: - CredentialNotifier

    /// Send an OID4VCI §10 credential lifecycle notification over WMP.
    /// Fire-and-forget: errors are logged, never thrown.
    public func sendCredentialNotification(
        flowId: String,
        notificationId: String,
        event: String,
        eventDescription: String? = nil
    ) {
        Task {
            do {
                var params: [String: AnyCodable] = [
                    "flow_id": .string(flowId),
                    "notification_id": .string(notificationId),
                    "event": .string(event),
                ]
                if let desc = eventDescription {
                    params["event_description"] = .string(desc)
                }
                try await session.sendNotification(method: "wmp.credential.notification", params: params)
            } catch {
                print("[FlowClient] Failed to send credential notification for flow \(flowId): \(error)")
            }
        }
    }

    // MARK: - Private

    private func emit(_ event: FlowEvent) {
        lock.lock()
        let conts = Array(continuations.values)
        lock.unlock()
        for c in conts { c.yield(event) }
    }

    private func handleNotification(_ notification: JsonRpcRequest) async {
        guard let params = notification.params,
              let flowId = params["flow_id"]?.stringValue else { return }

        switch notification.method {
        case "wmp.flow.progress":
            let step = params["step"]?.stringValue ?? ""
            let payload = params["payload"]?.objectValue
            emit(.progress(flowId: flowId, step: step, payload: anyCodableDictToAny(payload)))

            if step == "sign_request" {
                await handleSignRequest(flowId: flowId, params: params)
            }
            if step == "match_request" {
                await handleMatchRequest(flowId: flowId, params: params)
            }

        case "wmp.flow.complete":
            let result = params["result"]?.objectValue
            emit(.complete(flowId: flowId, result: anyCodableDictToAny(result)))

        case "wmp.flow.error":
            let code = params["code"]?.stringValue
            let message = params["message"]?.stringValue
            emit(.error(flowId: flowId, code: code, message: message))

        default:
            break
        }
    }

    private func handleSignRequest(flowId: String, params: [String: AnyCodable]) async {
        guard let messageId = params["message_id"]?.stringValue,
              let payload = params["payload"]?.objectValue,
              let actionStr = payload["action"]?.stringValue,
              let action = SignAction(rawValue: actionStr) else { return }

        let proofTypesSupported = anyCodableDictToAny(payload["proof_types_supported"]?.objectValue) as? [String: Any]

        let signParams = SignParams(
            audience: payload["audience"]?.stringValue,
            nonce: payload["nonce"]?.stringValue,
            issuer: payload["issuer"]?.stringValue,
            responseUri: payload["response_uri"]?.stringValue,
            verifierJwkThumbprint: payload["verifier_jwk_thumbprint"]?.stringValue,
            count: payload["count"]?.intValue,
            proofTypesSupported: proofTypesSupported
        )

        if autoSign {
            do {
                let response: SignResponse
                switch action {
                case .generateProof:
                    // Select proof type: prefer attestation if supported
                    let selectedProofType = selectProofType(proofTypesSupported: proofTypesSupported)

                    if selectedProofType == "attestation" {
                        let count = signParams.count ?? 1
                        let nonce = signParams.nonce ?? ""
                        // A real external issuer (the motivating case) may
                        // list ONLY "attestation" in proof_types_supported -
                        // falling through to a "jwt" proof here (as this used
                        // to, whenever apiClient was nil) would be rejected.
                        // Try the backend's real, x5c-chained Key Attestation
                        // endpoint first; fall back to the self-signed path
                        // (bare jwk header, no trust anchor, but still the
                        // correct proof TYPE) for any failure - no session,
                        // keystore can't produce raw keypairs, network error,
                        // or the backend not exposing/supporting the endpoint.
                        let backendAttestation = await requestBackendKeyAttestation(
                            audience: signParams.audience, nonce: nonce, count: count
                        )
                        let keyAttestation: String
                        if let backendAttestation {
                            keyAttestation = backendAttestation
                        } else {
                            keyAttestation = try await keystore.generateKeyAttestation(nonce: nonce, count: count)
                        }
                        response = SignResponse(attestation: keyAttestation, proofType: "attestation")
                    } else {
                        let proof = try await keystore.generateProof(
                            audience: signParams.audience ?? "",
                            nonce: signParams.nonce ?? ""
                        )
                        response = SignResponse(proofJwt: proof, proofType: "jwt")
                    }

                case .signPresentation:
                    // A `sign_presentation` carries no selection (WMP OpenID4x
                    // profile Section 3.2.5 after spec #102): the answer comes
                    // from the selection the WALLET recorded for the flow that
                    // started it, and this thin client records none — so it is
                    // never auto-signed. The consumer answers from its own
                    // record through `respondToSignRequest`.
                    emit(.signRequest(flowId: flowId, messageId: messageId, action: action, params: signParams))
                    return
                }
                try await respondToSignRequest(flowId: flowId, messageId: messageId, response: response)
            } catch {
                emit(.signRequest(flowId: flowId, messageId: messageId, action: action, params: signParams))
            }
        } else {
            emit(.signRequest(flowId: flowId, messageId: messageId, action: action, params: signParams))
        }
    }

    /// Select the preferred proof type from supported types.
    private func selectProofType(proofTypesSupported: [String: Any]?) -> String? {
        guard let supported = proofTypesSupported else { return "jwt" }
        return proofTypePrecedence.first { supported[$0] != nil }
    }

    /// Ask go-wallet-backend's real, x5c-chained Key Attestation endpoint
    /// (`POST /wallet-provider/key-attestation/generate`) to attest freshly
    /// generated keys, instead of `KeystoreManager.generateKeyAttestation`'s
    /// self-signed fallback (a bare `jwk` header - cryptographically valid
    /// but no trust anchor a real issuer can validate against).
    ///
    /// Private keys never leave the device: only the public JWKs (from
    /// `KeystoreManager.generateKeypairs`) and security properties are sent -
    /// the backend signs an attestation *over* them with its own,
    /// operator-provisioned x5c-chained key.
    ///
    /// Returns nil (caller falls back to the self-signed path) when there's
    /// no backend session, the keystore can't produce raw keypairs, or the
    /// backend doesn't support/expose the endpoint.
    private func requestBackendKeyAttestation(audience: String?, nonce: String, count: Int) async -> String? {
        guard let api = apiClient else { return nil }
        do {
            let keypairs = try await keystore.generateKeypairs(count: count)
            var secDict: [String: Any]?
            if let keyId = keypairs.first?.keyId, let props = await keystore.securityProperties(keyId: keyId) {
                secDict = [
                    "key_storage": props.keyStorage,
                    "user_authentication": props.userAuthentication,
                    "certification": props.certification.toJsonValue(),
                ]
            }
            return try await api.requestKeyAttestation(
                jwks: keypairs.map { $0.publicKeyJWK },
                nonce: nonce,
                securityProperties: secDict,
                credentialIssuer: audience
            )
        } catch {
            return nil
        }
    }

    private func handleMatchRequest(flowId: String, params: [String: AnyCodable]) async {
        guard let messageId = params["message_id"]?.stringValue,
              let payload = params["payload"]?.objectValue,
              let dcqlQuery = payload["dcql_query"]?.objectValue else { return }
        emit(.matchRequest(flowId: flowId, messageId: messageId, dcqlQuery: anyCodableDictToAny(dcqlQuery) as? [String: Any] ?? [:]))
    }

    /// Convert an AnyCodable dictionary to [String: Any] for the public API.
    private func anyCodableDictToAny(_ dict: [String: AnyCodable]?) -> [String: Any]? {
        guard let dict else { return nil }
        var result: [String: Any] = [:]
        for (k, v) in dict {
            result[k] = anyCodableToAny(v)
        }
        return result
    }

    private func anyCodableToAny(_ value: AnyCodable) -> Any {
        switch value {
        case .string(let s): return s
        case .int(let i): return i
        case .double(let d): return d
        case .bool(let b): return b
        case .object_(let obj):
            var result: [String: Any] = [:]
            for (k, v) in obj { result[k] = anyCodableToAny(v) }
            return result
        case .array(let arr): return arr.map { anyCodableToAny($0) }
        case .null_: return NSNull()
        }
    }
}
