// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import SirosAuth
import SirosCredentials
import SirosKeystore
import SirosTransport
@testable import SirosWallet

/// Minimal `AuthProvider` stub - never invoked by the ask handlers under test.
private final class StubAuthProvider: AuthProvider, @unchecked Sendable {
    struct NotImplemented: Error {}
    func register(options: RegisterOptions) async throws -> RegisterResult { throw NotImplemented() }
    func authenticate(options: AuthenticateOptions) async throws -> AuthenticateResult { throw NotImplemented() }
    func getPrfOutput(credentialId: Data, salt: Data) async throws -> PrfOutput { throw NotImplemented() }
}

/// `KeystoreManager` double whose `generateDPoPProof` mints a stand-in proof
/// string and whose `listKeys` answers the keys the test plants - the ask's
/// algorithm check (wallet-core #404) reads the named key's algorithm.
/// Records every call.
private final class RecordingKeystoreManager: KeystoreManager, @unchecked Sendable {
    struct NotImplemented: Error {}

    var isUnlocked: Bool = true
    var keys: [KeyInfo] = []
    private(set) var keyProofCalls: [(keyId: String, typ: String, issuer: String, audience: String, extraClaims: [String: String])] = []
    private(set) var dpopProofCalls: [(keyId: String, htm: String, htu: String, nonce: String?, accessTokenHash: String?)] = []

    func unlock(prfOutput: Data, encryptedContainer: Data, hkdfSalt: Data, hkdfInfo: Data) async throws {}
    func lock() {}
    func generateKey(algorithm: String) async throws -> String { "instance-key-1" }
    func sign(keyId: String, payload: Data, algorithm: String) async throws -> Data { throw NotImplemented() }
    func generateProof(audience: String, nonce: String, freshKey: Bool) async throws -> String { throw NotImplemented() }
    func signPresentation(nonce: String, audience: String, credentialIds: [Int64], kid: String?) async throws -> String {
        throw NotImplemented()
    }
    func signVpToken(credential: String, disclosedClaims: [String]?, nonce: String, audience: String, kid: String?) async throws -> String {
        throw NotImplemented()
    }
    func signMdocPresentationForDCAPI(
        credentialBytes: Data, disclosedClaims: [String]?, nonce: String, origin: String,
        encryptionPublicJwkThumbprint: String?, kid: String?
    ) async throws -> Data { throw NotImplemented() }
    func exportEncryptedContainer() async throws -> Data { Data() }
    func listKeys() -> [KeyInfo] { keys }
    func saveCredential(id: Int64, json: String) async throws {}
    func getCredential(id: Int64) async throws -> String? { nil }
    func getAllCredentials() async throws -> [Int64: String] { [:] }
    func deleteCredential(id: Int64) async throws {}
    func clearCredentials() async throws {}
    func savePresentationRecord(id: Int64, json: String) async throws {}
    func getAllPresentationRecords() async throws -> [Int64: String] { [:] }
    func clearPresentationRecords() async throws {}
    func generateKeypairs(count: Int) async throws -> [KeypairInfo] { [] }

    func generateKeyProof(
        keyId: String, typ: String, issuer: String, audience: String, extraClaims: [String: String]
    ) async throws -> String {
        keyProofCalls.append((keyId, typ, issuer, audience, extraClaims))
        let header = try JSONSerialization.data(withJSONObject: ["alg": "ES256", "typ": typ])
        let claims: [String: Any] = ["iss": issuer, "aud": audience]
        let payload = try JSONSerialization.data(withJSONObject: claims)
        func b64url(_ d: Data) -> String {
            d.base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        }
        return [header, payload, Data("sig".utf8)].map(b64url).joined(separator: ".")
    }

    func generateDPoPProof(keyId: String, htm: String, htu: String, nonce: String?, accessTokenHash: String?) async throws -> String {
        dpopProofCalls.append((keyId, htm, htu, nonce, accessTokenHash))
        return "dpop-proof-for-\(keyId)"
    }
}

/// Wallet-core #404 (umbrella #270, RFC 9449 §5.1): the DPoP and attestation
/// asks carry the algorithms negotiated from the AS's
/// `dpop_signing_alg_values_supported` /
/// `client_attestation_pop_signing_alg_values_supported`. A device key that
/// signs none of them answers "unavailable" (the empty proof / the omitted
/// pair), never a proof the AS would reject the request over; nil/empty
/// constrains nothing (a legacy engine, an AS that publishes no list).
final class SirosWalletDpopAlgorithmTests: XCTestCase {

    private func makeWallet(keystore: RecordingKeystoreManager) -> SirosWallet {
        let config = WalletConfig(backendUrl: "https://backend.example.invalid", redirectUri: "https://wallet.example.invalid/cb")
        let wallet = SirosWallet(config: config, authProvider: StubAuthProvider(), keystore: keystore)
        XCTAssertNotNil(wallet, "wallet should initialise with an injected keystore on every platform")
        return wallet!
    }

    /// The wallet holds a P-256 (ES256) device key; an AS that lists ES384 only
    /// never receives its proof: the ask answers "unavailable" and the engine
    /// falls back to its own key on the negotiated curve (the #404 rule).
    func testDpopProofAskRefusesWhenTheKeySignsNoneOfTheNegotiatedAlgorithms() async throws {
        let keystore = RecordingKeystoreManager()
        keystore.keys = [KeyInfo(keyId: "dpop-1", algorithm: "ES256")]
        let wallet = makeWallet(keystore: keystore)

        // The AS listed ES384 only (RFC 9449 §5.1).
        let refusal = try await wallet.handleWmpDpopProof(
            parentId: "p-1",
            params: EngineDpopProofParams(
                flowId: "p-1", keyId: "dpop-1", htm: "POST", htu: "https://issuer.example.invalid/token",
                accessToken: "raw-token", nonce: "n-1", algorithms: ["ES384"]
            )
        )
        XCTAssertNil(refusal.proof, "a key that signs none of the negotiated algorithms answers unavailable")
        XCTAssertTrue(keystore.dpopProofCalls.isEmpty, "the key never signs - no proof for the AS to reject")

        // A list that names the key's own algorithm produces the proof as
        // before (the wallet's preference order rode the ask: ES256 first).
        let match = try await wallet.handleWmpDpopProof(
            parentId: "p-2",
            params: EngineDpopProofParams(
                flowId: "p-2", keyId: "dpop-1", htm: "POST", htu: "https://issuer.example.invalid/token",
                accessToken: "raw-token", nonce: "n-1", algorithms: ["ES384", "ES256"]
            )
        )
        XCTAssertEqual(match.proof, "dpop-proof-for-dpop-1")
        XCTAssertEqual(keystore.dpopProofCalls.count, 1)

        // A missing list constrains nothing (a legacy engine, an AS that
        // publishes no list).
        let unconstrained = try await wallet.handleWmpDpopProof(
            parentId: "p-3",
            params: EngineDpopProofParams(
                flowId: "p-3", keyId: "dpop-1", htm: "POST", htu: "https://issuer.example.invalid/token",
                accessToken: "raw-token", nonce: "n-1"
            )
        )
        XCTAssertEqual(unconstrained.proof, "dpop-proof-for-dpop-1")
        XCTAssertEqual(keystore.dpopProofCalls.count, 2)
    }

    /// The attestation twin: the PoP must be signed with one of
    /// `client_attestation_pop_signing_alg_values_supported`
    /// (draft-ietf-oauth-attestation-based-client-auth §5.1). An instance key
    /// that signs none of them omits the whole WIA+PoP pair (best-effort),
    /// never a PoP the AS would reject the request over.
    func testAttestationAskOmitsThePairWhenTheInstanceKeySignsNoneOfThePoPAlgorithms() async throws {
        let keystore = RecordingKeystoreManager()
        keystore.keys = [KeyInfo(keyId: "instance-key-1", algorithm: "ES256")]
        let wallet = makeWallet(keystore: keystore)
        // A fresh WIA the (omitted) acquisition path would otherwise need.
        wallet.cachedWia = "cached-wia-jwt"
        wallet.cachedWiaExpiresAt = Int(Date().timeIntervalSince1970) + 3600

        // The AS lists ES384 only for the PoP; the wallet's instance key is ES256.
        let refusal = try await wallet.handleWmpAttestation(
            parentId: "p-4",
            params: EngineAttestationParams(
                flowId: "p-4", audience: "https://as.example.invalid",
                clientId: "https://registered-client-id.example.invalid", challenge: "chal-1",
                algorithms: ["ES384"]
            )
        )
        XCTAssertNil(refusal.wia)
        XCTAssertNil(refusal.pop)
        XCTAssertTrue(keystore.keyProofCalls.isEmpty, "the key never signs - no PoP for the AS to reject")

        // A list that names the key's own algorithm attests as before.
        let attest = try await wallet.handleWmpAttestation(
            parentId: "p-5",
            params: EngineAttestationParams(
                flowId: "p-5", audience: "https://as.example.invalid",
                clientId: "https://registered-client-id.example.invalid", challenge: "chal-1",
                algorithms: ["ES256"]
            )
        )
        XCTAssertEqual(attest.wia, "cached-wia-jwt")
        XCTAssertEqual(attest.pop?.split(separator: ".").count, 3, "the minted PoP is a structurally valid JWT")
        XCTAssertEqual(keystore.keyProofCalls.count, 1)
        XCTAssertEqual(keystore.keyProofCalls.first?.typ, "oauth-client-attestation-pop+jwt")
        XCTAssertEqual(keystore.keyProofCalls.first?.keyId, "instance-key-1")

        // A missing list constrains nothing (the legacy shape).
        let unconstrained = try await wallet.handleWmpAttestation(
            parentId: "p-6",
            params: EngineAttestationParams(
                flowId: "p-6", audience: "https://as.example.invalid",
                clientId: "https://registered-client-id.example.invalid", challenge: "chal-1"
            )
        )
        XCTAssertEqual(unconstrained.wia, "cached-wia-jwt")
        XCTAssertNotNil(unconstrained.pop)
        XCTAssertEqual(keystore.keyProofCalls.count, 2)
    }
}