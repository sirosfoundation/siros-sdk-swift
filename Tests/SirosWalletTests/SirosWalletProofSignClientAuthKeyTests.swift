// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import XCTest
import SirosAuth
import SirosCredentials
@testable import SirosKeystore
import SirosTransport
@testable import SirosWallet

private final class StubAuthProvider: AuthProvider, @unchecked Sendable {
    struct NotImplemented: Error {}
    func register(options: RegisterOptions) async throws -> RegisterResult { throw NotImplemented() }
    func authenticate(options: AuthenticateOptions) async throws -> AuthenticateResult { throw NotImplemented() }
    func getPrfOutput(credentialId: Data, salt: Data) async throws -> PrfOutput { throw NotImplemented() }
}

/// Records every `signJwsSignature` key id and answers a fixed signature, so a
/// test can pin WHICH key an engine ask resolved to. `generateKey` names the
/// instance key the same way a real keystore would on first use.
private final class RecordingProofKeystore: KeystoreManager, @unchecked Sendable {
    var isUnlocked: Bool { true }
    private(set) var signedKeyIds: [String] = []
    func unlock(prfOutput: Data, encryptedContainer: Data, hkdfSalt: Data, hkdfInfo: Data) async throws {}
    func lock() {}
    func generateKey(algorithm: String) async throws -> String { "instance-key-1" }
    func signJwsSignature(keyId: String, signingInput: Data, algorithm: String) async throws -> Data? {
        signedKeyIds.append(keyId)
        return Data(repeating: 0x2a, count: 64)
    }
    func sign(keyId: String, payload: Data, algorithm: String) async throws -> Data { Data() }
    func generateProof(audience: String, nonce: String, freshKey: Bool) async throws -> String { "proof" }
    func signPresentation(nonce: String, audience: String, credentialIds: [Int64], kid: String?) async throws -> String { "vp-token" }
    func signVpToken(credential: String, disclosedClaims: [String]?, nonce: String, audience: String, kid: String?) async throws -> String {
        "vp:\(credential)"
    }
    func exportEncryptedContainer() async throws -> Data { Data() }
    func listKeys() -> [KeyInfo] { [] }
    func saveCredential(id: Int64, json: String) async throws {}
    func getCredential(id: Int64) async throws -> String? { nil }
    func getAllCredentials() async throws -> [Int64: String] { [:] }
    func deleteCredential(id: Int64) async throws {}
    func clearCredentials() async throws {}
    func savePresentationRecord(id: Int64, json: String) async throws {}
    func getAllPresentationRecords() async throws -> [Int64: String] { [:] }
    func clearPresentationRecords() async throws {}
    func generateKeypairs(count: Int) async throws -> [KeypairInfo] { [] }
}

/// The bare `sign` ask's virtual client key (wallet-core token.rs
/// `CLIENT_AUTH_KEY_ID` = "client-auth"): the wallet maps it to its OAuth
/// Client Attestation instance key, the same key the `sign_client_auth` ask
/// signs with — parity with the Kotlin twin (d1b5658a).
final class SirosWalletProofSignClientAuthKeyTests: XCTestCase {

    private func wallet(keystore: RecordingProofKeystore) -> SirosWallet {
        let w = SirosWallet(
            config: WalletConfig(backendUrl: "https://example.invalid", credentialStore: InMemoryCredentialStore()),
            authProvider: StubAuthProvider(), keystore: keystore, accountRegistry: .inMemory()
        )
        XCTAssertNotNil(w)
        return w!
    }

    func testTheEngineClientAuthVirtualNameSignsWithTheInstanceKey() async throws {
        let keystore = RecordingProofKeystore()
        let w = wallet(keystore: keystore)

        let signature = try await w.handleWmpProofSign(
            parentId: "f1",
            params: EngineSignParams(flowId: "f1", toSign: Array("a.b".utf8), keyId: "client-auth", algorithm: "ES256")
        )

        XCTAssertEqual(signature, Data(repeating: 0x2a, count: 64))
        // The literal name must never reach the keystore: it is the ENGINE's
        // virtual name for the client-attestation key, and a literal lookup
        // would die "Key not found: client-auth" at the token step.
        XCTAssertEqual(keystore.signedKeyIds, ["instance-key-1"])
    }

    func testAnExplicitlyNamedKeyStillSignsWithThatKey() async throws {
        let keystore = RecordingProofKeystore()
        let w = wallet(keystore: keystore)

        _ = try await w.handleWmpProofSign(
            parentId: "f1",
            params: EngineSignParams(flowId: "f1", toSign: Array("a.b".utf8), keyId: "holder-key-9", algorithm: "ES256")
        )

        XCTAssertEqual(keystore.signedKeyIds, ["holder-key-9"])
    }
}
