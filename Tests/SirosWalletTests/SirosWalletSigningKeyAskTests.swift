// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import SirosAuth
import SirosCredentials
import SirosKeystore
import SirosTransport
@testable import SirosWallet

/// #358 (part of siros-wallet-core #270's algorithm-agility review): the
/// `signing_key` ask's own members drive the keystore's key selection -
/// `algorithm` (the engine negotiated ES384) must reach the keystore so an
/// ES384 ask answers a P-384 key, never the P-256 default, and `fresh` (the
/// OID4VCI batch rule) must reach it so each credential of a batch binds to
/// its own key instead of sharing (and being linked by) one.
final class SirosWalletSigningKeyAskTests: XCTestCase {

    // MARK: - Fixtures

    private final class StubAuthProvider: AuthProvider {
        struct NotImplemented: Error {}
        func register(options: RegisterOptions) async throws -> RegisterResult { throw NotImplemented() }
        func authenticate(options: AuthenticateOptions) async throws -> AuthenticateResult { throw NotImplemented() }
        func getPrfOutput(credentialId: Data, salt: Data) async throws -> PrfOutput { throw NotImplemented() }
    }

    /// Records every ``publicKeyJwk(keyId:algorithm:fresh:)`` ask and answers
    /// from the script (the Nth ask gets the Nth answer).
    private final class ScriptedKeystore: KeystoreManager, @unchecked Sendable {
        struct Ask {
            let keyId: String?
            let algorithm: String?
            let fresh: Bool
        }
        private let mutex = NSLock()
        private var _asks: [Ask] = []
        var asks: [Ask] {
            mutex.lock(); defer { mutex.unlock() }
            return _asks
        }
        var answers: [(keyId: String, jwk: [String: String])] = []

        func publicKeyJwk(keyId: String?, algorithm: String?, fresh: Bool) async throws -> (keyId: String, jwk: [String: String])? {
            mutex.lock(); defer { mutex.unlock() }
            _asks.append(Ask(keyId: keyId, algorithm: algorithm, fresh: fresh))
            guard _asks.count <= answers.count else { return nil }
            return answers[_asks.count - 1]
        }

        var isUnlocked: Bool { false }
        func unlock(prfOutput: Data, encryptedContainer: Data, hkdfSalt: Data, hkdfInfo: Data) async throws {}
        func lock() {}
        func generateKey(algorithm: String) async throws -> String { "key" }
        func sign(keyId: String, payload: Data, algorithm: String) async throws -> Data { Data() }
        func generateProof(audience: String, nonce: String, freshKey: Bool) async throws -> String { "proof" }
        func signPresentation(nonce: String, audience: String, credentialIds: [Int64], kid: String?) async throws -> String { "" }
        func signVpToken(credential: String, disclosedClaims: [String]?, nonce: String, audience: String, kid: String?) async throws -> String { "" }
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

    private func wallet(keystore: KeystoreManager) -> SirosWallet {
        let config = WalletConfig(backendUrl: "https://backend.example.invalid", redirectUri: "https://wallet.example.invalid/cb")
        let wallet = SirosWallet(config: config, authProvider: StubAuthProvider(), keystore: keystore)
        XCTAssertNotNil(wallet, "wallet should initialise with an injected keystore on every platform")
        return wallet!
    }

    // MARK: - algorithm

    /// The engine negotiated ES384; the ask's algorithm reaches the keystore,
    /// and the P-384 key it selects is what the ask answers - not the P-256
    /// default the pre-#358 wallet published whatever the engine asked.
    func testAnEs384AskPublishesTheKeystoresP384KeyNotTheDefault() async throws {
        let keystore = ScriptedKeystore()
        keystore.answers = [(keyId: "p384-1", jwk: ["kty": "EC", "crv": "P-384", "kid": "p384-1"])]
        let wallet = wallet(keystore: keystore)

        let answer = try await wallet.handleWmpSigningKey(parentId: "p-1", keyId: nil, algorithm: "ES384", fresh: false)

        XCTAssertEqual("P-384", answer.jwk?["crv"]?.stringValue)
        XCTAssertEqual(1, keystore.asks.count)
        XCTAssertNil(keystore.asks.first?.keyId)
        XCTAssertEqual("ES384", keystore.asks.first?.algorithm)
        XCTAssertEqual(false, keystore.asks.first?.fresh)
    }

    /// A named key the keystore cannot answer (a key of another algorithm,
    /// a missing key) answers the ask with no JWK - the engine's bare proof
    /// header - never an invented substitute.
    func testAKeystoreRefusalAnswersNoJwkNotASubstitute() async throws {
        let keystore = ScriptedKeystore()
        let wallet = wallet(keystore: keystore)

        let answer = try await wallet.handleWmpSigningKey(parentId: "p-1", keyId: "p256-only", algorithm: "ES384", fresh: false)

        XCTAssertNil(answer.jwk)
        XCTAssertEqual(1, keystore.asks.count)
        XCTAssertEqual("p256-only", keystore.asks.first?.keyId)
    }

    // MARK: - fresh

    /// The OID4VCI batch rule (SDJWT-10.1): a fresh ask is a NEW key per
    /// credential - two asks of one batch never share a key, which is what
    /// would make the batch's credentials linkable.
    func testAFreshAskPublishesANewKeyPerCredential() async throws {
        let keystore = ScriptedKeystore()
        keystore.answers = [
            (keyId: "batch-1", jwk: ["kty": "EC", "crv": "P-384", "kid": "batch-1"]),
            (keyId: "batch-2", jwk: ["kty": "EC", "crv": "P-384", "kid": "batch-2"]),
        ]
        let wallet = wallet(keystore: keystore)

        let first = try await wallet.handleWmpSigningKey(parentId: "p-1", keyId: nil, algorithm: "ES384", fresh: true)
        let second = try await wallet.handleWmpSigningKey(parentId: "p-1", keyId: nil, algorithm: "ES384", fresh: true)

        XCTAssertEqual("batch-1", first.jwk?["kid"]?.stringValue)
        XCTAssertEqual("batch-2", second.jwk?["kid"]?.stringValue)
        XCTAssertNotEqual(first.jwk?["kid"]?.stringValue, second.jwk?["kid"]?.stringValue, "the two credentials of a batch must not share a key")
        XCTAssertEqual(2, keystore.asks.count)
        XCTAssertTrue(keystore.asks.allSatisfy { $0.fresh })
    }
}