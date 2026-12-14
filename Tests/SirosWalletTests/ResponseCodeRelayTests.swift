// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import Foundation
import SirosAuth
import SirosCredentials
import SirosKeystore
import SirosTransport
@testable import SirosWallet

/// The §14.2 relay (verifier-core #136's gate contract, wallet-core #138's
/// payload): a presentation completion carrying `response_code` fires BOTH
/// the completion and the out-of-band callback — the code's only source is
/// the verifier's answer, and the redirectUri it rides is the QR the
/// starting browser scans. A completion WITHOUT the code fires the relay
/// never. Runs on Linux too: the completion is driven directly through the
/// WMP handler seam.
final class ResponseCodeRelayTests: XCTestCase {

    private final class NoopAuthProvider: AuthProvider {
        struct NotImplemented: Error {}
        func register(options: RegisterOptions) async throws -> RegisterResult { throw NotImplemented() }
        func authenticate(options: AuthenticateOptions) async throws -> AuthenticateResult { throw NotImplemented() }
        func getPrfOutput(credentialId: Data, salt: Data) async throws -> PrfOutput { throw NotImplemented() }
    }

    private final class StubKeystoreManager: KeystoreManager, @unchecked Sendable {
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

    private final class RecordingListener: WalletEventListener, @unchecked Sendable {
        private let lock = NSLock()
        private(set) var completions: [(flowId: String, redirectUri: String?, matchedNothing: Bool)] = []
        private(set) var responseCodes: [(flowId: String, code: String, redirectUri: String?)] = []
        func onCredentialSelectionRequired(request: PresentationRequest) async -> [PresentationSelection] { [] }
        func onFlowComplete(flowId: String, redirectUri: String?, matchedNothing: Bool) {
            lock.lock(); completions.append((flowId, redirectUri, matchedNothing)); lock.unlock()
        }
        func onPresentationResponseCode(flowId: String, responseCode: String, redirectUri: String?) {
            lock.lock(); responseCodes.append((flowId, responseCode, redirectUri)); lock.unlock()
        }
    }

    private func makeWallet(listener: RecordingListener) -> SirosWallet {
        let config = WalletConfig(backendUrl: "https://example.invalid", credentialStore: InMemoryCredentialStore())
        let wallet = SirosWallet(config: config, authProvider: NoopAuthProvider(), keystore: StubKeystoreManager())!
        wallet.eventListener = listener
        wallet.setState(.ready(userId: "u", displayName: "U", credentials: []))
        return wallet
    }

    private func payload(_ json: String) -> AnyCodable? {
        guard let data = json.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) else { return nil }
        return AnyCodable(object)
    }

    func testAGatedPresentationsCompletionFiresBothTheCompletionAndTheRelay() async {
        let listener = RecordingListener()
        let wallet = makeWallet(listener: listener)
        let redirect = "https://verifier.example/vp/complete?response_code=Q09ERQ"
        await wallet.handleWmpFlowComplete(
            flowId: "flow-142",
            result: payload(#"{"redirect_uri":"\#(redirect)","response_code":"Q09ERQ"}"#)
        )
        XCTAssertEqual(listener.completions.count, 1, "the completion fires exactly once")
        XCTAssertEqual(listener.completions.first?.flowId, "flow-142")
        XCTAssertEqual(listener.completions.first?.redirectUri, redirect)
        XCTAssertEqual(listener.completions.first?.matchedNothing, false)
        XCTAssertEqual(listener.responseCodes.count, 1, "the §14.2 relay fires beside the completion")
        XCTAssertEqual(listener.responseCodes.first?.code, "Q09ERQ")
        XCTAssertEqual(listener.responseCodes.first?.redirectUri, redirect)
    }

    func testAnUngatedCompletionFiresTheRelayNever() async {
        let listener = RecordingListener()
        let wallet = makeWallet(listener: listener)
        await wallet.handleWmpFlowComplete(
            flowId: "flow-142-neg",
            result: payload(#"{"redirect_uri":"https://verifier.example/vp/complete"}"#)
        )
        XCTAssertEqual(listener.completions.count, 1)
        XCTAssertEqual(listener.responseCodes.count, 0, "no code carried: the relay fires never")
    }
}
