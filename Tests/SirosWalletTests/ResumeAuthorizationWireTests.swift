// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import SirosTransport
@testable import SirosWallet
@testable import SirosAuth
@testable import SirosKeystore
@testable import SirosCredentials

/// The legacy stateless resume, end to end through the wallet (the
/// state-mismatch report, 2026-12-03; Kotlin #461's twin — the codecov
/// review finding: every hook-based resume test short-circuits at the
/// send hook, so the wallet's own call construction was never executed).
/// `completeAuthorization` is driven against a REAL `WalletEngineSession`
/// over a fake socket — the outgoing `flow_start` is captured on the wire
/// and MUST carry the redirect's `state` (the backend's CSRF check reads
/// it) and its `iss` (RFC 9207).
final class ResumeAuthorizationWireTests: XCTestCase {

    final class FakeSocket: EngineSocket, @unchecked Sendable {
        private let lock = NSLock()
        private var _sent: [String] = []
        var sent: [String] { lock.lock(); defer { lock.unlock(); }; return _sent }
        private let frames: AsyncThrowingStream<URLSessionWebSocketTask.Message, Error>
        private let continuation: AsyncThrowingStream<URLSessionWebSocketTask.Message, Error>.Continuation
        private var iterator: AsyncThrowingStream<URLSessionWebSocketTask.Message, Error>.AsyncIterator

        init() {
            var c: AsyncThrowingStream<URLSessionWebSocketTask.Message, Error>.Continuation!
            frames = AsyncThrowingStream { c = $0 }
            continuation = c
            iterator = frames.makeAsyncIterator()
        }

        var isRunning: Bool { true }
        func resume() {}
        func cancel(closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
            continuation.finish(throwing: CocoaError(.userActivityConnectionUnavailable))
        }
        func sendText(_ text: String, completion: @escaping @Sendable (Error?) -> Void) {
            lock.lock(); _sent.append(text); lock.unlock()
            completion(nil)
        }
        func receiveMessage() async throws -> URLSessionWebSocketTask.Message {
            guard let next = try await iterator.next() else {
                throw CocoaError(.userActivityConnectionUnavailable)
            }
            return next
        }
        func sendPing(completion: @escaping @Sendable (Error?) -> Void) { completion(nil) }

        func deliverHandshake() {
            continuation.yield(.string(#"{"type":"handshake_complete","session_id":"s1","capabilities":[]}"#))
        }
    }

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

    private func makeConnectedWalletSession(socket: FakeSocket) -> WalletEngineSession {
        WalletEngineSession(
            baseUrl: "https://wallet.example.com",
            tenantId: "t",
            socketFactory: { _ in socket }
        )
    }

    func testCompleteAuthorizationDrivesTheLegacyResumeWithStateAndIssOnTheWire() async throws {
        let socket = FakeSocket()
        let session = makeConnectedWalletSession(socket: socket)
        session.connect(appToken: "tok")
        socket.deliverHandshake()
        try await waitFor(session.currentState == .connected, "the session connects")

        // The wallet with the socket-backed engine installed and a pending
        // authorization whose state matches the redirect's.
        let config = WalletConfig(backendUrl: "https://wallet.example.com", credentialStore: InMemoryCredentialStore())
        let wallet = SirosWallet(config: config, authProvider: NoopAuthProvider(), keystore: StubKeystoreManager())!
        wallet.engineSession = session
        wallet.lock.lock(); wallet.issuanceInFlight = true; let aEpoch = wallet.issuanceEpoch; wallet.lock.unlock()
        wallet.pendingAuthorizations["A"] = PendingAuthorization(
            offer: "{\"credential_issuer\":\"https://issuer.example.com\"}",
            credentialOfferUri: nil, redirectUri: "https://wallet/cb", codeVerifier: "verifier-abc",
            state: "state-from-url", authorizationContext: "ctx-jwt", startEpoch: aEpoch
        )
        // The hooks that keep the test off the network — but NO send hook:
        // the flow must reach the wallet's own resumeIssuance call.
        wallet.authorizationResumeTokenHook = { "tok" }
        wallet.authorizationResumeConnectHook = { (_: WalletEngineSession) in }

        wallet.completeAuthorization(flowId: "A", code: "auth-code-xyz", state: "state-from-url", iss: "https://as.example")
        try await waitFor(socket.sent.count > 1, "the resume flow_start goes out on the wire")

        let resume = socket.sent.last!
        XCTAssertTrue(resume.contains("\"auth_code\":\"auth-code-xyz\""), "the resume flow_start")
        XCTAssertTrue(resume.contains("\"state\":\"state-from-url\""),
                      "the redirect's state rides the wallet's stateless resume - the backend's CSRF check reads it")
        XCTAssertTrue(resume.contains("\"iss\":\"https:"), "the RFC 9207 iss rides the resume")
        XCTAssertTrue(resume.contains("as.example"), "the iss value is the redirect's own")
        XCTAssertNil(wallet.pendingAuthorizations["A"], "the pending context is consumed")
    }

    private func waitFor(_ condition: @autoclosure () -> Bool, _ what: String, timeout: TimeInterval = 3) async throws {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() { return }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTFail("timed out waiting for: \(what)")
    }
}
