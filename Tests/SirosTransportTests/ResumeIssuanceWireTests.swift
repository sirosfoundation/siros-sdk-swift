// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import SirosTransport

/// The legacy stateless resume's wire shape (the state-mismatch report,
/// 2026-12-03; Kotlin #461's twin): after the OAuth browser round-trip,
/// `resumeIssuance` sends a fresh `flow_start` that MUST carry the
/// redirect's `state` (the backend compares it against the original
/// transaction's — go-wallet-backend's CSRF check since 2026-11-13) and
/// the `iss` (RFC 9207) when the redirect carried one. The old resume
/// dropped both; an empty state answered AUTHORIZATION_FAILED "state
/// parameter mismatch (possible CSRF)" within a second.
final class ResumeIssuanceWireTests: XCTestCase {

    /// Fake socket: every sent frame lands in `sent`; the receive loop
    /// suspends until the test delivers the handshake (or fails it).
    final class FakeSocket: EngineSocket, @unchecked Sendable {
        private let lock = NSLock()
        private var _sent: [String] = []
        var sent: [String] { lock.lock(); defer { lock.unlock(); }; return _sent }
        private var _running = true
        private let frames: AsyncThrowingStream<URLSessionWebSocketTask.Message, Error>
        private let continuation: AsyncThrowingStream<URLSessionWebSocketTask.Message, Error>.Continuation
        private var iterator: AsyncThrowingStream<URLSessionWebSocketTask.Message, Error>.AsyncIterator

        init() {
            var c: AsyncThrowingStream<URLSessionWebSocketTask.Message, Error>.Continuation!
            frames = AsyncThrowingStream { c = $0 }
            continuation = c
            iterator = frames.makeAsyncIterator()
        }

        var isRunning: Bool { lock.lock(); defer { lock.unlock(); }; return _running }
        func resume() {}
        func cancel(closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
            lock.lock(); _running = false; lock.unlock()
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

        /// The server's handshake answer.
        func deliverHandshake() {
            continuation.yield(.string(#"{"type":"handshake_complete","session_id":"s1","capabilities":[]}"#))
        }
        func fail() { continuation.finish(throwing: CocoaError(.userActivityConnectionUnavailable)) }
    }

    private var made: [FakeSocket] = []

    override func setUp() { made = [] }

    private func makeSession() -> WalletEngineSession {
        WalletEngineSession(
            baseUrl: "https://wallet.example.com",
            tenantId: "t",
            socketFactory: { _ in
                let s = FakeSocket()
                self.made.append(s)
                return s
            }
        )
    }

    func testTheStatelessResumeCarriesStateAndIssOnTheWire() async {
        let session = makeSession()
        session.connect(appToken: "tok")
        // Let the socket's receive loop start, then answer the handshake so
        // the session is live for the send.
        while made.isEmpty { await Task.yield() }
        made[0].deliverHandshake()
        await settle()
        XCTAssertEqual(session.currentState, .connected)

        session.resumeIssuance(
            offer: "{\"credential_issuer\":\"https://issuer.example.com\"}",
            redirectUri: "siros://callback",
            authCode: "auth-code-xyz",
            codeVerifier: "verifier-abc",
            authorizationContext: "ctx-jwt",
            state: "state-from-url",
            iss: "https://issuer.example.com-as"
        )
        await settle()

        XCTAssertEqual(made[0].sent.count, 2, "the handshake then the resume flow_start")
        let resume = made[0].sent.last!
        XCTAssertTrue(resume.contains("\"auth_code\":\"auth-code-xyz\""), "the resume flow_start")
        XCTAssertTrue(resume.contains("\"state\":\"state-from-url\""),
                      "the redirect's state rides the stateless resume - the backend's CSRF check reads it")
        XCTAssertTrue(resume.contains("\"iss\":"), "the RFC 9207 iss rides the resume")
        XCTAssertTrue(resume.contains("issuer.example.com-as"), "the iss value is the redirect's own")
        made[0].fail()
    }

    private func settle() async {
        try? await Task.sleep(nanoseconds: 80_000_000)
    }
}
