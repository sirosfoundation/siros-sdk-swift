// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

// The retry-once transport test for the AS client — the Kotlin twin's fix
// (siros-sdk-kotlin #472), the live finding of 2026-12-09: a delete flow's
// first token mint failed with the request never reaching the AS (the
// *.fly.dev DNS/TLS flake on the device's network; the AS's logs carried no
// request at all), the retry seconds later worked. The transport failure
// class must be absorbed by ONE retry before surfacing — the invariant:
// every POST this client makes to the AS is idempotent (the mints issue
// fresh tokens, the login steps replay), and the transport failures almost
// always mean the request never left. Pinned: the first transport failure
// is absorbed and the mint succeeds on the second attempt; and the AS's
// own HTTP error codes are NOT retried — the session-dead family surfaces
// immediately (the handleAsTokenFailure contract).

import XCTest
@testable import SirosAuth
import SirosCredentials

final class AuthServerClientRetryTests: XCTestCase {

    /// An httpFn that throws once on the first call, then delegates.
    private final class FlakeOnce: @unchecked Sendable {
        private let lock = NSLock()
        private var _calls = 0
        var calls: Int { lock.lock(); defer { lock.unlock() }; return _calls }
        private let delegate: MockHttpServer

        init(_ delegate: MockHttpServer) { self.delegate = delegate }

        var fn: (String, URL, [String: String], Data?) async throws -> Data {
            let d = delegate
            return { [self] method, url, headers, body in
                lock.lock()
                _calls += 1
                let first = _calls == 1
                lock.unlock()
                if first {
                    throw URLError(.cannotConnectToHost)
                }
                return try await d.httpFunction(method, url, headers, body)
            }
        }
    }

    private func buildJwt(_ payload: String) -> String {
        let header = Data(#"{"alg":"RS256","typ":"JWT"}"#.utf8)
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        let body = Data(payload.utf8)
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        let sig = Data("fake".utf8)
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "\(header).\(body).\(sig)"
    }

    func testTransportFailureIsRetriedOnceAndTheMintSucceeds() async throws {
        let mock = MockHttpServer()
        let flake = FlakeOnce(mock)
        let exp = Int(Date().timeIntervalSince1970) + 3600
        let jwt = buildJwt(#"{"sub":"u","aud":"wallet-backend","tenant_id":"t1","tac":"rwl","exp":\#(exp)}"#)
        mock.enqueue("""
        {"access_token":"\(jwt)","token_type":"Bearer","expires_in":3600}
        """)
        let client = AuthServerClient(
            baseUrl: "https://auth.example.com",
            tenantId: "test-tenant",
            httpFn: flake.fn)

        let token = try await client.requestAccessToken(aud: "wallet-backend", tac: "rwl")

        XCTAssertEqual(token.aud, "wallet-backend")
        XCTAssertEqual(2, flake.calls, "exactly two transport attempts: the flake and the pass")
        XCTAssertEqual(1, mock.requests.count, "the retry reached the server exactly once")
    }

    func testTheAS401IsNotRetried() async throws {
        let mock = MockHttpServer()
        mock.enqueueFailure(code: 401, body: #"{"error":"auth_failed"}"#)
        let client = AuthServerClient(
            baseUrl: "https://auth.example.com",
            tenantId: "test-tenant",
            httpFn: mock.httpFunction)

        do {
            _ = try await client.requestAccessToken(aud: "wallet-backend", tac: "rwl")
            XCTFail("the 401 must surface")
        } catch let error as SirosError {
            if case .backendApi(let code, _, _) = error {
                XCTAssertEqual(401, code)
            } else {
                XCTFail("the backendApi shape expected, got \(error)")
            }
        }
        XCTAssertEqual(1, mock.requests.count, "the HTTP refusal is never replayed")
    }
}
