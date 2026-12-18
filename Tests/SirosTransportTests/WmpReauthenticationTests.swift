// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosTransport

/// #277: an engine authentication refusal is a session-level REAUTH signal,
/// never a 30-second flow timeout.
final class WmpReauthenticationTests: XCTestCase {
    func testHttpAuthenticationStatusesAreDistinctFromSendFailures() {
        XCTAssertNil(TransportError.httpStatus(200))
        XCTAssertNil(TransportError.httpStatus(204))
        XCTAssertEqual(TransportError.httpStatus(401), .authenticationRequired)
        XCTAssertEqual(TransportError.httpStatus(403), .authenticationRequired)
        XCTAssertEqual(TransportError.httpStatus(500), .sendFailed("HTTP POST failed: 500"))
    }

    func testAuthenticationRefusalFailsTheRequestAndSignalsImmediately() async throws {
        actor Signal {
            private var continuation: CheckedContinuation<Void, Never>?
            private var fired = false
            func wait() async {
                if fired { return }
                await withCheckedContinuation { continuation = $0 }
            }
            func fire() {
                fired = true
                continuation?.resume()
                continuation = nil
            }
        }

        let transport = FakeTransport()
        transport.authenticationFailureMethod = WmpMethods.flowStart
        let session = WmpSession(transport: transport, config: WmpSessionConfig(requestTimeoutMs: 5_000))
        let signal = Signal()
        session.onAuthenticationRequired = { Task { await signal.fire() } }

        let request = Task {
            try await session.sendRequest(method: WmpMethods.flowStart, params: nil)
        }
        await signal.wait()

        do {
            _ = try await request.value
            XCTFail("an authentication refusal is not a successful answer")
        } catch {
            XCTAssertEqual(error as? TransportError, .authenticationRequired)
        }
    }
}
