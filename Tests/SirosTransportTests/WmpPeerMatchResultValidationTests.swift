// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosTransport

/// A `wmp.flow.complete` for a flow the peer recorded as `match` is validated
/// against the profile's match-result closed set (WMP OpenID4x Sections
/// 3.3.2/3.3.3, spec #30): the check is selected by the flow type RECORDED
/// for the flow id, never by members of the result — a completion of any
/// other recorded type that happens to carry `satisfiable` is delivered
/// untouched, and a match completion that omits `satisfiable` is refused
/// like any other. A non-conforming result is not delivered at all: the flow
/// ends as failed with a synthesized `wmp.flow.error` (-32602) that carries
/// neither the result nor the violation text (#344).
final class WmpPeerMatchResultValidationTests: XCTestCase {

    private final class MatchProfile: WmpProfile, WmpFlowHandler, @unchecked Sendable {
        let name = "matches"
        let capabilities: [String] = []
        let flowTypes: [String] = ["match", "sign"]

        private let lock = NSLock()
        private var _completes: [FlowCompleteParams] = []
        private var _errors: [FlowErrorParams] = []
        private var _started: [String] = []
        var completes: [FlowCompleteParams] { lock.lock(); defer { lock.unlock() }; return _completes }
        var errors: [FlowErrorParams] { lock.lock(); defer { lock.unlock() }; return _errors }
        var started: [String] { lock.lock(); defer { lock.unlock() }; return _started }

        func initialize(ctx: WmpPeerContext) {}
        func startFlow(params: FlowStartParams) async throws -> FlowStartResult {
            lock.lock(); _started.append(params.flowId); lock.unlock()
            return FlowStartResult(flowId: params.flowId, flowType: params.flowType)
        }
        func handleAction(params: FlowActionParams) async throws -> FlowActionResult {
            FlowActionResult(flowId: params.flowId)
        }
        func handleProgress(params: FlowProgressParams) async {}
        func handleComplete(params: FlowCompleteParams) async { lock.lock(); _completes.append(params); lock.unlock() }
        func handleError(params: FlowErrorParams) async { lock.lock(); _errors.append(params); lock.unlock() }
        func handleCancel(params: FlowCancelParams) async {}
    }

    private func connectedPeer() async throws -> (WmpPeer, FakeTransport, MatchProfile) {
        let transport = FakeTransport()
        let session = WmpSession(transport: transport, config: WmpSessionConfig(requestTimeoutMs: 2_000))
        let peer = WmpPeer(session: session)
        let profile = MatchProfile()
        peer.use(profile)
        let codec = WmpCodec()
        let connectTask = Task { try await peer.connect(authToken: "token") }
        let deadline = Date().addingTimeInterval(2)
        while transport.sentMessages.isEmpty {
            if Date() > deadline { throw XCTSkip("the create never went out") }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        let req = try codec.decodeRequest(transport.sentMessages.last!)
        transport.receiveFromServer(
            #"{"jsonrpc":"2.0","id":"\#(req.id!)","result":{"wmp":{"version":"0.1","session_id":"ses-1"},"resumption_token":"rt-1"}}"#.data(using: .utf8)!
        )
        try await connectTask.value
        return (peer, transport, profile)
    }

    /// The engine starts a `match` child flow on the wallet: the peer records
    /// its type and the query ids its start carried.
    private func startMatchFlow(on transport: FakeTransport, flowId: String, codec: WmpCodec) throws {
        transport.receiveFromServer(
            #"{"jsonrpc":"2.0","id":"start-\#(flowId)","method":"wmp.flow.start","params":{"wmp":{"version":"0.1","session_id":"ses-1"},"flow_type":"match","flow_id":"\#(flowId)","params":{"parent_flow_id":"parent-\#(flowId)","dcql_query":{"credentials":[{"id":"pid"}]}}}}"#.data(using: .utf8)!
        )
    }

    private func complete(_ transport: FakeTransport, flowId: String, resultJSON: String) {
        transport.receiveFromServer(
            #"{"jsonrpc":"2.0","method":"wmp.flow.complete","params":{"wmp":{"version":"0.1","session_id":"ses-1"},"flow_id":"\#(flowId)","result":\#(resultJSON)}}"#.data(using: .utf8)!
        )
    }

    private func waitUntil(_ condition: @escaping () -> Bool) async {
        let deadline = Date().addingTimeInterval(30)
        while !condition() {
            if Date() > deadline { return }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
    }

    // MARK: - the closed set, selected by the recorded flow type

    func testAConformingMatchResultIsDelivered() async throws {
        let (_, transport, profile) = try await connectedPeer()
        try startMatchFlow(on: transport, flowId: "f-1", codec: WmpCodec())
        await waitUntil { profile.started.contains("f-1") }
        complete(transport, flowId: "f-1", resultJSON: #"{"satisfiable":true,"satisfiable_query_ids":["pid"]}"#)
        await waitUntil { !profile.completes.isEmpty }
        XCTAssertEqual(profile.completes.count, 1, "the conforming result is delivered exactly once")
        XCTAssertEqual(profile.errors.count, 0)
    }

    func testANonConformingMatchResultIsRefusedAndNeverDelivered() async throws {
        let (_, transport, profile) = try await connectedPeer()
        try startMatchFlow(on: transport, flowId: "f-2", codec: WmpCodec())
        await waitUntil { profile.started.contains("f-2") }
        // The legacy matches[] shape (the vector the conformance suite
        // refuses): a member outside the three-member closed set.
        complete(transport, flowId: "f-2", resultJSON:
            #"{"satisfiable":true,"matches":[{"credential_query_id":"pid","credential_id":"cred-9f2a","vct":"urn:eudi:pid:1"}]}"#
        )
        await waitUntil { !profile.errors.isEmpty }
        XCTAssertEqual(profile.completes.count, 0, "a non-conforming result is not delivered")
        XCTAssertEqual(profile.errors.count, 1)
        XCTAssertEqual(profile.errors.first?.code, "-32602")
        XCTAssertEqual(profile.errors.first?.message, "Non-conforming flow result")
        XCTAssertNil(profile.errors.first?.data, "the refusal carries neither the result nor the violation text")
    }

    func testAMatchResultThatOmitsSatisfiableIsRefusedLikeAnyOther() async throws {
        let (_, transport, profile) = try await connectedPeer()
        try startMatchFlow(on: transport, flowId: "f-3", codec: WmpCodec())
        await waitUntil { profile.started.contains("f-3") }
        // Spec #30: never by the presence of `satisfiable` — a result without
        // it is refused, not mistaken for some other flow type's result.
        complete(transport, flowId: "f-3", resultJSON: #"{"satisfiable_query_ids":["pid"]}"#)
        await waitUntil { !profile.errors.isEmpty }
        XCTAssertEqual(profile.completes.count, 0)
        XCTAssertEqual(profile.errors.count, 1)
    }

    func testASatisfiableQueryIdThatIsNotAnIdOfTheQueryIsRefused() async throws {
        let (_, transport, profile) = try await connectedPeer()
        try startMatchFlow(on: transport, flowId: "f-4", codec: WmpCodec())
        await waitUntil { profile.started.contains("f-4") }
        complete(transport, flowId: "f-4", resultJSON: #"{"satisfiable":true,"satisfiable_query_ids":["other"]}"#)
        await waitUntil { !profile.errors.isEmpty }
        XCTAssertEqual(profile.completes.count, 0)
        XCTAssertEqual(profile.errors.count, 1)
    }

    func testTheRemovedSelectionHandleIsRefusedInAMatchResult() async throws {
        let (_, transport, profile) = try await connectedPeer()
        try startMatchFlow(on: transport, flowId: "f-5", codec: WmpCodec())
        await waitUntil { profile.started.contains("f-5") }
        complete(transport, flowId: "f-5", resultJSON:
            #"{"satisfiable":true,"selection_handle":"Zm9yLXRoZS13YWxsZXQtb25seQ"}"#
        )
        await waitUntil { !profile.errors.isEmpty }
        XCTAssertEqual(profile.completes.count, 0)
    }

    func testACompletionOfAnotherRecordedTypeCarryingSatisfiableIsDeliveredUntouched() async throws {
        let (_, transport, profile) = try await connectedPeer()
        // A `sign` child flow the engine starts: its completion carries
        // `satisfiable` (whatever an engine wrongly puts there), and it is NOT
        // judged by the match rules — the check is chosen by the flow type
        // recorded for the flow id, never by members of the result (spec #30).
        transport.receiveFromServer(
            #"{"jsonrpc":"2.0","id":"start-sign-1","method":"wmp.flow.start","params":{"wmp":{"version":"0.1","session_id":"ses-1"},"flow_type":"sign","flow_id":"s-1","params":{"action":"sign_presentation","nonce":"n","audience":"a"}}}"#.data(using: .utf8)!
        )
        await waitUntil { profile.started.contains("s-1") }
        complete(transport, flowId: "s-1", resultJSON: #"{"satisfiable":true,"vp_token":"t"}"#)
        await waitUntil { !profile.completes.isEmpty }
        XCTAssertEqual(profile.completes.count, 1, "the check is selected by the recorded flow type, never by the members")
        XCTAssertEqual(profile.errors.count, 0)
    }

    // MARK: - the dispatch answers per Core Section 3.8

    func testAnUnknownFlowTypeIsAnUnsupportedCapabilityWithTheFlowTypeNamed() async throws {
        let (_, transport, _) = try await connectedPeer()
        transport.receiveFromServer(
            #"{"jsonrpc":"2.0","id":"start-unknown","method":"wmp.flow.start","params":{"wmp":{"version":"0.1","session_id":"ses-1"},"flow_type":"no-such-flow","flow_id":"x-1"}}"#.data(using: .utf8)!
        )
        await waitUntil {
            transport.sentMessages.contains {
                String(decoding: $0, as: UTF8.self).contains("\"id\":\"start-unknown\"")
            }
        }
        let codec = WmpCodec()
        var error: JsonRpcError?
        for data in transport.sentMessages {
            guard let response = try? codec.decodeResponse(data), response.id == "start-unknown", let e = response.error else { continue }
            error = e
        }
        let answered = try XCTUnwrap(error, "an unknown flow type is answered, never silently dropped")
        // Core Section 3.8.1 item 2: never -32602, never -31006; the data
        // names the flow type as sent.
        XCTAssertEqual(answered.code, -31005)
        guard case .object_(let data)? = answered.data,
              case .string(let unsupported)? = data["unsupported"] else {
            return XCTFail("the data names the flow type as sent")
        }
        XCTAssertEqual(unsupported, "no-such-flow")
    }

    func testAnActionForAFlowThatWasNeverStartedIsInvalidParams() async throws {
        let (_, transport, _) = try await connectedPeer()
        transport.receiveFromServer(
            #"{"jsonrpc":"2.0","id":"action-1","method":"wmp.flow.action","params":{"wmp":{"version":"0.1","session_id":"ses-1"},"flow_id":"never-started","action":"select_credentials","params":{"consent":false}}}"#.data(using: .utf8)!
        )
        await waitUntil {
            transport.sentMessages.contains {
                String(decoding: $0, as: UTF8.self).contains("\"id\":\"action-1\"")
            }
        }
        let codec = WmpCodec()
        var error: JsonRpcError?
        for data in transport.sentMessages {
            guard let response = try? codec.decodeResponse(data), response.id == "action-1", let e = response.error else { continue }
            error = e
        }
        let answered = try XCTUnwrap(error, "an action for an ended flow is answered")
        XCTAssertEqual(answered.code, -32602)
        guard case .object_(let data)? = answered.data,
              case .string(let reason)? = data["reason"] else {
            return XCTFail("the data carries the reason")
        }
        XCTAssertEqual(reason, "flow has ended")
    }

    func testAnUnsupportedResolveTypeIsMethodNotFound() async throws {
        let (_, transport, _) = try await connectedPeer()
        transport.receiveFromServer(
            #"{"jsonrpc":"2.0","id":"resolve-1","method":"wmp.resolve","params":{"wmp":{"version":"0.1","session_id":"ses-1"},"type":"no-such-type","identifier":"i"}}"#.data(using: .utf8)!
        )
        await waitUntil {
            transport.sentMessages.contains {
                String(decoding: $0, as: UTF8.self).contains("\"id\":\"resolve-1\"")
            }
        }
        let codec = WmpCodec()
        var error: JsonRpcError?
        for data in transport.sentMessages {
            guard let response = try? codec.decodeResponse(data), response.id == "resolve-1", let e = response.error else { continue }
            error = e
        }
        let answered = try XCTUnwrap(error, "an unsupported resolve type is answered")
        XCTAssertEqual(answered.code, -32601)
    }
}
