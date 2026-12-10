// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosTransport

/// A `wmp.flow.complete` for a flow the peer recorded as `match` is validated
/// against the profile's match-result closed set (WMP OpenID4x Sections
/// 3.3.2/3.3.3, spec #30): the check is selected by the flow type RECORDED for
/// the flow id, never by members of the result — a completion of any other
/// recorded type that happens to carry `satisfiable` is delivered untouched,
/// and a match completion that omits `satisfiable` is refused like any
/// other. A non-conforming result is not delivered at all: the flow ends as
/// failed with a synthesized `wmp.flow.error` (-32602) that carries neither
/// the result nor the violation text (#344).
///
/// The messages are driven through ``WmpPeer/dispatch(_:)`` directly, one at a
/// time: the dispatch loop's own scheduling (starvable for tens of seconds by
/// a loaded parallel test process, without anything being wrong) is not what
/// these tests are about.
final class WmpPeerMatchResultValidationTests: XCTestCase {

    private final class MatchProfile: WmpProfile, WmpFlowHandler, @unchecked Sendable {
        let name = "matches"
        let capabilities: [String] = []
        let flowTypes: [String] = ["match", "sign"]

        private let lock = NSLock()
        private var _completes: [FlowCompleteParams] = []
        private var _errors: [FlowErrorParams] = []
        var completes: [FlowCompleteParams] { lock.lock(); defer { lock.unlock() }; return _completes }
        var errors: [FlowErrorParams] { lock.lock(); defer { lock.unlock() }; return _errors }

        func initialize(ctx: WmpPeerContext) {}
        func startFlow(params: FlowStartParams) async throws -> FlowStartResult {
            FlowStartResult(flowId: params.flowId, flowType: params.flowType)
        }
        func handleAction(params: FlowActionParams) async throws -> FlowActionResult {
            FlowActionResult(flowId: params.flowId)
        }
        func handleProgress(params: FlowProgressParams) async {}
        func handleComplete(params: FlowCompleteParams) async { lock.lock(); _completes.append(params); lock.unlock() }
        func handleError(params: FlowErrorParams) async { lock.lock(); _errors.append(params); lock.unlock() }
        func handleCancel(params: FlowCancelParams) async {}
    }

    private func connectedPeer() -> (WmpPeer, FakeTransport, MatchProfile) {
        let transport = FakeTransport()
        let session = WmpSession(transport: transport, config: WmpSessionConfig(requestTimeoutMs: 2_000))
        let peer = WmpPeer(session: session)
        let profile = MatchProfile()
        peer.use(profile)
        return (peer, transport, profile)
    }

    /// The raw `params` members of a decoded message, as the dispatch's own
    /// `decode` sees them.
    private func request(method: String, params: [String: AnyCodable], id: String? = nil) throws -> JsonRpcRequest {
        let request = JsonRpcRequest(id: id, method: method, params: params)
        // Round-trip through the codec so the decode inside dispatch sees the
        // exact wire shape a real frame carries.
        let data = try JSONEncoder().encode(AnyCodable.object_(params))
        let decoded = try JSONDecoder().decode([String: AnyCodable].self, from: data)
        return JsonRpcRequest(id: id, method: method, params: decoded)
    }

    private func wmpEnvelope(sessionId: String = "ses-1") -> [String: AnyCodable] {
        ["version": .string("0.1"), "session_id": .string(sessionId)]
    }

    /// The engine starts a `match` child flow on the wallet: the peer records
    /// its type and the query ids its start carried.
    private func startMatchFlow(on peer: WmpPeer, flowId: String) async throws {
        try await peer.dispatch(request(method: WmpMethods.flowStart, params: [
            "wmp": .object_(wmpEnvelope()),
            "flow_type": .string("match"),
            "flow_id": .string(flowId),
            "params": .object_([
                "parent_flow_id": .string("parent-\(flowId)"),
                "dcql_query": .object_(["credentials": .array([.object_(["id": .string("pid")])])]),
            ]),
        ], id: "start-\(flowId)"))
    }

    private func complete(_ peer: WmpPeer, flowId: String, result: [String: AnyCodable]) async throws {
        try await peer.dispatch(request(method: WmpMethods.flowComplete, params: [
            "wmp": .object_(wmpEnvelope()),
            "flow_id": .string(flowId),
            "result": .object_(result),
        ]))
    }

    private func errorResponses(in transport: FakeTransport, for id: String) throws -> [JsonRpcError] {
        let codec = WmpCodec()
        var errors: [JsonRpcError] = []
        for data in transport.sentMessages {
            guard let response = try? codec.decodeResponse(data), response.id == id, let error = response.error else { continue }
            errors.append(error)
        }
        return errors
    }

    // MARK: - the closed set, selected by the recorded flow type

    func testAConformingMatchResultIsDelivered() async throws {
        let (peer, transport, profile) = connectedPeer()
        try await startMatchFlow(on: peer, flowId: "f-1")
        try await complete(peer, flowId: "f-1", result: [
            "satisfiable": .bool(true), "satisfiable_query_ids": .array([.string("pid")]),
        ])
        XCTAssertEqual(profile.completes.count, 1, "the conforming result is delivered exactly once")
        XCTAssertEqual(profile.errors.count, 0)
        _ = transport   // sentMessages carries the start's response; nothing else to check
    }

    func testANonConformingMatchResultIsRefusedAndNeverDelivered() async throws {
        let (peer, _, profile) = connectedPeer()
        try await startMatchFlow(on: peer, flowId: "f-2")
        // The legacy matches[] shape (the vector the conformance suite
        // refuses): a member outside the three-member closed set.
        try await complete(peer, flowId: "f-2", result: [
            "satisfiable": .bool(true),
            "matches": .array([.object_(["credential_query_id": .string("pid"), "credential_id": .string("cred-9f2a"), "vct": .string("urn:eudi:pid:1")])]),
        ])
        XCTAssertEqual(profile.completes.count, 0, "a non-conforming result is not delivered")
        XCTAssertEqual(profile.errors.count, 1)
        XCTAssertEqual(profile.errors.first?.code, "-32602")
        XCTAssertEqual(profile.errors.first?.message, "Non-conforming flow result")
        XCTAssertNil(profile.errors.first?.data, "the refusal carries neither the result nor the violation text")
    }

    func testAMatchResultThatOmitsSatisfiableIsRefusedLikeAnyOther() async throws {
        let (peer, _, profile) = connectedPeer()
        try await startMatchFlow(on: peer, flowId: "f-3")
        // Spec #30: never by the presence of `satisfiable` — a result without
        // it is refused, not mistaken for some other flow type's result.
        try await complete(peer, flowId: "f-3", result: ["satisfiable_query_ids": .array([.string("pid")])])
        XCTAssertEqual(profile.completes.count, 0)
        XCTAssertEqual(profile.errors.count, 1)
    }

    func testASatisfiableQueryIdThatIsNotAnIdOfTheQueryIsRefused() async throws {
        let (peer, _, profile) = connectedPeer()
        try await startMatchFlow(on: peer, flowId: "f-4")
        try await complete(peer, flowId: "f-4", result: [
            "satisfiable": .bool(true), "satisfiable_query_ids": .array([.string("other")]),
        ])
        XCTAssertEqual(profile.completes.count, 0)
        XCTAssertEqual(profile.errors.count, 1)
    }

    func testTheRemovedSelectionHandleIsRefusedInAMatchResult() async throws {
        let (peer, _, profile) = connectedPeer()
        try await startMatchFlow(on: peer, flowId: "f-5")
        try await complete(peer, flowId: "f-5", result: [
            "satisfiable": .bool(true),
            "selection_handle": .string("Zm9yLXRoZS13YWxsZXQtb25seQ"),
        ])
        XCTAssertEqual(profile.completes.count, 0)
        XCTAssertEqual(profile.errors.count, 1)
    }

    func testACompletionOfAnotherRecordedTypeCarryingSatisfiableIsDeliveredUntouched() async throws {
        let (peer, _, profile) = connectedPeer()
        // A `sign` child flow the engine starts: its completion carries
        // `satisfiable` (whatever an engine wrongly puts there), and it is NOT
        // judged by the match rules — the check is chosen by the flow type
        // recorded for the flow id, never by members of the result (spec #30).
        try await peer.dispatch(request(method: WmpMethods.flowStart, params: [
            "wmp": .object_(wmpEnvelope()),
            "flow_type": .string("sign"),
            "flow_id": .string("s-1"),
            "params": .object_(["action": .string("sign_presentation"), "nonce": .string("n"), "audience": .string("a")]),
        ], id: "start-s-1"))
        try await complete(peer, flowId: "s-1", result: ["satisfiable": .bool(true), "vp_token": .string("t")])
        XCTAssertEqual(profile.completes.count, 1, "the check is selected by the recorded flow type, never by the members")
        XCTAssertEqual(profile.errors.count, 0)
    }

    // MARK: - the dispatch answers per Core Section 3.8

    func testAnUnknownFlowTypeIsAnUnsupportedCapabilityWithTheFlowTypeNamed() async throws {
        let (peer, transport, _) = connectedPeer()
        try await peer.dispatch(request(method: WmpMethods.flowStart, params: [
            "wmp": .object_(wmpEnvelope()),
            "flow_type": .string("no-such-flow"),
            "flow_id": .string("x-1"),
        ], id: "start-unknown"))
        // Core Section 3.8.1 item 2: an unknown flow type is an unsupported
        // capability — the receiver MUST NOT answer -32602 or -31006, and the
        // `data` names the flow type as sent (`{"unsupported": "<flow_type>"}`).
        let answered = try XCTUnwrap(errorResponses(in: transport, for: "start-unknown").first,
                                     "an unknown flow type is answered, never silently dropped")
        XCTAssertEqual(answered.code, -31005)
        guard case .object_(let data)? = answered.data,
              case .string(let unsupported)? = data["unsupported"] else {
            return XCTFail("the data names the flow type as sent")
        }
        XCTAssertEqual(unsupported, "no-such-flow")
    }

    func testAnActionForAFlowThatWasNeverStartedIsInvalidParams() async throws {
        let (peer, transport, _) = connectedPeer()
        try await peer.dispatch(request(method: WmpMethods.flowAction, params: [
            "wmp": .object_(wmpEnvelope()),
            "flow_id": .string("never-started"),
            "action": .string("select_credentials"),
            "params": .object_(["consent": .bool(false)]),
        ], id: "action-1"))
        // No active handler for the flow id: the flow was never started here
        // or has already ended. Invalid params, as the reference peers answer
        // it (wmp-js: `{"reason": "flow has ended"}`) — the WMP range has no
        // "flow not found" code, and this is not a capability question.
        let answered = try XCTUnwrap(errorResponses(in: transport, for: "action-1").first,
                                     "an action for an ended flow is answered")
        XCTAssertEqual(answered.code, -32602)
        guard case .object_(let data)? = answered.data,
              case .string(let reason)? = data["reason"] else {
            return XCTFail("the data carries the reason")
        }
        XCTAssertEqual(reason, "flow has ended")
    }

    func testAnUnsupportedResolveTypeIsMethodNotFound() async throws {
        let (peer, transport, _) = connectedPeer()
        try await peer.dispatch(request(method: WmpMethods.resolve, params: [
            "wmp": .object_(wmpEnvelope()),
            "type": .string("no-such-type"),
            "identifier": .string("i"),
        ], id: "resolve-1"))
        // No resolve handler for the type: method not found, as the reference
        // peers answer it (the WMP range has no resolve-error code of its own).
        let answered = try XCTUnwrap(errorResponses(in: transport, for: "resolve-1").first,
                                     "an unsupported resolve type is answered")
        XCTAssertEqual(answered.code, -32601)
    }
}
