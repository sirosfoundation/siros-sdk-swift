// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosTransport

/// #190 item 4: a flow_error must reach the wallet while its consent ask is
/// still pending; otherwise a cut-off leaves both the ask and flow hanging.
final class WmpPeerTerminalDispatchTests: XCTestCase {
    private actor Gate {
        private var continuation: CheckedContinuation<Void, Never>?
        private(set) var entered = false
        private(set) var events: [String] = []
        func wait() async {
            entered = true
            events.append("action-entered")
            await withCheckedContinuation { continuation = $0 }
            events.append("action-returned")
        }
        func release() { continuation?.resume(); continuation = nil }
        func error() { events.append("flow-error") }
    }

    private final class BlockingProfile: WmpProfile, WmpFlowHandler, @unchecked Sendable {
        let name = "blocking"
        let capabilities: [String] = []
        let flowTypes: [String] = ["blocking.flow"]
        let gate: Gate
        init(gate: Gate) { self.gate = gate }
        func initialize(ctx: WmpPeerContext) {}
        func startFlow(params: FlowStartParams) async throws -> FlowStartResult {
            FlowStartResult(flowId: params.flowId, flowType: params.flowType)
        }
        func handleAction(params: FlowActionParams) async throws -> FlowActionResult {
            await gate.wait()
            return FlowActionResult(flowId: params.flowId)
        }
        func handleProgress(params: FlowProgressParams) async {}
        func handleComplete(params: FlowCompleteParams) async {}
        func handleError(params: FlowErrorParams) async { await gate.error() }
        func handleCancel(params: FlowCancelParams) async {}
    }

    func testFlowErrorDispatchesWhileAnActionIsPending() async throws {
        let transport = FakeTransport()
        let session = WmpSession(transport: transport, config: WmpSessionConfig(requestTimeoutMs: 2_000))
        let peer = WmpPeer(session: session)
        let gate = Gate()
        peer.use(BlockingProfile(gate: gate))

        let connecting = Task { try await peer.connect(authToken: "token") }
        for _ in 0..<200 where transport.sentMessages.isEmpty { try await Task.sleep(nanoseconds: 10_000_000) }
        let create = try XCTUnwrap(transport.sentMessages.last)
        let request = try WmpCodec().decodeRequest(create)
        transport.receiveFromServer(Data(
            #"{"jsonrpc":"2.0","id":"\#(try XCTUnwrap(request.id))","result":{"wmp":{"version":"0.1","session_id":"ses-1"},"resumption_token":"rt"}}"#.utf8
        ))
        try await connecting.value

        transport.receiveFromServer(Data(
            #"{"jsonrpc":"2.0","method":"wmp.flow.start","params":{"wmp":{"version":"0.1","session_id":"ses-1"},"flow_type":"blocking.flow","flow_id":"f-1"}}"#.utf8
        ))
        transport.receiveFromServer(Data(
            #"{"jsonrpc":"2.0","method":"wmp.flow.action","params":{"wmp":{"version":"0.1","session_id":"ses-1"},"flow_id":"f-1","action":"consent","params":{}}}"#.utf8
        ))
        for _ in 0..<200 where await !gate.entered { try await Task.sleep(nanoseconds: 10_000_000) }
        let entered = await gate.entered
        XCTAssertTrue(entered)

        transport.receiveFromServer(Data(
            #"{"jsonrpc":"2.0","method":"wmp.flow.error","params":{"wmp":{"version":"0.1","session_id":"ses-1"},"flow_id":"f-1","code":"cut-off","message":"session ended"}}"#.utf8
        ))
        for _ in 0..<200 where await !gate.events.contains("flow-error") { try await Task.sleep(nanoseconds: 10_000_000) }
        await gate.release()
        for _ in 0..<200 where await !gate.events.contains("action-returned") { try await Task.sleep(nanoseconds: 10_000_000) }

        let events = await gate.events
        XCTAssertEqual(events, ["action-entered", "flow-error", "action-returned"])
    }
}
