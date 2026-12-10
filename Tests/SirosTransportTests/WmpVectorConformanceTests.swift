// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosTransport

/// The shared WMP test vectors this SDK consumes (WMP OpenID4x profile
/// Sections 3.2.3.1, 3.3.2/3.3.3 and WMP Core Section 5.1 — the December 2026
/// spec triage, wmp PRs #97-#102), run exactly as the spec's own harness
/// (wmp `tests/test_vectors.py`) judges them: a `must_refuse` vector must be
/// refused by the SDK's validator, every other consumed vector must pass.
/// The vector files are VERBATIM copies of sirosfoundation/wmp's `vectors/` —
/// see `wmp-vectors/PROVENANCE.txt`; they are never edited here, so a vector
/// this suite fails on is a real divergence from the protocol, not a fixture
/// drift (#344).
final class WmpVectorConformanceTests: XCTestCase {

    // MARK: - the vendored vectors

    private func vectors(_ name: String) throws -> [[String: AnyCodable]] {
        let url = try XCTUnwrap(
            Bundle.module.url(forResource: (name as NSString).deletingPathExtension, withExtension: "json", subdirectory: "wmp-vectors"),
            "wmp-vectors/\(name) not found in the test bundle"
        )
        let data = try Data(contentsOf: url)
        let raw = try JSONSerialization.jsonObject(with: data)
        guard case .array(let entries) = AnyCodable(raw) else {
            throw XCTSkip("wmp-vectors/\(name) is not a vector array")
        }
        return entries.compactMap {
            guard case .object_(let vector) = $0 else { return nil }
            return vector
        }
    }

    private func members(_ value: AnyCodable?) -> [String: AnyCodable]? {
        guard case .object_(let members)? = value else { return nil }
        return members
    }

    private func message(_ value: AnyCodable?) -> [String: AnyCodable]? { members(value) }

    /// A vector's `input`: one message for most, a step list for the multi-step
    /// ones (e.g. `flow-match-satisfiable`).
    private func messages(of vector: [String: AnyCodable]) -> [[String: AnyCodable]] {
        guard let input = vector["input"] else { return [] }
        switch input {
        case .object_:
            return [message(input)].compactMap { $0 }
        case .array(let steps):
            return steps.compactMap { members(members($0)?["message"]) }
        default:
            return []
        }
    }

    private func refused(_ vector: [String: AnyCodable]) -> Bool {
        vector["must_refuse"] != nil
    }

    // MARK: - match flow results (openid4x 3.3.2, 3.3.3; spec #30 and #102)

    /// The result of the `wmp.flow.complete` a vector ends its flow with, if it
    /// has one.
    private func completedResult(of vector: [String: AnyCodable]) -> [String: AnyCodable]? {
        let completes = messages(of: vector).filter {
            guard case .string(let method)? = $0["method"] else { return false }
            return method == "wmp.flow.complete"
        }
        return completes.last.flatMap { members(members($0["params"])?["result"]) }
    }

    func testEveryMatchResultVectorPassesOrIsRefusedAsTheVectorSays() throws {
        let matchVectors = try vectors("flow-lifecycle.json").filter {
            guard case .string(let id)? = $0["id"] else { return false }
            return id.hasPrefix("flow-match-")
        }
        XCTAssertGreaterThanOrEqual(matchVectors.count, 10, "the bundled vectors carry the match results")
        var refusedCount = 0
        for vector in matchVectors {
            guard case .string(let id)? = vector["id"] else {
                XCTFail("a match vector carries no id")
                continue
            }
            let result = try XCTUnwrap(completedResult(of: vector), "\(id): the vector completes no match flow")
            if refused(vector) {
                refusedCount += 1
                do {
                    _ = try MatchFlowResult.validate(result)
                    XCTFail("\(id): the vector must be refused")
                } catch {
                    // The refusal names a member or a rule, never a value from
                    // the result; the vectors carry credential data in their
                    // refused members, so nothing of them may surface.
                    let detail = (error as? MatchResultError)?.detail ?? String(describing: error)
                    XCTAssertFalse(detail.contains("Svensson"), "the refusal must not echo a refused member")
                }
            } else {
                _ = try MatchFlowResult.validate(result)
            }
        }
        XCTAssertGreaterThanOrEqual(refusedCount, 10, "the match-refusal vectors are all here")
    }

    // MARK: - select_credentials action params (openid4x 3.2.3.1; spec #102)

    func testEverySelectCredentialsVectorPassesOrIsRefusedAsTheVectorSays() throws {
        let selectionVectors = try vectors("flow-lifecycle.json").filter {
            guard case .string(let id)? = $0["id"] else { return false }
            return id.hasPrefix("flow-select-credentials-")
        }
        XCTAssertGreaterThanOrEqual(selectionVectors.count, 10, "the bundled vectors carry the select_credentials cases")
        var refusedCount = 0
        var acceptedCount = 0
        for vector in selectionVectors {
            guard case .string(let id)? = vector["id"] else {
                XCTFail("a select_credentials vector carries no id")
                continue
            }
            let params = members(members(members(vector["input"])?["params"])?["params"])
            if refused(vector) {
                refusedCount += 1
                do {
                    _ = try SelectCredentials.validate(params)
                    XCTFail("\(id): the vector must be refused")
                } catch {
                    // The refusal names a member or a rule, never a value: the
                    // refused vectors carry credential ids, claims and handles.
                    let detail = (error as? SelectCredentialsError)?.detail ?? String(describing: error)
                    XCTAssertFalse(detail.contains("cred-001") || detail.contains("Anna"), "the refusal must not echo a refused member")
                }
            } else {
                let decision = try SelectCredentials.validate(params)
                acceptedCount += 1
                if id.hasSuffix("-decline") {
                    XCTAssertFalse(decision.consent, "the decline consents to nothing")
                    XCTAssertTrue(decision.selections.isEmpty, "the decline names no query")
                } else {
                    XCTAssertTrue(decision.consent, "the consent names the verifier's own query id")
                    XCTAssertEqual(decision.selections, [SelectCredentials.Selection(queryId: "pid")], "\(id)")
                }
            }
        }
        XCTAssertGreaterThanOrEqual(refusedCount, 9, "the refusal vectors are all here (selection_handle among them)")
        XCTAssertGreaterThanOrEqual(acceptedCount, 2, "the consenting shapes are accepted")
    }

    func testTheRefusedSelectionHandleVectorNamesTheRemovedMember() throws {
        let vector = try XCTUnwrap(
            vectors("flow-lifecycle.json").first {
                guard case .string(let id)? = $0["id"] else { return false }
                return id == "flow-select-credentials-refused-selection-handle"
            },
            "the bundled vectors carry the refused-selection-handle case"
        )
        // The selection carries the member spec #102 removed: an unknown member
        // of the {query_id} closed set, refused whatever form it arrives in.
        let rawSelections = members(members(members(vector["input"])?["params"])?["params"])?["selections"]
        let selection: [String: AnyCodable]
        guard case .array(let list)? = rawSelections,
              let first = list.first,
              case .object_(let firstSelection) = first else {
            return XCTFail("the vector's selections carry no element")
        }
        selection = firstSelection
        XCTAssertNotNil(selection["selection_handle"], "the vector's selection carries a selection_handle")
        let params = members(members(members(vector["input"])?["params"])?["params"])
        XCTAssertThrowsError(try SelectCredentials.validate(params)) { error in
            XCTAssertTrue(error is SelectCredentialsError, "the removed member is refused as an unknown member")
        }
    }

    // MARK: - the deliver errors (WMP Core 5.1; spec #29)

    func testADeliverToAnOrchestratorThatNegotiatedNoMessagingIs31005Not31008() throws {
        let vector = try XCTUnwrap(
            vectors("errors.json").first {
                guard case .string(let id)? = $0["id"] else { return false }
                return id == "error-deliver-to-orchestrator-no-participant"
            }
        )
        let error = try XCTUnwrap(members(members(vector["expected_error"])?["error"]))
        guard case .int(let code)? = error["code"] else { return XCTFail("the vector's error carries no code") }
        XCTAssertEqual(code, -31005, "the new error shape from the responder")
        guard case .object_(let data)? = error["data"],
              case .string(let unsupported)? = data["unsupported"] else {
            return XCTFail("the vector's error data names no unsupported member")
        }
        XCTAssertEqual(unsupported, "messaging", "the unsupported member names the capability")
        // The client recognizes it apart from -31008 (Core Section 5.1).
        let refusal = WmpDeliverErrors.classify(JsonRpcError(
            code: code,
            message: (error["message"]?.stringValue ?? ""),
            data: error["data"]
        ))
        XCTAssertEqual(refusal, .messagingNotSupported)
    }

    func testADeliverToASessionThatNegotiatedMessagingAndHasNoRecipientIs31008() throws {
        let vector = try XCTUnwrap(
            vectors("errors.json").first {
                guard case .string(let id)? = $0["id"] else { return false }
                return id == "error-deliver-to-orchestrator-no-recipient"
            }
        )
        let error = try XCTUnwrap(members(members(vector["expected_error"])?["error"]))
        guard case .int(let code)? = error["code"] else { return XCTFail("the vector's error carries no code") }
        XCTAssertEqual(code, -31008)
        let refusal = WmpDeliverErrors.classify(JsonRpcError(
            code: code,
            message: error["message"]?.stringValue ?? ""
        ))
        XCTAssertEqual(refusal, .noRecipient)
    }

    func testADeliveredAnswerCarriesNoRefusal() {
        XCTAssertNil(WmpDeliverErrors.classify(nil))
    }
}
