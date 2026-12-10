// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosTransport

/// The `match` flow's `wmp.flow.complete` result (WMP OpenID4x profile Sections
/// 3.3.2/3.3.3 after spec #102 and spec #30): the closed set of THREE members
/// — `satisfiable`, `satisfiable_query_ids`, `code` — validated by the flow
/// type the CALLER recorded for the flow id, never by members of the result.
/// The refusal arms mirror go-wmp #82's `match_test.go` member for member
/// (the member sets).
final class FlowResultValidationTests: XCTestCase {

    private func result(_ members: [String: AnyCodable]) -> [String: AnyCodable] { members }

    func testTheSatisfiableShapesAreAccepted() throws {
        let plain = try MatchFlowResult.validate(result(["satisfiable": .bool(true)]))
        XCTAssertTrue(plain.satisfiable)
        XCTAssertNil(plain.satisfiableQueryIds)
        XCTAssertNil(plain.code)

        let full = try MatchFlowResult.validate(result([
            "satisfiable": .bool(true),
            "satisfiable_query_ids": .array([.string("pid"), .string("mdl")]),
        ]))
        XCTAssertEqual(full.satisfiableQueryIds, ["pid", "mdl"])

        let notSatisfiable = try MatchFlowResult.validate(result(["satisfiable": .bool(false), "code": .string("no_match")]))
        XCTAssertFalse(notSatisfiable.satisfiable)
        XCTAssertEqual(notSatisfiable.code, "no_match")

        let insufficient = try MatchFlowResult.validate(result([
            "satisfiable": .bool(false), "code": .string("insufficient"), "satisfiable_query_ids": .array([.string("pid")]),
        ]))
        XCTAssertEqual(insufficient.code, "insufficient")

        _ = try MatchFlowResult.validate(result(["satisfiable": .bool(false), "code": .string("error")]))
    }

    func testASatisfiableResultCarriesNoCodeAndAnUnsatisfiableOneMust() {
        XCTAssertThrowsError(try MatchFlowResult.validate(result([
            "satisfiable": .bool(true), "code": .string("no_match"),
        ])), "code is present exactly when satisfiable is false")
        XCTAssertThrowsError(try MatchFlowResult.validate(result(["satisfiable": .bool(false)])),
                             "code is required when satisfiable is false")
        XCTAssertThrowsError(try MatchFlowResult.validate(result(["satisfiable": .bool(false), "code": .string("other")])),
                             "code is one of no_match, insufficient, error")
    }

    func testSatisfiableIsARequiredBoolean() {
        XCTAssertThrowsError(try MatchFlowResult.validate(result(["satisfiable_query_ids": .array([.string("pid")])])),
                            "a result that omits satisfiable is refused like any other (spec #30)")
        XCTAssertThrowsError(try MatchFlowResult.validate(result([:])))
        XCTAssertThrowsError(try MatchFlowResult.validate(result(["satisfiable": .string("true")])))
        XCTAssertThrowsError(try MatchFlowResult.validate(result(["satisfiable": .int(1)])))
        XCTAssertThrowsError(try MatchFlowResult.validate(result(["satisfiable": .null_])))
        XCTAssertThrowsError(try MatchFlowResult.validate(nil), "a missing result is not an object")
    }

    func testTheRemovedSelectionHandleIsRefusedInEveryFormItWasEverSentIn() {
        let removedHandle = "Zm9yLXRoZS13YWxsZXQtb25seQ"
        for handle in [AnyCodable.string(removedHandle), .int(5), .null_,
                       .string(removedHandle + "=="), .string("abc"),
                       .string(removedHandle + "\n"), .string(removedHandle + "AAA")] {
            XCTAssertThrowsError(try MatchFlowResult.validate(result([
                "satisfiable": .bool(true), "selection_handle": handle,
            ])), "\(handle)") { error in
                XCTAssertTrue(error is MatchResultError)
            }
        }
    }

    func testNoCredentialDataOrFreeTextCanRideAlong() {
        // Section 3.3.3: nothing but the three members — no claim value or
        // name, no disclosure, no credential, no credential identifier, vct,
        // doctype, format, issuer, a count, or free text (including an error
        // message; `code` is the whole reason).
        let extras: [[String: AnyCodable]] = [
            ["claims": .object_(["family_name": .string("Svensson")])],
            ["available_claims": .array([.string("family_name")])],
            ["disclosures": .array([.string("WyJzYWx0Il0=")])],
            ["credentials": .array([.object_([:])])],
            ["matches": .array([.object_(["credential_query_id": .string("pid")])])],
            ["vct": .string("urn:eudi:pid:1")],
            ["format": .string("dc+sd-jwt")],
            ["issuer": .string("https://issuer.example.com")],
            ["count": .int(1)],
            ["reason": .string("nothing matched")],
        ]
        for extra in extras {
            var members: [String: AnyCodable] = ["satisfiable": .bool(true)]
            for (k, v) in extra { members[k] = v }
            XCTAssertThrowsError(try MatchFlowResult.validate(result(members)), "\(extra)") { error in
                XCTAssertTrue(error is MatchResultError)
                // The refusal names a member or a rule, never a value from the
                // result: the refused members carry credential data.
                let detail = (error as? MatchResultError)?.detail ?? ""
                XCTAssertFalse(detail.contains("Svensson") || detail.contains("family_name"))
            }
        }
    }

    func testSatisfiableQueryIdsAreUniqueStringsFromTheQuery() throws {
        XCTAssertThrowsError(try MatchFlowResult.validate(result([
            "satisfiable": .bool(true), "satisfiable_query_ids": .int(1),
        ])), "an array")
        XCTAssertThrowsError(try MatchFlowResult.validate(result([
            "satisfiable": .bool(true), "satisfiable_query_ids": .array([.int(1)]),
        ])), "strings")
        XCTAssertThrowsError(try MatchFlowResult.validate(result([
            "satisfiable": .bool(true), "satisfiable_query_ids": .array([.null_]),
        ])), "no null elements")
        XCTAssertThrowsError(try MatchFlowResult.validate(result([
            "satisfiable": .bool(true), "satisfiable_query_ids": .array([.string("pid"), .string("pid")]),
        ])), "no repeats")
        XCTAssertThrowsError(try MatchFlowResult.validate(result([
            "satisfiable": .bool(true), "satisfiable_query_ids": .array([.string("other")]),
        ]), queryIds: ["pid"]), "each element is an id of the query the start carried")

        // An unknown query context (nil) leaves the ids to the orchestrator,
        // which holds the query.
        _ = try MatchFlowResult.validate(result([
            "satisfiable": .bool(true), "satisfiable_query_ids": .array([.string("pid")]),
        ]))
    }

    func testTheDcqlQueryIdsHelperSkipsEntriesWithoutAStringId() {
        XCTAssertEqual(dcqlQueryIds(nil), [])
        XCTAssertEqual(dcqlQueryIds([:]), [])
        let query: [String: AnyCodable] = [
            "credentials": .array([
                .object_(["id": .string("pid")]),
                .object_(["format": .string("dc+sd-jwt")]),
                .string("not-an-object"),
                .object_(["id": .int(7)]),
                .object_(["id": .string("mdl")]),
            ]),
        ]
        XCTAssertEqual(dcqlQueryIds(query), ["pid", "mdl"])
    }

    func testTheClosedSetIsTheThreeMembers() {
        XCTAssertEqual(MatchFlowResult.closedSet, ["satisfiable", "satisfiable_query_ids", "code"])
        XCTAssertEqual(MatchFlowResult.codes, ["no_match", "insufficient", "error"])
    }
}
