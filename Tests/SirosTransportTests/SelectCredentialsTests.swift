// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosTransport

/// The `select_credentials` action params (WMP OpenID4x profile Section
/// 3.2.3.1 after spec #102): a closed set — `consent` and `selections` of
/// `{query_id}`, and nothing else. The refusal arms mirror go-wmp #82's
/// `select_credentials_test.go` member for member (the member sets; the
/// `flow-select-credentials-refused-selection-handle` vector's exact shape is
/// driven by the bundled vectors in `WmpVectorConformanceTests`).
final class SelectCredentialsTests: XCTestCase {

    private func sel(_ queryId: String) -> AnyCodable {
        .object_(["query_id": .string(queryId)])
    }

    private func params(_ members: [String: AnyCodable]) -> [String: AnyCodable] { members }

    // MARK: - the consenting shapes

    func testAConsentingDecisionCarriesTheQueryIdsAndNothingElse() throws {
        let decision = try SelectCredentials.validate(params([
            "consent": .bool(true),
            "selections": .array([sel("pid"), sel("mdl")]),
        ]))
        XCTAssertTrue(decision.consent)
        XCTAssertEqual(decision.selections, [
            SelectCredentials.Selection(queryId: "pid"),
            SelectCredentials.Selection(queryId: "mdl"),
        ])
    }

    func testADeclineCarriesNoSelections() throws {
        XCTAssertEqual(try SelectCredentials.validate(params(["consent": .bool(false)])),
                       SelectCredentials.Decision(consent: false))
        XCTAssertEqual(try SelectCredentials.validate(params(["consent": .bool(false), "selections": .array([])])),
                       SelectCredentials.Decision(consent: false))
    }

    func testAPresentationExchangeDescriptorIdIsAQueryId() throws {
        // A Presentation Exchange descriptor id is an arbitrary string; only
        // the form check applies (1 to 256 code points, no whitespace or
        // control characters).
        _ = try SelectCredentials.validate(params([
            "consent": .bool(true),
            "selections": .array([sel("id:with/odd.chars~")]),
        ]))
    }

    // MARK: - the refusals (the closed set)

    func testTheOldShapeIsRefused() {
        // The pre-redesign shape: credential_id plus disclosed_claims, no
        // query_id. Breaking change from earlier drafts — senders of the old
        // shape are refused.
        XCTAssertThrowsError(try SelectCredentials.validate(params([
            "consent": .bool(true),
            "selections": .array([.object_([
                "credential_id": .string("cred-001"),
                "disclosed_claims": .array([.string("given_name")]),
            ])]),
        ]))) { XCTAssertTrue($0 is SelectCredentialsError) }
    }

    func testAStraySelectionHandleIsRefusedAsAnUnknownMemberWhateverItsForm() {
        // The selection_handle of earlier drafts, refused in every form it was
        // ever sent in (the flow-select-credentials-refused-selection-handle
        // vector's shape): a well-formed handle, a non-string, a null and one
        // arriving alone are all unknown members of the {query_id} closed set.
        let removedHandle = "Zm9yLXRoZS13YWxsZXQtb25seQ"
        let forms: [[String: AnyCodable]] = [
            ["query_id": .string("pid"), "selection_handle": .string(removedHandle)],
            ["query_id": .string("pid"), "selection_handle": .int(7)],
            ["query_id": .string("pid"), "selection_handle": .null_],
            ["selection_handle": .string(removedHandle)],
        ]
        for member in forms {
            XCTAssertThrowsError(try SelectCredentials.validate(params([
                "consent": .bool(true), "selections": .array([.object_(member)]),
            ])), "\(member)") { error in
                XCTAssertTrue(error is SelectCredentialsError)
            }
        }
    }

    func testACredentialIdOrClaimNameOrVctOrFormatOrFreeTextIsRefused() {
        // Nothing that identifies a credential, a claim or the user can ride
        // along (Section 3.2.3.1's closed set).
        let extras: [[String: AnyCodable]] = [
            ["credential_id": .string("c")],
            ["disclosed_claims": .array([.string("given_name")])],
            ["vct": .string("urn:eudi:pid:1")],
            ["format": .string("dc+sd-jwt")],
            ["claims": .object_(["given_name": .string("Anna")])],
            ["label": .string("my passport")],
            ["x_extension": .int(1)],
        ]
        for extra in extras {
            var selection: [String: AnyCodable] = ["query_id": .string("pid")]
            for (k, v) in extra { selection[k] = v }
            XCTAssertThrowsError(try SelectCredentials.validate(params([
                "consent": .bool(true), "selections": .array([.object_(selection)]),
            ])), "\(extra)") { error in
                XCTAssertTrue(error is SelectCredentialsError)
            }
        }
    }

    func testAnUnknownParamsMemberIsRefused() {
        // The closed set holds at the params level too.
        XCTAssertThrowsError(try SelectCredentials.validate(params([
            "consent": .bool(false), "note": .string("x"),
        ]))) { XCTAssertTrue($0 is SelectCredentialsError) }
    }

    func testConsentMustBeABooleanAndPresent() {
        XCTAssertThrowsError(try SelectCredentials.validate(params(["selections": .array([sel("pid")])])),
                            "consent is required")
        XCTAssertThrowsError(try SelectCredentials.validate(params(["consent": .string("true"), "selections": .array([sel("pid")])])),
                            "consent is a boolean")
        XCTAssertThrowsError(try SelectCredentials.validate(params(["consent": .null_])), "consent is not null")
        XCTAssertThrowsError(try SelectCredentials.validate(params([
            "consent": .bool(true), "selections": .object_([:]),
        ])), "selections is an array")
        XCTAssertThrowsError(try SelectCredentials.validate(params(["consent": .bool(true)])),
                            "consent without selections is refused")
        XCTAssertThrowsError(try SelectCredentials.validate(params(["consent": .bool(true), "selections": .array([])])),
                            "consent to nothing is not consent")
        XCTAssertThrowsError(try SelectCredentials.validate(params([
            "consent": .bool(false), "selections": .array([sel("pid")]),
        ])), "a declined request carries no selections")
    }

    func testASelectionMustBeAnObjectCarryingExactlyOneQueryId() {
        XCTAssertThrowsError(try SelectCredentials.validate(params([
            "consent": .bool(true), "selections": .array([.object_([:])]),
        ])), "a selection without query_id")
        XCTAssertThrowsError(try SelectCredentials.validate(params([
            "consent": .bool(true), "selections": .array([.null_]),
        ])), "a selection is an object")
        XCTAssertThrowsError(try SelectCredentials.validate(params([
            "consent": .bool(true), "selections": .array([.string("pid")]),
        ])), "a selection is an object, not a bare id")
    }

    func testAQueryIdIsNotRepeated() {
        XCTAssertThrowsError(try SelectCredentials.validate(params([
            "consent": .bool(true), "selections": .array([sel("pid"), sel("pid")]),
        ]))) { XCTAssertTrue($0 is SelectCredentialsError) }
    }

    func testTheQueryIdFormCheckMirrorsTheSchemaPattern() {
        for bad in ["", "my pid", "pid\n", "a\u{00a0}b", "a\u{200b}b", "a\u{feff}b", "a\u{85}b", String(repeating: "a", count: 257)] {
            XCTAssertFalse(SelectCredentials.isQueryId(.string(bad)), "\(bad.debugDescription) is not a query id")
            XCTAssertThrowsError(try SelectCredentials.validate(params([
                "consent": .bool(true), "selections": .array([sel(bad)]),
            ])), "\(bad.debugDescription)") { error in
                XCTAssertTrue(error is SelectCredentialsError)
            }
        }
        XCTAssertTrue(SelectCredentials.isQueryId(.string("pid")))
        XCTAssertTrue(SelectCredentials.isQueryId(.string(String(repeating: "a", count: 256))))
        // A non-string is never a query id.
        XCTAssertFalse(SelectCredentials.isQueryId(.int(7)))
        XCTAssertFalse(SelectCredentials.isQueryId(.null_))
    }

    func testAQueryIdTheRequestDoesNotCarryIsRefusedWhenTheContextIsKnown() throws {
        let ctx = SelectCredentials.Context(queryIds: ["pid", "mdl"])
        _ = try SelectCredentials.validate(params([
            "consent": .bool(true), "selections": .array([sel("pid"), sel("mdl")]),
        ]), ctx: ctx)
        XCTAssertThrowsError(try SelectCredentials.validate(params([
            "consent": .bool(true), "selections": .array([sel("other")]),
        ]), ctx: ctx)) { XCTAssertTrue($0 is SelectCredentialsError) }
    }

    // MARK: - the builder

    func testBuildProducesTheClosedShapeAndValidatesIt() throws {
        let wire = try SelectCredentials.build(consent: true, queryIds: ["pid"])
        XCTAssertEqual(wire["consent"], .bool(true))
        guard case .array(let selections)? = wire["selections"] else { return XCTFail("selections is an array") }
        XCTAssertEqual(selections, [AnyCodable.object_(["query_id": .string("pid")])])
        _ = try SelectCredentials.validate(wire)

        let decline = try SelectCredentials.build(consent: false)
        XCTAssertEqual(decline, ["consent": .bool(false)])
        XCTAssertThrowsError(try SelectCredentials.build(consent: true, queryIds: []),
                             "an empty consent is not consent")
    }

    func testTheActionNameIsSelectCredentialsNeverConsent() {
        XCTAssertEqual(SelectCredentials.action, "select_credentials")
    }
}
