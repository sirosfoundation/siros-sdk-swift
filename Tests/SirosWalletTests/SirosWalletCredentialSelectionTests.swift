// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import SirosAuth
import SirosCredentials
@testable import SirosKeystore
import SirosTransport
@testable import SirosWallet

/// Tests for the wallet's recorded selection (`consentedSelections`, the
/// `select_credentials` record) and the `select_credentials` action payload
/// the `"credential_selection"` flow_progress step now sends (WMP OpenID4x
/// profile Section 3.2.3.1 after spec #102: the payload names only the
/// verifier's own query ids — the credential picks and the claim names stay
/// in the record, which is what a later `sign_presentation` is answered
/// from; the old `"consent"` + `"selected_credentials"` shape is gone,
/// "one naming, everywhere"). `WalletEngineSession` is a `final class` with
/// no injectable transport seam, so a live engine round-trip can't be driven
/// from a unit test - these instead pin down the pure construction logic
/// directly, mirroring this file's `SirosWalletDCAPITests` sibling's
/// precedent of testing wallet-facing logic without a live network (#344).
final class SirosWalletCredentialSelectionTests: XCTestCase {
    private func makeCredential(id: Int64, format: String = "mso_mdoc") -> StoredCredential {
        StoredCredential(
            id: id,
            format: format,
            raw: "raw-\(id)",
            batchId: id,
            instanceId: 0
        )
    }

    private func encodedPath(_ components: String...) -> String {
        try! DcqlClaimPath(names: components).encoded
    }

    private func sdDisclosure(_ name: String, _ value: String) -> String {
        let data = try! JSONSerialization.data(withJSONObject: ["salt-\(name)", name, value])
        return data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func sdIssuer(disclosures: [String]) -> String {
        let hashes = disclosures.map(SdJwtDisclosureDigest.sha256Base64Url)
        let data = try! JSONSerialization.data(withJSONObject: ["_sd": hashes])
        let payload = data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "e.\(payload).s"
    }

    /// A single matched query with a plain (non-ZK) mdoc candidate: consent
    /// retains the complete namespace-qualified claim paths for signing.
    func testConsentedSelections_preservesFullClaimPaths() {
        let cred = makeCredential(id: 42)
        let matchResults = [
            CredentialMatcher.MatchResult(
                queryId: "pid-query",
                format: "mso_mdoc",
                candidates: [cred],
                requestedClaims: [
                    ["eu.europa.ec.eudi.pid.1", "given_name"],
                    ["eu.europa.ec.eudi.pid.1", "family_name"],
                ]
            ),
        ]

        let selections = SirosWallet.consentedSelections(matchResults: matchResults, selectedIds: [42])

        XCTAssertEqual(selections, [
            ConsentedSelection(queryId: "pid-query", credentialId: "42", claims: [
                encodedPath("eu.europa.ec.eudi.pid.1", "given_name"),
                encodedPath("eu.europa.ec.eudi.pid.1", "family_name"),
            ]),
        ])
    }

    /// Two independent DCQL queries, each matching a different credential -
    /// each recorded selection is routed to ITS OWN query's id and claim
    /// list, not the first query's.
    func testConsentedSelections_routeEachCredentialToItsOwnQuery() {
        let pidCred = makeCredential(id: 1, format: "mso_mdoc")
        let mdlCred = makeCredential(id: 2, format: "mso_mdoc")
        let matchResults = [
            CredentialMatcher.MatchResult(
                queryId: "pid-query", format: "mso_mdoc", candidates: [pidCred],
                requestedClaims: [["eu.europa.ec.eudi.pid.1", "given_name"]]
            ),
            CredentialMatcher.MatchResult(
                queryId: "mdl-query", format: "mso_mdoc", candidates: [mdlCred],
                requestedClaims: [["org.iso.18013.5.1", "document_number"]]
            ),
        ]

        let selections = SirosWallet.consentedSelections(matchResults: matchResults, selectedIds: [1, 2])

        XCTAssertEqual(selections, [
            ConsentedSelection(queryId: "pid-query", credentialId: "1", claims: [
                encodedPath("eu.europa.ec.eudi.pid.1", "given_name"),
            ]),
            ConsentedSelection(queryId: "mdl-query", credentialId: "2", claims: [
                encodedPath("org.iso.18013.5.1", "document_number"),
            ]),
        ])
    }

    /// Duplicate claim paths across a query's requestedClaims (e.g. the same
    /// element requested under two DCQL alternatives) are deduplicated in the
    /// recorded claims.
    func testConsentedSelections_deduplicateClaimPaths() {
        let cred = makeCredential(id: 7)
        let matchResults = [
            CredentialMatcher.MatchResult(
                queryId: "q", format: "mso_mdoc", candidates: [cred],
                requestedClaims: [
                    ["eu.europa.ec.eudi.pid.1", "given_name"],
                    ["eu.europa.ec.eudi.pid.1", "given_name"],
                ]
            ),
        ]

        let selections = SirosWallet.consentedSelections(matchResults: matchResults, selectedIds: [7])

        XCTAssertEqual(selections.first?.claims, [encodedPath("eu.europa.ec.eudi.pid.1", "given_name")])
    }

    func testConsentedSelections_explicitEmptyClaimChoiceStaysEmpty() {
        let cred = makeCredential(id: 7, format: "dc+sd-jwt")
        let results = [CredentialMatcher.MatchResult(
            queryId: "q", format: "dc+sd-jwt", candidates: [cred],
            requestedClaims: [["given_name"]]
        )]
        let converted = SirosWallet.consentedSelections(
            matchResults: results,
            userSelections: [PresentationSelection(credentialId: 7, claimPaths: [])]
        )
        XCTAssertTrue(converted.valid)
        XCTAssertEqual(converted.selections.first?.claims, [])
    }

    /// Security audit fix, end to end from the listener's claim answer through
    /// the consent record and SD-JWT presentation assembly: a toggled-off claim
    /// is absent from the final VP token, not merely hidden in the UI summary.
    func testDeselectedClaimIsAbsentFromFinalVpToken() throws {
        let cred = makeCredential(id: 7, format: "dc+sd-jwt")
        let results = [CredentialMatcher.MatchResult(
            queryId: "q", format: "dc+sd-jwt", candidates: [cred],
            requestedClaims: [["given_name"], ["ssn"]]
        )]
        let selectedPath = try DcqlClaimPath(names: ["given_name"])
        let converted = SirosWallet.consentedSelections(
            matchResults: results,
            userSelections: [PresentationSelection(credentialId: 7, claimPaths: [selectedPath])]
        )
        XCTAssertTrue(converted.valid)
        let record = ConsentRecord(selections: converted.selections)
        let claims = try XCTUnwrap(record.claims(queryId: "q", credentialId: "7"))

        let given = sdDisclosure("given_name", "Ada")
        let ssn = sdDisclosure("ssn", "secret")
        let issuer = sdIssuer(disclosures: [given, ssn])
        let selected = try SdJwtDisclosureSelection.select(
            issuerJwt: issuer, disclosures: [given, ssn], disclosedClaims: Array(claims)
        )
        let vpToken = ([issuer] + selected).joined(separator: "~") + "~"

        XCTAssertTrue(vpToken.contains(given))
        XCTAssertFalse(vpToken.contains(ssn), "the deselected claim never reaches the final VP token")
    }

    /// No requested claims at all (a `"_default"` fallback query with no
    /// DCQL, or a match with no claims array) is recorded as NIL claims — the
    /// whole credential, no claim-level restriction — never an empty set:
    /// mdoc's signer reads an empty, non-nil list as "disclose nothing", the
    /// opposite of nil's "disclose everything".
    func testConsentedSelections_noRequestedClaimsAreRecordedAsNilNotEmpty() {
        let cred = makeCredential(id: 3)
        let matchResults = [
            CredentialMatcher.MatchResult(queryId: "_default", format: nil, candidates: [cred], requestedClaims: []),
        ]

        let selections = SirosWallet.consentedSelections(matchResults: matchResults, selectedIds: [3])

        XCTAssertEqual(selections, [ConsentedSelection(queryId: "_default", credentialId: "3", claims: nil)])
    }

    /// The `select_credentials` payload names ONLY the queries the record
    /// answers: no credential id, no claim name, no handle - the orchestrator
    /// learns neither the credential nor the claims (Section 3.2.3.1's
    /// closed set, pinned here at the wallet's own construction site).
    func testTheSelectCredentialsPayloadNamesTheQueriesAndNothingElse() throws {
        let cred = makeCredential(id: 42)
        let matchResults = [
            CredentialMatcher.MatchResult(
                queryId: "pid-query", format: "mso_mdoc", candidates: [cred],
                requestedClaims: [["eu.europa.ec.eudi.pid.1", "given_name"]]
            ),
        ]
        let selections = SirosWallet.consentedSelections(matchResults: matchResults, selectedIds: [42])

        let payload = try SelectCredentials.build(consent: true, queryIds: selections.map { $0.queryId! })

        XCTAssertEqual(payload["consent"], .bool(true))
        guard case .array(let entries)? = payload["selections"] else { return XCTFail("selections is an array") }
        XCTAssertEqual(entries, [AnyCodable.object_(["query_id": .string("pid-query")])])
        XCTAssertEqual(Set(payload.keys), ["consent", "selections"], "the params are a closed set: consent and selections only")
        XCTAssertEqual(SelectCredentials.action, "select_credentials", "the action is select_credentials, never consent")
    }

    /// A recorded selection whose query id is unknown to the wallet's own
    /// match context cannot be named in the action at all: the handler
    /// refuses the action rather than inventing an id (pinned by the
    /// builder's validation).
    func testASelectionWithNoQueryIdCannotBeNamedInTheAction() {
        XCTAssertThrowsError(try SelectCredentials.build(consent: true, queryIds: [""])) {
            XCTAssertTrue($0 is SelectCredentialsError)
        }
    }
}

/// Integration-style tests exercising `CredentialMatcher.match` (the real
/// DCQL matcher, already unit-tested on its own in
/// `Tests/SirosCredentialsTests/CredentialMatcherTests.swift`) the same way
/// `handleCredentialSelection`/`handleMatchRequest`/`handleWmpMatchRequest`
/// now do: parse a `dcql_query` JSON payload into `[String: Any]`, match it
/// against stored credentials, and confirm the query id + zk metadata a
/// `sign_presentation` ZK branch depends on survive the round trip.
final class SirosWalletCredentialSelectionDcqlIntegrationTests: XCTestCase {
    private func makeCredential(id: Int64, format: String, doctype: String? = nil) -> StoredCredential {
        StoredCredential(
            id: id, format: format, raw: "raw-\(id)",
            metadata: doctype.map { CredentialMetadata(doctype: $0) },
            batchId: id, instanceId: 0
        )
    }

    /// Mirrors the exact `dcql_query` shape a `"credential_selection"`
    /// flow_progress payload carries - a plain (non-ZK) mdoc query filtered
    /// by `doctype_value`.
    func testDcqlQueryFromPayload_filtersByDoctype() throws {
        let payloadJson = """
        {
            "credentials": [
                {
                    "id": "mdl-query",
                    "format": "mso_mdoc",
                    "meta": { "doctype_value": "org.iso.18013.5.1.mDL" },
                    "claims": [{ "path": ["org.iso.18013.5.1", "document_number"] }]
                }
            ]
        }
        """
        let dcqlQuery = try JSONSerialization.jsonObject(with: Data(payloadJson.utf8)) as! [String: Any]

        let mdl = makeCredential(id: 1, format: "mso_mdoc", doctype: "org.iso.18013.5.1.mDL")
        let wrongDoctype = makeCredential(id: 2, format: "mso_mdoc", doctype: "eu.europa.ec.eudi.pid.1")
        let wrongFormat = makeCredential(id: 3, format: "dc+sd-jwt", doctype: "org.iso.18013.5.1.mDL")

        let results = CredentialMatcher.match(dcqlQuery: dcqlQuery, credentials: [mdl, wrongDoctype, wrongFormat])
        XCTAssertEqual(results.count, 1)
        XCTAssertEqual(results[0].queryId, "mdl-query")
        XCTAssertEqual(results[0].candidates.map(\.id), [1])
    }

    // MARK: - firstMatchByCredentialId
    // The first-match rule behind `DCAPISelection.matchResultByCredentialId`:
    // a credential id can appear as a candidate under more than one query
    // (e.g. one doctype-specific and one open query), and the request's own
    // query order decides which query governs it - resolved once, reused by
    // the consent ask and the token building alike.

    func testFirstMatchByCredentialId_followsRequestOrder() {
        let pid = makeCredential(id: 1, format: "mso_mdoc", doctype: "eu.europa.ec.eudi.pid.1")
        let open = CredentialMatcher.MatchResult(queryId: "default", format: nil, candidates: [pid], requestedClaims: [])
        let specific = CredentialMatcher.MatchResult(queryId: "pid_query", format: "mso_mdoc", candidates: [pid], requestedClaims: [])

        XCTAssertEqual(SirosWallet.firstMatchByCredentialId(candidates: [pid], matchResults: [open, specific])[1]?.queryId, "default")
        XCTAssertEqual(SirosWallet.firstMatchByCredentialId(candidates: [pid], matchResults: [specific, open])[1]?.queryId, "pid_query",
                       "the request's own query order decides, not the caller's")
    }

    /// A `"mso_mdoc_zk"` query matches nothing since the SDK's own ZK
    /// presentation path was retired: the format has no presentation-time
    /// transform anymore, so a stored mdoc is not a candidate under it and
    /// the query fails closed at matching (never at signing).
    func testDcqlQueryFromPayload_zkFormat_matchesNothing() throws {
        let payloadJson = """
        {
            "credentials": [
                {
                    "id": "zk-query",
                    "format": "mso_mdoc_zk",
                    "meta": {
                        "doctype_value": "eu.europa.ec.eudi.pid.1"
                    },
                    "claims": [{ "path": ["eu.europa.ec.eudi.pid.1", "family_name"] }]
                }
            ]
        }
        """
        let dcqlQuery = try JSONSerialization.jsonObject(with: Data(payloadJson.utf8)) as! [String: Any]
        let pid = makeCredential(id: 5, format: "mso_mdoc", doctype: "eu.europa.ec.eudi.pid.1")

        let results = CredentialMatcher.match(dcqlQuery: dcqlQuery, credentials: [pid])
        XCTAssertEqual(results.count, 1)
        XCTAssertTrue(results[0].candidates.isEmpty, "the retired ZK format matches no stored credential")
    }


}

/// What this wallet says when it has nothing to present, and what it makes of
/// the engine's answer (go-wallet-backend #335/#336). An empty match set ends
/// the flow with `NO_MATCHING_CREDENTIAL` instead of parking it until the
/// user-interaction timeout - the reason travelling with it, and the
/// `requested_types` coming back, are what let an app name the credential the
/// user is missing rather than show "something went wrong".
final class SirosWalletNoMatchingCredentialTests: XCTestCase {

    /// SD-JWT VC `vct_values` and mdoc `doctype_value`, in query order.
    /// Mirrors go-wallet-backend's `requestedCredentialTypes`, so the reason
    /// this wallet reports and the `requested_types` the engine derives on its
    /// own describe the same request.
    func testRequestedCredentialTypes_readsVctValuesAndDoctype() {
        let query: [String: Any] = [
            "credentials": [
                ["id": "pid", "format": "dc+sd-jwt", "meta": ["vct_values": ["urn:eudi:pid:arf-1.8:1", "urn:eudi:pid:1"]]],
                ["id": "mdl", "format": "mso_mdoc", "meta": ["doctype_value": "org.iso.18013.5.1.mDL"]],
            ],
        ]

        XCTAssertEqual(
            SirosWallet.requestedCredentialTypes(dcqlQuery: query),
            ["urn:eudi:pid:arf-1.8:1", "urn:eudi:pid:1", "org.iso.18013.5.1.mDL"]
        )
    }

    /// A query naming no type at all still identifies itself by its id -
    /// better than saying nothing about what was asked for.
    func testRequestedCredentialTypes_fallsBackToQueryId() {
        let query: [String: Any] = ["credentials": [["id": "anything", "format": "dc+sd-jwt"]]]

        XCTAssertEqual(SirosWallet.requestedCredentialTypes(dcqlQuery: query), ["anything"])
    }

    func testRequestedCredentialTypes_deduplicatesAcrossQueries() {
        let query: [String: Any] = [
            "credentials": [
                ["id": "pid-a", "meta": ["vct_values": ["urn:eudi:pid:1"]]],
                ["id": "pid-b", "meta": ["vct_values": ["urn:eudi:pid:1"]]],
            ],
        ]

        XCTAssertEqual(SirosWallet.requestedCredentialTypes(dcqlQuery: query), ["urn:eudi:pid:1"])
    }

    /// Best-effort by design: no query, or one shaped in a way this doesn't
    /// understand, yields no names rather than a wrong one.
    func testRequestedCredentialTypes_missingOrUnparseableQueryYieldsNothing() {
        XCTAssertEqual(SirosWallet.requestedCredentialTypes(dcqlQuery: nil), [])
        XCTAssertEqual(SirosWallet.requestedCredentialTypes(dcqlQuery: ["credential_sets": []]), [])
    }

    /// Nothing matched: the reason names what the verifier asked for, which
    /// is what lets an app say "you need a PID first".
    func testNoMatchReason_namesTheRequestedTypes() {
        let query: [String: Any] = [
            "credentials": [["id": "pid", "meta": ["vct_values": ["urn:eudi:pid:1"]]]],
        ]

        XCTAssertEqual(
            SirosWallet.noMatchReason(dcqlQuery: query, candidateCount: 0),
            "no_matching_credential",
            "only a code goes to the engine: no requested types"
        )
        // The wallet's own words keep the types, for its log only.
        XCTAssertEqual(
            SirosWallet.noMatchDescription(dcqlQuery: query, candidateCount: 0),
            "no stored credential matches the requested type(s): urn:eudi:pid:1"
        )
    }

    func testNoMatchReason_noRequestedTypesStillExplains() {
        XCTAssertEqual(
            SirosWallet.noMatchReason(dcqlQuery: nil, candidateCount: 0),
            "no_matching_credential"
        )
    }

    /// The other way to have nothing to present: the query did match, but
    /// every copy is spent. A different sentence, because it needs a different
    /// answer from the user (renew, not "get a PID").
    func testNoMatchReason_matchedButExhaustedSaysSo() {
        let query: [String: Any] = [
            "credentials": [["id": "pid", "meta": ["vct_values": ["urn:eudi:pid:1"]]]],
        ]

        XCTAssertEqual(
            SirosWallet.noMatchReason(dcqlQuery: query, candidateCount: 2),
            "credentials_exhausted",
            "a code, not \"N credential(s)\": the wallet's inventory size stays local"
        )
        XCTAssertEqual(
            SirosWallet.noMatchDescription(dcqlQuery: query, candidateCount: 2),
            "2 matching credential(s) have no eligible copies remaining"
        )
    }

    // MARK: - decline vs. nothing to present

    private func makeSelection(
        candidates: [StoredCredential],
        couldHaveConsented: Bool,
        selectedIds: [Int64] = [],
        allSelectedEligible: Bool = true
    ) -> SirosWallet.EngineSelection {
        SirosWallet.EngineSelection(
            matchResults: [],
            candidates: candidates,
            selectedIds: selectedIds,
            consentedSelections: [],
            allSelectedEligible: allSelectedEligible,
            couldHaveConsented: couldHaveConsented
        )
    }

    private func makeCredential(id: Int64) -> StoredCredential {
        StoredCredential(id: id, format: "mso_mdoc", raw: "raw-\(id)", batchId: id, instanceId: 0)
    }

    /// The bug this fixes: with nothing to offer, the SDK told the engine the
    /// user had declined - which the engine forwards to the verifier as
    /// `access_denied` / "User declined the request", a refusal nobody made.
    func testAnswerForEmptySelection_nothingMatched_isNotADecline() {
        let query: [String: Any] = [
            "credentials": [["id": "pid", "meta": ["vct_values": ["urn:eudi:pid:1"]]]],
        ]

        let answer = SirosWallet.answerForEmptySelection(
            dcqlQuery: query,
            selection: makeSelection(candidates: [], couldHaveConsented: false)
        )

        XCTAssertEqual(
            answer,
            .noMatch(reason: "no_matching_credential")
        )
    }

    /// Matched, but every copy is spent. The listener is still shown those
    /// candidates (so an app can offer a renewal), yet there was never a
    /// consent it could have given - so an empty answer is not a refusal, and
    /// the reason says which of the two cases it was.
    func testAnswerForEmptySelection_matchedButNothingEligible_isNoMatch() {
        let answer = SirosWallet.answerForEmptySelection(
            dcqlQuery: nil,
            selection: makeSelection(candidates: [makeCredential(id: 1)], couldHaveConsented: false)
        )

        XCTAssertEqual(answer, .noMatch(reason: "credentials_exhausted"))
    }

    /// The user was shown a credential they could actually have presented and
    /// picked none - the one case that is a decline, and must stay one.
    func testAnswerForEmptySelection_userChoseNone_isADecline() {
        let answer = SirosWallet.answerForEmptySelection(
            dcqlQuery: nil,
            selection: makeSelection(candidates: [makeCredential(id: 1)], couldHaveConsented: true)
        )

        XCTAssertEqual(answer, .declined)
        XCTAssertEqual(answer.reason, "no_selection")
    }

    // MARK: - a selection that cannot be presented

    /// The same failure mode one step later: the app followed the documented
    /// path, showed an exhausted copy, and the user picked it. That used to
    /// throw, and the handler's catch reported it to the verifier as a
    /// decline - the wallet's own inability dressed up as a user refusal.
    func testUnpresentableAnswer_ineligibleSelection_isNoMatchNotDecline() {
        let answer = SirosWallet.unpresentableAnswer(
            dcqlQuery: nil,
            selection: makeSelection(
                candidates: [makeCredential(id: 1)],
                couldHaveConsented: true,
                selectedIds: [1],
                allSelectedEligible: false
            )
        )

        XCTAssertEqual(answer, .noMatch(reason: SirosWallet.ineligibleSelectionReason))
    }

    /// A partly-eligible selection takes the same path: `EngineSelection`
    /// deliberately reduces eligibility to "is everything selected still
    /// usable", and presenting whichever subset happens to survive would send
    /// something other than what the user approved - and might not satisfy the
    /// query anyway.
    func testUnpresentableAnswer_partlyEligibleSelection_isAlsoNoMatch() {
        let answer = SirosWallet.unpresentableAnswer(
            dcqlQuery: nil,
            selection: makeSelection(
                candidates: [makeCredential(id: 1), makeCredential(id: 2)],
                couldHaveConsented: true,
                selectedIds: [1, 2],
                allSelectedEligible: false
            )
        )

        XCTAssertEqual(answer, .noMatch(reason: SirosWallet.ineligibleSelectionReason))
    }

    /// The ordinary case: something was chosen and all of it can be
    /// presented, so the handler goes on to consent.
    func testUnpresentableAnswer_presentableSelection_isNil() {
        XCTAssertNil(SirosWallet.unpresentableAnswer(
            dcqlQuery: nil,
            selection: makeSelection(
                candidates: [makeCredential(id: 1)],
                couldHaveConsented: true,
                selectedIds: [1]
            )
        ))
    }

    /// An empty selection still answers exactly as `answerForEmptySelection`
    /// decides - the two callers must not drift apart.
    func testUnpresentableAnswer_emptySelection_delegatesToEmptySelectionRule() {
        let declining = makeSelection(candidates: [makeCredential(id: 1)], couldHaveConsented: true)
        XCTAssertEqual(SirosWallet.unpresentableAnswer(dcqlQuery: nil, selection: declining), .declined)

        let nothingToPresent = makeSelection(candidates: [], couldHaveConsented: false)
        XCTAssertEqual(
            SirosWallet.unpresentableAnswer(dcqlQuery: nil, selection: nothingToPresent),
            .noMatch(reason: "no_matching_credential")
        )
    }

    /// `NO_MATCHING_CREDENTIAL`'s details, which the SDK used to decode only
    /// far enough to find `redirect_uri`.
    func testNoMatchingCredentialDetails_readsRequestedTypesAndReason() throws {
        let error = try Self.decodeFlowError("""
        {"type":"flow_error","flow_id":"flow-1","step":"credential_selection","error":{\
        "code":"NO_MATCHING_CREDENTIAL","message":"This request needs a credential you do not have: urn:eudi:pid:1",\
        "details":{"requested_types":["urn:eudi:pid:1"],"no_match_reason":"wallet holds no PID",\
        "redirect_uri":"https://verifier.example/done"}}}
        """)

        XCTAssertEqual(error.code, EngineErrorCodes.noMatchingCredential)
        let details = SirosWallet.noMatchingCredentialDetails(error: error)

        XCTAssertEqual(details.requestedTypes, ["urn:eudi:pid:1"])
        XCTAssertEqual(details.reason, "wallet holds no PID")
    }

    /// The engine omits `requested_types` for a query that names no type, and
    /// `no_match_reason` for a client that sends none - neither is an error.
    func testNoMatchingCredentialDetails_toleratesAbsentDetails() throws {
        let error = try Self.decodeFlowError("""
        {"type":"flow_error","flow_id":"flow-1","error":{"code":"NO_MATCHING_CREDENTIAL","message":"nothing matched"}}
        """)

        let details = SirosWallet.noMatchingCredentialDetails(error: error)

        XCTAssertEqual(details.requestedTypes, [])
        XCTAssertNil(details.reason)
    }

    /// `FlowError`'s memberwise initializer is internal to `SirosTransport`,
    /// so build one the way the session does: off the wire.
    private static func decodeFlowError(_ json: String) throws -> FlowError {
        try JSONDecoder().decode(FlowErrorMessage.self, from: Data(json.utf8)).error
    }
}

// MARK: - The expired-credential filter (Kotlin #451's twin)

/// The match's candidates exclude the expired: an expired credential can
/// never satisfy the sign step that follows the consent, so the offer never
/// includes one (found on-device validating the SDK). A credential whose
/// expiry is unknown (nil) is still offered — never hidden for a hydration
/// gap.
final class ExpiredCredentialMatchTests: XCTestCase {
    private struct TestEnv {
        let wallet: SirosWallet
        let store: InMemoryCredentialStore
    }

    private struct NotImplemented: Error {}
    private final class NoopAuthProvider: AuthProvider {
        func register(options: RegisterOptions) async throws -> RegisterResult { throw NotImplemented() }
        func authenticate(options: AuthenticateOptions) async throws -> AuthenticateResult { throw NotImplemented() }
        func getPrfOutput(credentialId: Data, salt: Data) async throws -> PrfOutput { throw NotImplemented() }
    }

    private final class NoopKeystoreManager: KeystoreManager {
        var isUnlocked: Bool { false }
        var unsupportedSchemaVersion: UnsupportedSchemaVersion? { nil }
        func isWscdPluginOnboarded(pluginId: String) async -> Bool { false }
        func unlock(prfOutput: Data, encryptedContainer: Data, hkdfSalt: Data, hkdfInfo: Data) async throws {}
        func lock() {}
        func preparePrfKey(_ prepared: PreparedPrfKey) async throws {}
        func commitPrfKey(_ prepared: PreparedPrfKey) async throws {}
        func setCredentialId(_ credentialId: Data) {}
        func eraseKeyMaterial() async throws {}
        func reopenKeyOperations() {}
        func generateKey(algorithm: String) async throws -> String { "key" }
        func sign(keyId: String, payload: Data, algorithm: String) async throws -> Data { Data() }
        func signJwsSignature(keyId: String, signingInput: Data, algorithm: String) async throws -> Data? { nil }
        func publicKeyJwk(keyId: String?) async throws -> (keyId: String, jwk: [String: String])? { nil }
        func generateProof(audience: String, nonce: String, freshKey: Bool) async throws -> String { "" }
        func signPresentation(nonce: String, audience: String, credentialIds: [Int64], kid: String?) async throws -> String { "" }
        func signVpToken(credential: String, disclosedClaims: [String]?, nonce: String, audience: String, kid: String?) async throws -> String { "" }
        func exportEncryptedContainer() async throws -> Data { Data() }
        func listKeys() -> [KeyInfo] {
            [KeyInfo(keyId: "k1", algorithm: "ES256", createdAt: 0),
             KeyInfo(keyId: "k2", algorithm: "ES256", createdAt: 0),
             KeyInfo(keyId: "k3", algorithm: "ES256", createdAt: 0)]
        }
        func saveCredential(id: Int64, json: String) async throws {}
        func getCredential(id: Int64) async throws -> String? { nil }
        func deleteCredential(id: Int64) async throws {}
        func getAllCredentials() async throws -> [Int64: String] { [:] }
        func clearCredentials() async throws {}
        func savePresentationRecord(id: Int64, json: String) async throws {}
        func getAllPresentationRecords() async throws -> [Int64: String] { [:] }
        func clearPresentationRecords() async throws {}
        func generateKeypairs(count: Int) async throws -> [KeypairInfo] { [] }
    }

    private func env() -> TestEnv {
        let store = InMemoryCredentialStore()
        let wallet = SirosWallet(
            config: WalletConfig(backendUrl: "https://wallet.example.invalid", credentialStore: store),
            authProvider: NoopAuthProvider(), sessionStore: InMemorySessionStore(),
            keystore: NoopKeystoreManager(), accountRegistry: .inMemory()
        )!
        wallet.credentialConsumptionPolicy = CredentialConsumptionPolicy.neverConsume
        return TestEnv(wallet: wallet, store: store)
    }

    private func now() -> Int64 { Int64(Date().timeIntervalSince1970) }


    /// A minimal parseable sd-jwt raw: a JWT whose payload carries the vct.
    private func jwtRaw(exp: Int64) -> String {
        let payload = (try! JSONSerialization.data(withJSONObject: ["vct": "urn:example:vct", "exp": exp]))
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        return "eyJ.\(payload).sig"
    }

    /// Security audit fix: an integrator that forgot to install the consent
    /// listener must get no selection, never automatic disclosure of every match.
    func testMatchAndSelect_withoutConsentListener_selectsNothing() async throws {
        let e = env()
        await e.store.save(StoredCredential(
            id: 1, format: "dc+sd-jwt", raw: jwtRaw(exp: now() + 3600),
            kid: "k1", expiresAt: now() + 3600, batchId: 1, instanceId: 0
        ))
        let all = await e.wallet.getCredentials()

        let selection = await e.wallet.matchAndSelectCredentials(
            dcqlQuery: nil, allCreds: all, verifierName: nil, trustResult: nil
        )

        XCTAssertFalse(selection.candidates.isEmpty)
        XCTAssertTrue(selection.selectedIds.isEmpty)
        XCTAssertFalse(selection.couldHaveConsented)
    }

    func testWmpMatchRequest_doesNotOfferExpiredCredentials() async throws {
        let e = env()
        await e.store.save(StoredCredential(
            id: 1, format: "dc+sd-jwt", raw: jwtRaw(exp: now() - 60), kid: "k1", expiresAt: now() - 60, batchId: 1, instanceId: 0
        ))
        await e.store.save(StoredCredential(
            id: 2, format: "dc+sd-jwt", raw: jwtRaw(exp: now() + 3600), kid: "k2", expiresAt: now() + 3600, batchId: 2, instanceId: 0
        ))
        await e.store.save(StoredCredential(
            id: 3, format: "dc+sd-jwt", raw: "g.h.i", kid: "k3", batchId: 3, instanceId: 0
        ))

        let result = await e.wallet.handleWmpMatchRequest(flowId: "flow-exp", payload: nil)

        let offered = Set(result.matches.map { $0.credentialId })
        XCTAssertEqual(offered, ["2", "3"], "the expired is absent; the fresh and the unknown-expiry are both offered")
    }

    func testWmpMatchRequest_withADcqlQuery_doesNotOfferExpiredCredentials() async throws {
        // The DCQL arm of the same handler: the query's candidates come
        // from the same filtered list — the expired credential the query
        // would otherwise match is absent.
        let e = env()
        await e.store.save(StoredCredential(
            id: 1, format: "dc+sd-jwt", raw: jwtRaw(exp: now() - 60), kid: "k1", expiresAt: now() - 60, batchId: 1, instanceId: 0
        ))
        await e.store.save(StoredCredential(
            id: 2, format: "dc+sd-jwt", raw: jwtRaw(exp: now() + 3600), kid: "k2", expiresAt: now() + 3600, batchId: 2, instanceId: 0
        ))

        let payload = AnyCodable.object_([
            "dcql_query": .object_([
                "credentials": [.array([.object_([
                    "id": .string("q1"),
                    "format": .string("dc+sd-jwt"),
                    "meta": .object_(["vct_values": [.array([.string("urn:example:vct")])]]),
                ])])]
            ])
        ])
        let result = await e.wallet.handleWmpMatchRequest(flowId: "flow-dcql", payload: payload)

        let offered = Set(result.matches.map { $0.credentialId })
        XCTAssertEqual(offered, ["2"], "the expired is absent from the DCQL arm too")
    }

    /// #277: a zkp_req query must not fall through plain DCQL matching and
    /// fail only at signing. With no circuit planning/signing route exposed
    /// by wallet-core, WMP refuses it at match, before consent or a key ask.
    func testWmpZkpRequestIsRefusedAtMatchBeforeConsent() async throws {
        let e = env()
        await e.store.save(StoredCredential(
            id: 9, format: "mso_mdoc", raw: "raw-mdoc", kid: "k9", batchId: 9, instanceId: 0
        ))
        let payload = AnyCodable.object_([
            "parent_flow_id": .string("zk-parent"),
            "dcql_query": .object_([
                "credentials": .array([.object_([
                    "id": .string("zk-query"), "format": .string("zkp_req"),
                ])]),
            ]),
        ])

        let result = await e.wallet.handleWmpMatchRequest(flowId: "zk-match", payload: payload)

        XCTAssertTrue(result.matches.isEmpty)
        XCTAssertEqual(result.noMatchReason, NoMatchReason.requestNotAnswerable)
        XCTAssertNil(e.wallet.consentRecordsByFlow["zk-parent"])
    }

    // MARK: - The match answer IS the flow's recorded selection (#344)

    /// The WMP profile has no separate interactive selection step: whatever
    /// the match answer offers IS the flow's `select_credentials` record (WMP
    /// OpenID4x profile Sections 3.2.3.1/3.2.5 after spec #102) — what a later
    /// `sign_presentation` for the flow is answered from.
    func testWmpMatchRequestRecordsTheFlowsSelection() async throws {
        let e = env()
        await e.store.save(StoredCredential(
            id: 2, format: "dc+sd-jwt", raw: jwtRaw(exp: now() + 3600), kid: "k2", expiresAt: now() + 3600, batchId: 2, instanceId: 0
        ))
        let payload = AnyCodable.object_([
            "parent_flow_id": .string("parent-flow"),
            "dcql_query": .object_([
                "credentials": .array([.object_([
                    "id": .string("q1"),
                    "format": .string("dc+sd-jwt"),
                    "meta": .object_(["vct_values": .array([.string("urn:example:vct")])]),
                ])])
            ])
        ])

        _ = await e.wallet.handleWmpMatchRequest(flowId: "match-child", payload: payload)

        XCTAssertNil(e.wallet.consentRecordsByFlow["match-child"], "the match child's own id owns no consent")
        let record = try XCTUnwrap(e.wallet.consentRecordsByFlow["parent-flow"],
                                    "the match answer is the parent flow's recorded selection")
        XCTAssertEqual(record.selections, [
            // The query id it answers and the wallet's own credential id —
            // neither travels in the match answer. The query names no
            // claims, so the recorded claims are nil: the whole credential
            // was consented, no claim-level restriction.
            ConsentedSelection(queryId: "q1", credentialId: "2", claims: nil),
        ])

        // The later sign child names the same parent. It must consume this
        // record even though its own flow id is different (spec #102).
        e.wallet.lastTrustResults["sign-child"] = TrustResult(trusted: true)
        let answer = try await e.wallet.handleWmpSignRequest(flowId: "sign-child", params: SignSubFlowParams(
            action: "sign_presentation", nonce: "n", audience: "a", parentFlowId: "parent-flow"
        ))
        XCTAssertNotNil(answer.vpToken)
    }

    /// A match that offers nothing records NO selection: a later
    /// `sign_presentation` for the flow has no record to answer from and
    /// fails — never a silently empty presentation.
    func testAWmpMatchThatOffersNothingRecordsNoSelection() async throws {
        let e = env()
        // One stored, expired credential: the match filters it out.
        await e.store.save(StoredCredential(
            id: 1, format: "dc+sd-jwt", raw: jwtRaw(exp: now() - 60), kid: "k1", expiresAt: now() - 60, batchId: 1, instanceId: 0
        ))

        let result = await e.wallet.handleWmpMatchRequest(flowId: "flow-empty", payload: nil)

        XCTAssertTrue(result.matches.isEmpty)
        XCTAssertNil(e.wallet.consentRecordsByFlow["flow-empty"],
                     "nothing offered means nothing consented - no record, no answer")
        do {
            _ = try await e.wallet.handleWmpSignRequest(flowId: "flow-empty", params: SignSubFlowParams(
                action: "sign_presentation", nonce: "n", audience: "a"
            ))
            XCTFail("no recorded selection, no presentation")
        } catch { /* the sub-flow fails: never a rejected refusal */ }
    }
}
