// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import SirosCredentials
import SirosTransport

// Credential matching and selection shared by the engine's presentation
// handlers (`SirosWallet+Engine.swift`). Split out of that file because the
// three handlers that need it - WMP `match_request`, legacy `match_request`
// and the `credential_selection` flow_progress step - must apply exactly one
// rule, and that rule is easier to read (and keep single) on its own than
// buried between the transport handlers it serves.
extension SirosWallet {

    /// `matchAndSelectCredentials`' result - see that function's doc comment.
    struct EngineSelection {
        let matchResults: [CredentialMatcher.MatchResult]
        let candidates: [StoredCredential]
        let selectedIds: [Int64]
        /// The exact per-credential claim choices returned by the listener.
        let consentedSelections: [ConsentedSelection]
        /// False if the listener returned an id the active policy/keystore
        /// no longer considers usable.
        let allSelectedEligible: Bool
        /// Whether the user could have consented at all - true only when an
        /// `eventListener` was registered AND at least one matched credential
        /// was still presentable. An empty `selectedIds` means "the user said
        /// no" only in that case; otherwise the wallet had nothing to present,
        /// which is a different answer and owes the engine a different one
        /// (see `answerForEmptySelection`).
        let couldHaveConsented: Bool
    }

    /// Shared credential matching + selection for the WMP `match_request`
    /// step (`handleWmpMatchRequest`), and the `"credential_selection"`
    /// flow_progress step (`handleCredentialSelection` - the actual live
    /// path exercised by redirect-flow/haip-vp:// presentations). Filters
    /// `allCreds` against `dcqlQuery` (`nil` matches everything, preserving
    /// each caller's prior no-DCQL fallback behavior), offers the matched
    /// candidates to `eventListener` for affirmative consent. With no listener
    /// installed, or with no candidates to present, this returns an empty
    /// selection: absence of UI is never treated as consent.
    func matchAndSelectCredentials(
        dcqlQuery: [String: Any]?,
        allCreds: [StoredCredential],
        verifierName: String?,
        trustResult: TrustResult?
    ) async -> EngineSelection {
        let matchResults: [CredentialMatcher.MatchResult]
        if let dcqlQuery {
            matchResults = CredentialMatcher.match(dcqlQuery: dcqlQuery, credentials: allCreds)
        } else {
            matchResults = [CredentialMatcher.MatchResult(queryId: "_default", format: nil, candidates: allCreds, requestedClaims: [])]
        }
        var seenIds = Set<Int64>()
        let candidates = matchResults.flatMap { $0.candidates }.filter { seenIds.insert($0.id).inserted }

        // Evaluated exactly once: it reads the keystore's live key list, and
        // both the auto-selection fallback and the defense-in-depth check
        // below must see the same answer.
        let eligible = eligibleInstances(from: candidates)

        lock.lock(); let listener = eventListener; lock.unlock()
        var requestedById: [Int64: [DcqlClaimPath]] = [:]
        for result in matchResults {
            for candidate in result.candidates where requestedById[candidate.id] == nil {
                requestedById[candidate.id] = result.requestedClaimPaths
            }
        }
        let userSelections: [PresentationSelection]
        // Note `eligible`, not `candidates`: the listener is deliberately
        // shown exhausted copies too (so an app can offer a renewal), but a
        // request it was never possible to satisfy is not one the user
        // refused, whatever they then tapped.
        let couldHaveConsented = listener != nil && !eligible.isEmpty
        if let listener, !candidates.isEmpty {
            userSelections = await listener.onCredentialSelectionRequired(
                request: PresentationRequest(
                    verifierName: verifierName,
                    trustResult: trustResult,
                    candidates: candidates,
                    requestedClaims: matchResults.flatMap { $0.requestedClaims },
                    requestedClaimPaths: matchResults.flatMap { $0.requestedClaimPaths },
                    requestedClaimPathsByCredentialId: requestedById
                )
            )
        } else {
            // Security audit fix: never turn an integration mistake (no consent
            // listener) into an affirmative selection of every credential.
            userSelections = []
        }
        let selectedIds = userSelections.map(\.credentialId)
        let consent = Self.consentedSelections(matchResults: matchResults, userSelections: userSelections)

        // Re-validate both credential eligibility and every returned path. A
        // buggy or hostile UI must not widen the verifier's requested set.
        let eligibleIds = Set(eligible.map(\.id))
        return EngineSelection(
            matchResults: matchResults,
            candidates: candidates,
            selectedIds: selectedIds,
            consentedSelections: consent.selections,
            allSelectedEligible: consent.valid && selectedIds.allSatisfy { eligibleIds.contains($0) },
            couldHaveConsented: couldHaveConsented
        )
    }

    /// The match record narrowed to a user's pick: each result's candidates
    /// filtered to the picked ids, results with no picked candidate dropped.
    /// The consent ask's per-credential record reads the stash through this
    /// (found on-device, Kotlin #456's twin: the user chose ONE of two PIDs
    /// and the consent screen still showed the requested attributes for BOTH
    /// because the stash held every match candidate).
    static func narrowedToSelection(
        _ matchResults: [CredentialMatcher.MatchResult],
        selectedIds: [Int64]
    ) -> [CredentialMatcher.MatchResult] {
        let picked = Set(selectedIds)
        return matchResults
            .map { $0.narrowingCandidates(to: picked) }
            .filter { !$0.candidates.isEmpty }
    }

    /// Why a selection came back empty - the distinction the engine's
    /// `credential_selection` step needs, and the one this SDK used to lose by
    /// reporting every empty selection as a decline.
    enum NoSelectionAnswer: Equatable {
        /// The user was shown the matching credentials and chose none.
        case declined
        /// There was nothing to show: no credential matched, or none of the
        /// matches has a copy left to spend. Nobody refused anything.
        case noMatch(reason: String)

        /// Wording for the `no_match_reason` the client sends with an empty
        /// match set, in either case.
        var reason: String {
            switch self {
            case .declined: return NoMatchReason.noSelection
            case .noMatch(let reason): return reason
            }
        }
    }

    /// Why a selection cannot be presented even though credentials were
    /// chosen: the copies behind them are spent (or their keys are gone).
    /// Shared by both engine handlers so they say the same thing.
    static let ineligibleSelectionReason = NoMatchReason.credentialsExhausted

    /// Whether this selection can be presented at all, and if not, what to
    /// tell the engine. `nil` means go ahead: credentials were selected and
    /// every one of them is still presentable.
    ///
    /// Two ways to end up with nothing to send, and neither is a refusal:
    /// nothing was selected (see `answerForEmptySelection`), or something was
    /// selected that the consumption policy/keystore no longer considers
    /// usable. The second is why this is not just an empty-selection check:
    /// an app following the documented path shows exhausted copies too (so it
    /// can offer a renewal), so it can hand back an id that cannot be
    /// presented - which used to throw, and the handler's catch reported that
    /// to the verifier as a decline, exactly the wallet-side inability
    /// masquerading as a user refusal this change exists to remove.
    ///
    /// A partly-eligible selection is treated the same as a wholly ineligible
    /// one: `EngineSelection` reduces eligibility to "is everything selected
    /// still usable", deliberately, and presenting the usable subset would
    /// send something other than what the user approved - and might not
    /// satisfy the query anyway.
    static func unpresentableAnswer(
        dcqlQuery: [String: Any]?,
        selection: EngineSelection
    ) -> NoSelectionAnswer? {
        if selection.selectedIds.isEmpty {
            return answerForEmptySelection(dcqlQuery: dcqlQuery, selection: selection)
        }
        guard selection.allSelectedEligible else { return .noMatch(reason: ineligibleSelectionReason) }
        return nil
    }

    /// Which of the two an empty `selectedIds` is.
    ///
    /// The distinction matters on the wire: `decline` is forwarded to the
    /// verifier as `access_denied` / "User declined the request", which is
    /// untrue when the user was never asked, and saying nothing instead leaves
    /// the flow to die on the engine's five-minute user-interaction timeout as
    /// a generic `FLOW_TIMEOUT`. `credentials_matched` with an empty match set
    /// is the honest third answer: the engine ends the flow at once with
    /// `NO_MATCHING_CREDENTIAL`, naming the credential types the query asked
    /// for, and tells the verifier (go-wallet-backend #335 / #336).
    ///
    /// Static and pure so the rule every engine handler applies is testable
    /// without a live session.
    static func answerForEmptySelection(
        dcqlQuery: [String: Any]?,
        selection: EngineSelection
    ) -> NoSelectionAnswer {
        guard !selection.couldHaveConsented else { return .declined }
        return .noMatch(reason: noMatchReason(dcqlQuery: dcqlQuery, candidateCount: selection.candidates.count))
    }

    /// The credential types a DCQL query asks for, in query order and without
    /// duplicates: each credential query's `meta.vct_values` (SD-JWT VC) and
    /// `meta.doctype_value` (mdoc), falling back to the query `id` for a query
    /// that names neither. Mirrors go-wallet-backend's `requestedCredentialTypes`
    /// so the reason this wallet reports and the `requested_types` the engine
    /// derives independently describe the same request.
    ///
    /// Best-effort by design: an exotic or malformed query simply yields no
    /// names, and the caller says "no matching credential" without naming one.
    static func requestedCredentialTypes(dcqlQuery: [String: Any]?) -> [String] {
        guard let queries = dcqlQuery?["credentials"] as? [[String: Any]] else { return [] }
        var types: [String] = []
        var seen = Set<String>()
        func add(_ value: String?) {
            guard let value, !value.isEmpty, seen.insert(value).inserted else { return }
            types.append(value)
        }
        for query in queries {
            let meta = query["meta"] as? [String: Any]
            let vctValues = meta?["vct_values"] as? [String] ?? []
            let doctypeValue = meta?["doctype_value"] as? String
            vctValues.forEach { add($0) }
            add(doctypeValue)
            if vctValues.isEmpty && (doctypeValue?.isEmpty ?? true) {
                add(query["id"] as? String)
            }
        }
        return types
    }

    /// Why this wallet has nothing to present, as the CODE for the `no_match_reason` the engine forwards to the app: the
    /// wallet holds nothing of the requested type (`no_matching_credential`), or it holds some but has no usable copy
    /// left (`credentials_exhausted`). Only a code leaves the device; `noMatchDescription` is for the local log.
    ///
    /// - Parameter candidateCount: credentials the DCQL query did match, none of which turned out to be presentable.
    static func noMatchReason(dcqlQuery: [String: Any]?, candidateCount: Int) -> String {
        candidateCount > 0 ? NoMatchReason.credentialsExhausted : NoMatchReason.noMatchingCredential
    }

    /// The wallet's own words for the same situation, for ITS log only: they name the requested types and how many
    /// credentials the wallet holds, which must never reach the engine (see `NoMatchReason`).
    static func noMatchDescription(dcqlQuery: [String: Any]?, candidateCount: Int) -> String {
        if candidateCount > 0 {
            return "\(candidateCount) matching credential(s) have no eligible copies remaining"
        }
        let requested = requestedCredentialTypes(dcqlQuery: dcqlQuery)
        guard !requested.isEmpty else {
            return "no stored credential matches the request"
        }
        return "no stored credential matches the requested type(s): " + requested.joined(separator: ", ")
    }

    /// The structured half of a `NO_MATCHING_CREDENTIAL` flow error, for
    /// `onNoMatchingCredential`: the engine's `requested_types` (the credential
    /// types the verifier's DCQL query named) and the `no_match_reason` this
    /// wallet sent with its empty match set. Tolerates either detail being
    /// absent - the engine omits `requested_types` for a query that names no
    /// type, and `no_match_reason` for a client that sends none.
    static func noMatchingCredentialDetails(error: FlowError) -> (requestedTypes: [String], reason: String?) {
        let requestedTypes = error.details?["requested_types"]?.arrayValue?.compactMap(\.stringValue) ?? []
        return (requestedTypes, error.details?["no_match_reason"]?.stringValue)
    }

    /// The recorded selections for `selectedIds` of this flow — what a later
    /// `sign_presentation` for it is answered from (WMP OpenID4x profile
    /// Section 3.2.3.1/3.2.5 after spec #102: the action names only query
    /// ids, so the credential picks and the claim names stay in the record,
    /// never on any wire). One entry per selected id, in selection order;
    /// each carries the DCQL query it answers and the claims that query asked
    /// for — complete, losslessly encoded DCQL paths, deduplicated. Mdoc paths
    /// retain `(namespace, elementIdentifier)` and SD-JWT paths retain every
    /// object/array component. Empty/absent requested claims means the whole
    /// credential was consented, recorded
    /// as nil, not an empty set (mdoc's signer reads an empty, non-nil
    /// disclosed-claims list as "disclose nothing" — the opposite of nil's
    /// "disclose everything").
    static func consentedSelections(
        matchResults: [CredentialMatcher.MatchResult],
        selectedIds: [Int64]
    ) -> [ConsentedSelection] {
        consentedSelections(
            matchResults: matchResults,
            userSelections: selectedIds.map { PresentationSelection(credentialId: $0) }
        ).selections
    }

    /// Converts the listener's exact answer into the consent record. A nil
    /// claim selection inherits the request's restriction (or unrestricted
    /// nil); an explicit empty selection stays an empty, non-nil set.
    static func consentedSelections(
        matchResults: [CredentialMatcher.MatchResult],
        userSelections: [PresentationSelection]
    ) -> (selections: [ConsentedSelection], valid: Bool) {
        var seenIds: Set<Int64> = []
        var valid = true
        let selections = userSelections.map { selection -> ConsentedSelection in
            guard seenIds.insert(selection.credentialId).inserted,
                  let matchResult = matchResults.first(where: {
                      $0.candidates.contains(where: { $0.id == selection.credentialId })
                  }) else {
                valid = false
                return ConsentedSelection(queryId: nil, credentialId: String(selection.credentialId), claims: [])
            }
            let requested = matchResult.requestedClaimPaths
            let requestedEncoded = Set(requested.map(\.encoded))
            if let selected = selection.claimPaths {
                guard selected.allSatisfy({ requested.contains($0) }) else {
                    valid = false
                    return ConsentedSelection(
                        queryId: matchResult.queryId, credentialId: String(selection.credentialId), claims: []
                    )
                }
                return ConsentedSelection(
                    queryId: matchResult.queryId,
                    credentialId: String(selection.credentialId),
                    claims: Set(selected.map(\.encoded))
                )
            }
            return ConsentedSelection(
                queryId: matchResult.queryId,
                credentialId: String(selection.credentialId),
                claims: requestedEncoded.isEmpty ? nil : requestedEncoded
            )
        }
        return (selections, valid)
    }

    /// Records what was actually consented for `selectedIds` of this flow
    /// (`consentRecordsByFlow`) — the selection a later `sign_presentation`
    /// for the flow is answered from, with the SAME derivation
    /// `consentedSelections` builds, so the record and the answer never
    /// disagree about what "consented" means.
    ///
    /// REPLACES this flow's entire recorded selection (review finding), never merges a new selection into an older
    /// one: `selectedIds` is this flow's complete, current selection, so a credential omitted from it (deselected,
    /// or simply not part of a later `handleMatchRequest`/`handleCredentialSelection` call for the same flow) must
    /// stop being authorized, not keep an earlier call's entry alive underneath the new one.
    ///
    /// `token`/`epoch`/`flowSeq` (review finding, second pass): `handleCredentialSelection`/`handleMatchRequest`
    /// capture all three before their own first `await` (the consent UI, which can take arbitrarily long) and pass
    /// them back here, so this write is validated ATOMICALLY, in the same locked section, against whatever may have
    /// happened while this call was suspended - not just checked once earlier and trusted. `token` (the
    /// `TeardownGate`/`sessionGeneration` pair `isCurrentLocked` already protects `pendingMatchResultsByFlow`/
    /// `recordPresentation` with) catches a wipe or an already-completed account/session replacement; `epoch`
    /// (`transactionTaskEpoch`, bumped by `cancelEngineTasks()` - called from `logout()`/`destroy()`/
    /// `reloginAfterCutOff()` alike) catches a session teardown still UNDERWAY (its own `sessionGeneration` bump can
    /// land later, or never, if a self-driven re-login's replacement `login()` fails); `flowSeq` (`flowEndSeq`)
    /// catches THIS flow specifically ending (an error, a cancellation) without any session-wide teardown at all.
    /// Without this, a flow error or a teardown that happens to land between this handler's earlier checks and this
    /// write could leave a resurrected grant for a flow or session that has already ended (review finding:
    /// `clearPerFlowAuthorizationState()`'s wholesale clear and a teardown's generation bump are two separate
    /// locked sections, not atomic with each other - a late write between them survives both).
    ///
    /// All three default to nil (unconditional write, the original behavior) for callers that only want to seed
    /// consent state directly - tests, mainly - and are not racing a live teardown.
    @discardableResult
    func recordConsent(
        flowId: String, matchResults: [CredentialMatcher.MatchResult], selectedIds: [Int64],
        exactSelections: [ConsentedSelection]? = nil,
        token: TeardownToken? = nil, epoch: Int? = nil, flowSeq: Int? = nil
    ) -> Bool {
        let selections = exactSelections ?? Self.consentedSelections(matchResults: matchResults, selectedIds: selectedIds)
        lock.lock()
        defer { lock.unlock() }
        if let token, !isCurrentLocked(token) { return false }
        if let epoch, transactionTaskEpoch != epoch { return false }
        if let flowSeq, (flowEndSeq[flowId] ?? 0) != flowSeq { return false }
        consentRecordsByFlow[flowId] = ConsentRecord(selections: selections)
        return true
    }

    /// Revokes whatever was recorded by a PREVIOUS round of selection for this flow (review finding): a new
    /// `credential_selection`/`match_request` for a flow that already has a recorded selection must not leave that
    /// older grant usable if THIS round is declined, matches nothing, or errors before reaching `recordConsent`
    /// again - an engine that ignored the decline/no-match answer could otherwise still `sign_presentation` against
    /// the previous round's credentials, which were never consented to for whatever this new round was actually
    /// asking. Called before either handler's first `await`, so every one of their early-return paths (unpresentable
    /// answer, ineligible selection, an error) leaves this flow with NO recorded selection rather than a stale one -
    /// only a FRESH, successful `recordConsent` call at the end of the same round restores it.
    func revokePreviousConsent(flowId: String) {
        lock.lock(); consentRecordsByFlow.removeValue(forKey: flowId); lock.unlock()
    }
}
