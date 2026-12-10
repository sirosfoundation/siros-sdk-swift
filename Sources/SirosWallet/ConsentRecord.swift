// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// What the user consented to disclose for one (query, credential) pair — the
/// SAME value this wallet recorded for its own `select_credentials` decision,
/// the one thing an engine cannot have invented on its own.
///
/// `claims` nil means the WHOLE credential was consented with no claim-level
/// restriction (a DCQL query with no `claims` array, or a non-DCQL match) —
/// distinct from an explicit, empty claim set. The distinction matters
/// downstream: some signers (mdoc) read an empty disclosed-claims list as
/// "disclose nothing", others (SD-JWT) read it as "disclose everything" —
/// callers must pass `claims` through as recorded, never normalize it to
/// empty.
struct ConsentedSelection: Equatable, Sendable {
    let queryId: String?
    let credentialId: String
    let claims: Set<String>?

    init(queryId: String?, credentialId: String, claims: Set<String>?) {
        self.queryId = queryId
        self.credentialId = credentialId
        self.claims = claims
    }
}

/// The selection the wallet recorded for one flow: what a later
/// `sign_presentation` for that flow is answered from (WMP OpenID4x profile
/// Section 3.2.5 after spec #102 — the request itself carries no selection,
/// so the wallet trusts only this, its own record). Immutable; built once at
/// every point a flow's credential/claim basis is decided (the legacy
/// credential-selection step, the WMP match answer), never mutated afterward,
/// and cleared with the flow (or the whole session).
struct ConsentRecord: Equatable, Sendable {
    /// The recorded selections, in the order they were recorded: the answer's
    /// order (one presented token per selection, the first query's first).
    let selections: [ConsentedSelection]

    init(selections: [ConsentedSelection]) {
        self.selections = selections
    }

    /// Whether `queryId`/`credentialId` was part of this consent at all.
    func contains(queryId: String?, credentialId: String) -> Bool {
        selections.contains { $0.queryId == queryId && $0.credentialId == credentialId }
    }

    /// The consented claims for `queryId`/`credentialId`: nil means the WHOLE
    /// credential was consented (no claim-level restriction). Returns nil both
    /// for "not consented" and for "consented, unrestricted" — callers that
    /// need the two apart check `contains` first.
    func claims(queryId: String?, credentialId: String) -> Set<String>? {
        selections.first { $0.queryId == queryId && $0.credentialId == credentialId }?.claims
    }
}
