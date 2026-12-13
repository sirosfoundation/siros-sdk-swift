// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// The consented claim names a wallet records for the credentials a match
/// covers — the derivation that built the OLD `consent` flow action's
/// `disclosed_claims` (#249's era) and now builds the wallet's OWN
/// `select_credentials` record instead (WMP OpenID4x profile Section 3.2.3.1
/// after spec #102: the action names only query ids, so the claims stay in
/// the record, which is what a later `sign_presentation` is answered from —
/// Section 3.2.5, nothing is echoed any more, so there is nothing to
/// compare). Pure and Foundation-only, so it is unit-testable without any
/// live wallet or platform crypto.
public enum ConsentMatcher {
    /// The consented claims for every credential a match covers: complete
    /// paths encoded as JSON arrays, deduplicated — the SAME derivation every
    /// recording site uses, so no namespace or ancestor component is lost.
    /// One entry per id in `credentialIds` (the credentials actually selected
    /// from this match).
    public static func consentedClaims(requestedClaims: [[String]], credentialIds: [String]) -> [String: Set<String>] {
        var seen = Set<String>()
        let claims = Set(requestedClaims.compactMap { path in
            (try? JSONSerialization.data(withJSONObject: path)).flatMap {
                String(data: $0, encoding: .utf8)
            }
        }.filter { seen.insert($0).inserted })
        var result: [String: Set<String>] = [:]
        for id in credentialIds { result[id] = claims }
        return result
    }
}
