// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// A match flow's `wmp.flow.complete` result is not fit to travel (WMP OpenID4x
/// profile Sections 3.3.2 and 3.3.3, after spec #102 and spec #30): raised by
/// ``MatchFlowResult/validate(_:queryIds:)`` on the first violation. The
/// message names a member or a rule, never a value — a refusal must not echo
/// what it refused.
public struct MatchResultError: Error, Sendable, Equatable {
    public let detail: String
    public init(_ detail: String) { self.detail = detail }
}

/// The result of a `match` flow (WMP OpenID4x profile Section 3.3.2): the
/// closed set of THREE members — `satisfiable`, `satisfiable_query_ids` and
/// `code`, and nothing else. It holds no credential data: no claim value or
/// name, no disclosure, no credential identifier, `vct`, `doctype`, format,
/// issuer or free text can ride along (Section 3.3.3), so the orchestrator
/// learns whether the wallet can satisfy the query, for which of its own query
/// ids, and nothing else.
///
/// The `selection_handle` of earlier drafts is gone (spec #102): a result that
/// carries it — well-formed or not — is refused as a member outside the
/// closed set.
///
/// Mirrors go-wmp `openid4x.MatchResult` and wmp-js `validateMatchResult`
/// member for member.
public struct MatchFlowResult: Equatable, Sendable {
    /// `true` if the wallet can satisfy the query, including its
    /// `credential_sets`; REQUIRED.
    public let satisfiable: Bool

    /// The `id` values of the query's credential queries the wallet can
    /// satisfy; OPTIONAL, unique.
    public let satisfiableQueryIds: [String]?

    /// `no_match`, `insufficient` or `error`: REQUIRED when `satisfiable` is
    /// false, absent when true.
    public let code: String?

    public init(satisfiable: Bool, satisfiableQueryIds: [String]? = nil, code: String? = nil) {
        self.satisfiable = satisfiable
        self.satisfiableQueryIds = satisfiableQueryIds
        self.code = code
    }

    /// The whole set of members a match result may carry (profile Section 3.3.2).
    public static let closedSet: Set<String> = ["satisfiable", "satisfiable_query_ids", "code"]

    /// The whole set of `code` values (profile Section 3.3.2).
    public static let codes: Set<String> = ["no_match", "insufficient", "error"]

    /// Validates the `result` of a `wmp.flow.complete` for a flow of type
    /// `match` against the closed set of profile Section 3.3.2 and returns it
    /// typed. The CALLER selects this check by the flow type it recorded for
    /// the `flow_id` when the flow started, never by members of the result
    /// (Section 3.3.3 and spec #30): a result that omits `satisfiable` is
    /// refused like any other, and no other flow type's result is judged by
    /// these rules.
    ///
    /// - Parameter queryIds: the `id` values of the verifier's DCQL query when
    ///   known (``dcqlQueryIds(_:)`` of the start's `dcql_query`); every
    ///   `satisfiable_query_ids` element must then be one of them.
    /// - Throws: ``MatchResultError`` on the first violation: a member outside
    ///   the closed set (the removed `selection_handle`, a claim, a credential
    ///   id, a `vct`, free text — anything), `satisfiable` missing or not a
    ///   boolean, `code` present although `satisfiable` is true or absent when
    ///   it is false or not one of ``codes``, `satisfiable_query_ids` not an
    ///   array of unique strings or holding an id that is not one of
    ///   `queryIds`. Never echoes a value.
    public static func validate(_ result: [String: AnyCodable]?, queryIds: Set<String>? = nil) throws -> MatchFlowResult {
        guard let result else { throw MatchResultError("match result is not an object") }
        for key in result.keys where !closedSet.contains(key) {
            throw MatchResultError("match result carries a member outside the closed set")
        }
        guard case .bool(let satisfiable)? = result["satisfiable"] else {
            throw MatchResultError("satisfiable is not a boolean")
        }
        var code: String?
        if let codeMember = result["code"] {
            guard case .string(let value) = codeMember, codes.contains(value) else {
                throw MatchResultError("code is not one of no_match, insufficient, error")
            }
            code = value
        }
        if satisfiable, code != nil {
            throw MatchResultError("code present although satisfiable is true")
        }
        if !satisfiable, code == nil {
            throw MatchResultError("code absent although satisfiable is false")
        }
        var ids: [String]?
        if let idsMember = result["satisfiable_query_ids"] {
            guard case .array(let rawIds) = idsMember else {
                throw MatchResultError("satisfiable_query_ids is not an array of strings")
            }
            var seen = Set<String>()
            var decoded: [String] = []
            for element in rawIds {
                guard case .string(let id) = element else {
                    throw MatchResultError("satisfiable_query_ids is not an array of strings")
                }
                guard seen.insert(id).inserted else {
                    throw MatchResultError("satisfiable_query_ids repeats an element")
                }
                if let known = queryIds, !known.contains(id) {
                    throw MatchResultError("satisfiable_query_ids has an element that is not an id of the query")
                }
                decoded.append(id)
            }
            ids = decoded
        }
        return MatchFlowResult(satisfiable: satisfiable, satisfiableQueryIds: ids, code: code)
    }
}

/// The `id` of each credential query of a DCQL query: what a `match` flow's
/// start carries in its `dcql_query` (`{"credentials": [{"id": …}, …]}`), and
/// the one context a client needs to check every `satisfiable_query_ids`
/// element against (profile Section 3.3.2 — the orchestrator holds the query).
/// Entries without a string `id` are not credential queries and are skipped.
public func dcqlQueryIds(_ query: [String: AnyCodable]?) -> Set<String> {
    guard let query, case .array(let credentials) = query["credentials"] else { return [] }
    var ids = Set<String>()
    for entry in credentials {
        guard case .object_(let members) = entry,
              case .string(let id)? = members["id"] else { continue }
        ids.insert(id)
    }
    return ids
}
