// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// The `select_credentials` action params are not fit to travel (WMP OpenID4x
/// profile Section 3.2.3.1, `schema/methods/select-credentials-params.json`,
/// after spec #102): raised by ``SelectCredentials/validate(params:ctx:)`` and
/// ``SelectCredentials/build(consent:queryIds:ctx:)`` on the first violation.
/// The message names a member or a rule, never a value — a refusal must not
/// echo what it refused.
public struct SelectCredentialsError: Error, Sendable, Equatable {
    public let detail: String
    public init(_ detail: String) { self.detail = detail }
}

/// The `select_credentials` consent action (WMP OpenID4x profile Section
/// 3.2.3.1), the wallet's answer naming which of the verifier's own query ids
/// the user consented to answer.
///
/// The params are a closed set: `consent` and `selections` of `{query_id}` —
/// one element per consented query and NOTHING else (the schema's
/// `additionalProperties: false`). Nothing that identifies a credential, a
/// claim or the user can ride along, so the orchestrator learns only that the
/// user consented and for which of the verifier's own query ids. Unknown
/// members are REFUSED here, unlike elsewhere in WMP (Core Section 9.5):
/// ignoring a member would still have received it. That includes the
/// `selection_handle` of earlier drafts — spec #102 removed it (the wallet
/// keys its record of the user's selection on the `oid4vp` flow's `flow_id`,
/// so a selection carries no handle of its own), so a stray one is an unknown
/// member of the closed set, refused whatever form it arrives in (the
/// `flow-select-credentials-refused-selection-handle` vector).
///
/// Mirrors wmp-js `consent.ts` and go-wmp `select_credentials.go` member for
/// member.
public enum SelectCredentials {
    /// The action's name on the wire (profile Section 3.2.3.1:
    /// `select_credentials`, never `consent`).
    public static let action = "select_credentials"

    /// One consented credential query: the verifier's own `query_id`, and nothing else.
    public struct Selection: Equatable, Sendable {
        public let queryId: String

        public init(queryId: String) { self.queryId = queryId }

        /// The wire form: `{query_id}` and nothing else.
        public var wire: [String: AnyCodable] { ["query_id": .string(queryId)] }
    }

    /// A validated action: the user's decision, and (when they consented) one
    /// ``Selection`` per consented query.
    public struct Decision: Equatable, Sendable {
        public let consent: Bool
        public let selections: [Selection]

        public init(consent: Bool, selections: [Selection] = []) {
            self.consent = consent
            self.selections = selections
        }
    }

    /// The ids of the verifier's credential queries this wallet was asked to
    /// answer (a DCQL query's `credentials[].id`, or a Presentation Exchange
    /// request's `input_descriptors[].id`). When known, every selection's
    /// ``Selection/queryId`` must be one; a verifier's own ids are the one
    /// thing the orchestrator, which holds the request, checks better than
    /// the form alone.
    public struct Context: Sendable {
        public let queryIds: Set<String>?

        public init(queryIds: Set<String>? = nil) { self.queryIds = queryIds }
    }

    /// True for a well-formed `query_id` (profile Section 3.2.3.1 form: 1 to
    /// 256 CODE POINTS — not UTF-16 units — no ASCII or Unicode whitespace,
    /// no C0 or C1 controls, no zero-width or byte-order-mark characters, the
    /// form of the schema's pattern). `value` may be anything: a non-string is
    /// never a query id.
    public static func isQueryId(_ value: AnyCodable?) -> Bool {
        guard case .string(let text)? = value else { return false }
        var count = 0
        var iterator = text.unicodeScalars.makeIterator()
        while let scalar = iterator.next() {
            // The forbidden ranges of the schema pattern, member for member
            // with wmp-js's consent.ts.
            switch scalar.value {
            case 0x0000...0x0020, 0x007f...0x00a0, 0x1680, 0x2000...0x200b,
                 0x2028...0x202f, 0x205f...0x2060, 0x3000, 0xfeff:
                return false
            default:
                break
            }
            count += 1
        }
        return (1...256).contains(count)
    }

    /// Checks the `params` of a `select_credentials` action against the
    /// closed set of profile Section 3.2.3.1 and returns them as a
    /// ``Decision``.
    ///
    /// - Throws: ``SelectCredentialsError`` on the first violation: a member
    ///   outside the closed set (a selection is `{query_id}` and nothing else
    ///   — a `selection_handle`, a `credential_id`, `disclosed_claims`, a
    ///   `vct`, a `format` or any other name included), a wrong type, a
    ///   malformed `query_id`, a `query_id` that is repeated (or not one of
    ///   `ctx`'s query ids), selections present when consent is false, or
    ///   absent/empty when it is true. Never echoes a value.
    public static func validate(_ params: [String: AnyCodable]?, ctx: Context = Context()) throws -> Decision {
        guard let params else { throw SelectCredentialsError("params is not an object") }
        for key in params.keys where key != "consent" && key != "selections" {
            throw SelectCredentialsError("params carries a member outside the closed set")
        }
        guard case .bool(let consent)? = params["consent"] else {
            throw SelectCredentialsError("consent is not a boolean")
        }
        // Present-but-not-an-array is refused like an unknown member: the
        // member was received either way (Core Section 9.5 does not apply).
        if let selectionsMember = params["selections"] {
            guard case .array(let rawSelections) = selectionsMember else {
                throw SelectCredentialsError("selections is not an array")
            }
            if !consent {
                if !rawSelections.isEmpty {
                    throw SelectCredentialsError("selections present although consent is false")
                }
                return Decision(consent: false)
            }
            if rawSelections.isEmpty {
                throw SelectCredentialsError("selections absent or empty although consent is true")
            }
            var seen = Set<String>()
            var selections: [Selection] = []
            for (index, element) in rawSelections.enumerated() {
                guard case .object_(let selection) = element else {
                    throw SelectCredentialsError("selections[\(index)] is not an object")
                }
                for key in selection.keys where key != "query_id" {
                    throw SelectCredentialsError("selections[\(index)] carries a member outside the closed set")
                }
                guard isQueryId(selection["query_id"]) else {
                    throw SelectCredentialsError("selections[\(index)].query_id is missing or malformed")
                }
                guard case .string(let queryId)? = selection["query_id"] else {
                    throw SelectCredentialsError("selections[\(index)].query_id is missing or malformed")
                }
                guard seen.insert(queryId).inserted else {
                    throw SelectCredentialsError("query_id repeated")
                }
                if let known = ctx.queryIds, !known.contains(queryId) {
                    throw SelectCredentialsError("selections[\(index)].query_id is not an id of the request")
                }
                selections.append(Selection(queryId: queryId))
            }
            return Decision(consent: true, selections: selections)
        }
        if consent {
            throw SelectCredentialsError("selections absent or empty although consent is true")
        }
        return Decision(consent: false)
    }

    /// Builds the `params` of a `select_credentials` action after validating
    /// them (profile Section 3.2.3.1): the user declined (`consent: false`) or
    /// consents to `queryIds` — one `{query_id}` per consented query and
    /// nothing else. The wallet keys its record of this decision on the
    /// `oid4vp` flow id; the `sign_presentation` that follows names that flow
    /// in `parent_flow_id` and carries no selection of its own (profile
    /// Section 3.2.5 after spec #102).
    ///
    /// - Throws: ``SelectCredentialsError`` as ``validate(params:ctx:)``'s:
    ///   an empty consent (the schema requires at least one selection when
    ///   consent is true) or a query id that is not one of `ctx`'s.
    public static func build(consent: Bool, queryIds: [String] = [], ctx: Context = Context()) throws -> [String: AnyCodable] {
        let params: [String: AnyCodable] = consent
            ? ["consent": .bool(true), "selections": .array(queryIds.map { .object_(Selection(queryId: $0).wire) })]
            : ["consent": .bool(false)]
        _ = try validate(params, ctx: ctx)
        return params
    }
}
