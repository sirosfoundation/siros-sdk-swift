// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import SirosCredentials

/// Resolves SD-JWT object/array disclosures against complete DCQL paths.
/// Malformed disclosures and malformed selection paths throw: neither the
/// software keystore nor the WSCD adapter is allowed to disclose "unknown"
/// material by default.
public enum SdJwtDisclosureSelection {
    private enum Kind {
        case object(name: String)
        case arrayElement
    }

    private struct Disclosure {
        let encoded: String
        let value: Any
        let kind: Kind
        var path: [DcqlClaimPath.Component]?
    }

    private struct AvailablePath {
        let path: [DcqlClaimPath.Component]
        let nearestDisclosure: String?
    }

    static func select(
        issuerJwt: String,
        disclosures: [String],
        disclosedClaims: [String]?
    ) throws -> [String] {
        var byDigest: [String: Disclosure] = [:]
        for encoded in disclosures {
            let parsed = try parse(encoded)
            let digest = SdJwtDisclosureDigest.sha256Base64Url(encoded)
            guard byDigest[digest] == nil else {
                throw KeystoreError.invalidParameter("Duplicate SD-JWT disclosure")
            }
            byDigest[digest] = parsed
        }
        let payload = try issuerPayload(issuerJwt)
        var parents: [String: String] = [:]
        var available: [AvailablePath] = []
        var active: Set<String> = []
        try walk(payload, path: [], parent: nil, nodes: &byDigest, parents: &parents,
                 available: &available, active: &active)

        // Nil remains the explicit unrestricted presentation. Validation above
        // still applies to every disclosure, including unreferenced ones.
        guard let disclosedClaims else { return disclosures }
        guard !disclosedClaims.isEmpty else { return [] }
        let selected = try disclosedClaims.map(DcqlClaimPath.decode)
        var included: Set<String> = []
        for candidate in available where selected.contains(where: { matches($0, candidate.path) }) {
            var digest = candidate.nearestDisclosure
            while let current = digest, !included.contains(current) {
                included.insert(current)
                digest = parents[current]
            }
        }

        // Disclosures are digest-signed, indivisible byte strings. Including a
        // nearest disclosure or one of its ancestors exposes all plaintext in
        // that value, not just the nested path that caused its inclusion.
        // Refuse the selection instead of silently revealing a sibling.
        for digest in included {
            guard let disclosure = byDigest[digest], let root = disclosure.path else {
                throw KeystoreError.invalidParameter("SD-JWT disclosure has no signed placement")
            }
            for exposed in plaintextLeaves(disclosure.value, at: root)
            where !selected.contains(where: { covers($0, exposed) }) {
                throw KeystoreError.invalidParameter(
                    "The selection would expose plaintext claims outside the consented paths"
                )
            }
        }
        return disclosures.filter { included.contains(SdJwtDisclosureDigest.sha256Base64Url($0)) }
    }

    /// Every disclosure-backed value path in a stored SD-JWT. Wallet policy
    /// uses this to turn an unrestricted presentation into an explicit set
    /// when non-disclosable claims must be excluded.
    public static func disclosurePaths(in credential: String) throws -> [DcqlClaimPath] {
        let parts = credential.split(separator: "~", omittingEmptySubsequences: false).map(String.init)
        guard let issuerJwt = parts.first else { return [] }
        let disclosures = parts.dropFirst().filter { !$0.isEmpty }
        var byDigest: [String: Disclosure] = [:]
        for encoded in disclosures {
            let parsed = try parse(encoded)
            let digest = SdJwtDisclosureDigest.sha256Base64Url(encoded)
            guard byDigest[digest] == nil else { throw KeystoreError.invalidParameter("Duplicate SD-JWT disclosure") }
            byDigest[digest] = parsed
        }
        let payload = try issuerPayload(issuerJwt)
        var parents: [String: String] = [:]
        var available: [AvailablePath] = []
        var active: Set<String> = []
        try walk(payload, path: [], parent: nil, nodes: &byDigest, parents: &parents,
                 available: &available, active: &active)
        var seen: Set<DcqlClaimPath> = []
        return try available.compactMap { candidate in
            guard candidate.nearestDisclosure != nil, !candidate.path.isEmpty else { return nil }
            let path = try DcqlClaimPath(components: candidate.path)
            return seen.insert(path).inserted ? path : nil
        }
    }

    private static func parse(_ encoded: String) throws -> Disclosure {
        guard let data = base64UrlDecode(encoded),
              let array = try? JSONSerialization.jsonObject(with: data) as? [Any],
              array.count == 2 || array.count == 3,
              let salt = array[0] as? String, !salt.isEmpty else {
            throw KeystoreError.invalidParameter("Malformed SD-JWT disclosure")
        }
        if array.count == 2 {
            return Disclosure(encoded: encoded, value: array[1], kind: .arrayElement, path: nil)
        }
        guard let name = array[1] as? String, !name.isEmpty, name != "_sd", name != "..." else {
            throw KeystoreError.invalidParameter("Malformed SD-JWT object disclosure")
        }
        return Disclosure(encoded: encoded, value: array[2], kind: .object(name: name), path: nil)
    }

    private static func issuerPayload(_ issuerJwt: String) throws -> [String: Any] {
        let parts = issuerJwt.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 3, let data = base64UrlDecode(String(parts[1])),
              let payload = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw KeystoreError.invalidParameter("Malformed SD-JWT issuer JWT")
        }
        return payload
    }

    private static func walk(
        _ value: Any,
        path: [DcqlClaimPath.Component],
        parent: String?,
        nodes: inout [String: Disclosure],
        parents: inout [String: String],
        available: inout [AvailablePath],
        active: inout Set<String>
    ) throws {
        available.append(AvailablePath(path: path, nearestDisclosure: parent))
        if let object = value as? [String: Any] {
            for (name, child) in object where name != "_sd" && name != "_sd_alg" {
                try walk(child, path: path + [.name(name)], parent: parent, nodes: &nodes,
                         parents: &parents, available: &available, active: &active)
            }
            if let hashes = object["_sd"] {
                guard let hashes = hashes as? [String] else {
                    throw KeystoreError.invalidParameter("Malformed SD-JWT _sd member")
                }
                for digest in hashes {
                    guard let disclosure = nodes[digest], case .object(let name) = disclosure.kind else {
                        throw KeystoreError.invalidParameter("SD-JWT references an invalid object disclosure")
                    }
                    try link(digest, at: path + [.name(name)], parent: parent, nodes: &nodes,
                             parents: &parents, available: &available, active: &active)
                }
            }
        } else if let array = value as? [Any] {
            for (index, element) in array.enumerated() {
                let elementPath = path + [.index(index)]
                if let reference = element as? [String: Any], reference.count == 1,
                   let digest = reference["..."] as? String {
                    guard nodes[digest] != nil else {
                        throw KeystoreError.invalidParameter("SD-JWT references an unknown array disclosure")
                    }
                    try link(digest, at: elementPath, parent: parent, nodes: &nodes,
                             parents: &parents, available: &available, active: &active)
                } else {
                    try walk(element, path: elementPath, parent: parent, nodes: &nodes,
                             parents: &parents, available: &available, active: &active)
                }
            }
        }
    }

    private static func link(
        _ digest: String,
        at path: [DcqlClaimPath.Component],
        parent: String?,
        nodes: inout [String: Disclosure],
        parents: inout [String: String],
        available: inout [AvailablePath],
        active: inout Set<String>
    ) throws {
        guard var disclosure = nodes[digest], disclosure.path == nil, !active.contains(digest) else {
            throw KeystoreError.invalidParameter("SD-JWT disclosure graph is cyclic or multiply linked")
        }
        if let parent {
            guard parents[digest] == nil || parents[digest] == parent else {
                throw KeystoreError.invalidParameter("SD-JWT disclosure has multiple parents")
            }
            parents[digest] = parent
        }
        disclosure.path = path
        nodes[digest] = disclosure
        active.insert(digest)
        try walk(disclosure.value, path: path, parent: digest, nodes: &nodes, parents: &parents,
                 available: &available, active: &active)
        active.remove(digest)
    }

    private static func plaintextLeaves(
        _ value: Any,
        at path: [DcqlClaimPath.Component]
    ) -> [[DcqlClaimPath.Component]] {
        if let object = value as? [String: Any] {
            if object.count == 1, object["..."] is String { return [] }
            return object.filter { $0.key != "_sd" && $0.key != "_sd_alg" }.flatMap { name, child in
                plaintextLeaves(child, at: path + [.name(name)])
            }
        }
        if let array = value as? [Any] {
            return array.enumerated().flatMap { index, child in
                plaintextLeaves(child, at: path + [.index(index)])
            }
        }
        return [path]
    }

    private static func covers(
        _ selected: DcqlClaimPath,
        _ exposed: [DcqlClaimPath.Component]
    ) -> Bool {
        guard selected.components.count <= exposed.count else { return false }
        return zip(selected.components, exposed).allSatisfy { wanted, actual in
            switch (wanted, actual) {
            case (.name(let lhs), .name(let rhs)): return lhs == rhs
            case (.index(let lhs), .index(let rhs)): return lhs == rhs
            case (.all, .index): return true
            default: return false
            }
        }
    }

    private static func matches(
        _ selected: DcqlClaimPath,
        _ candidate: [DcqlClaimPath.Component]
    ) -> Bool {
        guard selected.components.count == candidate.count else { return false }
        return zip(selected.components, candidate).allSatisfy { wanted, actual in
            switch (wanted, actual) {
            case (.name(let lhs), .name(let rhs)): return lhs == rhs
            case (.index(let lhs), .index(let rhs)): return lhs == rhs
            case (.all, .index): return true
            default: return false
            }
        }
    }

    private static func base64UrlDecode(_ value: String) -> Data? {
        guard !value.isEmpty, value.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }) else {
            return nil
        }
        var base64 = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        return Data(base64Encoded: base64)
    }
}
