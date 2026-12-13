// Copyright 2026 SIROS Foundation. BSD-2-Clause License.

import Foundation
import SirosCredentials
import SirosKeystore

/// Central, signing-time non-disclosability policy for raw presentations.
enum PresentationDisclosurePolicy {
    private static let nymAuthDeniedLeaves: Set<String> = ["ssc", "psc", "secret_seed", "birth_date"]

    static func allowedClaims(
        credential: StoredCredential,
        requestedClaims: [String]?
    ) throws -> [String]? {
        let never = try (credential.metadata?.claims ?? []).filter { $0.sd == "never" }.map {
            try DcqlClaimPath(names: $0.path)
        }
        let nymAuth = isNymAuth(credential)
        let prohibited: (DcqlClaimPath) -> Bool = { path in
            (nymAuth && path.components.last.flatMap(nymLeaf) == true) || never.contains { overlaps($0, path) }
        }

        if let requestedClaims {
            let paths = try requestedClaims.map(DcqlClaimPath.decode)
            guard !paths.contains(where: prohibited) else {
                throw SirosError.wallet(message: "The request asks for an attribute that is not disclosable in a raw presentation")
            }
            return requestedClaims
        }
        guard nymAuth || !never.isEmpty else { return nil }

        // Nil was the caller's unrestricted choice, not consent to prohibited
        // fields. Replace it with an explicit allow-set at the signing boundary.
        let allPaths: [DcqlClaimPath]
        if credential.format == "mso_mdoc" {
            guard let document = CredentialUtils.parseMdocDocument(credential.raw) else {
                throw SirosError.wallet(message: "Cannot enforce disclosure policy on a malformed mdoc")
            }
            allPaths = try document.issuerSigned.nameSpaces.flatMap { namespace, items in
                try items.map { try DcqlClaimPath(names: [namespace, $0.item.elementIdentifier]) }
            }
        } else {
            try refusePlaintextProhibitedClaims(credential: credential, never: never, nymAuth: nymAuth)
            allPaths = try SdJwtDisclosureSelection.disclosurePaths(in: credential.raw)
        }
        return try allPaths.filter { !prohibited($0) }.map(\.encoded)
    }

    private static func isNymAuth(_ credential: StoredCredential) -> Bool {
        let identifiers = [
            credential.credentialConfigurationId,
            credential.metadata?.vct,
            credential.metadata?.doctype,
            CredentialUtils.vctOf(credential),
        ]
        return identifiers.compactMap { $0?.lowercased() }.contains { $0.contains("nym_auth") }
    }

    private static func nymLeaf(_ component: DcqlClaimPath.Component) -> Bool? {
        guard case .name(let name) = component else { return nil }
        return nymAuthDeniedLeaves.contains(name)
    }

    private static func overlaps(_ lhs: DcqlClaimPath, _ rhs: DcqlClaimPath) -> Bool {
        zip(lhs.components, rhs.components).allSatisfy { left, right in
            switch (left, right) {
            case (.name(let a), .name(let b)): return a == b
            case (.index(let a), .index(let b)): return a == b
            case (.all, .index), (.index, .all): return true
            default: return false
            }
        }
    }

    private static func refusePlaintextProhibitedClaims(
        credential: StoredCredential,
        never: [DcqlClaimPath],
        nymAuth: Bool
    ) throws {
        guard let payload = CredentialUtils.parseJwtPayload(credential.raw) else {
            throw SirosError.wallet(message: "Cannot enforce disclosure policy on a malformed SD-JWT")
        }
        if never.contains(where: { containsPlainValue(payload, at: $0.components) }) ||
            (nymAuth && containsPlainNymSecret(payload)) {
            throw SirosError.wallet(message: "A non-disclosable attribute is embedded in the issuer payload and cannot be filtered")
        }
    }

    private static func containsPlainValue(_ root: [String: Any], at path: [DcqlClaimPath.Component]) -> Bool {
        var current: Any = root
        for component in path {
            switch component {
            case .name(let name):
                guard let object = current as? [String: Any], let next = object[name] else { return false }
                current = next
            case .index(let index):
                guard let array = current as? [Any], array.indices.contains(index) else { return false }
                current = array[index]
            case .all:
                return false
            }
        }
        // A digest placeholder is removable by selective disclosure; a plain
        // scalar/object in the issuer JWT is permanently visible to a verifier.
        if let object = current as? [String: Any], object["_sd"] != nil { return false }
        if let array = current as? [Any], array.contains(where: {
            ($0 as? [String: Any])?["..."] != nil
        }) { return false }
        return true
    }

    private static func containsPlainNymSecret(_ value: Any) -> Bool {
        if let object = value as? [String: Any] {
            for (key, child) in object where key != "_sd" && key != "_sd_alg" {
                if nymAuthDeniedLeaves.contains(key) || containsPlainNymSecret(child) { return true }
            }
        } else if let array = value as? [Any] {
            return array.contains(where: containsPlainNymSecret)
        }
        return false
    }
}
