// Copyright 2026 SIROS Foundation. BSD-2-Clause License.

import Foundation
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// One complete DCQL claim path. Object members, array indexes and the DCQL
/// all-elements wildcard remain distinct all the way through consent and
/// signing; a leaf name is never a substitute for its path.
public struct DcqlClaimPath: Hashable, Sendable {
    public enum Component: Hashable, Sendable {
        case name(String)
        case index(Int)
        case all
    }

    public let components: [Component]

    public init(components: [Component]) throws {
        guard !components.isEmpty, components.allSatisfy({
            switch $0 {
            case .index(let index): return index >= 0
            case .name, .all: return true
            }
        }) else { throw ClaimPathError.invalidPath }
        self.components = components
    }

    public init(names: [String]) throws {
        try self.init(components: names.map(Component.name))
    }

    /// Stable JSON-array representation carried by the existing string-based
    /// consent/signing APIs without discarding array components.
    public var encoded: String {
        let values = components.map { component -> Any in
            switch component {
            case .name(let name): return name
            case .index(let index): return index
            case .all: return NSNull()
            }
        }
        // The component types above are exactly the JSON scalar set.
        let data = try! JSONSerialization.data(withJSONObject: values)
        return String(decoding: data, as: UTF8.self)
    }

    /// Human-readable path for consent UI. This is for display only; `encoded`
    /// is the lossless form used for authorization and signing.
    public var displayComponents: [String] {
        components.map {
            switch $0 {
            case .name(let name): return name
            case .index(let index): return "[\(index)]"
            case .all: return "[*]"
            }
        }
    }

    public static func decode(_ value: String) throws -> DcqlClaimPath {
        guard value.hasPrefix("[") else {
            // Legacy public signing calls named one top-level claim. Never
            // interpret this as a leaf search at arbitrary depths.
            return try DcqlClaimPath(names: [value])
        }
        guard let data = value.data(using: .utf8),
              let array = try? JSONSerialization.jsonObject(with: data) as? [Any] else {
            throw ClaimPathError.invalidPath
        }
        return try DcqlClaimPath(components: array.map(decodeComponent))
    }

    private static func decodeComponent(_ value: Any) throws -> Component {
        if let name = value as? String { return .name(name) }
        if value is NSNull { return .all }
        if let number = value as? NSNumber {
            let numberType = String(cString: number.objCType)
            guard ["s", "i", "l", "q", "Q"].contains(numberType) else { throw ClaimPathError.invalidPath }
            let index = number.intValue
            guard index >= 0, Double(index) == number.doubleValue else { throw ClaimPathError.invalidPath }
            return .index(index)
        }
        throw ClaimPathError.invalidPath
    }
}

public enum ClaimPathError: Error, Sendable {
    case invalidPath
}

/// The digest formula SD-JWT uses to bind disclosures into the issuer payload.
public enum SdJwtDisclosureDigest {
    public static func sha256Base64Url(_ disclosure: String) -> String {
        let digest = SHA256.hash(data: Data(disclosure.utf8))
        return Data(digest).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
