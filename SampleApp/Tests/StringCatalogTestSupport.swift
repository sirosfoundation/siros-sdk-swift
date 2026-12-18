// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import XCTest

enum StringCatalogTestSupport {
    static func catalog() throws -> [String: Any] {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Resources/Localizable.xcstrings")
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    static func value(_ key: String, language: String, catalog: [String: Any]) -> String? {
        let strings = catalog["strings"] as? [String: Any]
        let entry = strings?[key] as? [String: Any]
        let localizations = entry?["localizations"] as? [String: Any]
        let localization = localizations?[language] as? [String: Any]
        let unit = localization?["stringUnit"] as? [String: Any]
        return unit?["value"] as? String
    }

    static func values(language: String, catalog: [String: Any]) throws -> [String: String] {
        let strings = try XCTUnwrap(catalog["strings"] as? [String: Any])
        return try strings.reduce(into: [:]) { result, item in
            result[item.key] = try XCTUnwrap(value(item.key, language: language, catalog: catalog), item.key)
        }
    }
}
