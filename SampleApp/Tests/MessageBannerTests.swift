// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import Foundation
@testable import SirosSampleApp

/// Unit tests for the sample's String Catalog and non-blocking message banner.
final class MessageBannerTests: XCTestCase {

    func testInfoMessageAutoDismissesSoonerThanError() {
        let info = BannerMessage(kind: .info, text: "Saved")
        let error = BannerMessage(kind: .error, text: "Failed")

        XCTAssertLessThan(info.autoDismissDuration, error.autoDismissDuration)
        XCTAssertGreaterThan(info.autoDismissDuration, 0)
        XCTAssertGreaterThan(error.autoDismissDuration, 0)
    }

    func testEachMessageGetsADistinctIdentity() {
        let first = BannerMessage(kind: .error, text: "Network error")
        let second = BannerMessage(kind: .error, text: "Network error")

        XCTAssertNotEqual(first.id, second.id)
        XCTAssertNotEqual(first, second)
        XCTAssertEqual(first, first)
    }

    // MARK: - String Catalog completeness

    func testEnglishAndSwedishLocalizationsHaveIdenticalKeySets() throws {
        let en = try StringCatalogTestSupport.values(language: "en")
        let sv = try StringCatalogTestSupport.values(language: "sv")

        XCTAssertEqual(Set(en.keys), Set(sv.keys))
        XCTAssertEqual(StringCatalogTestSupport.sourceLanguage, "en")
    }

    func testEnglishAndSwedishLocalizationsShareThePlaceholderShapePerKey() throws {
        func placeholders(_ value: String) -> [String] {
            let pattern = #"%\d+\$[@ds]"#
            guard let regex = try? NSRegularExpression(pattern: pattern) else { return [] }
            let range = NSRange(value.startIndex..., in: value)
            return regex.matches(in: value, range: range).compactMap {
                Range($0.range, in: value).map { String(value[$0]) }
            }.sorted()
        }

        let en = try StringCatalogTestSupport.values(language: "en")
        let sv = try StringCatalogTestSupport.values(language: "sv")

        for (key, enValue) in en {
            guard let svValue = sv[key] else { continue }
            XCTAssertEqual(placeholders(enValue), placeholders(svValue), "mismatched placeholders for \(key)")
        }
    }

    /// Darwin Foundation cannot format a Swift String through `%s`; catalog
    /// values use `%@` for strings and `%d`/`%ld` for integers.
    func testNoLocalizationUsesRawStringFormatSpecifier() throws {
        let pattern = #"%(\d+\$)?s"#
        let regex = try XCTUnwrap(try? NSRegularExpression(pattern: pattern))

        for language in ["en", "sv"] {
            let values = try StringCatalogTestSupport.values(language: language)
            for (key, value) in values {
                let range = NSRange(value.startIndex..., in: value)
                XCTAssertTrue(regex.matches(in: value, range: range).isEmpty, "\(language) \(key) uses %s")
            }
        }
    }
}
