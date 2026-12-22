// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import XCTest

/// Reads the app's localization from the **compiled** bundle tables, not the
/// source tree. The source-tree form (`#filePath` walked up to
/// `Resources/Localizable.xcstrings`) only worked where the test host can
/// see the build machine's filesystem: true on the GitHub CI simulators,
/// false in Xcode Cloud's test environment, where the v0.26.1 TestFlight
/// upload was blocked with "Localizable.xcstrings couldn't be opened
/// because there is no such file". The String Catalog compiler bakes every
/// language's table into the app bundle the test host already runs in, so
/// parsing those is destination-independent and reads exactly what the
/// shipped app carries.
enum StringCatalogTestSupport {
    /// The test host's bundle: the unit tests run inside the app, so this is
    /// the app bundle carrying the compiled `Localizable` tables.
    static var hostBundle: Bundle { .main }

    /// The catalog's development language, as the built bundle declares it.
    /// Read straight from `CFBundleDevelopmentRegion` in the Info.plist - the
    /// `Bundle.developmentLocalizationCode` accessor this replaced was removed
    /// from the Swift face of newer SDKs (Xcode Cloud's Xcode, newer than the
    /// 26.3 GitHub CI runners, fails with "Value of type 'Bundle' has no
    /// member 'developmentLocalizationCode'"); the plist key has been the
    /// ground truth on every SDK there has ever been.
    static var sourceLanguage: String? {
        hostBundle.object(forInfoDictionaryKey: "CFBundleDevelopmentRegion") as? String
    }

    /// One language's compiled table: the String Catalog compiler emits
    /// `<lang>.lproj/Localizable.strings` (a binary property list) on
    /// current Xcode; `.loctable` is the older shape. Both parse as plists.
    static func table(language: String) throws -> [String: String] {
        for ext in ["strings", "loctable"] {
            guard let url = hostBundle.url(
                forResource: "Localizable",
                withExtension: ext,
                subdirectory: nil,
                localization: language
            ) else { continue }
            let data = try Data(contentsOf: url)
            if ext == "loctable" {
                // A loctable is `<table name, <key, value>>` - one outer
                // entry per table name; any of them is the language's pairs.
                if let outer = try? PropertyListSerialization.propertyList(
                    from: data, options: [], format: nil
                ) as? [String: Any] {
                    if let inner = outer.values.compactMap({ $0 as? [String: String] }).first {
                        return inner
                    }
                }
                continue
            }
            if let dict = try? PropertyListSerialization.propertyList(
                from: data, options: [], format: nil
            ) as? [String: String] {
                return dict
            }
        }
        throw NSError(
            domain: "StringCatalogTestSupport",
            code: 1,
            userInfo: [
                NSLocalizedDescriptionKey:
                    "No compiled \(language) localization table reached the test host bundle - "
                    + "the String Catalog did not compile into the app",
            ]
        )
    }

    static func value(_ key: String, language: String, table: [String: String]) -> String? {
        table[key]
    }

    /// The language's own full table - the compiled equivalent of the raw
    /// catalog's per-language section.
    static func values(language: String) throws -> [String: String] {
        try table(language: language)
    }
}
