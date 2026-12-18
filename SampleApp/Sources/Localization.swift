// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// Resolves the shared dotted key through the app's String Catalog. Keeping
/// the keys identical to the Kotlin sample's tables leaves one cross-platform
/// vocabulary while Foundation supplies locale selection and English fallback.
func localizedString(_ key: String) -> String {
    String(localized: String.LocalizationValue(key))
}

/// Formats a catalog value with the positional `%1$@`/`%1$d` placeholders
/// used by both sample apps. String arguments use `%@`, never `%s`.
func localizedString(_ key: String, _ args: CVarArg...) -> String {
    String(format: localizedString(key), arguments: args)
}
