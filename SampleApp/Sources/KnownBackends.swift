// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// One KNOWN wallet-backend profile of the id.siros.org environment.
///
/// The Kotlin sample's pre-login gear (#504, "backend-profile management
/// before login") keeps a user-EDITABLE backend registry
/// (`BackendProfiles.kt`): Android can complete any backend's OAuth login
/// round-trip. iOS cannot — custom URL schemes are registered statically
/// in the Info.plist (universal links in the Associated-Domains
/// entitlement), so a backend added at runtime could never redirect home.
/// The Swift port is therefore a picker over the compile-time known set
/// only: every entry carries a FIXED backend URL, no entry's URL is ever
/// editable, and there is no add-custom-backend path. This is the ONE
/// deliberate Kotlin↔Swift divergence of the pre-login gear — see
/// `SettingsView`'s doc comment and the PR's parity matrix.
enum KnownBackend: String, CaseIterable, Identifiable {
    /// The id.siros.org environment's own default-tenant backend — the
    /// fresh-install selection. (`/api/v1/tenants/default/config` answers
    /// display name "SIROS ID Wallet".)
    case sirosId = "sirosid"
    /// The GDC deployment's wallet proxy — the Kotlin sample's seeded
    /// "Default" profile.
    case gdc = "gdc"
    /// The TECCA conformance tenant's backend.
    case tecca = "tecca"

    var id: String { rawValue }

    /// The profile's label in the picker (Kotlin's `BackendProfile.name`).
    var label: String {
        switch self {
        case .sirosId: return "SIROS ID (id.siros.org)"
        case .gdc: return "Default (GDC)"
        case .tecca: return "TECCA"
        }
    }

    /// The FIXED backend URL (`WalletConfig.backendUrl`). Read-only for
    /// every backend — iOS cannot support arbitrary backends.
    var backendUrl: String {
        switch self {
        case .sirosId: return "https://default.wallet-backend.id.siros.org"
        case .gdc: return "https://sirosid-gdc-wallet-proxy.fly.dev"
        case .tecca: return "https://tecca.wallet-backend.id.siros.org"
        }
    }

    /// The tenant a fresh switch lands on (`WalletConfig.tenantId`) —
    /// the field itself stays editable afterwards, mirroring the Kotlin
    /// switch materializing the profile into the connection fields.
    var defaultTenantId: String {
        switch self {
        case .sirosId, .gdc: return "default"
        case .tecca: return "tecca"
        }
    }

    /// The fresh-install selection ("default selection is id.siros.org").
    static let defaultBackend: KnownBackend = .sirosId
}

/// Persistence of WHICH known backend is selected — the Swift analog of
/// Kotlin's `BackendProfiles.currentId` (`current_backend_id` pref).
///
/// The selected profile's URL/tenant are MATERIALIZED into
/// `WalletViewModel`'s own persisted `backendUrl`/`tenantId` keys (the
/// "individual keys remain the materialized current state" rule of the
/// Kotlin registry): every existing reader of those keys — including the
/// env-override path and the wallet construction — keeps working
/// unchanged. The stored profile id only drives the picker's selection.
enum KnownBackendSelection {
    static let storageKey = "siros_backend_profile"

    /// The persisted selection, or `defaultBackend` for a fresh install.
    static func current(defaults: UserDefaults = .standard) -> KnownBackend {
        guard let raw = defaults.string(forKey: storageKey),
              let backend = KnownBackend(rawValue: raw) else {
            return .defaultBackend
        }
        return backend
    }

    /// Persists the selection (Kotlin's `saveCurrentId`).
    static func setCurrent(_ backend: KnownBackend, defaults: UserDefaults = .standard) {
        defaults.set(backend.rawValue, forKey: storageKey)
    }

    /// The profile whose fixed URL the stored `siros_backend_url` equals —
    /// the first-run migration of an install that configured a backend
    /// before profiles existed (Kotlin's `seed`), and the way an
    /// `SIROS_BACKEND_URL` env override still names a known profile when
    /// it can. nil = the stored URL names no known backend (a dev
    /// override): the picker shows no selection and the URL row shows
    /// the stored value, still read-only.
    static func matching(url: String, defaults: UserDefaults = .standard) -> KnownBackend? {
        let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
        return KnownBackend.allCases.first { $0.backendUrl == trimmed }
    }
}
