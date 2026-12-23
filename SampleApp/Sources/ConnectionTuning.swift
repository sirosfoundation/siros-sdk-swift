// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import SirosWallet

/// The connection-tuning knobs the signed-in Settings > Connection screen
/// exposes (the Swift mirror of the Kotlin sample's `ConnectionSettings`
/// bundle and `connectionDiffersFrom`): the `WalletConfig` values that
/// tune HOW the wallet reaches its (fixed) backend and engine, persisted
/// under their own `UserDefaults` keys and read at every wallet
/// construction. An unset key means the SDK default - the sample never
/// hard-codes a knob's value (every config knob is settable, no hidden
/// constants).
enum ConnectionTuning {

    static let registryUrlKey = "siros_registry_url"
    static let clockToleranceKey = "siros_clock_tolerance_seconds"
    static let trustDecisionCacheTtlKey = "siros_trust_decision_cache_ttl_seconds"
    static let engineConnectRetriesKey = "siros_engine_connect_retries"
    static let bbsCredentialTypesKey = "siros_bbs_credential_types"

    /// TS11 registry base URL; blank = the SDK's derived default.
    static func registryUrl(defaults: UserDefaults = .standard) -> String? {
        guard let stored = defaults.string(forKey: registryUrlKey)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !stored.isEmpty else { return nil }
        return stored
    }

    /// Validity/status clock-skew leeway, seconds. Unset = 60 (the SDK
    /// default, not a value this sample invents).
    static func clockTolerance(defaults: UserDefaults = .standard) -> TimeInterval {
        guard defaults.object(forKey: clockToleranceKey) != nil else { return 60 }
        return max(0, defaults.double(forKey: clockToleranceKey))
    }

    /// Trust-decision cache TTL, seconds; 0 disables. Unset = 300.
    static func trustDecisionCacheTtl(defaults: UserDefaults = .standard) -> TimeInterval {
        guard defaults.object(forKey: trustDecisionCacheTtlKey) != nil else { return 300 }
        return max(0, defaults.double(forKey: trustDecisionCacheTtlKey))
    }

    /// Connect attempts per engine provider before failover. Unset = 2.
    static func engineConnectRetries(defaults: UserDefaults = .standard) -> Int {
        guard defaults.object(forKey: engineConnectRetriesKey) != nil else { return 2 }
        return max(1, defaults.integer(forKey: engineConnectRetriesKey))
    }

    /// The `vct` values handled as blind BBS credentials - the Settings
    /// field is one-per-line text; the config takes the set.
    static func bbsCredentialTypes(defaults: UserDefaults = .standard) -> Set<String> {
        Set(
            (defaults.string(forKey: bbsCredentialTypesKey) ?? "")
                .split(separator: "\n")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        )
    }
}

/// A snapshot of the CONNECTION-BEARING settings - the fields whose change
/// means the next wallet construction must connect somewhere else. The
/// signed-in Connection screen takes one on appear and compares on
/// disappear: a changed snapshot disconnects the wallet (the Kotlin
/// `ConnectionEditorSettings.connectionDiffersFrom` rule - the tester's
/// 2026-12-04 finding: the edits apply live as typed, and a dismiss that
/// changed a connection-bearing field signs out so the next sign-in lands
/// on the new connection). The tuning knobs above are deliberately NOT
/// connection-bearing: they change how the connection behaves, not where
/// it goes, and apply at the next construction without a forced sign-out.
struct ConnectionSnapshot: Equatable {
    let backendUrl: String
    let tenantId: String
    let engineUrl: String
    let useWmpProtocol: Bool
    let wmpEngineMode: WmpEngineMode
    let wmpSendUrl: String
    let wmpSseUrl: String
    let engineLocalEnabled: Bool
    let engineRemoteEnabled: Bool
    let engineTenantTokens: Bool

    init(
        backendUrl: String,
        tenantId: String,
        engineUrl: String,
        useWmpProtocol: Bool,
        wmpEngineMode: WmpEngineMode,
        wmpSendUrl: String,
        wmpSseUrl: String,
        engineLocalEnabled: Bool,
        engineRemoteEnabled: Bool,
        engineTenantTokens: Bool
    ) {
        self.backendUrl = backendUrl
        self.tenantId = tenantId
        self.engineUrl = engineUrl
        self.useWmpProtocol = useWmpProtocol
        self.wmpEngineMode = wmpEngineMode
        self.wmpSendUrl = wmpSendUrl
        self.wmpSseUrl = wmpSseUrl
        self.engineLocalEnabled = engineLocalEnabled
        self.engineRemoteEnabled = engineRemoteEnabled
        self.engineTenantTokens = engineTenantTokens
    }

    /// The wallet's current connection-bearing state. MainActor-isolated: it
    /// reads the view model's @Published properties, which live on the main
    /// actor (Swift 6 strict concurrency — the macOS SampleApp build's gate).
    @MainActor
    init(viewModel: WalletViewModel) {
        self.init(
            backendUrl: viewModel.backendUrl,
            tenantId: viewModel.tenantId,
            engineUrl: UserDefaults.standard.string(forKey: engineUrlStorageKey) ?? "",
            useWmpProtocol: viewModel.useWmpProtocol,
            wmpEngineMode: viewModel.wmpEngineMode,
            wmpSendUrl: viewModel.wmpSendUrl,
            wmpSseUrl: viewModel.wmpSseUrl,
            engineLocalEnabled: viewModel.engineLocalEnabled,
            engineRemoteEnabled: viewModel.engineRemoteEnabled,
            engineTenantTokens: viewModel.engineTenantTokens
        )
    }
}
