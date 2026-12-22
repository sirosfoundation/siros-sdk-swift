// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import SwiftUI
import SirosWallet

/// The connection-settings sections shared by the pre-login gear's sheet
/// (`PreLoginSettingsView`) and the signed-in Settings' Connection screen —
/// the Swift port of the Kotlin sample's `PreLoginSettingsSheet` connection
/// block, deliberately duplicated there in `SettingsTab`'s Backends section.
///
/// The ONE deliberate divergence from the Kotlin gear: the backend is a
/// picker over the KNOWN id.siros.org-environment profiles
/// (`KnownBackend`) with a READ-ONLY URL. Kotlin's editable backend
/// registry (add/edit/delete/switch of `BackendProfile`s) is
/// Android-only by design: iOS registers its OAuth redirect scheme
/// statically in the Info.plist, so a backend added at runtime could never
/// complete its own login round-trip. Everything else the Kotlin gear
/// exposes before login is here: tenant, engine URL override, the WMP
/// protocol + engine mode + endpoints, the engine provider toggles and
/// their bearer kind, and the RICAL reader-trust local fallback.
struct ConnectionSettingsForm: View {
    @EnvironmentObject var viewModel: WalletViewModel

    /// The persisted engine URL override (`WalletConfig.engineUrl`):
    /// blank = derived from the engine base ladder (engineUrl > the
    /// backend's well-known discovery > the backend), exactly the Kotlin
    /// gear's "Engine URL (blank = derived from the backend)".
    @AppStorage(engineUrlStorageKey) private var engineUrl = ""

    var body: some View {
        backendSection
        connectionSection
        readerTrustSection
    }

    // MARK: - Backend (the fixed known set - see this type's doc comment)

    private var backendSection: some View {
        Section {
            Picker(localizedString("settings.backendPicker"), selection: backendBinding) {
                ForEach(KnownBackend.allCases) { backend in
                    Text(backend.label).tag(Optional(backend))
                }
            }
            .pickerStyle(.inline)
            .labelsHidden()
            // Read-only for ALL backends (the fixed-URL rule): the row
            // displays the selected backend's URL and is never an editor.
            LabeledContent(localizedString("settings.backendUrl"), value: viewModel.backendUrl)
                .font(.callout.monospaced())
                .textSelection(.enabled)
        } header: {
            Text(localizedString("settings.backendSection"))
        } footer: {
            Text(localizedString("settings.backendUrlFixedNote"))
        }
    }

    /// The picker's selection: the persisted profile, falling back to
    /// whichever known backend the materialized URL names (the first-run
    /// migration of an install that pre-dates profiles), nil when the
    /// URL names no known backend (an `SIROS_BACKEND_URL` dev override) -
    /// the picker then shows no selection while the read-only URL row
    /// keeps showing the override.
    private var selectedBackend: KnownBackend? {
        if defaultsHasStoredProfile {
            return KnownBackendSelection.current()
        }
        return KnownBackendSelection.matching(url: viewModel.backendUrl)
    }

    /// True once a profile id has been stored (nil-safe: UserDefaults has
    /// no nil-able string read), so `selectedBackend` can distinguish
    /// "stored sirosid" from "nothing stored".
    private var defaultsHasStoredProfile: Bool {
        UserDefaults.standard.string(forKey: KnownBackendSelection.storageKey) != nil
    }

    private var backendBinding: Binding<KnownBackend?> {
        Binding(
            get: { selectedBackend },
            set: { backend in
                guard let backend else { return }
                switchTo(backend)
            }
        )
    }

    /// Materializes the profile into the connection fields (Kotlin's
    /// switch writes the profile INTO the individual keys): the fixed
    /// URL lands in `viewModel.backendUrl`, the profile's default tenant
    /// in `viewModel.tenantId` - both already persisted by their own
    /// `didSet`s, so the next wallet construction picks them up.
    private func switchTo(_ backend: KnownBackend) {
        KnownBackendSelection.setCurrent(backend)
        viewModel.backendUrl = backend.backendUrl
        viewModel.tenantId = backend.defaultTenantId
    }

    // MARK: - Connection (tenant + engine - the editable surface)

    private var connectionSection: some View {
        Section(localizedString("settings.connectionSection")) {
            TextField(localizedString("settings.tenantId"), text: $viewModel.tenantId)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
            TextField(localizedString("settings.engineUrlLabel"), text: $engineUrl)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
            Toggle(localizedString("settings.wmpProtocolToggle"), isOn: $viewModel.useWmpProtocol)
            Text(viewModel.useWmpProtocol ? localizedString("settings.wmpProtocolOn") : localizedString("settings.wmpProtocolOff"))
                .font(.caption)
                .foregroundColor(.secondary)

            // Which engine the WMP protocol connects to, and its
            // endpoints - selected BEFORE login/registration (the
            // sheet's own rule), taking effect at the next wallet
            // construction.
            if viewModel.useWmpProtocol {
                Picker("WMP Engine", selection: $viewModel.wmpEngineMode) {
                    Text("Go engine (WebSocket)").tag(WmpEngineMode.legacyWS)
                    Text("Rust engine (remote, HTTP+SSE)").tag(WmpEngineMode.httpSSE)
                    Text("Rust engine (in-process, XCFramework)").tag(WmpEngineMode.local)
                }
                if viewModel.wmpEngineMode == .httpSSE {
                    TextField("WMP send URL (POST /wmp)", text: $viewModel.wmpSendUrl)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    TextField("WMP SSE URL (GET /wmp/events)", text: $viewModel.wmpSseUrl)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Text(
                        "A dev stack with WMP_ENGINE=yes serves these at " +
                        "http://<host>:8780/wmp and /wmp/events."
                    )
                    .font(.caption)
                    .foregroundColor(.secondary)
                }
                if viewModel.wmpEngineMode == .local {
                    Text(
                        "The in-process engine runs over the app's ports: the " +
                        "outgoing fetches over URLSession, the wallet's asks " +
                        "answered by the SDK's own handlers (LocalEngine.swift). " +
                        "In this single-mode shape the trust stack is absent - " +
                        "the local engine fails closed at the trust step (the " +
                        "provider list below wires it through the backend PDP)."
                    )
                    .font(.caption)
                    .foregroundColor(.secondary)
                }

                // The prioritized engine providers: each connected in
                // order (retries each) until one answers - the connected
                // session is pinned to it. An empty enabled set keeps
                // the single-mode shape above (the picker).
                Toggle("Local engine first", isOn: $viewModel.engineLocalEnabled)
                Text(
                    "The XCFramework's engine core on this device; its trust " +
                    "routes through the backend proxy's PDP with your own " +
                    "backend token."
                )
                .font(.caption)
                .foregroundColor(.secondary)
                Toggle("Remote engine (failover)", isOn: $viewModel.engineRemoteEnabled)
                Text("The HTTP+SSE binding; needs the URLs above.")
                    .font(.caption)
                    .foregroundColor(.secondary)
                Toggle("Tenant engine tokens", isOn: $viewModel.engineTenantTokens)
                Text(
                    "The remote bearer kind: the AS's pseudonymous tenant token " +
                    "(ENGINE_PRINCIPAL_MODE=tenant, the deployed shape) or your " +
                    "own backend token (a user-mode engine)."
                )
                .font(.caption)
                .foregroundColor(.secondary)
            }
        }
    }

    // MARK: - Reader trust (RICAL) local fallback

    /// RICAL reader-trust local fallback (Geneva 2026 interop event) - off
    /// by default: the remote go-trust `mdocrical` AuthZEN call is
    /// preferred since only it honors RICAL's temporary/dynamic trust
    /// roots. See `WalletConfig.preferLocalReaderTrustEvaluation`. The
    /// mode pickers (the deprecated boolean's full form) live in Settings'
    /// Security & Trust; this is the gear's own quick toggle + root, the
    /// same controls Kotlin's pre-login sheet and Settings duplicate.
    private var readerTrustSection: some View {
        Section("Reader Trust (RICAL)") {
            Toggle("Evaluate reader trust locally", isOn: $viewModel.preferLocalReaderTrustEvaluation)
            Text("Skip the remote RICAL trust check and validate proximity readers only against the root certificate below.")
                .font(.caption)
                .foregroundColor(.secondary)
            TextField("RICAL root certificate (PEM)", text: $viewModel.readerTrustRootCertificatePem, axis: .vertical)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
                .lineLimit(3...6)
        }
    }
}

/// The `UserDefaults` key of the engine URL override - shared by this
/// form's `@AppStorage` binding and `rebuildWalletIfNeeded()`'s
/// `WalletConfig` read, so the sheet, the Settings screen and the wallet
/// construction all see the one value.
let engineUrlStorageKey = "siros_engine_url"
