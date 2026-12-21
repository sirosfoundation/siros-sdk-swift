// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import SwiftUI
import SirosWallet

struct LoginView: View {
    @EnvironmentObject var viewModel: WalletViewModel
    @EnvironmentObject var verifierViewModel: VerifierViewModel
    @State private var showRegister = false
    @State private var showOtherLogin = false
    @State private var registerName = ""
    @State private var showBackendInfo = false
    @State private var showSettingsSheet = false

    /// Whether pre-login settings are available. Set via build config.
    var showPreLoginSettings: Bool = true

    var body: some View {
        ZStack(alignment: .bottom) {
            VStack(spacing: 0) {
                WalletHeader(displayName: nil, onBrand: true) {
                    if showPreLoginSettings { showSettingsSheet = true }
                }

                ScrollView {
            VStack(spacing: 16) {
                Spacer().frame(height: 24)

                Text("Hello")
                    .font(.largeTitle)
                    .fontWeight(.bold)
                    .foregroundColor(.white)

                // Info toggle — matches Android: tap to reveal backend URL
                Button(action: { showBackendInfo.toggle() }) {
                    HStack(spacing: 4) {
                        Image(systemName: "info.circle")
                            .font(.caption2)
                        Text(showBackendInfo ? viewModel.backendUrl : localizedString("app.tagline"))
                            .font(.caption)
                    }
                    .foregroundColor(.white)
                }
                .buttonStyle(.plain)

                Spacer().frame(height: 20)

                VStack(spacing: 12) {
                    if showBackendInfo {
                        TextField(localizedString("settings.backendUrl"), text: $viewModel.backendUrl)
                            .textFieldStyle(.roundedBorder)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .disabled(viewModel.isLoading)

                        TextField(localizedString("settings.tenantId"), text: $viewModel.tenantId)
                            .textFieldStyle(.roundedBorder)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .disabled(viewModel.isLoading)
                    }

                    loginContent

                    Divider()

                    Button(action: verifierViewModel.open) {
                        Label("Verify nearby mdoc (no account required)", systemImage: "qrcode.viewfinder")
                            .frame(maxWidth: .infinity)
                            .frame(minHeight: 44)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.white)
                    .foregroundColor(SirosTheme.brand)
                    .accessibilityIdentifier("login-verify-nearby-mdoc")
                }
                .padding(20)
                .background(
                    RoundedRectangle(cornerRadius: 16)
                        .fill(.white)
                        .shadow(color: .black.opacity(0.05), radius: 2, y: 1)
                )
                .foregroundColor(Color(red: 0x17 / 255, green: 0x20 / 255, blue: 0x33 / 255))
            }
            .padding(.horizontal, 32)
            .padding(.bottom, 56)
        }
        .background(SirosTheme.brand)
            }
            Text("Powered by SIROS Foundation")
                .font(.caption)
                .foregroundColor(.white)
                .padding(.bottom, 16)
        }
        .sheet(isPresented: $showSettingsSheet) {
            PreLoginSettingsView()
                .environmentObject(viewModel)
        }
    }

    @ViewBuilder
    private var loginContent: some View {
        if showRegister {
            // Mode C: Registration
            Text(localizedString("login.createAccount"))
                .font(.headline)
                .fontWeight(.semibold)

            TextField(localizedString("login.displayNameLabel"), text: $registerName)
                .textFieldStyle(.roundedBorder)
                .autocorrectionDisabled()
                .disabled(viewModel.isLoading)

            Text(localizedString("login.displayNameCount", registerName.utf8.count))
                .font(.caption)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .trailing)

            Button(action: {
                viewModel.register(displayName: registerName)
            }) {
                HStack {
                    if viewModel.isLoading {
                        ProgressView()
                            .tint(.white)
                    }
                    Text(localizedString("login.signUpButton"))
                }
                .frame(maxWidth: .infinity)
                .frame(height: 48)
            }
            .buttonStyle(.borderedProminent)
            .tint(SirosTheme.brand)
            .clipShape(RoundedRectangle(cornerRadius: 12))
            .disabled(viewModel.isLoading || registerName.isEmpty || registerName.utf8.count > 64)

            Button(localizedString("login.alreadyHaveAccount")) {
                showRegister = false
            }
            .font(.subheadline)

        } else if !viewModel.cachedAccounts.isEmpty && !showOtherLogin {
            // Mode A: Cached accounts picker
            Text(localizedString("login.welcomeBack"))
                .font(.headline)
                .fontWeight(.semibold)

            ForEach(viewModel.cachedAccounts, id: \.accountId) { account in
                HStack(spacing: 8) {
                    Button(action: {
                        viewModel.loginWithAccount(account)
                    }) {
                        HStack {
                            if viewModel.isLoading {
                                ProgressView()
                                    .tint(.white)
                            }
                            Text(account.displayName)
                                .lineLimit(1)
                        }
                        .frame(maxWidth: .infinity)
                        .frame(height: 48)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(SirosTheme.brand)
                    .clipShape(RoundedRectangle(cornerRadius: 12))
                    .disabled(viewModel.isLoading)

                    Button(action: {
                        viewModel.forgetAccount(account.accountId)
                    }) {
                        Image(systemName: "xmark")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.borderless)
                }
            }

            Button(localizedString("login.useOtherAccount")) {
                showOtherLogin = true
            }
            .font(.subheadline)

        } else {
            // Mode B: Generic passkey login
            Button(action: viewModel.login) {
                HStack {
                    if viewModel.isLoading {
                        ProgressView()
                            .tint(.white)
                    }
                    Text(localizedString("login.signInButton"))
                }
                .frame(maxWidth: .infinity)
                .frame(height: 48)
            }
            .buttonStyle(.borderedProminent)
            .tint(SirosTheme.brand)
            .clipShape(RoundedRectangle(cornerRadius: 12))
            .disabled(viewModel.isLoading)

            Button(localizedString("login.newHere")) {
                showRegister = true
            }
            .font(.subheadline)

            if !viewModel.cachedAccounts.isEmpty {
                Button(localizedString("login.backToSavedAccounts")) {
                    showOtherLogin = false
                }
                .font(.subheadline)
            }
        }
    }
}

// MARK: - Pre-Login Settings Sheet

struct PreLoginSettingsView: View {
    @EnvironmentObject var viewModel: WalletViewModel
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        NavigationStack {
            Form {
                Section(localizedString("settings.connectionSection")) {
                    TextField(localizedString("settings.backendUrl"), text: $viewModel.backendUrl)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    TextField(localizedString("settings.tenantId"), text: $viewModel.tenantId)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                }

                Section(localizedString("settings.transportProtocolSection")) {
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

                // RICAL reader-trust local fallback (Geneva 2026 interop
                // event) - off by default: the remote go-trust `mdocrical`
                // AuthZEN call is preferred since only it honors RICAL's
                // temporary/dynamic trust roots. See
                // WalletConfig.preferLocalReaderTrustEvaluation.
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

                Section(localizedString("common.developer")) {
                    Toggle(localizedString("settings.credentialDetailsToggle"), isOn: $viewModel.showCredentialDetails)
                    Text(localizedString("settings.credentialDetailsDescription"))
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Toggle(localizedString("settings.diagnosticMessagesToggle"), isOn: $viewModel.showDiagnosticMessages)
                    Text(localizedString("settings.diagnosticMessagesDescription"))
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Toggle(localizedString("settings.photoIdOnboardingToggle"), isOn: $viewModel.showPhotoIdOnboarding)
                    Text(localizedString("settings.photoIdOnboardingDescription"))
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
            }
            .navigationTitle(localizedString("settings.connectionSettingsTitle"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button(localizedString("common.done")) { dismiss() }
                }
            }
        }
    }
}

// MARK: - SIROS Mark (brand logo)

/// SwiftUI rendering of the SIROS mark (ic_siros_mark).
/// Uses the same path data as the Android vector drawable.
struct SirosMarkView: View {
    /// Diameter of the mark's circle - the inner glyph scales with it so the
    /// mark still looks right whether it's a 28pt top-bar accent or a much
    /// larger Home-screen logo.
    var size: CGFloat = 56

    var body: some View {
        ZStack {
            // Navy background circle
            Circle()
                .fill(SirosTheme.brand)

            // Simplified SIROS star/compass mark in white
            Image(systemName: "sparkle")
                .font(.system(size: size * 0.43, weight: .bold))
                .foregroundColor(.white)
        }
    }
}
