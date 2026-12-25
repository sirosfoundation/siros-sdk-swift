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
                // The pre-login gear replaces the signed-in header's
                // account row (no account exists yet) - Kotlin #504's
                // `onSettings` slot: the connection settings are reachable
                // BEFORE any login/registration and while signed out.
                WalletHeader(
                    displayName: nil,
                    onBrand: true,
                    onAccount: {},
                    onSettings: showPreLoginSettings ? { showSettingsSheet = true } : nil
                )

                ScrollView {
            VStack(spacing: 16) {
                Spacer().frame(height: 24)

                Text("Hello")
                    .font(.largeTitle)
                    .fontWeight(.bold)
                    .foregroundColor(SirosTheme.onPrimary)

                // Info toggle — matches Android: tap to reveal backend URL
                Button(action: { showBackendInfo.toggle() }) {
                    HStack(spacing: 4) {
                        Image(systemName: "info.circle")
                            .font(.caption2)
                        Text(showBackendInfo ? viewModel.backendUrl : localizedString("app.tagline"))
                            .font(.caption)
                    }
                    .foregroundColor(SirosTheme.onPrimary)
                }
                .buttonStyle(.plain)

                Spacer().frame(height: 20)

                VStack(spacing: 12) {
                    // The backend URL is shown read-only (the info toggle
                    // above): which backend, tenant and engine the login
                    // will connect to is the gear's Connection Settings
                    // sheet's job - on iOS the URL itself is FIXED for
                    // every known backend (see KnownBackends), so there is
                    // nothing to edit here.
                    loginContent

                    Rectangle().fill(SirosTheme.authCardRule).frame(height: 1)

                    Button(action: verifierViewModel.open) {
                        Label("Verify nearby mdoc (no account required)", systemImage: "qrcode.viewfinder")
                            .frame(maxWidth: .infinity)
                            .frame(minHeight: 44)
                    }
                    // Kotlin's OutlinedButton on this card: white container,
                    // brand content - the native bordered style over the
                    // fixed auth-card surface.
                    .buttonStyle(.bordered)
                    .tint(SirosTheme.brand)
                    .accessibilityIdentifier("login-verify-nearby-mdoc")
                }
                .padding(20)
                .background(
                    RoundedRectangle(cornerRadius: 16)
                        .fill(SirosTheme.authCardSurface)
                        .shadow(color: .black.opacity(0.05), radius: 2, y: 1)
                )
                .foregroundColor(SirosTheme.authCardInk)
            }
            .padding(.horizontal, 32)
            .padding(.bottom, 56)
        }
        .background(SirosTheme.brand)
            }
            Text("Powered by SIROS Foundation")
                .font(.caption)
                .foregroundColor(SirosTheme.onPrimary)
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

            // The display-name input: the dark authentication-card content
            // color for its input, label and cursor, on the card's own
            // fixed surface - never the system text-field defaults, which
            // in dark mode put a dark field with white text on this white
            // card. Kotlin 0.32.1 #504's registration-field contrast fix,
            // mirrored: OutlinedTextField(shape = 12dp) with every color
            // (text, label, cursor, supporting) = LocalContentColor
            // (#172033, `SirosTheme.authCardInk`).
            TextField(localizedString("login.displayNameLabel"), text: $registerName)
                .autocorrectionDisabled()
                .disabled(viewModel.isLoading)
                // SwiftUI has no padding(vertical:horizontal:) — two modifiers.
                .padding(.vertical, 10)
                .padding(.horizontal, 12)
                .background(
                    RoundedRectangle(cornerRadius: 12)
                        .fill(SirosTheme.authCardSurface)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 12)
                        .stroke(SirosTheme.authCardFieldBorder, lineWidth: 1)
                )
                .foregroundColor(SirosTheme.authCardInk)
                .tint(SirosTheme.authCardInk)

            Text(localizedString("login.displayNameCount", registerName.utf8.count))
                .font(.caption)
                .foregroundColor(SirosTheme.authCardInk)
                .frame(maxWidth: .infinity, alignment: .trailing)

            Button(action: {
                viewModel.register(displayName: registerName)
            }) {
                HStack {
                    if viewModel.isLoading {
                        ProgressView()
                            .tint(SirosTheme.onPrimary)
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
                                    .tint(SirosTheme.onPrimary)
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
                            .foregroundColor(SirosTheme.authCardInk)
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
                            .tint(SirosTheme.onPrimary)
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

/// The gear's sheet: connection settings usable BEFORE login and while
/// signed out, applied at the next wallet construction (login/register).
/// The connection surface itself lives in `ConnectionSettingsForm` - the
/// same sections the signed-in Settings' Connection screen shows.
struct PreLoginSettingsView: View {
    @EnvironmentObject var viewModel: WalletViewModel
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        NavigationStack {
            Form {
                ConnectionSettingsForm()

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
