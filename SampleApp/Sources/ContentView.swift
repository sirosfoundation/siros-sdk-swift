// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import SwiftUI
import SirosWallet

struct ContentView: View {
    @EnvironmentObject var viewModel: WalletViewModel
    @EnvironmentObject var verifierViewModel: VerifierViewModel

    /// Current transient toast, derived from `viewModel`'s error/info flags
    /// (see `syncBanner`). Held as its own piece of state, rather than
    /// computed inline in `body`, so `BannerMessage.id` stays stable across
    /// re-renders while the same message is showing - `MessageBannerView`'s
    /// auto-dismiss countdown (keyed on that `id`) would otherwise restart
    /// on every unrelated body re-evaluation.
    @State private var banner: BannerMessage?
    /// Measured height of `MainTabView`'s bottom tab bar (0 on every other
    /// screen) - see `BottomBarHeightKey`. Lets the banner float above the
    /// tab bar instead of covering it.
    @State private var bottomBarHeight: CGFloat = 0

    var body: some View {
        Group {
            // Verifier navigation deliberately precedes and is independent of
            // walletState: the same account-free reader is available logged
            // out, while connecting, and logged in. It never requires `.ready`.
            if verifierViewModel.isPresented {
                MdocVerifierView()
            } else {
                switch viewModel.walletState {
                case .disconnected, .connecting:
                    LoginView()
                case .ready:
                    if let flowType = viewModel.flowStarting {
                        FlowStartingView(flowType: flowType)
                    } else if viewModel.pendingPresentation != nil {
                        PresentationConsentView(startStep: viewModel.consentViewStartStep)
                    } else if let credential = viewModel.selectedCredential {
                        CredentialDetailView(credential: credential)
                    } else if viewModel.showHistory {
                        WalletChrome {
                            PresentationHistoryView(filterCredentialId: viewModel.historyFilterCredentialId)
                        }
                    } else if viewModel.showTransactionLog {
                        TransactionLogView()
                    } else if viewModel.showActivate {
                        // A full-attention screen: Back replaces the
                        // three-way bar.
                        WalletChrome(brandHeader: true, onBack: { viewModel.closeActivate() }) { ActivateView() }
                    } else if viewModel.showIDVPreparation {
                        // The real entry point for both the "Scan Physical ID
                        // card" row (AddCredentialView) and Home's PhotoID
                        // onboarding CTA (HomeView) - see
                        // WalletViewModel+PhotoIdOnboarding.swift.
                        WalletChrome {
                            IDVPreparationView(
                                onStartScan: { viewModel.startIDV() },
                                onDismiss: { viewModel.closeIDVPreparation() }
                            )
                        }
                    } else if viewModel.showAddCredential {
                        WalletChrome { AddCredentialView() }
                    } else if viewModel.showWscaDeveloper {
                        WscdSettingsView()
                    } else if viewModel.showDevices {
                        DevicesView()
                    } else if viewModel.showWmpEndpoints {
                        WalletChrome { WmpEndpointsScreen() }
                    } else {
                        MainTabView()
                    }
                case .flowActive(let flowType, let status):
                    FlowActiveView(flowType: flowType, status: status)
                case .lifecycleBlocked(let reason, let message):
                    WalletBlockedView(reason: reason, message: message)
                case .error(let message):
                    ErrorView(message: message)
                }
            }
        }
        // Non-blocking dismissable banner, replacing the blocking `.alert()`
        // this used to show for errorMessage/infoMessage - see
        // `MessageBanner.swift`'s doc comment (mirrors siros-sdk-kotlin
        // PR #106's identical fix).
        //
        // `.onAppear` covers the case where `viewModel` already has an
        // error/info message set the first time `ContentView` renders (e.g.
        // one raised during startup before this view existed) - `.onChange`
        // alone only fires on a SUBSEQUENT change, so without this the old
        // `.alert(isPresented:)`'s "presents immediately" behavior would be
        // lost for that one case.
        .onAppear { syncBanner() }
        .onChange(of: viewModel.showError) { syncBanner() }
        .onChange(of: viewModel.showInfo) { syncBanner() }
        .onChange(of: viewModel.errorMessage) { syncBanner() }
        .onChange(of: viewModel.infoMessage) { syncBanner() }
        .onPreferenceChange(BottomBarHeightKey.self) { bottomBarHeight = $0 }
        .messageBanner(banner, bottomInset: bottomBarHeight) {
            dismissBanner()
        }
        // Attached at this top level (not inside a specific screen) since a
        // `RequestWscdChoice` prompt can fire during credential issuance
        // regardless of which screen happens to be showing underneath -
        // mirrors how the error/info alerts above are handled globally.
        .sheet(item: $viewModel.pendingWscdChoice) { choice in
            WscdChoiceSheet(choice: choice)
        }
        // The WMP consent ask (the YES/NO on a matched presentation) and
        // the credential-match ambiguity (issue #277) - both can fire during
        // any WMP presentation regardless of the screen underneath. Both
        // sheets answer their ask exactly once; swipe-dismiss is disabled
        // (interactiveDismissDisabled) so a dismissal can never strand the
        // SDK's await.
        .sheet(item: $viewModel.pendingConsentAsk) { ask in
            WmpConsentSheet(ask: ask, onDetails: { viewModel.showConsentDetails(ask) })
        }
        .sheet(item: $viewModel.pendingAmbiguity) { ask in
            AmbiguitySheet(ask: ask, onDetails: { viewModel.showAmbiguityDetails(ask) })
        }
        // The §14.2 completion gate (verifier-core #136's contract): the
        // one-time code a gated presentation carried, with the completion
        // URL as a QR - the out-of-band material for the starting browser.
        // Same top-level rationale as the sheets above: the flow can
        // complete under any screen. Dismissal is the sheet's own Done (the
        // flow is already complete; nothing to cancel or strand).
        .sheet(item: $viewModel.presentationGate) { gate in
            ResponseCodeSheet(gate: gate, onDismiss: { viewModel.presentationGate = nil })
        }
        // Same top-level rationale: a transaction (EC TS12) can be put to the
        // user while any screen is showing. Dismissing the sheet declines.
        // Each sheet declines only its own prompt when it goes away (see TransactionConsentSheet).
        .sheet(item: $viewModel.pendingTransactionConsent) { pending in
            TransactionConsentSheet(pending: pending)
        }
        // Same top-level rationale as `pendingWscdChoice` above - a FIDO2
        // ClientPin prompt (see `SampleAppAuthProvider.requestPin`) can fire
        // during any signing operation regardless of which screen is
        // showing underneath.
        // Dismissed only by the sheet's own Submit/Cancel (each answers its prompt exactly once): swiping it away is
        // disabled, because an `onDismiss` cancel cannot tell WHICH prompt was dismissed and used to cancel the NEXT
        // prompt (the confirmation or a retry) that the SDK installed right after a submit.
        .sheet(item: $viewModel.pendingFido2PinEntry) { pending in
            Fido2PinEntryView(pending: pending)
                .interactiveDismissDisabled(true)
        }
        // Same top-level rationale as `pendingWscdChoice`/`pendingFido2PinEntry`
        // above - offered once right after a successful login, regardless of
        // which screen is showing underneath (mirrors the Kotlin sample
        // app's AutoEnrollOfferDialog).
        .alert(
            "Use this security key for signing?",
            isPresented: Binding(
                get: { viewModel.pendingAutoEnrollOffer != nil },
                set: { isPresented in
                    if !isPresented { viewModel.respondToAutoEnrollOffer(accept: false) }
                }
            )
        ) {
            Button("Enable") { viewModel.respondToAutoEnrollOffer(accept: true) }
            Button("Not now", role: .cancel) { viewModel.respondToAutoEnrollOffer(accept: false) }
        } message: {
            Text("The security key you just used to log in may also support signing credentials directly, instead of relying on a software key. Set it up now?")
        }
    }

    // MARK: - Banner state

    /// Recomputes `banner` from `viewModel`'s current error/info flags.
    /// Error takes priority when (unusually) both are set at once - matches
    /// the old `.alert()`'s behavior, since only one `Bool` binding could
    /// ever be presenting at a time there too.
    private func syncBanner() {
        if viewModel.showError, let message = viewModel.errorMessage {
            banner = BannerMessage(kind: .error, text: message)
        } else if viewModel.showInfo, let message = viewModel.infoMessage {
            banner = BannerMessage(kind: .info, text: message)
        } else {
            banner = nil
        }
    }

    /// Clears both the banner itself and whichever of
    /// `viewModel`'s error/info flags is currently driving it - called from
    /// the banner's explicit dismiss (X) button as well as its auto-dismiss
    /// timeout, so either path leaves `viewModel` in a consistent
    /// "acknowledged" state, not just this view's local `banner`.
    private func dismissBanner() {
        guard let banner else { return }
        switch banner.kind {
        case .error: viewModel.clearError()
        case .info: viewModel.clearInfo()
        }
        self.banner = nil
    }
}

// MARK: - Flow Starting View

/// Interstitial shown the instant a QR-scanned (or pasted/deep-linked)
/// offer/request URI is handed off to the SDK's issuance/presentation start
/// call, and cleared the moment the engine's first real flow-progress state
/// arrives (see `WalletViewModel.flowStarting`). Covers the network-bound gap
/// (VCTM fetch, issuer metadata, client attestation) before `FlowActiveView`
/// below has anything to show - without it, a slow issuer left the screen
/// looking unchanged long enough that a user could reasonably conclude the
/// scan hadn't registered.
struct FlowStartingView: View {
    @EnvironmentObject var viewModel: WalletViewModel
    let flowType: String

    private var messageKey: String {
        flowType == "presentation" ? "flow.starting.presentation" : "flow.starting.issuance"
    }

    var body: some View {
        VStack(spacing: 16) {
            ProgressView()
                .scaleEffect(1.5)
                .tint(SirosTheme.brand)
            Text(localizedString(messageKey))
                .font(.body)
                .foregroundColor(SirosTheme.onSurfaceVariant)
            Button(localizedString("flow.cancelButton")) {
                viewModel.cancelFlowStarting()
            }
            .buttonStyle(.bordered)
            .tint(SirosTheme.brand)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(SirosTheme.background)
    }
}

// MARK: - Flow Active View

struct FlowActiveView: View {
    @EnvironmentObject var viewModel: WalletViewModel
    let flowType: String
    let status: String

    // Guard against a visible backward jump: real execution order can
    // deviate slightly from the canonical step list (e.g. a step retried
    // after a transient error), but the bar should never un-progress.
    @State private var maxProgress: Double = 0

    private var stepProgress: Double? { flowStepProgress(flowType: flowType, step: status) }

    var body: some View {
        VStack(spacing: 16) {
            if let stepProgress {
                ProgressView(value: maxProgress)
                    .tint(SirosTheme.brand)
                    .onAppear { maxProgress = max(maxProgress, stepProgress) }
                    .onChange(of: stepProgress) { _, newValue in
                        maxProgress = max(maxProgress, newValue)
                    }
            } else {
                ProgressView()
                    .scaleEffect(1.5)
                    .tint(SirosTheme.brand)
            }
            Text(flowStepLabel(status))
                .font(.body)
                .foregroundColor(SirosTheme.onSurfaceVariant)
            if viewModel.showDiagnosticMessages {
                Text(localizedString("flow.diagnosticLabel", status))
                    .font(.caption)
                    .foregroundColor(SirosTheme.onSurfaceVariant.opacity(0.7))
            }
            Button(localizedString("flow.cancelButton")) {
                viewModel.cancelCurrentFlow()
            }
            .buttonStyle(.bordered)
            .tint(SirosTheme.brand)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(SirosTheme.background)
    }
}

// MARK: - Error View

struct ErrorView: View {
    @EnvironmentObject var viewModel: WalletViewModel
    let message: String

    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 48))
                .foregroundColor(SirosTheme.error)
            Text(localizedString("error.title"))
                .font(.title2.bold())
            Text(message)
                .font(.body)
                .foregroundColor(SirosTheme.onSurfaceVariant)
                .multilineTextAlignment(.center)
            Button(localizedString("error.retryButton")) {
                viewModel.disconnect()
            }
            .buttonStyle(.borderedProminent)
            .tint(SirosTheme.brand)
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(SirosTheme.background)
    }
}

// MARK: - Main Tab View

/// The destinations of the bottom bar and the menu (see
/// `WalletDestination`), in the wallet's frame.
struct MainTabView: View {
    @EnvironmentObject var viewModel: WalletViewModel

    private var selected: WalletNavItem? {
        switch viewModel.destination {
        case .home: return .home
        case .menu: return .menu
        default: return nil
        }
    }

    var body: some View {
        WalletChrome(selected: selected, brandHeader: viewModel.destination == .home || viewModel.destination == .menu) {
            switch viewModel.destination {
            case .home:
                HomeView()
            case .menu:
                MenuView()
            case .credentials:
                CredentialsView()
            case .share:
                ShareInPersonView()
            case .settings:
                SettingsView()
            case .about:
                AboutView()
            }
        }
    }
}
