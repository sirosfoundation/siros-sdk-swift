// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import SwiftUI

/// The new mobile navigation design on the brand-blue page. The designed
/// destinations are supplemented by the sample's existing groups and verifier
/// entries so no functionality is lost. FAQ opens SIROS's resources page.
struct MenuView: View {
    @EnvironmentObject var viewModel: WalletViewModel
    @EnvironmentObject var verifierViewModel: VerifierViewModel
    @Environment(\.openURL) private var openURL
    /// The "Recent messages" journal sheet (Kotlin's RecentErrors menu
    /// row): the message journal outlives the transient banners.
    @State private var showJournal = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button(action: { viewModel.go(.home) }) {
                Image(systemName: "arrow.left")
                    .font(.title3)
                    .foregroundColor(.white)
                    .frame(width: 44, height: 44)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(localizedString("nav.back"))
            .accessibilityIdentifier("menu-back")
            .padding(.top, 8)

            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    row(.manageCredentials, "wallet.pass", localizedString("home.manageCredentials"))
                    row(.shareInPerson, "person.2", localizedString("home.shareInPerson"))
                    row(.history, "clock.arrow.circlepath", localizedString("menu.history"))
                    row(.addCredentials, "plus.circle", localizedString("credentials.addTitle"))
                    row(.wmpEndpoints, "person.3", localizedString("menu.groups"))
                    row(.recentErrors, "exclamationmark.bubble", localizedString("menu.recentErrors"))
                    row(.settings, "gearshape", localizedString("nav.settings"))
                    row(.about, "info.circle", localizedString("menu.about"))
                    row(.faq, "questionmark.circle", localizedString("menu.faq"))
                    row(.verify, "checkmark.shield", localizedString("menu.verify"))
                    rule.padding(.top, 16).padding(.bottom, 8)
                    row(.logout, "rectangle.portrait.and.arrow.right", localizedString("menu.logout"))
                }
                .padding(.top, 8)
                .padding(.bottom, 24)
            }

            rule
            Text(localizedString("menu.poweredBy"))
                .font(.body.weight(.medium))
                .foregroundColor(.white)
                .padding(.horizontal, 8)
                .padding(.vertical, 20)
        }
        .padding(.horizontal, SirosTheme.screenMargin)
        .background(SirosTheme.brand)
        .sheet(isPresented: $showJournal) {
            ErrorJournalView(journal: viewModel.errorJournal)
                .environmentObject(viewModel)
        }
    }

    private var rule: some View {
        Rectangle().fill(Color.white.opacity(0.35)).frame(height: 1)
    }

    private func row(_ item: MenuItem, _ systemImage: String, _ label: String) -> some View {
        let selected = viewModel.menuOrigin == item
        return Button(action: { select(item) }) {
            HStack(spacing: 10) {
                Image(systemName: systemImage)
                    .font(.system(size: 20))
                    .frame(width: 24)
                Text(label).font(.body.weight(.medium))
                Spacer()
            }
            .foregroundColor(selected ? SirosTheme.brand : .white)
            .padding(.horizontal, 12)
            .padding(.vertical, 14)
            .background(
                RoundedRectangle(cornerRadius: SirosTheme.cardCorner)
                    .fill(selected ? Color.white : Color.clear)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        // "home-verify-nearby-mdoc" is the reader's long-standing hook.
        .accessibilityIdentifier(item == .verify ? "home-verify-nearby-mdoc" : "menu-\(item.rawValue)")
    }

    private func select(_ item: MenuItem) {
        switch item {
        case .manageCredentials, .shareInPerson, .history, .wmpEndpoints, .addCredentials, .settings, .about:
            selectDestination(item)
        case .recentErrors: showJournal = true
        case .verify: verifierViewModel.open()
        case .logout: viewModel.disconnect()
        case .faq: openFaq()
        }
    }

    private func selectDestination(_ item: MenuItem) {
        switch item {
        case .manageCredentials: viewModel.openManageCredentials(needsAttentionOnly: false)
        case .shareInPerson: viewModel.go(.share)
        case .history: viewModel.openHistory()
        case .wmpEndpoints: viewModel.openWmpEndpoints()
        case .addCredentials: viewModel.openAddCredential()
        case .settings: viewModel.go(.settings)
        case .about: viewModel.go(.about)
        default: break
        }
    }

    private func openFaq() {
        if let url = URL(string: "https://siros.org/resources") { openURL(url) }
    }
}
