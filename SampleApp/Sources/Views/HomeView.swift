// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import SwiftUI
import SirosCredentials

/// The new mobile landing design: a brand-blue page with a white "Hello",
/// an amber attention banner, two white action cards and the dismissible Add
/// Credentials row. All existing issuance and presentation callbacks remain.
struct HomeView: View {
    @EnvironmentObject var viewModel: WalletViewModel

    private var attentionCount: Int {
        CredentialUtils.groupForDisplay(
            credentials: viewModel.credentials,
            presentationHistory: viewModel.currentPresentationHistory
        )
        .filter { $0.needsAttention(statuses: viewModel.credentialStatuses) }
        .count
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 28) {
                Text(localizedString("home.welcomeBack"))
                    .font(.title.bold())
                    .foregroundColor(.white)
                    .frame(maxWidth: .infinity, alignment: .leading)

                if attentionCount > 0 { attentionBanner }
                tiles
                prompts
            }
            .padding(.horizontal, SirosTheme.screenMargin)
            .padding(.top, 28)
            .padding(.bottom, 32)
        }
        .background(SirosTheme.brand)
    }

    private var attentionBanner: some View {
        Button(action: { viewModel.openManageCredentials(needsAttentionOnly: true) }) {
            HStack(spacing: 12) {
                Image(systemName: "exclamationmark.triangle")
                    .font(.system(size: 28))
                    .foregroundColor(SirosTheme.attentionInk)
                Text(attentionCount == 1 ? localizedString("home.attentionOne") : localizedString("home.attentionOther", attentionCount))
                    .font(.body.weight(.semibold))
                    .foregroundColor(SirosTheme.attentionInk)
                    .multilineTextAlignment(.leading)
                Spacer(minLength: 8)
                Image(systemName: "chevron.right")
                    .font(.title3)
                    .foregroundColor(SirosTheme.attentionInk)
            }
            .walletCard(fill: SirosTheme.attentionSurface, padding: 14)
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier("home-attention")
    }

    private var tiles: some View {
        HStack(spacing: 16) {
            // "nav-tab-credentials" is the credential-stack UI tests' hook.
            tile("wallet.pass", localizedString("home.manageCredentials"), "nav-tab-credentials") {
                viewModel.openManageCredentials(needsAttentionOnly: false)
            }
            tile("person.2", localizedString("home.shareInPerson"), "home-share-in-person") {
                viewModel.go(.share)
            }
        }
    }

    private func tile(_ systemImage: String, _ label: String, _ identifier: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(spacing: 16) {
                Image(systemName: systemImage)
                    .font(.system(size: 52))
                    .foregroundColor(SirosTheme.brandOnPage)
                Text(label)
                    .font(.body.weight(.medium))
                    .foregroundColor(SirosTheme.attentionInk)
                    .multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity, minHeight: 140)
            .walletCard(fill: .white)
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier(identifier)
    }

    private var prompts: some View {
        VStack(spacing: 16) {
            if viewModel.showPhotoIdOnboarding && !viewModel.hasPhotoIdCredential() {
                HomePromptCard(
                    systemImage: "person.text.rectangle",
                    title: localizedString("home.photoIdOnboardingTitle"),
                    text: localizedString("home.photoIdOnboardingDescription"),
                    actionLabel: localizedString("home.promptBegin"),
                    action: { viewModel.openIDVPreparation() },
                    onDismiss: nil
                )
            }
            if !viewModel.addCredentialsPromptDismissed {
                HStack(spacing: 12) {
                    Button(action: { viewModel.openAddCredential() }) {
                        HStack(spacing: 12) {
                            Image(systemName: "plus.circle")
                                .font(.system(size: 28))
                                .foregroundColor(SirosTheme.brandOnPage)
                            Text(localizedString("home.promptGetStarted"))
                                .font(.body.weight(.medium))
                                .foregroundColor(SirosTheme.attentionInk)
                                .multilineTextAlignment(.leading)
                            Spacer(minLength: 0)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    Button(action: { viewModel.addCredentialsPromptDismissed = true }) {
                        Image(systemName: "xmark")
                            .font(.body.weight(.semibold))
                            .foregroundColor(SirosTheme.attentionInk)
                            .frame(width: 32, height: 40)
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(localizedString("common.dismiss"))
                }
                .padding(.leading, 16)
                .padding(.trailing, 8)
                .padding(.vertical, 8)
                .background(RoundedRectangle(cornerRadius: SirosTheme.cardCorner).fill(Color.white))
                .overlay(RoundedRectangle(cornerRadius: SirosTheme.cardCorner).stroke(SirosTheme.hairline, lineWidth: 1))
            }
        }
    }
}

/// Photo ID keeps its richer onboarding prompt alongside the landing actions.
private struct HomePromptCard: View {
    let systemImage: String
    let title: String
    let text: String
    let actionLabel: String
    let action: () -> Void
    let onDismiss: (() -> Void)?

    var body: some View {
        HStack(alignment: .top, spacing: 16) {
            Button(action: action) {
                HStack(alignment: .center, spacing: 16) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 8).fill(SirosTheme.promptTile)
                        Image(systemName: systemImage)
                            .font(.system(size: 30))
                            .foregroundColor(SirosTheme.brandOnPage)
                    }
                    .frame(width: 56, height: 56)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(title).font(.body.weight(.semibold))
                        Text(text).font(.subheadline).multilineTextAlignment(.leading)
                        Text(actionLabel).font(.subheadline.weight(.medium)).underline()
                    }
                    .foregroundColor(SirosTheme.ink)
                    Spacer(minLength: 0)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if let onDismiss {
                Button(action: onDismiss) {
                    Image(systemName: "xmark")
                        .font(.body.weight(.semibold))
                        .foregroundColor(SirosTheme.ink)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(localizedString("common.dismiss"))
            }
        }
        .walletCard(fill: .white, padding: 12)
    }
}
