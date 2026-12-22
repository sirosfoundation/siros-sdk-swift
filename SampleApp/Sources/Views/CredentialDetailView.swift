// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import SwiftUI
import UIKit
import SirosCredentials

/// Credential detail in the new mobile design: the actual credential title,
/// a pale-blue visual placeholder, an expiry/renewal banner and an Attributes
/// list. Info and Raw retain the sample's issuer metadata and diagnostics.
struct CredentialDetailView: View {
    @EnvironmentObject var viewModel: WalletViewModel
    let credential: StoredCredential

    private var credentialStatus: CredentialStatus? {
        if let status = viewModel.credentialStatuses[credential.id] { return status }
        if let expiresAt = credential.expiresAt,
           Date(timeIntervalSince1970: TimeInterval(expiresAt)) < Date() {
            return .expired
        }
        return nil
    }

    @State private var selectedTab = 0
    @State private var showDeleteConfirmation = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                credentialPlaceholder
                if let credentialStatus, !credentialStatus.isUsable {
                    attentionBanner(credentialStatus)
                }

                Picker("", selection: $selectedTab) {
                    Text(localizedString("credentials.tabClaims")).tag(0)
                    Text(localizedString("credentials.tabInfo")).tag(1)
                    Text(localizedString("credentials.tabRaw")).tag(2)
                }
                .pickerStyle(.segmented)
                .padding()

                TabView(selection: $selectedTab) {
                    claimsTab.tag(0)
                    infoTab.tag(1)
                    rawTab.tag(2)
                }
                .tabViewStyle(.page(indexDisplayMode: .never))
            }
            .background(SirosTheme.screenBackground)
            .navigationTitle(credential.metadata?.name ?? credential.format)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button(action: { viewModel.closeCredentialDetail() }) {
                        Image(systemName: "arrow.left")
                    }
                    .accessibilityLabel(localizedString("nav.back"))
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button(action: { viewModel.renewCredential(credential) }) {
                        Image(systemName: "arrow.clockwise")
                    }
                    .accessibilityLabel(localizedString("credentials.renew"))
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button(role: .destructive, action: { showDeleteConfirmation = true }) {
                        Image(systemName: "trash")
                    }
                    .accessibilityLabel(localizedString("common.delete"))
                }
            }
            .confirmationDialog(
                localizedString("credentials.deleteConfirmTitle"),
                isPresented: $showDeleteConfirmation,
                titleVisibility: .visible
            ) {
                Button(localizedString("common.delete"), role: .destructive) {
                    viewModel.deleteCredential(credential.id)
                }
                Button(localizedString("common.cancel"), role: .cancel) {}
            } message: {
                Text(localizedString("credentials.deleteConfirmMessage", credential.metadata?.name ?? credential.format))
            }
        }
    }

    private var credentialPlaceholder: some View {
        ZStack {
            RoundedRectangle(cornerRadius: SirosTheme.cardCorner)
                .fill(SirosTheme.credentialPlaceholder)
            Image(systemName: "person.text.rectangle")
                .font(.system(size: 76))
                .foregroundColor(SirosTheme.brand.opacity(0.35))
                .accessibilityLabel(credential.metadata?.name ?? credential.format)
        }
        .frame(maxWidth: .infinity)
        .frame(height: 180)
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    private func attentionBanner(_ status: CredentialStatus) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "xmark.circle.fill")
                .font(.title2)
                .foregroundColor(SirosTheme.error)
            VStack(alignment: .leading, spacing: 2) {
                Text(status == .expired ? localizedString("credentials.expiredTitle") : status.detailMessage)
                    .font(.subheadline.weight(.semibold))
                    .foregroundColor(SirosTheme.ink)
                Text(localizedString("credentials.renewExpired"))
                    .font(.caption)
                    .foregroundColor(SirosTheme.secondaryText)
            }
            Spacer(minLength: 4)
            Button(action: { viewModel.renewCredential(credential) }) {
                HStack(spacing: 4) {
                    Image(systemName: "arrow.clockwise")
                    Text(localizedString("credentials.renew"))
                }
                .font(.subheadline.weight(.semibold))
                .foregroundColor(SirosTheme.brand)
            }
            .buttonStyle(.plain)
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: SirosTheme.cardCorner).fill(Color.white))
        .overlay(RoundedRectangle(cornerRadius: SirosTheme.cardCorner).stroke(SirosTheme.hairline, lineWidth: 1))
        .padding(.horizontal, 16)
        .padding(.bottom, 4)
    }

    // MARK: - Attributes

    private var claimsTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                let claims = CredentialUtils.extractClaims(credential)
                HStack(spacing: 8) {
                    Text(localizedString("credentials.tabClaims"))
                        .font(.title3.weight(.semibold))
                        .foregroundColor(SirosTheme.ink)
                    Text("\(claims.count)")
                        .font(.caption.weight(.semibold))
                        .foregroundColor(SirosTheme.iconTileContent)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Capsule().fill(SirosTheme.iconTile))
                }
                if claims.isEmpty {
                    Text(localizedString("credentials.noClaims"))
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.top, 32)
                } else {
                    ForEach(claims, id: \.key) { claim in
                        VStack(alignment: .leading, spacing: 5) {
                            Text(claim.label)
                                .font(.caption)
                                .foregroundColor(SirosTheme.secondaryText)
                            HStack(alignment: .top, spacing: 8) {
                                Text(claim.value)
                                    .font(.body)
                                    .foregroundColor(SirosTheme.ink)
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                Button(action: { UIPasteboard.general.string = claim.value }) {
                                    Image(systemName: "doc.on.doc")
                                        .font(.caption)
                                        .foregroundColor(SirosTheme.secondaryText)
                                }
                                .buttonStyle(.plain)
                                .accessibilityLabel(localizedString("common.copy"))
                            }
                            if let description = claim.description {
                                Text(description)
                                    .font(.caption)
                                    .foregroundColor(SirosTheme.secondaryText)
                            }
                        }
                        .walletCard(fill: .white, padding: 12)
                    }
                }
            }
            .padding(16)
        }
    }

    // MARK: - Info

    private var infoTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                CredentialCardView(credential: credential, credentialStatus: credentialStatus)
                infoRow(localizedString("credentials.fieldFormat"), credential.format)
                if let binding = CredentialUtils.holderBinding(credential) {
                    infoRow(
                        localizedString("credentials.fieldHolderBinding"),
                        binding == .didJwk ? "DIIP (cnf.kid)" : "HAIP (cnf.jwk)"
                    )
                }
                if let vct = credential.metadata?.vct {
                    infoRow(localizedString("credentials.fieldType"), vct)
                }
                if let doctype = credential.metadata?.doctype {
                    infoRow(localizedString("credentials.fieldDocumentType"), doctype)
                }
                if let issuer = credential.metadata?.issuer?.name {
                    infoRow(localizedString("credentials.fieldIssuer"), issuer)
                }
                if let issuedAt = credential.issuedAt {
                    infoRow(localizedString("credentials.fieldIssued"), formatTimestamp(issuedAt))
                }
                if let expiresAt = credential.expiresAt {
                    infoRow(localizedString("credentials.fieldExpires"), formatTimestamp(expiresAt))
                }

                // This credential's own presentations: the history screen
                // filtered on it. A summary link, not the list itself -
                // the full record (verifiers, dates, claims) lives one tap
                // away (the Kotlin detail screen's "Recent presentations"
                // entry).
                Button(localizedString("credentials.recentPresentations")) {
                    viewModel.openHistory(filterCredentialId: credential.id)
                }
                .buttonStyle(.bordered)
                .tint(SirosTheme.brand)
                .frame(maxWidth: .infinity)
            }
            .padding()
        }
    }

    // MARK: - Raw

    private var rawTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                let parts = CredentialUtils.parseSdJwtParts(credential.raw)
                if let header = parts.header {
                    CopyableTextBlock(text: header, label: localizedString("credentials.headerLabel"))
                }
                if let payload = parts.payload {
                    CopyableTextBlock(text: payload, label: localizedString("credentials.payloadLabel"))
                }
                ForEach(Array(parts.disclosures.enumerated()), id: \.offset) { index, disclosure in
                    CopyableTextBlock(text: disclosure, label: localizedString("credentials.disclosureLabel", index + 1))
                }
                if parts.header == nil && parts.payload == nil && parts.disclosures.isEmpty {
                    CopyableTextBlock(text: credential.raw)
                }
            }
            .padding()
        }
    }

    private func infoRow(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.body)
        }
    }

    private func formatTimestamp(_ timestamp: Int64) -> String {
        Date(timeIntervalSince1970: TimeInterval(timestamp)).formatted(date: .abbreviated, time: .shortened)
    }
}
