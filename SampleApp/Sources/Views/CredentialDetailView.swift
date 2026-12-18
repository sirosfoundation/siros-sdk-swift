// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import SwiftUI
import SirosCredentials

/// Full credential detail screen with Info/Claims/Raw tabs.
struct CredentialDetailView: View {
    @EnvironmentObject var viewModel: WalletViewModel
    let credential: StoredCredential

    /// Why this credential cannot currently be used, from the SDK's run of
    /// DIIP's Validity and Revocation Algorithm.
    private var credentialStatus: CredentialStatus? {
        viewModel.credentialStatuses[credential.id]
    }

    @State private var selectedTab = 0
    @State private var showDeleteConfirmation = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                // Tab picker
                Picker("", selection: $selectedTab) {
                    Text(localizedString("credentials.tabInfo")).tag(0)
                    Text(localizedString("credentials.tabClaims")).tag(1)
                    Text(localizedString("credentials.tabRaw")).tag(2)
                }
                .pickerStyle(.segmented)
                .padding()

                // Tab content
                TabView(selection: $selectedTab) {
                    infoTab.tag(0)
                    claimsTab.tag(1)
                    rawTab.tag(2)
                }
                .tabViewStyle(.page(indexDisplayMode: .never))
            }
            .navigationTitle(credential.metadata?.name ?? credential.format)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button(localizedString("nav.back")) { viewModel.closeCredentialDetail() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        viewModel.renewCredential(credential)
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button(role: .destructive) {
                        showDeleteConfirmation = true
                    } label: {
                        Image(systemName: "trash")
                    }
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

    // MARK: - Info Tab

    private var infoTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                CredentialCardView(credential: credential, credentialStatus: credentialStatus)

                // Why the credential cannot be used, spelled out - the card's
                // one-word ribbon says which outcome, this says what it means.
                if let credentialStatus, !credentialStatus.isUsable {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(credentialStatus.ribbonColor)
                        Text(credentialStatus.detailMessage)
                            .font(.footnote)
                            .foregroundStyle(SirosTheme.onSurface)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        RoundedRectangle(cornerRadius: 8)
                            .fill(credentialStatus.ribbonColor.opacity(0.12))
                    )
                }

                infoRow(localizedString("credentials.fieldFormat"), credential.format)

                // Which interoperability profile this credential was issued
                // under, read off its own holder binding. Informational: the
                // wallet needs no setting to present it correctly, and this is
                // simply what a dual-ecosystem wallet is hard to debug without.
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
            }
            .padding()
        }
    }

    // MARK: - Claims Tab

    private var claimsTab: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 8) {
                let claims = CredentialUtils.extractClaims(credential)
                if claims.isEmpty {
                    Text(localizedString("credentials.noClaims"))
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.top, 32)
                } else {
                    ForEach(claims, id: \.key) { claim in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(claim.label)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            CopyableTextBlock(text: claim.value)
                        }
                        Divider()
                    }
                }
            }
            .padding()
        }
    }

    // MARK: - Raw Tab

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

    // MARK: - Helpers

    private func infoRow(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.body)
        }
    }

    private func formatTimestamp(_ timestamp: Int64) -> String {
        let date = Date(timeIntervalSince1970: TimeInterval(timestamp))
        return date.formatted(date: .abbreviated, time: .shortened)
    }
}
