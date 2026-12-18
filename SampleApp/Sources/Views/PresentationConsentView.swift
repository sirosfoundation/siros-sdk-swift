// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import SwiftUI
import SirosWallet
import SirosCredentials

/// Multi-step presentation consent screen with selective disclosure.
///
/// Steps:
/// 1. Preview: verifier info and overview of what's requested
/// 2. Per-credential: select which claims to disclose
/// 3. Summary: confirm final selection before sharing
struct PresentationConsentView: View {
    @EnvironmentObject var viewModel: WalletViewModel
    /// Where a bridged entry ("Show me details" from a WMP ask) lands: the
    /// claim-selection step (`1`) - where the actual information lives - not
    /// the preview (the Kotlin twin's ConsentEntryPoint.SELECT).
    var startStep: Int = 0
    @State private var currentStep = 0
    @State private var appeared = false
    @State private var claimSelections: [String: Bool] = [:]

    var body: some View {
        guard let request = viewModel.pendingPresentation else {
            return AnyView(EmptyView())
        }

        // Unlike the Kotlin sample app's PresentationConsentScreen (which
        // tracks exhaustion per DCQL query/matchResult), this screen's
        // PresentationRequest is a single flat candidate list - so exhaustion
        // is computed once, for the whole request, rather than per query.
        let eligibleIds = Set(viewModel.eligibleCredentialIds(from: request.candidates))
        let isExhausted = !request.candidates.isEmpty && eligibleIds.isEmpty

        // A batch-issued credential contributes multiple interchangeable
        // StoredCredential copies (same batchId/credentialConfigurationId)
        // to `candidates` - one wizard step per raw candidate would show the
        // user 5 near-identical "choices" for what is really one credential
        // type. Collapse to one representative per unique credential type;
        // eligibleIds (used at Share time) still considers every raw
        // candidate, so the SDK - not the user - picks which physical copy
        // is actually used.
        let displayCandidates = uniqueRepresentativeCandidates(request.candidates)

        let totalSteps = displayCandidates.count + 2 // preview + per-cred + summary

        // The bridge entry point, applied once (not on every re-render).
        if !appeared {
            appeared = true
            currentStep = startStep
        }

        // NavigationStack + inline title matches every other sub-screen's
        // chrome (CredentialDetailView, etc.) instead of a bare, unchromed
        // VStack. No back toolbar button: the Decline/Back buttons below
        // already cover "leave this screen", and a back button that did
        // something different would be confusing.
        return AnyView(
            NavigationStack {
                VStack(spacing: 16) {
                    // Step progress bar
                    StepProgressBar(currentStep: currentStep, totalSteps: totalSteps)
                        .padding(.horizontal)

                    // Content
                    Group {
                        if currentStep == 0 {
                            previewStep(request, displayCandidates: displayCandidates, isExhausted: isExhausted)
                        } else if currentStep <= displayCandidates.count {
                            let cred = displayCandidates[currentStep - 1]
                            claimSelectionStep(credential: cred, requestedClaimPaths: claimPaths(for: cred.id, in: request))
                        } else {
                            summaryStep(request, displayCandidates: displayCandidates)
                        }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)

                    // Navigation buttons
                    HStack(spacing: 12) {
                        if currentStep == 0 {
                            Button(action: { viewModel.declinePresentation() }) {
                                HStack {
                                    Image(systemName: "xmark")
                                    Text(localizedString("presentation.declineButton"))
                                }
                                .frame(maxWidth: .infinity)
                                .frame(height: 48)
                            }
                            .buttonStyle(.bordered)
                            .tint(.red)
                        } else {
                            Button(action: { currentStep -= 1 }) {
                                Text(localizedString("presentation.backButton"))
                                    .frame(maxWidth: .infinity)
                                    .frame(height: 48)
                            }
                            .buttonStyle(.bordered)
                        }

                        if currentStep < totalSteps - 1 {
                            Button(action: { currentStep += 1 }) {
                                Text(localizedString("presentation.nextButton"))
                                    .frame(maxWidth: .infinity)
                                    .frame(height: 48)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(SirosTheme.brand)
                        } else {
                            Button(action: {
                                let selections = eligibleIds.sorted().map { id in
                                    let requested = claimPaths(for: id, in: request)
                                    let paths = requested.filter {
                                        claimSelections["\(id):\($0.encoded)"] ?? true
                                    }
                                    return PresentationSelection(
                                        credentialId: id,
                                        claimPaths: requested.isEmpty ? nil : paths
                                    )
                                }
                                viewModel.acceptPresentation(selections)
                            }) {
                                HStack {
                                    Image(systemName: "checkmark")
                                    Text(localizedString("presentation.shareButton"))
                                }
                                .frame(maxWidth: .infinity)
                                .frame(height: 48)
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(SirosTheme.brand)
                            .disabled(isExhausted)
                        }
                    }
                    .padding(.horizontal)
                    .padding(.bottom)
                }
                .padding(.top, 16)
                .navigationTitle(localizedString("presentation.title"))
                .navigationBarTitleDisplayMode(.inline)
                .onAppear { initializeSelections(request) }
            }
        )
    }

    // MARK: - Step 1: Preview

    @ViewBuilder
    private func previewStep(_ request: PresentationRequest, displayCandidates: [StoredCredential], isExhausted: Bool) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                // The screen title itself now lives in the navigation bar, so
                // this just surfaces who's asking.
                //
                // The verified identity (client_id/DID/certificate subject) a
                // trust evaluation actually vouches for - shown, labeled as
                // such, when there's no declared display name to show
                // instead. Never used to replace a real name: a verifier
                // with no PDP-validated name gets a checkable identifier, not
                // something that reads like a friendly name it never earned.
                // See #167 - the backend no longer trusts/caches an
                // unvalidated client-supplied client_metadata.client_name, so
                // a nil verifierName is now common, not just a rare edge
                // case.
                //
                // parsedScheme?.identifier (which strips only the outer
                // client-ID scheme classifier, e.g. "did:web:"/"x509_san_dns:")
                // rather than .displayName (which reduces a did:web path or a
                // URI down to just its host) - two DISTINCT verified
                // identities could otherwise display identically, defeating
                // the point of showing a checkable identifier (review
                // finding).
                let verifiedIdentity = request.verifierName == nil
                    ? (request.trustResult?.parsedScheme?.identifier ?? request.trustResult?.identifier)
                    : nil
                if let verifier = request.verifierName {
                    HStack(spacing: 12) {
                        Image(systemName: "info.circle.fill")
                            .font(.system(size: 28))
                            .foregroundColor(SirosTheme.brand)
                        Text(verifier)
                            .font(.title3.weight(.semibold))
                    }
                } else if let verifiedIdentity {
                    HStack(spacing: 12) {
                        Image(systemName: "info.circle.fill")
                            .font(.system(size: 28))
                            .foregroundColor(SirosTheme.brand)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(localizedString("presentation.verifiedIdentity"))
                                .font(.caption)
                                .foregroundColor(SirosTheme.onSurfaceVariant)
                            Text(verifiedIdentity)
                                .font(.title3.weight(.semibold))
                        }
                    }
                }

                if let verifier = request.verifierName {
                    Text(localizedString("presentation.requestingCredentials", verifier))
                        .font(.body)
                } else {
                    Text(localizedString("presentation.requestingCredentialsUnknown"))
                        .font(.body)
                }

                // Reuses the exact same CredentialCardView as the main
                // credential list (including its batch "remaining copies"
                // ribbon) rather than a separate, simpler-looking
                // representation that risked reading as a different credential.
                let claimCount = request.requestedClaims.flatMap { $0 }.count
                VStack(alignment: .leading, spacing: 8) {
                    ForEach(displayCandidates, id: \.id) { cred in
                        VStack(alignment: .leading, spacing: 4) {
                            CredentialCardView(credential: cred, instances: instances(for: cred))
                            Text(localizedString("presentation.dataFieldsRequested", claimCount))
                                .font(.caption)
                                .foregroundColor(SirosTheme.onSurfaceVariant)
                        }
                    }
                    if isExhausted {
                        Text(localizedString("presentation.noEligibleCopies"))
                            .font(.caption.bold())
                            .foregroundColor(SirosTheme.error)
                    }
                }
            }
            .padding(.horizontal)
        }
    }

    // MARK: - Step 2: Per-Credential Claim Selection

    @ViewBuilder
    private func claimSelectionStep(credential: StoredCredential, requestedClaimPaths: [DcqlClaimPath]) -> some View {
        let claimMetaMap = Dictionary(
            uniqueKeysWithValues: (credential.metadata?.claims ?? []).map { ($0.path.joined(separator: "."), $0) }
        )
        let claims = requestedClaimPaths.uniqued()

        ScrollView {
            VStack(alignment: .leading, spacing: 8) {
                CredentialCardView(credential: credential, instances: instances(for: credential))

                Spacer().frame(height: 8)

                Text(localizedString("presentation.selectData"))
                    .font(.subheadline)
                    .fontWeight(.semibold)

                ForEach(claims, id: \.self) { claim in
                    let displayPath = claim.displayComponents.joined(separator: ".")
                    let meta = claimMetaMap[displayPath]
                    let isRequired = meta?.mandatory == true || meta?.sd == "always"
                    let key = "\(credential.id):\(claim.encoded)"
                    let isOn = claimSelections[key] ?? true

                    HStack(spacing: 8) {
                        Toggle("", isOn: Binding(
                            get: { isOn },
                            set: { newValue in
                                if !isRequired {
                                    claimSelections[key] = newValue
                                }
                            }
                        ))
                        .toggleStyle(.switch)
                        .labelsHidden()
                        .disabled(isRequired)

                        VStack(alignment: .leading, spacing: 1) {
                            Text(meta?.label ?? formatClaimName(displayPath))
                                .font(.body)
                                .fontWeight(.medium)
                            if isRequired {
                                Text(localizedString("presentation.required"))
                                    .font(.caption)
                                    .foregroundColor(SirosTheme.onSurfaceVariant)
                            } else if let desc = meta?.description {
                                Text(desc)
                                    .font(.caption)
                                    .foregroundColor(SirosTheme.onSurfaceVariant)
                            }
                        }

                        Spacer()
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(
                        RoundedRectangle(cornerRadius: 8)
                            .fill(isOn ? SirosTheme.surfaceVariant : SirosTheme.surface)
                    )
                }
            }
            .padding(.horizontal)
        }
    }

    // MARK: - Step 3: Summary

    @ViewBuilder
    private func summaryStep(_ request: PresentationRequest, displayCandidates: [StoredCredential]) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Image(systemName: "checkmark.circle.fill")
                    .font(.system(size: 28))
                    .foregroundColor(SirosTheme.brand)

                Text(localizedString("presentation.readyToShare"))
                    .font(.title2.bold())

                // Mirrors previewStep's verifiedIdentity: parsedScheme?.identifier
                // (not .displayName) - displayName reduces a did:web path or a
                // URI to just its host, so two DISTINCT verified identities
                // could otherwise render identically here, defeating the
                // whole point of showing a checkable identifier (review
                // finding). Falls back further to the unparsed raw
                // identifier only if parsing somehow yields nothing.
                if let verifier = request.verifierName {
                    Text(localizedString("presentation.sharingSummary", verifier))
                        .font(.body)
                        .foregroundColor(SirosTheme.onSurfaceVariant)
                } else if let verifiedIdentity = request.trustResult?.parsedScheme?.identifier ?? request.trustResult?.identifier {
                    Text(localizedString("presentation.sharingSummaryUnnamed"))
                        .font(.body)
                        .foregroundColor(SirosTheme.onSurfaceVariant)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(localizedString("presentation.verifiedIdentity"))
                            .font(.caption)
                            .foregroundColor(SirosTheme.onSurfaceVariant)
                        Text(verifiedIdentity)
                            .font(.body.weight(.medium))
                    }
                } else {
                    Text(localizedString("presentation.sharingSummary", localizedString("presentation.unknownVerifier")))
                        .font(.body)
                        .foregroundColor(SirosTheme.onSurfaceVariant)
                }

                ForEach(displayCandidates, id: \.id) { cred in
                    let claimMetaMap = Dictionary(
                        uniqueKeysWithValues: (cred.metadata?.claims ?? []).map { ($0.path.joined(separator: "."), $0) }
                    )
                    let disclosedClaims = claimPaths(for: cred.id, in: request).uniqued()
                        .filter { claimSelections["\(cred.id):\($0.encoded)"] ?? true }

                    VStack(alignment: .leading, spacing: 4) {
                        CredentialCardView(credential: cred, instances: instances(for: cred))
                        if !disclosedClaims.isEmpty {
                            VStack(alignment: .leading, spacing: 4) {
                                ForEach(disclosedClaims, id: \.self) { claim in
                                    let displayPath = claim.displayComponents.joined(separator: ".")
                                    let meta = claimMetaMap[displayPath]
                                    Text("✓ \(meta?.label ?? formatClaimName(displayPath))")
                                        .font(.caption)
                                        .foregroundColor(SirosTheme.onSurfaceVariant)
                                }
                            }
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(
                                RoundedRectangle(cornerRadius: 12)
                                    .fill(SirosTheme.surfaceVariant)
                            )
                        }
                    }
                }
            }
            .padding(.horizontal)
        }
    }

    // MARK: - Helpers

    private func claimPaths(for credentialId: Int64, in request: PresentationRequest) -> [DcqlClaimPath] {
        request.requestedClaimPathsByCredentialId[credentialId] ?? request.requestedClaimPaths
    }

    private func initializeSelections(_ request: PresentationRequest) {
        for cred in request.candidates {
            let claimMetaMap = Dictionary(
                uniqueKeysWithValues: (cred.metadata?.claims ?? []).map { ($0.path.joined(separator: "."), $0) }
            )
            for claim in claimPaths(for: cred.id, in: request) {
                let displayPath = claim.displayComponents.joined(separator: ".")
                let meta = claimMetaMap[displayPath]
                let key = "\(cred.id):\(claim.encoded)"
                let isRequired = meta?.mandatory == true || meta?.sd == "always"
                claimSelections[key] = isRequired || meta?.sd != "never"
            }
        }
    }

    /// Collapses raw candidates down to one representative per unique
    /// credential type, so a batch-issued credential's interchangeable
    /// copies (same batchId/credentialConfigurationId) don't each get their
    /// own wizard step - see the call site's comment for why.
    private func uniqueRepresentativeCandidates(_ candidates: [StoredCredential]) -> [StoredCredential] {
        var seen = Set<String>()
        var result: [StoredCredential] = []
        for cred in candidates {
            let key = cred.credentialConfigurationId ?? "\(cred.format):\(cred.batchId)"
            if seen.insert(key).inserted {
                result.append(cred)
            }
        }
        return result
    }

    /// Every batch instance of `credential` (see `StoredCredential.batchId`),
    /// so `CredentialCardView` can show the same "remaining copies" ribbon
    /// and exhausted-greying it uses in the main credential list.
    /// `groupForDisplay` needs every raw candidate in the batch to count
    /// remaining copies correctly, not just the one representative.
    private func instances(for credential: StoredCredential) -> [CredentialInstance] {
        let batchCandidates = viewModel.pendingPresentation?.candidates
            .filter { $0.batchId == credential.batchId } ?? [credential]
        return CredentialUtils.groupForDisplay(
            credentials: batchCandidates,
            presentationHistory: viewModel.currentPresentationHistory
        ).first(where: { $0.credential.batchId == credential.batchId })?.instances ?? []
    }

    private func formatClaimName(_ claim: String) -> String {
        claim.split(separator: ".").flatMap { $0.split(separator: "_") }
            .map { $0.prefix(1).uppercased() + $0.dropFirst() }
            .joined(separator: " ")
    }
}

// MARK: - Step Progress Bar

struct StepProgressBar: View {
    let currentStep: Int
    let totalSteps: Int

    var body: some View {
        HStack(spacing: 4) {
            ForEach(0..<totalSteps, id: \.self) { step in
                RoundedRectangle(cornerRadius: 2)
                    .fill(step <= currentStep ? SirosTheme.brand : SirosTheme.border)
                    .frame(height: 4)
            }
        }
    }
}

// MARK: - Array extension for unique elements

private extension Array where Element: Hashable {
    func uniqued() -> [Element] {
        var seen = Set<Element>()
        return filter { seen.insert($0).inserted }
    }
}
