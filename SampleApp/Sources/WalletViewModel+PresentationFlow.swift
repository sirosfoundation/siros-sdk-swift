//
//  WalletViewModel+PresentationFlow.swift
//  SirosIDWalletSample
//
//  The WMP consent ask and the presentation flow it answers - split out of
//  WalletViewModel.swift (which the consent surface had grown past
//  SwiftLint's file_length limit). The ask state itself (@Published) stays
//  in the view model; everything that DRIVES it lives here: the details
//  bridge, the sheet's answers, the accept/decline paths, the history, and
//  the WalletEventListener callbacks that raise the asks.
//
import CryptoKit
import Foundation
import SwiftUI
import SirosWallet
import SirosTransport
import SirosCredentials
import SirosAuth
import SirosKeystore

extension WalletViewModel {
    struct ConsentAskDetail {
        let verifierName: String?
        let verifierId: String?
        let selections: [WmpConsentSelection]
    }

    /// "Show me details" on the minimal WMP consent sheet: swap it for the
    /// pre-rework full in-wallet consent view (PresentationConsentView),
    /// landing on the claim-selection step; its Share/Cancel answer the
    /// same gate ask the sheet would have.
    func showConsentDetails(_ ask: PendingConsentAsk) {
        consentAskBridge = .consent(ask)
        pendingConsentAsk = nil
        pendingPresentation = presentationRequest(from: consentAskDetail, or: nil)
    }

    /// "Show me details" on the ambiguity sheet: the same full view at the
    /// selection step - the choice of credential IS the point. Share answers
    /// the AMBIGUITY ask with the picked credential; Cancel refuses.
    func showAmbiguityDetails(_ ask: PendingAmbiguityAsk) {
        consentAskBridge = .ambiguity(ask)
        pendingAmbiguity = nil
        pendingPresentation = presentationRequest(from: consentAskDetail, or: ask.matches)
    }

    /// Back from the full consent view to the sheet it bridged from.
    func hideConsentDetails() {
        guard let bridge = consentAskBridge else { return }
        consentAskBridge = nil
        pendingPresentation = nil
        switch bridge {
        case .consent(let ask): pendingConsentAsk = ask
        case .ambiguity(let ask): pendingAmbiguity = ask
        }
    }

    /// Where the full consent view lands when bridged (the selection step).
    var consentViewStartStep: Int { consentAskBridge == nil ? 0 : 1 }

    /// The wallet-level PresentationRequest for the bridged ask's selections.
    private func presentationRequest(from detail: ConsentAskDetail?, or matches: [WmpConsentSelection]?) -> PresentationRequest {
        let selections = (detail?.selections.isEmpty == false ? detail!.selections : matches) ?? []
        var creds: [StoredCredential] = []
        if case .ready = walletState { creds = credentials }
        return PresentationRequest(
            verifierName: detail?.verifierName ?? detail?.verifierId,
            candidates: selections.compactMap { sel in creds.first { $0.id == sel.credentialId } },
            requestedClaims: selections.map { $0.claims ?? [] },
            requestedClaimPaths: selections.flatMap { $0.claimPaths ?? [] },
            requestedClaimPathsByCredentialId: Dictionary(
                selections.map { ($0.credentialId, $0.claimPaths ?? []) },
                uniquingKeysWith: { first, _ in first }
            )
        )
    }

    /// A WMP consent ask awaiting the user's YES/NO. Identity-carrying for
    /// `.sheet(item:)`.
    struct PendingConsentAsk: Identifiable {
        let id = UUID()
        /// The trust evaluation's label (client_name → domain → client_id).
        let verifierName: String?
        /// The raw client_id (the details view's subject).
        let verifierId: String?
        /// The per-credential selections this ask covers.
        let selections: [WmpConsentSelection]
        /// The claim names, flat (the fallback rendering).
        let requestedClaims: [String]
        /// The answer channel.
        let answer: CheckedContinuation<WmpConsentDecision, Never>
    }

    /// A credential-match ambiguity awaiting the user's ruling.
    struct PendingAmbiguityAsk: Identifiable {
        let id = UUID()
        /// The matched credentials to pick among.
        let matches: [WmpConsentSelection]
        /// The answer channel.
        let answer: CheckedContinuation<WmpCredentialAmbiguity, Never>
    }

    // MARK: - Presentation

    func acceptPresentation(_ selections: [PresentationSelection]) {
        // The full consent view bridged from a WMP ask: Share returns the
        // exact claim choices as well as the picked credentials.
        if let bridge = consentAskBridge {
            consentAskBridge = nil
            pendingPresentation = nil
            switch bridge {
            case .consent(let ask):
                ask.answer.resume(returning: .consented(wmpSelections(selections, from: ask.selections)))
            case .ambiguity(let ask):
                ask.answer.resume(returning: .userChoice(wmpSelections(selections, from: ask.matches)))
            }
            return
        }
        pendingPresentation = nil
        presentationContinuation?.resume(returning: selections)
        presentationContinuation = nil
    }

    private func wmpSelections(
        _ selected: [PresentationSelection],
        from offered: [WmpConsentSelection]
    ) -> [WmpConsentSelection] {
        selected.compactMap { selection in
            guard let base = offered.first(where: { $0.credentialId == selection.credentialId }) else { return nil }
            return WmpConsentSelection(
                credentialId: selection.credentialId,
                credentialName: base.credentialName,
                claims: selection.claimPaths?.map { $0.displayComponents.joined(separator: ".") },
                claimPaths: selection.claimPaths
            )
        }
    }

    func declinePresentation() {
        // The bridge counterpart: decline the consent ask, or refuse the
        // presentation outright (ambiguity).
        if let bridge = consentAskBridge {
            consentAskBridge = nil
            pendingPresentation = nil
            switch bridge {
            case .consent(let ask): ask.answer.resume(returning: .declined)
            case .ambiguity(let ask): ask.answer.resume(returning: .declined)
            }
            return
        }
        pendingPresentation = nil
        presentationContinuation?.resume(returning: [])
        presentationContinuation = nil
    }

    // MARK: - WMP consent & ambiguity

    /// The user's YES on a WMP consent ask.
    func answerConsentAsk(_ ask: PendingConsentAsk, agreed: Bool) {
        guard pendingConsentAsk?.id == ask.id else { return }
        pendingConsentAsk = nil
        ask.answer.resume(returning: agreed ? .consented(ask.selections) : .declined)
    }

    /// The user's ruling on a credential-match ambiguity: these picks.
    func chooseAmbiguityMatch(_ ask: PendingAmbiguityAsk, pick: WmpConsentSelection?) {
        guard pendingAmbiguity?.id == ask.id else { return }
        pendingAmbiguity = nil
        ask.answer.resume(returning: pick.map { .userChoice([$0]) } ?? .declined)
    }

    // MARK: - History

    func openHistory(filterCredentialId: Int64? = nil) {
        historyFilterCredentialId = filterCredentialId
        showHistory = true
        presentationHistory = wallet?.presentationHistory ?? []
    }

    func closeHistory() {
        showHistory = false
    }

    // MARK: - Flow-start helpers (moved from WalletViewModel.swift to keep
    // that file under SwiftLint's file-length cap)

    /// Sets `flowStarting` synchronously before kicking off `body`, clearing
    /// it again immediately if `body` throws synchronously (e.g. "not
    /// connected"). Any error surfaced later via the engine's own event/state
    /// stream instead (bad offer/request content, network failure) is
    /// cleared by `updateState`'s unconditional clear-on-every-state, not here.
    func startFlow(type: String, _ body: @escaping () async throws -> Void) {
        startFlow(type: type) { try await body(); return true }
    }

    /// - Parameter body: returns `false` when nothing was actually started (a presentation request link identical
    ///   to one started within the last minute - `SirosWallet.startPresentation`'s dedup; an issuer's own web page
    ///   can re-fire the same request after it was already answered).
    ///
    /// A redelivered duplicate can reach here while the ORIGINAL request for the same link is still awaiting its
    /// connection (`SirosWallet.startPresentation` suspends on `ensureEngineConnected` before the ledger's window has
    /// anything to do with it): the duplicate's own `body()` returns `false` almost at once, well before the original
    /// resolves. If this invocation only resets `flowStarting` to the same value an earlier one already showed, it
    /// did not introduce the interstitial and must not be the one to dismiss it - only the invocation that found
    /// `flowStarting` nil (and so is the one actually responsible for showing it) ever clears it.
    func startFlow(type: String, _ body: @escaping () async throws -> Bool) {
        let introducedHere = flowStarting == nil
        if introducedHere { flowStarting = type }
        Task { @MainActor in
            do {
                if try await !body() { if introducedHere { flowStarting = nil } }
            } catch is CancellationError {
                // The user cancelled the start (`cancelCurrentFlow()`); the
                // wallet already reset itself. Not an error.
                if introducedHere { flowStarting = nil }
            } catch {
                if introducedHere { flowStarting = nil }
                setError(error.localizedDescription)
            }
        }
    }
}

extension WalletViewModel {
    /// The WMP consent ask: the YES/NO on a matched presentation. Routed
    /// through `pendingConsentAsk` (`WmpConsentSheet`), the verifier's
    /// resolved label as the subject and the per-credential selections
    /// grouped. The SDK's default DECLINES (fail closed) - without this
    /// override every WMP presentation in enforce mode is auto-declined
    /// (the Kotlin #395 twin, found in the 2026-11-11 audit round).
    nonisolated func onConsentRequested(
        flowId: String,
        purpose: String?,
        requestedClaims: [String],
        verifierName: String?,
        verifierId: String?,
        selections: [WmpConsentSelection]
    ) async -> WmpConsentDecision {
        await withCheckedContinuation { (continuation: CheckedContinuation<WmpConsentDecision, Never>) in
            Task { @MainActor in
                if self.pendingConsentAsk != nil {
                    // A second ask while one is up: the first is cancelled
                    // (its flow ended) - answer it declined, take this one.
                    self.pendingConsentAsk?.answer.resume(returning: .declined)
                }
                self.pendingConsentAsk = PendingConsentAsk(
                    verifierName: verifierName ?? purpose,
                    verifierId: verifierId,
                    selections: selections,
                    requestedClaims: requestedClaims,
                    answer: continuation
                )
                self.consentAskDetail = ConsentAskDetail(
                    verifierName: verifierName ?? purpose,
                    verifierId: verifierId,
                    selections: selections
                )
            }
        }
    }

    /// The multi-match ruling (issue #277): Choose the picked match, or
    /// Cancel - which REFUSES the presentation outright, never a silent
    /// fallback to the wallet's first pick.
    nonisolated func onCredentialAmbiguity(flowId: String, matches: [WmpConsentSelection]) async -> WmpCredentialAmbiguity {
        await withCheckedContinuation { (continuation: CheckedContinuation<WmpCredentialAmbiguity, Never>) in
            Task { @MainActor in
                if self.pendingAmbiguity != nil {
                    self.pendingAmbiguity?.answer.resume(returning: .declined)
                }
                self.pendingAmbiguity = PendingAmbiguityAsk(matches: matches, answer: continuation)
            }
        }
    }

    nonisolated func onFlowComplete(flowId: String, redirectUri: String?, matchedNothing: Bool) {
        Task { @MainActor in
            // Any pending ask belonged to a flow that just ended: decline it.
            self.pendingConsentAsk?.answer.resume(returning: .declined)
            self.pendingConsentAsk = nil
            self.pendingAmbiguity?.answer.resume(returning: .declined)
            self.pendingAmbiguity = nil
            if matchedNothing {
                // The engine's no-match refusal: the verifier sees "wallet
                // declined the request"; the wallet says what happened (and
                // the redirect link below, when the error answer built one).
                // The journal records the no-match too (it reads as any
                // other event and disappears with the banner): a title of
                // its own, the flow it belonged to — Kotlin's funnel shape.
                self.setInfo(
                    localizedString("flow.noMatchingCredential"),
                    title: localizedString("journal.titleNoMatch"),
                    context: "flow: \(flowId)"
                )
            } else if self.receivedCredentialCount > 0 {
                self.setInfo(localizedString("flow.credentialsReceived", self.receivedCredentialCount))
                self.receivedCredentialCount = 0
            } else if self.lastFlowType == "presentation" {
                // Presentation has no analogous per-item count, so a plain
                // confirmation is the equivalent "something happened" signal
                // for a flow whose whole point is watching this screen after
                // a QR scan.
                self.setInfo(
                    localizedString("flow.presentationSent"),
                    context: "flow: \(flowId)"
                )
            }

            // Some verifiers (e.g. verifier.multipaz.org) return a
            // redirect_uri with their direct_post.jwt response so the
            // user's browser can be sent back to the verifier's own result
            // page. Without this, the flow just silently ends on the
            // wallet side with no way back to the verifier.
            self.openVerifierRedirect(redirectUri)
        }
    }

    nonisolated func onPresentationResponseCode(flowId: String, responseCode: String, redirectUri: String?) {
        Task { @MainActor in
            // The §14.2 relay (the SDK's out-of-band callback, fired beside
            // onFlowComplete): the verifier gated the flow, and the one-time
            // code must reach the STARTING browser. A QR-scanned
            // presentation's starting browser is on ANOTHER device -
            // opening the redirect locally collects nothing - so the sheet
            // shows the code + the completion URL as a QR.
            self.presentationGate = PresentationGate(
                id: flowId,
                code: responseCode,
                redirectUri: redirectUri,
            )
        }
    }
}
