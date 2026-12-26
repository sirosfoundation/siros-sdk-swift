// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import SirosWallet
import SirosCredentials
#if canImport(UIKit)
import UIKit
#endif

// MARK: - WalletEventListener

extension WalletViewModel: WalletEventListener {
    nonisolated func onCredentialSelectionRequired(request: PresentationRequest) async -> [PresentationSelection] {
        await withCheckedContinuation { continuation in
            Task { @MainActor in
                self.presentationContinuation = continuation
                self.pendingPresentation = request
            }
        }
    }

    nonisolated func onCredentialReceived(credential: StoredCredential) {
        Task { @MainActor in
            self.receivedCredentialCount += 1
        }
    }

    nonisolated func onFlowError(flowId: String, errorMessage: String, redirectUri: String?) {
        Task { @MainActor in
            self.receivedCredentialCount = 0
            // The journal outlives the banner: the flow's raw engine
            // message beside the summary, the flow it belonged to.
            self.setError(
                errorMessage,
                title: localizedString("journal.titleFlow"),
                details: errorMessage,
                context: "flow: \(flowId)" + (redirectUri != nil ? ", redirect: present" : "")
            )

            // Mirrors onFlowComplete above - a verifier can return a
            // redirect_uri from its error-response endpoint too (e.g. on
            // user-decline), so the user isn't left stranded in the wallet
            // just because the flow ended in an error rather than success.
            self.openVerifierRedirect(redirectUri)
        }
    }

    /// Opens a verifier-provided redirect_uri (from flow completion or decline) in the browser.
    @MainActor
    // Internal, not private: the flow callbacks in
    // WalletViewModel+PresentationFlow.swift redirect on completion too.
    func openVerifierRedirect(_ redirectUri: String?) {
        guard let redirectUri, let url = URL(string: redirectUri) else { return }
        #if canImport(UIKit)
        UIApplication.shared.open(url)
        #endif
    }

    nonisolated func onAuthorizationRequired(flowId: String, authorizationUrl: String, redirectUri: String, state: String) {
        Task { @MainActor in
            self.pendingAuthFlowId = flowId
            guard let url = URL(string: authorizationUrl) else { return }
            #if canImport(UIKit)
            UIApplication.shared.open(url)
            #endif
        }
    }

    nonisolated func onTxCodeRequired(flowId: String, description: String?) -> String? {
        // Auto-extract PIN from description for testing
        guard let desc = description else { return nil }
        let pattern = #/<(\d+)>/#
        if let match = desc.firstMatch(of: pattern) {
            return String(match.1)
        }
        return nil
    }
}

