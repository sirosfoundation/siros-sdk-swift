// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import SirosAuth
import SirosCredentials
import SirosWallet

/// Settings → Devices: the actions behind `DevicesView` (the wallet instance
/// list, SID-AUTH-06, and deleting the account). Its `@Published` state stays in
/// `WalletViewModel.swift`, since Swift extensions cannot add stored
/// properties; only the behaviour lives here, mirroring the SDK's own
/// `SirosWallet+*.swift` split.
extension WalletViewModel {

    func openDevices() {
        deleteAccountError = nil
        addPasskeyError = nil
        addPasskeyDone = nil
        showDevices = true
    }

    func closeDevices() {
        showDevices = false
        devicesError = nil
    }

    func refreshDevices() {
        Task { @MainActor in await loadDevices() }
    }

    /// The listing itself.
    @MainActor
    func loadDevices() async {
        guard let wallet else { return }
        devicesLoading = true
        devicesError = nil
        do {
            walletInstances = try await wallet.listWalletInstances()
        } catch {
            devicesError = error.localizedDescription
        }
        devicesLoading = false
    }

    /// Add a passkey to the account: the SDK asks an existing passkey to
    /// authorise it, creates the new one and gives it its own key to the
    /// wallet's data. The outcome is shown on the Devices screen.
    func addPasskey(nickname: String) {
        Task { @MainActor in
            guard let wallet else { return }
            addingPasskey = true
            addPasskeyError = nil
            addPasskeyDone = nil
            let result: AddPasskeyResult
            do {
                result = try await wallet.addPasskey(nickname: nickname)
            } catch {
                addingPasskey = false
                addPasskeyError = localizedString("devices.deleteRequestFailed", error.localizedDescription)
                return
            }
            addingPasskey = false
            switch result {
            case .added:
                addPasskeyDone = localizedString("devices.addPasskeyDone", nickname)
            case .authorizationRequired, .authorizationFailed:
                addPasskeyError = localizedString("devices.addPasskeyAuthorizationFailed")
            case .privateDataConflict:
                // Not an immediate-retry case: the text tells the user to reload through a fresh login first.
                addPasskeyError = localizedString("devices.addPasskeyConflict")
            case .retryNeeded:
                addPasskeyError = localizedString("devices.addPasskeyExpired")
            case .walletLocked:
                addPasskeyError = localizedString("devices.addPasskeyLocked")
            case .insufficientScope:
                addPasskeyError = localizedString("devices.addPasskeyNotPermitted")
            case .sessionRevoked:
                addPasskeyError = localizedString("devices.deleteNotLoggedIn")
            case .sessionChanged:
                addPasskeyError = localizedString("devices.addPasskeySessionChanged")
            case .notSubmitted:
                addPasskeyError = localizedString("devices.addPasskeyNotSubmitted")
            case .finishOutcomeUnknown:
                addPasskeyError = localizedString("devices.addPasskeyOutcomeUnknown")
            case .localCommitFailed:
                addPasskeyError = localizedString("devices.addPasskeyLocalCommitFailed")
            case let .authorizerUnavailable(message):
                addPasskeyError = localizedString("devices.addPasskeyAuthorizationAborted", message ?? "")
            case let .passkeyCreationUnavailable(message):
                addPasskeyError = localizedString("devices.addPasskeyRegistrationAborted", message ?? "")
            case let .prfUnsupported(message):
                addPasskeyError = localizedString("devices.addPasskeyNoPrf", message ?? "")
            case let .registrationRejected(message):
                addPasskeyError = localizedString("devices.addPasskeyRefused", message ?? "")
            }
        }
    }

    /// Delete the account: the SDK asks for a passkey assertion (step-up),
    /// sends the typed confirmation and, when the backend accepts the
    /// deletion, wipes everything local, which returns the app to the
    /// logged-out screen. Any other outcome keeps the account and is shown in
    /// the sheet.
    func deleteAccount(confirmation: String) {
        Task { @MainActor in
            guard let wallet else { return }
            deletingAccount = true
            deleteAccountError = nil
            let result = await wallet.deleteAccount(confirmation: confirmation)
            deletingAccount = false
            switch result {
            case let .deleted(wipe):
                finishAccountDeletion(localizedString("devices.deleteDone"), wipe: wipe)
            case let .cleanupPending(wipe):
                finishAccountDeletion(localizedString("devices.deleteCleanupPending"), wipe: wipe)
            case let .operatorRequired(wipe):
                finishAccountDeletion(localizedString("devices.deleteOperatorRequired"), wipe: wipe)
            case let .retryNeeded(reason):
                deleteAccountError = Self.message(for: reason)
            case let .failed(failure):
                deleteAccountError = Self.message(for: failure)
            }
        }
    }

    @MainActor
    private func finishAccountDeletion(_ message: String, wipe: LocalWipeReport) {
        resetDevicesNavigation()
        showAddCredential = false
        // `infoMessage` alone does not raise the banner - see `syncBanner()`.
        if wipe.isComplete {
            // Through the INFO funnel: the receipt is journalled (the
            // journal keeps confirmations too), not just flashed.
            setInfo(message)
        } else {
            // Through the ERROR funnel: the incomplete wipe is journalled
            // like every other failure, not just flashed.
            setError(
                message + " " + localizedString(
                    "devices.deleteLocalIncomplete", wipe.failures.map(\.component).joined(separator: ", ")
                )
            )
        }
    }

    private static func message(for reason: DeleteAccountRetryReason) -> String {
        switch reason {
        case .incomplete: return localizedString("devices.deleteIncomplete")
        case .stepUpFailed, .stepUpRequired: return localizedString("devices.deleteStepUpFailed")
        case .stepUpExpired: return localizedString("devices.deleteStepUpExpired")
        }
    }

    private static func message(for failure: DeleteAccountFailure) -> String {
        switch failure {
        case .confirmationRequired: return localizedString("devices.deleteConfirmationRequired")
        case .notLoggedIn, .sessionRejected: return localizedString("devices.deleteNotLoggedIn")
        case .noPasskey: return localizedString("devices.deleteNoPasskey")
        case .notPermitted: return localizedString("devices.deleteNotPermitted")
        case let .stepUpAborted(message): return localizedString("devices.deleteStepUpAborted", message)
        case .accountNotFound: return localizedString("devices.deleteAccountNotFound")
        case let .requestFailed(message): return localizedString("devices.deleteRequestFailed", message)
        }
    }

    /// Leaving the session must leave the Devices sub-screen: left set, it
    /// would be what the next login renders instead of the wallet tabs.
    func resetDevicesNavigation() {
        showDevices = false
        walletInstances = []
    }
}
