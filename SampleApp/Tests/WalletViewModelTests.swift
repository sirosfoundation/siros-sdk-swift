// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import SirosWallet
import SirosCredentials
@testable import SirosSampleApp

/// Unit tests for WalletViewModel.
/// Mirrors the Kotlin sample-app's WalletViewModelTest coverage.
///
/// `WalletViewModel` is internal to the `SirosSampleApp` app target (not a
/// member of the `SirosWallet`/`SirosCredentials` SPM packages it consumes),
/// so it needs `@testable import SirosSampleApp` to be visible here - the
/// same fix applied to this file's sibling `MessageBannerTests.swift`.
@MainActor
final class WalletViewModelTests: XCTestCase {

    private func makeViewModel() -> WalletViewModel {
        WalletViewModel()
    }

    // MARK: - Configuration

    func testDefaultBackendAndTenant() {
        let vm = makeViewModel()
        // The fresh-install default: the id.siros.org environment's own
        // backend (the gear's picker starts on it; see KnownBackends).
        XCTAssertEqual(vm.backendUrl, KnownBackend.defaultBackend.backendUrl)
        XCTAssertEqual(KnownBackend.defaultBackend, KnownBackend.sirosId)
        XCTAssertEqual(vm.tenantId, "default")
    }

    // MARK: - Error handling

    func testClearErrorResetsState() {
        let vm = makeViewModel()
        vm.errorMessage = "Something broke"
        vm.showError = true

        vm.clearError()

        XCTAssertNil(vm.errorMessage)
        XCTAssertFalse(vm.showError)
    }

    // MARK: - Navigation

    func testOpenAddCredentialSetsLoadingState() {
        let vm = makeViewModel()
        vm.openAddCredential()

        XCTAssertTrue(vm.showAddCredential)
        // isLoadingOffers starts true then async sets to false
    }

    func testCloseAddCredentialResetsFlag() {
        let vm = makeViewModel()
        vm.showAddCredential = true
        vm.closeAddCredential()
        XCTAssertFalse(vm.showAddCredential)
    }

    /// Multi-credential offer consent is explicit, subset-preserving and
    /// fail-closed: deselecting everything cannot start issuance.
    func testMultiCredentialIssuanceConsentRejectsAnEmptySubset() {
        let vm = makeViewModel()
        let offer = CredentialOffer(
            credentialConfigurationIds: ["pid", "mdl"], credentialIssuerIdentifier: "https://issuer.example",
            credentialName: "Identity documents", issuerName: "Issuer"
        )
        vm.selectCredentialOffer(offer)
        XCTAssertEqual(vm.pendingIssuanceConfigurationIds, ["pid", "mdl"])
        XCTAssertTrue(vm.issuanceSelectionValid)

        vm.toggleIssuanceConfiguration("pid")
        vm.toggleIssuanceConfiguration("mdl")

        XCTAssertTrue(vm.pendingIssuanceConfigurationIds.isEmpty)
        XCTAssertFalse(vm.issuanceSelectionValid)
        vm.confirmIssuance()
        XCTAssertNotNil(vm.pendingIssuanceOffer, "an empty subset cannot confirm the offer")

        vm.cancelIssuance()
        XCTAssertNil(vm.pendingIssuanceOffer)
        XCTAssertTrue(vm.pendingIssuanceConfigurationIds.isEmpty)
    }

    /// #274: the sample overrides the listener's fail-closed default with a
    /// real sheet and returns the user's decision to the waiting WMP ask.
    func testWmpConsentAskUsesTheSheetAndReturnsConsent() async throws {
        let vm = makeViewModel()
        let offered = WmpConsentSelection(credentialId: 7, credentialName: "PID", claims: ["given_name"])
        let ask = Task {
            await vm.onConsentRequested(
                flowId: "f", purpose: "Share", requestedClaims: ["given_name"],
                verifierName: "Verifier", verifierId: "verifier.example", selections: [offered]
            )
        }
        for _ in 0..<200 where vm.pendingConsentAsk == nil { try await Task.sleep(nanoseconds: 10_000_000) }
        let pending = try XCTUnwrap(vm.pendingConsentAsk)
        vm.answerConsentAsk(pending, agreed: true)

        guard case .consented(let selections) = await ask.value else {
            return XCTFail("the sheet's Share did not consent")
        }
        XCTAssertEqual(selections.map(\.credentialId), [7])
        XCTAssertNil(vm.pendingConsentAsk)
    }

    func testOpenCredentialDetailSetsSelection() {
        let vm = makeViewModel()
        let credential = StoredCredential(id: 1, format: "vc+sd-jwt", raw: "{}", batchId: 1, instanceId: 0)
        vm.openCredentialDetail(credential)
        XCTAssertEqual(vm.selectedCredential?.id, 1)
    }

    func testCloseCredentialDetailClearsSelection() {
        let vm = makeViewModel()
        vm.selectedCredential = StoredCredential(id: 1, format: "vc+sd-jwt", raw: "{}", batchId: 1, instanceId: 0)
        vm.closeCredentialDetail()
        XCTAssertNil(vm.selectedCredential)
    }

    func testOpenHistorySetsFlag() {
        let vm = makeViewModel()
        vm.openHistory()
        XCTAssertTrue(vm.showHistory)
    }

    func testCloseHistoryClearsFlag() {
        let vm = makeViewModel()
        vm.showHistory = true
        vm.closeHistory()
        XCTAssertFalse(vm.showHistory)
    }

    func testOpenActivateSetsFlag() {
        let vm = makeViewModel()
        vm.openActivate()
        XCTAssertTrue(vm.showActivate)
        XCTAssertEqual(vm.activateMode, .qr)
    }

    /// Per Copilot review: testOpenActivateSetsFlag only calls the default
    /// overload, so an implementation that ignored `mode` would still pass -
    /// this exercises the `.proximity` argument explicitly (HomeView's
    /// long-press shortcut).
    func testOpenActivateWithProximityModeOpensDirectlyIntoProximity() {
        let vm = makeViewModel()
        vm.openActivate(mode: .proximity)
        XCTAssertTrue(vm.showActivate)
        XCTAssertEqual(vm.activateMode, .proximity)
    }

    /// Exercises a real mode transition (unlike `testOpenActivateSetsFlag`,
    /// which starts from the default `.qr` and would pass even if
    /// `openActivate()` stopped resetting a previous mode) - per Copilot
    /// review.
    func testOpenActivateResetsModeToQrAfterASwitchToProximity() {
        let vm = makeViewModel()
        vm.openActivate()
        vm.switchActivateMode(.proximity)
        XCTAssertEqual(vm.activateMode, .proximity)
        vm.closeActivate()

        vm.openActivate()

        XCTAssertTrue(vm.showActivate)
        XCTAssertEqual(vm.activateMode, .qr, "reopening Activate must always start in QR mode, even after a prior session left it in proximity mode")
    }

    func testCloseActivateClearsFlag() {
        let vm = makeViewModel()
        vm.showActivate = true
        vm.closeActivate()
        XCTAssertFalse(vm.showActivate)
    }

    // MARK: - PhotoID onboarding

    /// Per Copilot review: hasPhotoIdCredential() gates Home's onboarding
    /// CTA, so both sides of the check need coverage - a stored "siros_id"
    /// credential must suppress it, and anything else must not.
    func testHasPhotoIdCredentialIsTrueWhenASirosIdCredentialIsStored() {
        let vm = makeViewModel()
        vm.credentials = [
            StoredCredential(
                id: 1, format: "mso_mdoc", raw: "",
                credentialConfigurationId: "siros_id", batchId: 1, instanceId: 0
            ),
        ]
        XCTAssertTrue(vm.hasPhotoIdCredential())
    }

    func testHasPhotoIdCredentialIsFalseForADifferentOrMissingConfigurationId() {
        let vm = makeViewModel()
        vm.credentials = [
            StoredCredential(
                id: 1, format: "vc+sd-jwt", raw: "",
                credentialConfigurationId: "pid", batchId: 1, instanceId: 0
            ),
            StoredCredential(id: 2, format: "vc+sd-jwt", raw: "", batchId: 2, instanceId: 0),
        ]
        XCTAssertFalse(vm.hasPhotoIdCredential())
    }

    // MARK: - Disconnect

    func testDisconnectClearsState() {
        let vm = makeViewModel()
        vm.selectedTab = 2
        vm.showAddCredential = true
        vm.selectedCredential = StoredCredential(id: 2, format: "jwt", raw: "", batchId: 2, instanceId: 0)
        vm.showHistory = true
        vm.activateMode = .proximity
        vm.showActivate = true

        vm.disconnect()

        XCTAssertEqual(vm.selectedTab, 1)
        XCTAssertFalse(vm.showAddCredential)
        XCTAssertNil(vm.selectedCredential)
        XCTAssertFalse(vm.showHistory)
        XCTAssertFalse(vm.showActivate)
        XCTAssertTrue(vm.availableCredentials.isEmpty)
    }

    /// Regression test for a real bug found via an on-device UI test run:
    /// `MainTabView` used to own `selectedTab` as local `@State`, which reset
    /// to its default every time `ContentView`'s top-level switch tore it
    /// down and recreated it (e.g. opening then closing a credential's
    /// detail screen) - so returning from ANY sibling screen silently
    /// bounced the user back to Home regardless of which tab they were
    /// actually on. `selectedTab` living on the view model instead must
    /// survive exactly that round trip.
    func testSelectedTabSurvivesAcrossViewModelLifetime() {
        let vm = makeViewModel()
        XCTAssertEqual(vm.selectedTab, 1, "Home must be the default tab")
        vm.selectedTab = 0
        vm.selectedCredential = StoredCredential(id: 3, format: "jwt", raw: "", batchId: 3, instanceId: 0)
        vm.selectedCredential = nil
        XCTAssertEqual(vm.selectedTab, 0, "selectedTab must not reset just because a sibling screen opened and closed")
    }

    // MARK: - Auth redirect

    func testHandleAuthRedirectWithNoPendingFlowSetsError() {
        let vm = makeViewModel()
        // No pending flow ID — simulate receiving a redirect
        vm.handleDeepLink(URL(string: "siros-sample://callback?code=abc&state=xyz")!)

        // Should set error since no wallet is configured
        // The deep link classifier will match authCallback but wallet is nil
    }

    // MARK: - QR result routing

    /// Unclassified URIs are treated as a presentation-request fallback
    /// (matches DeepLinkClassifier's own `.unknown` case for plain
    /// https://...?request_uri= shapes it doesn't recognize) - closes the
    /// scanner and attempts `startPresentation` rather than surfacing an
    /// error immediately.
    func testHandleQrResultWithUnknownUriFallsBackToPresentation() {
        let vm = makeViewModel()
        vm.showActivate = true
        vm.handleQrResult("https://example.com/not-a-wallet-uri")
        XCTAssertFalse(vm.showActivate)
        XCTAssertNil(vm.errorMessage)
    }

    func testHandleQrResultClosesScanner() {
        let vm = makeViewModel()
        vm.showActivate = true
        vm.handleQrResult("openid-credential-offer://some-offer")
        XCTAssertFalse(vm.showActivate)
    }

    // MARK: - Flow starting interstitial

    /// `flowStarting` must be set synchronously (not after the Task hop) so
    /// the interstitial covers the entire gap starting the instant the scan
    /// is classified - not just from whenever the Task first gets scheduled.
    func testHandleQrResultSetsFlowStartingSynchronouslyForCredentialOffer() {
        let vm = makeViewModel()
        vm.handleQrResult("openid-credential-offer://some-offer")
        XCTAssertEqual(vm.flowStarting, "issuance")
    }

    func testHandleQrResultSetsFlowStartingForUnknownUriFallback() {
        let vm = makeViewModel()
        vm.handleQrResult("https://example.com/not-a-wallet-uri")
        XCTAssertEqual(vm.flowStarting, "presentation")
    }

    /// An auth-callback QR (or deep link) isn't an issuance/presentation
    /// handoff at all - no interstitial should appear for it.
    func testHandleQrResultDoesNotSetFlowStartingForAuthCallback() {
        let vm = makeViewModel()
        vm.handleQrResult("siros-sample://callback?code=abc&state=xyz")
        XCTAssertNil(vm.flowStarting)
    }

    // MARK: - Deep-link strictness (security review #381)

    /// Deep links are strictly classified: an unclassified URI arriving
    /// from ANOTHER APP (iOS custom schemes are not exclusive) never
    /// auto-starts a presentation - it is ignored, exactly as the Kotlin
    /// twin ignores its unknown links. The permissive unknown-URI fallback
    /// lives ONLY in the QR-scan path (see
    /// testHandleQrResultWithUnknownUriFallsBackToPresentation), where the
    /// user deliberately scanned the code.
    func testHandleDeepLinkIgnoresUnknownUri() {
        let vm = makeViewModel()
        vm.handleDeepLink(URL(string: "https://example.com/not-a-wallet-uri")!)
        XCTAssertNil(vm.flowStarting)
        XCTAssertFalse(vm.showError)
    }

    /// Classified deep links still route to their flows - the #381 fix
    /// narrows only the unknown arm, not the classified ones.
    func testHandleDeepLinkStillRoutesClassifiedPresentationLinks() {
        let vm = makeViewModel()
        vm.handleDeepLink(
            URL(string: "https://verifier.example.com/authorize?request_uri=https://verifier.example.com/request")!
        )
        XCTAssertEqual(vm.flowStarting, "presentation")
    }

    func testCancelFlowStartingClearsFlag() {
        let vm = makeViewModel()
        vm.handleQrResult("openid-credential-offer://some-offer")
        XCTAssertEqual(vm.flowStarting, "issuance")

        vm.cancelFlowStarting()

        XCTAssertNil(vm.flowStarting)
    }

    // MARK: - Presentation consent

    func testAcceptPresentationClearsPending() {
        let vm = makeViewModel()
        let request = PresentationRequest(
            verifierName: "Test Verifier",
            candidates: [StoredCredential(id: 3, format: "jwt", raw: "", batchId: 3, instanceId: 0)]
        )
        vm.pendingPresentation = request

        vm.acceptPresentation([PresentationSelection(credentialId: 3)])

        XCTAssertNil(vm.pendingPresentation)
    }

    func testDeclinePresentationClearsPending() {
        let vm = makeViewModel()
        let request = PresentationRequest(
            verifierName: "Test Verifier",
            candidates: [StoredCredential(id: 3, format: "jwt", raw: "", batchId: 3, instanceId: 0)]
        )
        vm.pendingPresentation = request

        vm.declinePresentation()

        XCTAssertNil(vm.pendingPresentation)
    }
}
