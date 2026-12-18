// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import SirosCredentials
@testable import SirosWallet

/// #280: plural offers preserve every id; WMP subset selection is explicit,
/// non-empty and limited to the offer. Legacy WS keeps its own selection flow.
final class MultiCredentialIssuanceTests: XCTestCase {
    private func offer() -> CredentialOffer {
        CredentialOffer(
            credentialConfigurationIds: ["pid", "mdl", "ehic"],
            credentialIssuerIdentifier: "https://issuer.example",
            credentialName: "Identity documents",
            issuerName: "Issuer"
        )
    }

    func testIssueAllKeepsEveryConfiguration() throws {
        let selected = try SirosWallet.offerForIssuance(
            offer(), selectedConfigurationIds: ["pid"], policy: .issueAll, wmp: true
        )
        XCTAssertEqual(selected.credentialConfigurationIds, ["pid", "mdl", "ehic"])
    }

    func testChooseReturnsTheConsentedSubsetInOfferOrder() throws {
        let selected = try SirosWallet.offerForIssuance(
            offer(), selectedConfigurationIds: ["ehic", "pid", "pid"], policy: .choose, wmp: true
        )
        XCTAssertEqual(selected.credentialConfigurationIds, ["pid", "ehic"])
        XCTAssertEqual(selected.credentialConfigurationId, "pid")
    }

    func testChooseRequiresAnExplicitSubsetForAPluralOffer() {
        XCTAssertThrowsError(try SirosWallet.offerForIssuance(
            offer(), selectedConfigurationIds: nil, policy: .choose, wmp: true
        ))
    }

    func testEmptyUnknownAndEmptyOfferSelectionsFailClosed() {
        for ids in [[], ["other"]] {
            XCTAssertThrowsError(try SirosWallet.offerForIssuance(
                offer(), selectedConfigurationIds: ids, policy: .choose, wmp: true
            ), "\(ids)")
        }
        let empty = CredentialOffer(
            credentialConfigurationIds: [], credentialIssuerIdentifier: "https://issuer.example",
            credentialName: "Empty", issuerName: "Issuer"
        )
        XCTAssertThrowsError(try SirosWallet.offerForIssuance(
            empty, selectedConfigurationIds: [], policy: .issueAll, wmp: true
        ))
    }

    func testLegacyWebSocketKeepsTheWholeOfferForItsOwnSelectionAsk() throws {
        let selected = try SirosWallet.offerForIssuance(
            offer(), selectedConfigurationIds: nil, policy: .choose, wmp: false
        )
        XCTAssertEqual(selected.credentialConfigurationIds, offer().credentialConfigurationIds)
    }
}
