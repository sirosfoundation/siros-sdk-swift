// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosTransport

/// The consented-claim derivation the wallet's `select_credentials` record is
/// built from (WMP OpenID4x profile Sections 3.2.3.1/3.2.5 after spec #102):
/// the record — never an engine echo, which no longer exists — is a later
/// `sign_presentation`'s whole answer basis. The echo-check this file used to
/// pin (`ConsentMatcher.claimsToDisclose`, #249) went with
/// `credentials_to_include`: nothing is echoed any more, so there is nothing
/// to compare (#344).
final class ConsentMatcherTests: XCTestCase {
    func testConsentedClaimsPreservesFullPathsDeduped() {
        let claims = ConsentMatcher.consentedClaims(
            requestedClaims: [["given_name"], ["eu.europa.ec.eudi.pid.1", "family_name"], ["given_name"]],
            credentialIds: ["7", "8"]
        )
        XCTAssertEqual(claims["7"], ["[\"given_name\"]", "[\"eu.europa.ec.eudi.pid.1\",\"family_name\"]"])
        XCTAssertEqual(claims["8"], ["[\"given_name\"]", "[\"eu.europa.ec.eudi.pid.1\",\"family_name\"]"])
    }

    func testEveryCredentialOfTheSelectionGetsTheSameDerivation() {
        // One entry per selected id, all carrying the same consented claim
        // names: the record's per-selection claims never disagree about what
        // "consented" means.
        let claims = ConsentMatcher.consentedClaims(
            requestedClaims: [["a", "b"], ["c"]],
            credentialIds: ["1", "2", "3"]
        )
        XCTAssertEqual(Set(claims.keys), Set(["1", "2", "3"]))
        for id in ["1", "2", "3"] {
            XCTAssertEqual(claims[id], ["[\"a\",\"b\"]", "[\"c\"]"])
        }
    }

    func testNoRequestedClaimsDerivesTheEmptySetTheCallerRecordsAsNil() {
        // The empty set here is the derivation's output; the RECORDING site
        // turns it into nil ("the whole credential, no claim-level
        // restriction") — the distinction mdoc's signer needs downstream.
        let claims = ConsentMatcher.consentedClaims(requestedClaims: [], credentialIds: ["1"])
        XCTAssertEqual(claims["1"], Set<String>())
        let none = ConsentMatcher.consentedClaims(requestedClaims: [], credentialIds: [])
        XCTAssertTrue(none.isEmpty)
    }
}
