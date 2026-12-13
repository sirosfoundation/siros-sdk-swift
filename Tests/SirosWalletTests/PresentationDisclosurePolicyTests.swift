// Copyright 2026 SIROS Foundation. BSD-2-Clause License.

import XCTest
import SirosCredentials
@testable import SirosWallet

final class PresentationDisclosurePolicyTests: XCTestCase {
    func testNymAuthSecretsAreRefusedAndExcludedFromUnrestrictedPresentation() throws {
        let secret = disclosure(["salt", "secret_seed", "seed"])
        let given = disclosure(["given", "given_name", "Ada"])
        let credential = credential(
            raw: sdJwt(["_sd": [digest(secret), digest(given)]], disclosures: [secret, given]),
            metadata: CredentialMetadata(vct: "org.siros.nym_auth")
        )

        let allowed = try PresentationDisclosurePolicy.allowedClaims(credential: credential, requestedClaims: nil)
        XCTAssertEqual(allowed, [try DcqlClaimPath(names: ["given_name"]).encoded])
        for name in ["ssc", "psc", "secret_seed", "birth_date"] {
            XCTAssertThrowsError(try PresentationDisclosurePolicy.allowedClaims(
                credential: credential,
                requestedClaims: [try DcqlClaimPath(names: [name]).encoded]
            ), "\(name) must never be raw-presented")
        }
    }

    func testSdNeverQueryFailsClosedAndUnrestrictedExcludesIt() throws {
        let ssn = disclosure(["ssn", "ssn", "secret"])
        let address = disclosure(["address", "address", ["_sd": [digest(ssn)]]])
        let given = disclosure(["given", "given_name", "Ada"])
        let credential = credential(
            raw: sdJwt(["_sd": [digest(address), digest(given)]], disclosures: [address, ssn, given]),
            metadata: CredentialMetadata(claims: [ClaimMeta(path: ["address", "ssn"], sd: "never")])
        )

        let allowed = try PresentationDisclosurePolicy.allowedClaims(credential: credential, requestedClaims: nil)
        XCTAssertEqual(allowed, [try DcqlClaimPath(names: ["given_name"]).encoded])
        XCTAssertThrowsError(try PresentationDisclosurePolicy.allowedClaims(
            credential: credential,
            requestedClaims: [try DcqlClaimPath(names: ["address", "ssn"]).encoded]
        ))
        XCTAssertThrowsError(try PresentationDisclosurePolicy.allowedClaims(
            credential: credential,
            requestedClaims: [try DcqlClaimPath(names: ["address"]).encoded]
        ), "selecting a prohibited value's ancestor is also refused")
    }

    func testPlaintextSdNeverInIssuerPayloadCannotBeFiltered() throws {
        let given = disclosure(["given", "given_name", "Ada"])
        let credential = credential(
            raw: sdJwt(["ssn": "plain", "_sd": [digest(given)]], disclosures: [given]),
            metadata: CredentialMetadata(claims: [ClaimMeta(path: ["ssn"], sd: "never")])
        )
        XCTAssertThrowsError(try PresentationDisclosurePolicy.allowedClaims(
            credential: credential, requestedClaims: nil
        ))
    }

    func testNymAuthMdocProhibitedQueryFailsBeforeParsingOrSigning() throws {
        let credential = credential(
            raw: "not-cbor",
            format: "mso_mdoc",
            metadata: CredentialMetadata(doctype: "org.siros.nym_auth")
        )
        XCTAssertThrowsError(try PresentationDisclosurePolicy.allowedClaims(
            credential: credential,
            requestedClaims: [try DcqlClaimPath(names: ["org.siros", "birth_date"]).encoded]
        ))
    }

    private func credential(
        raw: String,
        format: String = "dc+sd-jwt",
        metadata: CredentialMetadata
    ) -> StoredCredential {
        StoredCredential(id: 1, format: format, raw: raw, metadata: metadata, batchId: 1, instanceId: 0)
    }

    private func sdJwt(_ payload: [String: Any], disclosures: [String]) -> String {
        let data = try! JSONSerialization.data(withJSONObject: payload)
        return "e.\(encode(data)).s~" + disclosures.joined(separator: "~") + "~"
    }

    private func disclosure(_ array: [Any]) -> String {
        encode(try! JSONSerialization.data(withJSONObject: array))
    }

    private func digest(_ disclosure: String) -> String {
        SdJwtDisclosureDigest.sha256Base64Url(disclosure)
    }

    private func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
