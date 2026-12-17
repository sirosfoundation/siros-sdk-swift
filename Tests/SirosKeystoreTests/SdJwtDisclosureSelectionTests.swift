// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import XCTest
import SirosCredentials
@testable import SirosKeystore

final class SdJwtDisclosureSelectionTests: XCTestCase {
    func testNilDisclosedClaimsSelectsEveryValidDisclosure() throws {
        let disclosure = try disclosure(["salt", "given_name", "Ada"])
        let result = try SdJwtDisclosureSelection.select(
            issuerJwt: try issuerJwt(["_sd": [digest(disclosure)]]),
            disclosures: [disclosure], disclosedClaims: nil
        )
        XCTAssertEqual(result, [disclosure])
    }

    func testNonNilEmptyDisclosedClaimsSelectsNothing() throws {
        let disclosure = try disclosure(["salt", "given_name", "Ada"])
        let result = try SdJwtDisclosureSelection.select(
            issuerJwt: try issuerJwt(["_sd": [digest(disclosure)]]),
            disclosures: [disclosure], disclosedClaims: []
        )
        XCTAssertEqual(result, [])
    }

    /// Security audit fix: malformed input is never emitted as an "unknown"
    /// disclosure, including for an otherwise unrestricted presentation.
    func testMalformedDisclosureFailsClosed() throws {
        let valid = try disclosure(["salt", "given_name", "Ada"])
        XCTAssertThrowsError(try SdJwtDisclosureSelection.select(
            issuerJwt: try issuerJwt(["_sd": [digest(valid)]]),
            disclosures: [valid, "not-base64!"], disclosedClaims: nil
        ))
        XCTAssertThrowsError(try SdJwtDisclosureSelection.select(
            issuerJwt: try issuerJwt(["_sd": [digest(valid)]]),
            disclosures: [valid, try disclosure(["salt"])], disclosedClaims: ["given_name"]
        ))
    }

    /// A two-element array disclosure whose value is an object used to bypass
    /// the named-claim filter. It is now emitted only for its exact array path.
    func testObjectValuedArrayEntryRequiresAffirmativeArrayPathSelection() throws {
        let safe = try disclosure(["safe-salt", "safe", "ok"])
        let sensitive = try disclosure(["array-salt", ["ssn": "secret"]])
        let issuer = try issuerJwt([
            "_sd": [digest(safe)],
            "items": [["...": digest(sensitive)]],
        ])
        let unselected = try SdJwtDisclosureSelection.select(
            issuerJwt: issuer, disclosures: [safe, sensitive], disclosedClaims: [path("safe")]
        )
        XCTAssertEqual(unselected, [safe])

        let selected = try SdJwtDisclosureSelection.select(
            issuerJwt: issuer, disclosures: [safe, sensitive], disclosedClaims: [path("items", 0)]
        )
        XCTAssertEqual(selected, [sensitive])
    }

    func testNestedSelectionIncludesOnlyRequiredAncestorChain() throws {
        let street = try disclosure(["street-salt", "street", "High Street"])
        let address = try disclosure(["address-salt", "address", ["_sd": [digest(street)]]])
        let otherStreet = try disclosure(["other-salt", "street", "Other Street"])
        let issuer = try issuerJwt([
            "_sd": [digest(address), digest(otherStreet)],
        ])

        let result = try SdJwtDisclosureSelection.select(
            issuerJwt: issuer,
            disclosures: [address, street, otherStreet],
            disclosedClaims: [path("address", "street")]
        )

        XCTAssertEqual(Set(result), Set([address, street]))
        XCTAssertFalse(result.contains(otherStreet), "a same-named claim at another path is not consented")
    }

    func testArrayWildcardSelectsEachArrayElementButNoOtherClaim() throws {
        let first = try disclosure(["first", ["id": 1]])
        let second = try disclosure(["second", ["id": 2]])
        let other = try disclosure(["other", "secret", "value"])
        let issuer = try issuerJwt([
            "items": [["...": digest(first)], ["...": digest(second)]],
            "_sd": [digest(other)],
        ])
        let wildcard = try DcqlClaimPath(components: [.name("items"), .all]).encoded

        let result = try SdJwtDisclosureSelection.select(
            issuerJwt: issuer, disclosures: [first, second, other], disclosedClaims: [wildcard]
        )

        XCTAssertEqual(Set(result), Set([first, second]))
    }

    /// Security audit fix: an indivisible parent disclosure must not turn a
    /// nested selection into consent for its plaintext siblings.
    func testNestedObjectSelectionRefusesPlaintextSiblingExposure() throws {
        let address = try disclosure([
            "address-salt", "address",
            ["street": "1 Main St", "city": "Stockholm", "national_id": "SE-12345678"],
        ])
        let issuer = try issuerJwt(["_sd": [digest(address)]])

        XCTAssertThrowsError(try SdJwtDisclosureSelection.select(
            issuerJwt: issuer,
            disclosures: [address],
            disclosedClaims: [path("address", "street")]
        ))

        let both = try SdJwtDisclosureSelection.select(
            issuerJwt: issuer,
            disclosures: [address],
            disclosedClaims: [path("address", "street"), path("address", "city"), path("address", "national_id")]
        )
        XCTAssertEqual(both, [address])
    }

    func testNestedArrayElementSelectionRefusesPlaintextSiblingExposure() throws {
        let element = try disclosure([
            "element-salt", ["street": "1 Main St", "national_id": "SE-12345678"],
        ])
        let issuer = try issuerJwt(["addresses": [["...": digest(element)]]])

        XCTAssertThrowsError(try SdJwtDisclosureSelection.select(
            issuerJwt: issuer,
            disclosures: [element],
            disclosedClaims: [path("addresses", 0, "street")]
        ))

        let wholeElement = try SdJwtDisclosureSelection.select(
            issuerJwt: issuer,
            disclosures: [element],
            disclosedClaims: [path("addresses", 0)]
        )
        XCTAssertEqual(wholeElement, [element])
    }

    private func disclosure(_ array: [Any]) throws -> String {
        try encode(JSONSerialization.data(withJSONObject: array))
    }

    private func issuerJwt(_ payload: [String: Any]) throws -> String {
        "e.\(try encode(JSONSerialization.data(withJSONObject: payload))).s"
    }

    private func path(_ components: Any...) throws -> String {
        let data = try JSONSerialization.data(withJSONObject: components)
        return try DcqlClaimPath.decode(String(decoding: data, as: UTF8.self)).encoded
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
