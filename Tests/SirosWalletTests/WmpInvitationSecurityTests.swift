// Copyright 2026 SIROS Foundation. BSD-2-Clause License.

import XCTest
@testable import SirosWallet

final class WmpInvitationSecurityTests: XCTestCase {
    func testInvitationEndpointsRequireTheProvidersOwnHttpsOrigin() throws {
        let send = try WmpInvitationSecurity.endpointURL(
            "https://issuer.example/wmp", provider: "https://issuer.example/tenant"
        )
        let events = try WmpInvitationSecurity.endpointURL(
            "https://issuer.example:443/events", provider: "https://issuer.example/tenant"
        )
        XCTAssertEqual(send.host, "issuer.example")
        XCTAssertEqual(events.path, "/events")
    }

    func testInvitationRejectsHttpAndCrossOriginDiscoveredEndpoints() {
        XCTAssertThrowsError(try WmpInvitationSecurity.providerURL("http://attacker.example"))
        XCTAssertThrowsError(try WmpInvitationSecurity.endpointURL(
            "https://attacker.example/wmp", provider: "https://issuer.example"
        ))
        XCTAssertThrowsError(try WmpInvitationSecurity.endpointURL(
            "http://issuer.example/wmp", provider: "https://issuer.example"
        ))
        XCTAssertThrowsError(try WmpInvitationSecurity.endpointURL(
            "https://user:password@issuer.example/wmp", provider: "https://issuer.example"
        ))
    }
}
