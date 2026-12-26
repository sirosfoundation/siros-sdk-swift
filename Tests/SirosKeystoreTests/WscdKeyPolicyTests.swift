// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosKeystore

/// The host's Secure Enclave key policy (siros-wscd-manager #185, #183's
/// twin): the settings surface the wallet passes to the instance-key
/// generation. The wire vocabulary is pinned to the manager's — a change
/// on either side must fail here and its manager twin in the same PR.
final class WscdKeyPolicyTests: XCTestCase {

    func testTheStrictDefaultDemandsUserPresence() {
        let policy = WscdKeyPolicy.strictPerUse()
        XCTAssertTrue(policy.requireUserPresence)
    }

    func testTheWeakerShapeIsDeliberateAndDistinct() {
        let policy = WscdKeyPolicy.noUserPresence()
        XCTAssertFalse(policy.requireUserPresence)
        XCTAssertEqual(WscdKeyPolicy.strictPerUse(), WscdKeyPolicy(requireUserPresence: true))
        XCTAssertNotEqual(WscdKeyPolicy.strictPerUse(), WscdKeyPolicy.noUserPresence())
    }

    func testTheWireVocabularyIsTheManagers() {
        // siros-wscd-manager v0.19.0, types.rs
        // KeyPolicy::USER_PRESENCE — the string the FFI carries and the
        // manager's validate_apple_se accepts. The manager is the
        // authority: this vocabulary changes there first, never locally.
        XCTAssertEqual(WscdKeyPolicy.userPresenceWireName, "user_presence")
    }

    func testThePresetsCarryEverySettingsSurfaceNeeds() {
        // The settings UI reads/writes the whole policy through the two
        // presets plus equality; nothing else is expressible on this
        // platform (no window, no unlocked-device rule — the manager
        // refuses them, never a silent drop).
        XCTAssertEqual(WscdKeyPolicy.strictPerUse(), WscdKeyPolicy.strictPerUse())
        XCTAssertEqual(WscdKeyPolicy.noUserPresence(), WscdKeyPolicy.noUserPresence())
    }
}

extension WscdKeyPolicyTests {
    #if os(iOS)
    func testTheWireFormCarriesExactlyTheManagerVocabulary() throws {
        // The FFI record is the manager's own surface (v0.19.0): the
        // presence bit maps to the user_presence method, and nothing else
        // is expressible on this platform — a window and an
        // unlocked-device rule are refused by the manager, never a
        // silent drop, so the conversion writes their only legal values.
        let strict = WscdKeyPolicy.strictPerUse().toFfi()
        XCTAssertEqual(strict.userAuthenticationMethods, [WscdKeyPolicy.userPresenceWireName])
        XCTAssertEqual(strict.authenticationValiditySeconds, 0)
        XCTAssertFalse(strict.unlockedDeviceRequired)

        let weaker = WscdKeyPolicy.noUserPresence().toFfi()
        XCTAssertEqual(weaker.userAuthenticationMethods, [])
        XCTAssertEqual(weaker.authenticationValiditySeconds, 0)
        XCTAssertFalse(weaker.unlockedDeviceRequired)
    }
    #endif
}
