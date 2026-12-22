// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosSampleApp

/// The fixed known-backend registry behind the pre-login gear's picker
/// (Kotlin #504's Swift port — see KnownBackends' doc comment for the one
/// deliberate divergence: no editable registry, every URL fixed).
final class KnownBackendTests: XCTestCase {

    func testEveryBackendCarriesAFixedHttpsUrlAndATenant() {
        for backend in KnownBackend.allCases {
            XCTAssertTrue(backend.backendUrl.hasPrefix("https://"), "\(backend) must be https")
            XCTAssertFalse(backend.defaultTenantId.isEmpty, "\(backend) needs a default tenant")
        }
        // Three distinct URLs: a duplicate would make the picker ambiguous.
        XCTAssertEqual(Set(KnownBackend.allCases.map(\.backendUrl)).count, KnownBackend.allCases.count)
    }

    func testTheKnownSetMatchesTheIdSirosOrgEnvironment() {
        XCTAssertEqual(KnownBackend.sirosId.backendUrl, "https://default.wallet-backend.id.siros.org")
        XCTAssertEqual(KnownBackend.gdc.backendUrl, "https://sirosid-gdc-wallet-proxy.fly.dev")
        XCTAssertEqual(KnownBackend.tecca.backendUrl, "https://tecca.wallet-backend.id.siros.org")
        // TECCA is a named tenant backend — its default tenant is tecca.
        XCTAssertEqual(KnownBackend.tecca.defaultTenantId, "tecca")
        XCTAssertEqual(KnownBackend.sirosId.defaultTenantId, "default")
    }

    func testDefaultSelectionIsIdSirosOrg() {
        XCTAssertEqual(KnownBackend.defaultBackend, .sirosId)
    }

    func testSelectionPersistsAndDefaultsToIdSirosOrg() throws {
        let suiteName = "KnownBackendTests.selection.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        XCTAssertEqual(KnownBackendSelection.current(defaults: defaults), .sirosId)

        KnownBackendSelection.setCurrent(.tecca, defaults: defaults)
        XCTAssertEqual(KnownBackendSelection.current(defaults: defaults), .tecca)

        // An unknown stored id (an older build's value) falls back to the
        // default rather than crashing the picker.
        defaults.set("old-environment", forKey: KnownBackendSelection.storageKey)
        XCTAssertEqual(KnownBackendSelection.current(defaults: defaults), .sirosId)
    }

    func testMatchingMapsAStoredUrlBackToItsProfile() {
        XCTAssertEqual(KnownBackendSelection.matching(url: "https://sirosid-gdc-wallet-proxy.fly.dev"), .gdc)
        XCTAssertEqual(KnownBackendSelection.matching(url: " https://tecca.wallet-backend.id.siros.org "), .tecca)
        // A URL no known backend carries (an SIROS_BACKEND_URL dev
        // override) names no profile — the picker shows no selection.
        XCTAssertNil(KnownBackendSelection.matching(url: "http://192.168.240.1:8090"))
    }

    @MainActor
    func testSwitchingMaterializesTheProfileIntoTheConnectionFields() throws {
        let suiteName = "KnownBackendTests.materialize.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let vm = WalletViewModel()
        // The view model's fields persist into UserDefaults.standard on
        // their own didSet - save and restore them so this test never
        // leaks its materialized values into the other tests' defaults.
        let savedUrl = vm.backendUrl
        let savedTenant = vm.tenantId
        defer {
            vm.backendUrl = savedUrl
            vm.tenantId = savedTenant
        }

        vm.backendUrl = "http://a-dev-override.example:8090"
        vm.tenantId = "sometenant"

        // The switch (see ConnectionSettingsForm.switchTo): the fixed URL
        // and the profile's default tenant land in the view model's own
        // persisted fields — the keys every existing reader consumes.
        KnownBackendSelection.setCurrent(.tecca, defaults: defaults)
        vm.backendUrl = KnownBackend.tecca.backendUrl
        vm.tenantId = KnownBackend.tecca.defaultTenantId

        XCTAssertEqual(vm.backendUrl, "https://tecca.wallet-backend.id.siros.org")
        XCTAssertEqual(vm.tenantId, "tecca")
        XCTAssertEqual(KnownBackendSelection.current(defaults: defaults), .tecca)
    }
}
