// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosSampleApp

/// Every client-side step the SDK publishes before the engine's first progress
/// event must have a label of its own - an unknown token falls back to the
/// generic "Processing..." one, which is the silent gap this state exists to
/// close. Kotlin twin: `FlowStepLabelTest` in siros-sdk-kotlin PR 277.
final class FlowStepLabelTests: XCTestCase {
    private let clientSideSteps = [
        "initializing", "connecting_engine", "establishing_session",
        "checking_entitlement", "preparing_issuance", "starting_flow",
    ]

    func testEveryPreEngineStepHasItsOwnLabel() throws {
        let en = try StringCatalogTestSupport.table(language: "en")
        let unknown = try XCTUnwrap(StringCatalogTestSupport.value("flow.steps.unknown", language: "en", table: en))
        for step in clientSideSteps {
            XCTAssertNotEqual(flowStepLabel(step), unknown, "\(step) fell back to the generic label")
        }
    }

    func testInitializingIsInBothLanguageLocalizations() throws {
        for language in ["en", "sv"] {
            let table = try StringCatalogTestSupport.table(language: language)
            let value = StringCatalogTestSupport.value("flow.steps.initializing", language: language, table: table)
            XCTAssertFalse((value ?? "").isEmpty, "flow.steps.initializing has no \(language) localization")
        }
    }

    func testPreEngineStepsHaveNoProgressFractionSoTheBarStaysIndeterminate() {
        for step in clientSideSteps {
            XCTAssertNil(flowStepProgress(flowType: "issuance", step: step))
        }
    }
}
