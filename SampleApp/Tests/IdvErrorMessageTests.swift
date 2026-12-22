// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import SirosWallet
@testable import SirosSampleApp

/// Every refusal facetec-api v0.16.0 can answer with must reach the user as its
/// own localized message, not as the backend's raw description. The errors here
/// are the ones `FaceTecIDVProvider` produces for those codes.
///
/// The String Catalog is read from the source tree so every localization is
/// checked independently of the simulator's selected locale.
@MainActor
final class IdvErrorMessageTests: XCTestCase {

    private let raw = "raw backend text"

    private var errors: [(code: String, error: IDVError)] {
        [
            ("liveness_failed", .livenessFailed(message: raw)),
            ("match_failed / document_unreadable / policy_rejected", .verificationFailed(message: raw)),
            ("session_expired", .sessionExpired(message: raw)),
            ("nfc_skipped", .documentChipNotVerified(reason: "nfc_skipped", message: raw)),
            ("nfc_not_requested", .documentChipNotVerified(reason: "nfc_not_requested", message: raw)),
            ("nfc_device_not_capable", .documentChipNotVerified(reason: "nfc_device_not_capable", message: raw)),
            ("nfc_chip_read_failed", .documentChipNotVerified(reason: "nfc_chip_read_failed", message: raw)),
            ("nfc_not_authenticated", .documentChipNotVerified(reason: "nfc_not_authenticated", message: raw)),
            ("chip_untrusted", .chipUntrusted(message: raw)),
            ("chip_photo_mismatch", .chipPhotoMismatch(message: raw)),
            ("chip_data_unverified", .chipDataUnverified(message: raw)),
            ("document_expired", .documentExpired(message: raw)),
            ("issuance_failed", .providerError(code: "issuance_failed", message: raw)),
            ("internal_error", .providerError(code: "internal_error", message: raw)),
            ("initialization_failed", .providerError(code: "initialization_failed", message: raw)),
            ("unknown_internal_error", .providerError(code: "unknown_internal_error", message: raw)),
            ("no_session_result", .providerError(code: "no_session_result", message: raw)),
            ("locked_out", .providerError(code: "locked_out", message: raw)),
            ("request_aborted", .providerError(code: "request_aborted", message: raw)),
            ("cancelled", .cancelled),
            ("unavailable", .unavailable(reason: "x")),
            ("network_error", .networkError(underlying: URLError(.notConnectedToInternet))),
        ]
    }

    func testEveryIdvErrorHasItsOwnKeyAndATranslation() throws {
        let tables = try ["en", "sv"].map { ($0, try StringCatalogTestSupport.table(language: $0)) }
        var keys = Set<String>()
        for (code, error) in errors {
            let key = WalletViewModel.idvErrorKey(for: error)
            keys.insert(key)
            for (language, table) in tables {
                let value = StringCatalogTestSupport.value(key, language: language, table: table)
                XCTAssertNotNil(value, "\(code): \(key) missing from the \(language) localization")
            }
        }
        // match_failed, document_unreadable and policy_rejected share one typed
        // error (verificationFailed), so they share a key.
        XCTAssertEqual(keys.count, errors.count, "each error type has its own key")
    }

    func testMessageIsNeverEmpty() {
        for (code, error) in errors {
            XCTAssertFalse(WalletViewModel.idvErrorMessage(for: error).isEmpty, code)
        }
    }

    func testUnknownCodeFallsBackToTheErrorDescription() {
        let error = IDVError.providerError(code: "a_future_code", message: "something new")

        XCTAssertEqual(WalletViewModel.idvErrorMessage(for: error), "[a_future_code] something new")
    }

    func testUnresolvedDeviceKeyPlaceholderIsNotAKey() {
        XCTAssertEqual(WalletViewModel.deviceKeyIdentifier(fromInfoValue: "$(FACETEC_DEVICE_KEY_IDENTIFIER)"), "")
        XCTAssertEqual(WalletViewModel.deviceKeyIdentifier(fromInfoValue: "  "), "")
        XCTAssertEqual(WalletViewModel.deviceKeyIdentifier(fromInfoValue: nil), "")
        XCTAssertEqual(WalletViewModel.deviceKeyIdentifier(fromInfoValue: 7), "")
        XCTAssertEqual(WalletViewModel.deviceKeyIdentifier(fromInfoValue: " dev-key "), "dev-key")
    }
}
