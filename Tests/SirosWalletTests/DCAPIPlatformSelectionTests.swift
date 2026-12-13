// Copyright 2026 SIROS Foundation. BSD-2-Clause License.

import XCTest
@testable import SirosWallet

final class DCAPIPlatformSelectionTests: XCTestCase {
    func testMultiEntryRequestWithoutPlatformChoiceIsRefused() throws {
        let raw = try requestJson()
        XCTAssertThrowsError(try DCAPIRequestParser.parse(raw)) { error in
            XCTAssertTrue(String(describing: error).contains("platform-selected"))
        }
    }

    func testParserAnswersTheSelectedEntryNotTheFirst() throws {
        let parsed = try DCAPIRequestParser.parse(
            requestJson(), selectedRequestIndex: 1, selectedProtocol: "openid4vp-v1-unsigned"
        )
        XCTAssertEqual(parsed.nonce, "chosen-nonce")
        XCTAssertEqual(parsed.clientId, "chosen-client")
    }

    func testSelectedProtocolMismatchIsRefused() throws {
        XCTAssertThrowsError(try DCAPIRequestParser.parse(
            requestJson(), selectedRequestIndex: 1, selectedProtocol: "openid4vp-v1-signed"
        ))
    }

    private func requestJson() throws -> String {
        let object: [String: Any] = ["requests": [
            ["protocol": "openid4vp-v1-unsigned", "data": ["nonce": "first-nonce", "client_id": "first-client"]],
            ["protocol": "openid4vp-v1-unsigned", "data": ["nonce": "chosen-nonce", "client_id": "chosen-client"]],
        ]]
        return String(decoding: try JSONSerialization.data(withJSONObject: object), as: UTF8.self)
    }
}
