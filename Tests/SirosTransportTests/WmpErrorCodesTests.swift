// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosTransport

/// The error codes of WMP Core Section 3.8 (the December 2026 triage's error
/// range item, spec #91): the WMP block is the ONE application range,
/// -31000 to -31099, member for member with the spec's table — and `-31021`
/// is reserved: not assigned, never defined, never used.
final class WmpErrorCodesTests: XCTestCase {

    /// The whole WMP block of Core Section 3.8's table, in the spec's order:
    /// -31021 is deliberately absent (reserved).
    private func table() -> [Int] {
        [
            WmpErrorCodes.sessionNotFound,
            WmpErrorCodes.sessionExpired,
            WmpErrorCodes.notAuthorized,
            WmpErrorCodes.encryptionRequired,
            WmpErrorCodes.mlsError,
            WmpErrorCodes.capabilityNotSupported,
            WmpErrorCodes.flowError,
            WmpErrorCodes.rateLimited,
            WmpErrorCodes.participantNotFound,
            WmpErrorCodes.evidenceRequired,
            WmpErrorCodes.signatureInvalid,
            WmpErrorCodes.timestampInvalid,
            WmpErrorCodes.identityAssertionInvalid,
            WmpErrorCodes.versionNotSupported,
            WmpErrorCodes.queueFull,
            WmpErrorCodes.delegationInvalid,
            WmpErrorCodes.consignmentModeUnsupported,
            WmpErrorCodes.assuranceLevelUnsupported,
            WmpErrorCodes.policyUnsupported,
            WmpErrorCodes.plaintextHashMismatch,
            WmpErrorCodes.issuerNotEntitled,
            WmpErrorCodes.groupNotFound,
        ]
    }

    func testTheWmpBlockIsTheSpecsTableMemberForMember() {
        // Core Section 3.8: -31000 to -31022 with -31021 reserved — exactly
        // the values the table above carries, in order, with no gap besides
        // the reserved one.
        let expected: [Int] = Array((-31020)...(-31000)).reversed() + [-31022]
        XCTAssertEqual(table(), expected,
                       "the WMP block is the -31000..-31099 range's assigned codes")
    }

    func testEveryCodeIsInsideTheWmpRange() {
        // The base and the `wmp` profile share ONE application range,
        // -31000 to -31099; an implementation MUST NOT invent codes outside
        // it. (The -32000-series constants this enum once carried are gone.)
        for code in table() {
            XCTAssertTrue((-31099...(-31000)).contains(code), "\(code) is inside the WMP range")
        }
    }

    func test31021IsReservedAndNoConstantExistsForIt() {
        // -31021 is reserved (Core Section 3.8: "Not assigned. Reserved; an
        // implementation MUST NOT use it for another meaning"): no constant is
        // defined for it here and none may ever be — the member-for-member
        // table skips it by construction; this pins that.
        XCTAssertFalse(table().contains(-31021), "-31021 has no constant and never may")
    }

    func testTheJsonRpcBlockIsTheStandards() {
        XCTAssertEqual(WmpErrorCodes.parseError, -32700)
        XCTAssertEqual(WmpErrorCodes.invalidRequest, -32600)
        XCTAssertEqual(WmpErrorCodes.methodNotFound, -32601)
        XCTAssertEqual(WmpErrorCodes.invalidParams, -32602)
        XCTAssertEqual(WmpErrorCodes.internalError, -32603)
    }

    func testTheFlowErrorCodeConstantMatchesTheTable() {
        // The one WMP code the flow surfaces carry by name (FlowErrorParams).
        XCTAssertEqual(FlowErrorParams.flowErrorCode, WmpErrorCodes.flowError)
        XCTAssertEqual(FlowErrorParams.flowErrorCode, -31006)
    }

    func testTheDeliverRefusalCodesAreTheTables() {
        // The deliver classification keys on the table's own two codes (Core
        // Section 5.1): capability-not-supported for the messaging refusal,
        // participant-not-found for the no-recipient one.
        XCTAssertEqual(WmpErrorCodes.capabilityNotSupported, -31005)
        XCTAssertEqual(WmpErrorCodes.participantNotFound, -31008)
    }
}
