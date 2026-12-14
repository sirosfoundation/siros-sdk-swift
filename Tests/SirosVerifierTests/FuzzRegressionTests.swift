// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import XCTest
@testable import SirosVerifier

/// Replays every checked-in fuzz crash regression (FuzzTargets/FailCases/)
/// through the verifier-side parsers on the stock toolchain, inside the
/// normal `swift test` run. The property is the harness property: a fail
/// case must either be refused with a typed error or parse cleanly - a trap
/// (precondition failure, force unwrap, array OOB) crashes the test process
/// and fails the run. After a parser fix a fail case may legitimately become
/// valid input, so no throw is asserted - only "does not crash".
/// See FuzzTargets/README.md for the full discipline.
final class FuzzRegressionTests: XCTestCase {
    private func failCases(_ target: String) -> [Data] {
        let dir = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // Tests/SirosVerifierTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // package root
            .appendingPathComponent("FuzzTargets/FailCases/\(target)")
        return (try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil))?
            .filter { $0.pathExtension != "gitkeep" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
            .compactMap { try? Data(contentsOf: $0) } ?? []
    }

    func testMdocQrEngagementFailCases_neverCrash() throws {
        let cases = failCases("MdocQrEngagementFuzzer")
        try XCTSkipIf(cases.isEmpty, "no checked-in fail cases yet")
        for input in cases {
            do {
                _ = try MdocQrEngagement.parse(String(decoding: input, as: UTF8.self))
            } catch {
                // Typed refusal - the documented channel.
            }
        }
    }

    func testMdocNfcHandoverFailCases_neverCrash() throws {
        let cases = failCases("MdocNfcHandoverFuzzer")
        try XCTSkipIf(cases.isEmpty, "no checked-in fail cases yet")
        for input in cases {
            do {
                _ = try MdocNfcHandoverParser.parse([UInt8](input))
            } catch {
                // Typed refusal - the documented channel.
            }
        }
    }
}
