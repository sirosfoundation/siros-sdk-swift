// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import XCTest
@testable import SirosWallet

/// Replays every checked-in fuzz crash regression (FuzzTargets/FailCases/)
/// through the DC-API request parser on the stock toolchain, inside the
/// normal `swift test` run. Property: a fail case must either be refused
/// with a typed error or parse cleanly - a trap fails the run. See
/// FuzzTargets/README.md for the full discipline.
final class FuzzRegressionTests: XCTestCase {
    private func failCases(_ target: String) -> [Data] {
        let dir = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // Tests/SirosWalletTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // package root
            .appendingPathComponent("FuzzTargets/FailCases/\(target)")
        return (try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil))?
            .filter { $0.pathExtension != "gitkeep" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
            .compactMap { try? Data(contentsOf: $0) } ?? []
    }

    func testDCAPIRequestParserFailCases_neverCrash() throws {
        let cases = failCases("DCAPIRequestParserFuzzer")
        try XCTSkipIf(cases.isEmpty, "no checked-in fail cases yet")
        for input in cases {
            do {
                _ = try DCAPIRequestParser.parse(String(decoding: input, as: UTF8.self))
            } catch {
                // Typed refusal - the parser's documented failure channel (a
                // signature that fails verification refuses here too).
            }
        }
    }
}
