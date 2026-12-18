// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import XCTest
import SirosCredentials
@testable import SirosKeystore
@preconcurrency import SwiftCBOR

/// Replays every checked-in fuzz crash regression (FuzzTargets/FailCases/)
/// through the keystore-side parsers on the stock toolchain, inside the
/// normal `swift test` run. Property: a fail case must either be refused
/// with a typed error or parse cleanly - a trap fails the run. See
/// FuzzTargets/README.md for the full discipline.
final class FuzzRegressionTests: XCTestCase {
    private func inputs(_ directory: String, _ target: String) -> [Data] {
        let dir = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // Tests/SirosKeystoreTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // package root
            .appendingPathComponent("FuzzTargets/\(directory)/\(target)")
        return (try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil))?
            .filter { $0.pathExtension != "gitkeep" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
            .compactMap { try? Data(contentsOf: $0) } ?? []
    }

    private func failCases(_ target: String) -> [Data] { inputs("FailCases", target) }

    /// Wave-2 harness guard: replay the valid COSE seed and every crash
    /// regression through the same verification entry point as the fuzzer.
    func testMdocCoseCorpusAndFailCases_neverCrash() throws {
        let seeds = inputs("Corpus", "MdocCoseFuzzer")
        XCTAssertEqual(seeds.count, 1, "the valid COSE_Sign1 seed must be present")
        let publicKey: [UInt8] = [
            0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40,
            0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
            0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b,
            0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
        ]
        for input in seeds + failCases("MdocCoseFuzzer") {
            guard let sign1 = try? SafeCbor.decode([UInt8](input)) else { continue }
            _ = MdocCose.verify1(sign1, payload: Array("ReaderAuthentication fuzz payload".utf8), publicKeyX963: publicKey)
        }
    }

    func testDeviceRequestParserFailCases_neverCrash() throws {
        let cases = failCases("DeviceRequestParserFuzzer")
        try XCTSkipIf(cases.isEmpty, "no checked-in fail cases yet")
        for input in cases {
            do {
                _ = try DeviceRequestParser.parse([UInt8](input))
            } catch {
                // Typed refusal - the documented channel.
            }
        }
    }
}
