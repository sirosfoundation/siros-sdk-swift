// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import XCTest
@testable import SirosTransport

/// Replays every checked-in fuzz crash regression (FuzzTargets/FailCases/)
/// through the transport-side parsers on the stock toolchain, inside the
/// normal `swift test` run. Property: a fail case must either be refused
/// with a typed error or parse cleanly - a trap fails the run. See
/// FuzzTargets/README.md for the full discipline.
final class FuzzRegressionTests: XCTestCase {
    private func failCases(_ target: String) -> [Data] {
        let dir = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // Tests/SirosTransportTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // package root
            .appendingPathComponent("FuzzTargets/FailCases/\(target)")
        return (try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil))?
            .filter { $0.pathExtension != "gitkeep" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
            .compactMap { try? Data(contentsOf: $0) } ?? []
    }

    func testWmpCodecFailCases_neverCrash() throws {
        let cases = failCases("WmpCodecFuzzer")
        try XCTSkipIf(cases.isEmpty, "no checked-in fail cases yet")
        let codec = WmpCodec()
        for input in cases {
            do {
                _ = try codec.decodeMessage(input)
            } catch {
                // Typed refusal - the codec's documented channel.
            }
            do {
                _ = try codec.decodeRequest(input)
            } catch {
                // Typed refusal.
            }
            do {
                _ = try codec.decodeResponse(input)
            } catch {
                // Typed refusal.
            }
        }
    }

    func testSseEventParserFailCases_neverCrash() throws {
        let cases = failCases("SseEventParserFuzzer")
        try XCTSkipIf(cases.isEmpty, "no checked-in fail cases yet")
        for input in cases {
            var parser = SseEventParser()
            parser.beginResponse()
            for line in String(decoding: input, as: UTF8.self)
                .split(separator: "\n", omittingEmptySubsequences: false) {
                _ = parser.feed(line: String(line))
            }
        }
    }
}
