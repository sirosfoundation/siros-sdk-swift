// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import XCTest
@testable import SirosCredentials
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Replays every checked-in fuzz crash regression (FuzzTargets/FailCases/)
/// through the credentials-side parsers on the stock toolchain, inside the
/// normal `swift test` run. The property is the harness property: a fail
/// case must either be refused with a typed error or parse cleanly - a trap
/// (precondition failure, force unwrap, array OOB) crashes the test process
/// and fails the run. After a parser fix a fail case may legitimately become
/// valid input, so no throw is asserted - only "does not crash".
/// See FuzzTargets/README.md for the full discipline.
final class FuzzRegressionTests: XCTestCase {
    private func inputs(_ directory: String, _ target: String) -> [Data] {
        let dir = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // Tests/SirosCredentialsTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // package root
            .appendingPathComponent("FuzzTargets/\(directory)/\(target)")
        return (try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil))?
            .filter { $0.pathExtension != "gitkeep" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
            .compactMap { try? Data(contentsOf: $0) } ?? []
    }

    private func failCases(_ target: String) -> [Data] { inputs("FailCases", target) }

    private func jweRecipient() throws -> P256.KeyAgreement.PrivateKey {
        try P256.KeyAgreement.PrivateKey(rawRepresentation: Data([
            0x5e, 0xfb, 0x72, 0x79, 0x62, 0xae, 0x48, 0x10, 0x45, 0x92, 0x08, 0x5f, 0x21, 0x23, 0xe2, 0x3d,
            0x11, 0x36, 0x1d, 0xf5, 0x6b, 0x95, 0x94, 0xaf, 0x4f, 0x64, 0x83, 0xa1, 0xf6, 0xd3, 0x29, 0xe7, 0x55,
        ]))
    }

    func testMdocCborFailCases_neverCrash() throws {
        let cases = failCases("MdocCborFuzzer")
        try XCTSkipIf(cases.isEmpty, "no checked-in fail cases yet")
        for input in cases {
            do {
                _ = try MdocCbor.parseStoredCredential([UInt8](input))
            } catch {
                // Typed refusal - the documented channel.
            }
        }
    }

    /// Wave-2 harness guard: the committed go-jose seeds exercise successful
    /// holder-side decryption as well as malformed-input refusal.
    func testCredentialResponseJweCorpusAndFailCases_neverCrash() throws {
        let seeds = inputs("Corpus", "CredentialResponseJweFuzzer")
        XCTAssertEqual(seeds.count, 16, "the go-jose seed corpus must not be empty or truncated")
        for input in seeds + failCases("CredentialResponseJweFuzzer") {
            let compact = String(decoding: input, as: UTF8.self)
            do {
                _ = try CredentialResponseJwe.decrypt(compact, recipient: jweRecipient())
            } catch {
                // Typed refusal - the documented channel.
            }
        }
    }

    func testStrictJsonFailCases_neverCrash() throws {
        let cases = failCases("StrictJsonFuzzer")
        try XCTSkipIf(cases.isEmpty, "no checked-in fail cases yet")
        for input in cases {
            do {
                _ = try StrictJSON.parse(String(decoding: input, as: UTF8.self))
            } catch {
                // Typed refusal - the documented channel.
            }
        }
    }
}
