// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest

/// The sample is an iOS app rather than a package target; keep its two security
/// invariants under test even on cross-platform CI.
final class SampleAppSecurityTests: XCTestCase {
    private func source(_ relative: String) throws -> String {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent(relative), encoding: .utf8)
    }

    func testNoCompiledInR2psKnowledgeFactor() throws {
        let source = try source("SampleApp/Sources/SampleAppAuthProvider.swift")
        XCTAssertFalse(source.contains("test-pin-1234"))
        XCTAssertTrue(source.contains("semaphore.wait()"), "every plugin must use the user-mediated prompt")
        XCTAssertFalse(source.contains(#"guard pluginId == "fido2""#))
    }

    func testLocalEngineChecksLimitsBeforeAppending() throws {
        let source = try source("SampleApp/Sources/LocalEngine.swift")
        XCTAssertTrue(source.contains("response.expectedContentLength <= Int64(maxBytes)"))
        XCTAssertTrue(source.contains("buffer.count + data.count > maxBytes"))
        XCTAssertTrue(source.contains("timeoutIntervalForResource"))
        XCTAssertFalse(source.contains("URLSession.shared.data(for:"))
    }

    func testCredentialTemplatesNeverGoStraightToSvgView() throws {
        let source = try source("SampleApp/Sources/Views/CredentialCardView.swift")
        XCTAssertFalse(source.contains("SVGView(string:"))
        XCTAssertTrue(source.contains("Integrity.matches(data, integrity)"))
        XCTAssertTrue(source.contains("SvgTemplateRenderer.sanitize"))
        XCTAssertTrue(source.contains("SecureDocumentFetcher().fetch"))
    }
}
