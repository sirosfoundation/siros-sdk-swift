// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosCredentials
@testable import SirosWallet

/// The match record narrowed to a user's pick (found on-device, the EUCC
/// reproduction 2026-12-03, Kotlin #456's twin: the user chose ONE of two
/// PIDs and the consent screen still showed the requested attributes for
/// BOTH because the consent ask's stash held every match candidate). The
/// narrowing must do exactly two things: drop the unpicked candidates, and
/// carry every other member unchanged.
final class MatchNarrowingTests: XCTestCase {

    private func credential(_ id: Int64) -> StoredCredential {
        StoredCredential(
            id: id, format: "mso_mdoc", raw: "raw-\(id)",
            metadata: CredentialMetadata(name: "Pid \(id)", vct: "urn:eu.europa.ec.eudi:pid:1"),
            batchId: 1, instanceId: 0
        )
    }

    func testNarrowingDropsTheUnpickedCandidatesAndCarriesEverythingElse() {
        let result = CredentialMatcher.MatchResult(
            queryId: "pid_1_8",
            format: "mso_mdoc",
            candidates: [credential(1), credential(2)],
            requestedClaims: [["given_name"], ["family_name"]]
        )

        let narrowed = result.narrowingCandidates(to: [2])

        XCTAssertEqual(narrowed.queryId, "pid_1_8")
        XCTAssertEqual(narrowed.format, "mso_mdoc")
        XCTAssertEqual(narrowed.candidates.map(\.id), [2], "the unpicked candidate is out of focus, off the screen")
        XCTAssertEqual(narrowed.requestedClaims, [["given_name"], ["family_name"]])
    }

    func testNarrowedToSelectionDropsResultsWithNoPickedCandidate() {
        let a = CredentialMatcher.MatchResult(queryId: "pid", candidates: [credential(1), credential(2)], requestedClaims: [])
        let b = CredentialMatcher.MatchResult(queryId: "mdl", candidates: [credential(3)], requestedClaims: [])

        let narrowed = SirosWallet.narrowedToSelection([a, b], selectedIds: [2])

        XCTAssertEqual(narrowed.count, 1)
        XCTAssertEqual(narrowed[0].queryId, "pid")
        XCTAssertEqual(narrowed[0].candidates.map(\.id), [2])
    }
}
