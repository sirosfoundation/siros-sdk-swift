// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
import SirosAuth
import SirosCredentials
import SirosKeystore
import SirosTransport
@testable import SirosWallet

/// `handleSignRequest`'s `sign_presentation` answering rule (WMP OpenID4x
/// profile Section 3.2.5 after spec #102, replacing #249's consent-echo
/// defence): the request carries NO selection any more — the answer comes
/// ENTIRELY from the selection THIS wallet recorded (`recordConsent`) when it
/// answered `credential_selection`/`match_request` (its `select_credentials`
/// record). A request that still carries `credentials_to_include` — a
/// well-formed echo, a narrowed one, or a widened one — is ignored like any
/// other unknown member: the record is the answer's whole basis, which is the
/// stronger form of the same defence (there is nothing to compare, because
/// nothing is echoed). A flow with no record FAILS the request.
final class SignPresentationConsentEnforcementTests: XCTestCase {
    private struct NotImplemented: Error {}

    private final class NoopAuthProvider: AuthProvider {
        func register(options: RegisterOptions) async throws -> RegisterResult { throw NotImplemented() }
        func authenticate(options: AuthenticateOptions) async throws -> AuthenticateResult { throw NotImplemented() }
        func getPrfOutput(credentialId: Data, salt: Data) async throws -> PrfOutput { throw NotImplemented() }
    }

    private final class RecordingKeystoreManager: KeystoreManager, @unchecked Sendable {
        var isUnlocked: Bool { true }
        private(set) var signVpTokenCalls: [[String]?] = []
        func unlock(prfOutput: Data, encryptedContainer: Data, hkdfSalt: Data, hkdfInfo: Data) async throws {}
        func lock() {}
        func generateKey(algorithm: String) async throws -> String { "key" }
        func sign(keyId: String, payload: Data, algorithm: String) async throws -> Data { Data() }
        func generateProof(audience: String, nonce: String, freshKey: Bool) async throws -> String { "" }
        func signPresentation(nonce: String, audience: String, credentialIds: [Int64], kid: String?) async throws -> String { "" }
        func signVpToken(credential: String, disclosedClaims: [String]?, nonce: String, audience: String, kid: String?) async throws -> String {
            signVpTokenCalls.append(disclosedClaims)
            return "vp-token"
        }
        func exportEncryptedContainer() async throws -> Data { Data() }
        func listKeys() -> [KeyInfo] { [] }
        func saveCredential(id: Int64, json: String) async throws {}
        func getCredential(id: Int64) async throws -> String? { nil }
        func getAllCredentials() async throws -> [Int64: String] { [:] }
        func deleteCredential(id: Int64) async throws {}
        func clearCredentials() async throws {}
        func savePresentationRecord(id: Int64, json: String) async throws {}
        func getAllPresentationRecords() async throws -> [Int64: String] { [:] }
        func clearPresentationRecords() async throws {}
        func generateKeypairs(count: Int) async throws -> [KeypairInfo] { [] }
    }

    private final class RecordingSender: SignResponseSender, @unchecked Sendable {
        private(set) var sent: [SignResponseMessage] = []
        func sendSignResponse(_ message: SignResponseMessage) { sent.append(message) }
    }

    private func wallet(keystore: RecordingKeystoreManager) async -> SirosWallet {
        let store = InMemoryCredentialStore()
        await store.save(StoredCredential(id: 7, format: "dc+sd-jwt", raw: "a.b.c", batchId: 1, instanceId: 0))
        let w = SirosWallet(
            config: WalletConfig(backendUrl: "https://example.invalid", credentialStore: store),
            authProvider: NoopAuthProvider(), keystore: keystore, accountRegistry: .inMemory()
        )
        XCTAssertNotNil(w)
        return w!
    }

    private func signPresentationMessage(flowId: String, disclosedClaims: [String]?) throws -> SignRequestMessage {
        // The wire JSON still carries `credentials_to_include` with its
        // `disclosed_claims` (a peer that predates spec #102): a
        // sign_presentation carries no selection any more, so the member is
        // ignored — the answer comes from the wallet's own record.
        let claims = disclosedClaims.map { "[\($0.map { "\"\($0)\"" }.joined(separator: ","))]" } ?? "null"
        let json = #"""
        {"type":"sign_request","flow_id":"\#(flowId)","message_id":"m1","action":"sign_presentation",
         "params":{"audience":"https://verifier.example.invalid","nonce":"n",
         "credentials_to_include":[{"credential_id":"7","credential_query_id":"q1","disclosed_claims":\#(claims)}]}}
        """#
        return try JSONDecoder().decode(SignRequestMessage.self, from: Data(json.utf8))
    }

    func testSignPresentationRefusesWithNoRecordedConsentAtAll() async throws {
        let keystore = RecordingKeystoreManager()
        let w = await wallet(keystore: keystore)
        let sender = RecordingSender()

        await w.handleSignRequest(engine: sender, msg: try signPresentationMessage(flowId: "f1", disclosedClaims: ["given_name"]))

        XCTAssertEqual(sender.sent.count, 1)
        XCTAssertNotNil(sender.sent.first?.error, "no select_credentials was ever recorded for this flow - must fail")
        XCTAssertNil(sender.sent.first?.vpToken)
        XCTAssertTrue(keystore.signVpTokenCalls.isEmpty, "nothing was signed")
    }

    /// The answer is built ENTIRELY from the recorded selection: the request's
    /// own `disclosed_claims` — a widened one (`ssn`), a narrowed one or none —
    /// is ignored, never interpreted, and the recorded claims are what the
    /// signer gets. This is the stronger form of #249's defence: nothing is
    /// echoed any more, so nothing the engine says can reach the disclosure.
    func testSignPresentationSignsTheRecordedClaimsWhateverTheRequestSays() async throws {
        let keystore = RecordingKeystoreManager()
        let w = await wallet(keystore: keystore)
        w.recordConsent(
            flowId: "f3",
            matchResults: [CredentialMatcher.MatchResult(queryId: "q1", format: "dc+sd-jwt", candidates: [await w.credentialStore.getAll()[0]], requestedClaims: [["given_name"], ["family_name"]])],
            selectedIds: [7]
        )

        // A widened request (`ssn`, never consented to): ignored — the record
        // is the answer's whole basis.
        var sender = RecordingSender()
        await w.handleSignRequest(engine: sender, msg: try signPresentationMessage(flowId: "f3", disclosedClaims: ["given_name", "ssn"]))
        XCTAssertNil(sender.sent.first?.error)
        XCTAssertEqual(sender.sent.first?.vpToken, "vp-token")
        let firstCall = try XCTUnwrap(keystore.signVpTokenCalls.first)
        XCTAssertEqual(Set(try XCTUnwrap(firstCall)), Set(["[\"given_name\"]", "[\"family_name\"]"]),
                       "the recorded claims are disclosed, never the request's")

        // A narrowed request: ignored just the same — the user consented to
        // both claims, and both are what the record authorizes.
        sender = RecordingSender()
        await w.handleSignRequest(engine: sender, msg: try signPresentationMessage(flowId: "f3", disclosedClaims: ["given_name"]))
        XCTAssertEqual(keystore.signVpTokenCalls.count, 2)
        let secondCall = try XCTUnwrap(keystore.signVpTokenCalls.last)
        XCTAssertEqual(Set(try XCTUnwrap(secondCall)), Set(["[\"given_name\"]", "[\"family_name\"]"]))

        // A request that omits the member entirely: same answer, same record.
        sender = RecordingSender()
        await w.handleSignRequest(engine: sender, msg: try signPresentationMessage(flowId: "f3", disclosedClaims: nil))
        XCTAssertEqual(keystore.signVpTokenCalls.count, 3, "three requests, three identical recorded-claim answers")
        let thirdCall = try XCTUnwrap(keystore.signVpTokenCalls.last)
        XCTAssertEqual(Set(try XCTUnwrap(thirdCall)), Set(["[\"given_name\"]", "[\"family_name\"]"]))
    }

    /// A recorded selection with NO claim-level restriction (a DCQL query with
    /// no claims array) is answered with the whole credential: the signer gets
    /// NIL disclosed claims (disclose everything), never an empty list — the
    /// distinction #249 fixed and the record keeps.
    func testSignPresentationPassesTheRecordedWholeCredentialThroughAsNil() async throws {
        let keystore = RecordingKeystoreManager()
        let w = await wallet(keystore: keystore)
        w.recordConsent(
            flowId: "f4",
            matchResults: [CredentialMatcher.MatchResult(queryId: "q1", format: "dc+sd-jwt", candidates: [await w.credentialStore.getAll()[0]], requestedClaims: [])],
            selectedIds: [7]
        )
        let sender = RecordingSender()

        await w.handleSignRequest(engine: sender, msg: try signPresentationMessage(flowId: "f4", disclosedClaims: nil))

        XCTAssertNil(sender.sent.first?.error)
        XCTAssertEqual(keystore.signVpTokenCalls, [nil],
                       "nil recorded claims = the whole credential, never an empty disclose-nothing list")
    }

    private func walletWithTwoCredentials(keystore: RecordingKeystoreManager) async -> SirosWallet {
        let store = InMemoryCredentialStore()
        await store.save(StoredCredential(id: 7, format: "dc+sd-jwt", raw: "a.b.c", batchId: 1, instanceId: 0))
        await store.save(StoredCredential(id: 8, format: "dc+sd-jwt", raw: "d.e.f", batchId: 2, instanceId: 0))
        let w = SirosWallet(
            config: WalletConfig(backendUrl: "https://example.invalid", credentialStore: store),
            authProvider: NoopAuthProvider(), keystore: keystore, accountRegistry: .inMemory()
        )
        XCTAssertNotNil(w)
        return w!
    }

    /// Review finding: `recordConsent` used to MERGE a new selection into whatever the flow already had recorded,
    /// so a credential consented to in an EARLIER call for this flow stayed authorized even after a LATER call
    /// selected something else instead. It must REPLACE the flow's entire recorded selection on each call.
    func testRecordConsentReplacesThePriorSelectionRatherThanMergingIntoIt() async throws {
        let keystore = RecordingKeystoreManager()
        let w = await walletWithTwoCredentials(keystore: keystore)
        let creds = await w.credentialStore.getAll()
        let cred7 = try XCTUnwrap(creds.first(where: { $0.id == 7 }))
        let cred8 = try XCTUnwrap(creds.first(where: { $0.id == 8 }))

        // First selection for this flow: credential 7 only.
        w.recordConsent(
            flowId: "f5",
            matchResults: [CredentialMatcher.MatchResult(queryId: "q1", format: "dc+sd-jwt", candidates: [cred7], requestedClaims: [["given_name"]])],
            selectedIds: [7]
        )
        // A SECOND selection for the SAME flow, naming only credential 8 - credential 7 must no longer be
        // part of the flow's selection afterwards.
        w.recordConsent(
            flowId: "f5",
            matchResults: [CredentialMatcher.MatchResult(queryId: "q2", format: "dc+sd-jwt", candidates: [cred8], requestedClaims: [["family_name"]])],
            selectedIds: [8]
        )

        let sender = RecordingSender()
        let msg = try signPresentationMessage(flowId: "f5", disclosedClaims: ["given_name"])

        await w.handleSignRequest(engine: sender, msg: msg)

        XCTAssertNil(sender.sent.first?.error, "the second selection is the flow's whole record - a valid answer exists")
        XCTAssertEqual(keystore.signVpTokenCalls, [["[\"family_name\"]"]],
                       "only credential 8 - the SECOND selection's pick - is presented; credential 7's earlier grant is gone")
    }

    /// Every recorded selection is resolved BEFORE any of them is signed (the
    /// resolve-first rule the review finding added): a recorded credential
    /// that is gone from the store refuses the WHOLE presentation loudly —
    /// never a truncated batch, and never a partially-signed one.
    func testSignPresentationResolvesEveryRecordedSelectionBeforeSigningAny() async throws {
        let keystore = RecordingKeystoreManager()
        let w = await walletWithTwoCredentials(keystore: keystore)
        let creds = await w.credentialStore.getAll()
        let cred7 = try XCTUnwrap(creds.first(where: { $0.id == 7 }))
        let cred8 = try XCTUnwrap(creds.first(where: { $0.id == 8 }))

        w.recordConsent(
            flowId: "f6",
            matchResults: [
                CredentialMatcher.MatchResult(queryId: "q1", format: "dc+sd-jwt", candidates: [cred7], requestedClaims: [["given_name"]]),
                CredentialMatcher.MatchResult(queryId: "q2", format: "dc+sd-jwt", candidates: [cred8], requestedClaims: [["family_name"]]),
            ],
            selectedIds: [7, 8]
        )

        // Credential 8 (SECOND in the record) is deleted while the user
        // decided: the whole presentation refuses, and credential 7 is not
        // signed first.
        try await w.credentialStore.delete(cred8.id)

        let sender = RecordingSender()
        await w.handleSignRequest(engine: sender, msg: try signPresentationMessage(flowId: "f6", disclosedClaims: nil))

        XCTAssertNotNil(sender.sent.first?.error, "a recorded selection that cannot be resolved refuses the whole presentation")
        XCTAssertTrue(keystore.signVpTokenCalls.isEmpty, "credential 7 must not be signed before credential 8's absence is discovered")
    }

    /// #274: a multi-credential WMP presentation is a DCQL batch, with one
    /// token per recorded selection under its own query id and its own claims.
    func testWmpSignPresentationBuildsADcqlBatchRatherThanOneBareToken() async throws {
        let keystore = RecordingKeystoreManager()
        let w = await walletWithTwoCredentials(keystore: keystore)
        let creds = await w.credentialStore.getAll()
        let cred7 = try XCTUnwrap(creds.first(where: { $0.id == 7 }))
        let cred8 = try XCTUnwrap(creds.first(where: { $0.id == 8 }))
        w.recordConsent(
            flowId: "batch-parent",
            matchResults: [
                CredentialMatcher.MatchResult(queryId: "q1", format: "dc+sd-jwt", candidates: [cred7], requestedClaims: [["given_name"]]),
                CredentialMatcher.MatchResult(queryId: "q2", format: "dc+sd-jwt", candidates: [cred8], requestedClaims: [["family_name"]]),
            ],
            selectedIds: [7, 8]
        )
        w.lastTrustResults["batch-sign"] = TrustResult(trusted: true)

        let answer = try await w.handleWmpSignRequest(flowId: "batch-sign", params: SignSubFlowParams(
            action: "sign_presentation", nonce: "n", audience: "a", parentFlowId: "batch-parent"
        ))

        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(try XCTUnwrap(answer.vpToken).utf8)) as? [String: [String]])
        XCTAssertEqual(object, ["q1": ["vp-token"], "q2": ["vp-token"]])
        XCTAssertEqual(keystore.signVpTokenCalls.count, 2)
        XCTAssertEqual(keystore.signVpTokenCalls[0], ["[\"given_name\"]"])
        XCTAssertEqual(keystore.signVpTokenCalls[1], ["[\"family_name\"]"])
    }

    /// Review finding (second pass): `handleCredentialSelection`/`handleMatchRequest` capture `token`/`epoch`/
    /// `flowSeq` before their own first `await` (the consent UI, which can take arbitrarily long) and pass them
    /// back to `recordConsent`, which must then validate all three atomically, in the SAME locked section as the
    /// write - not trust a check made before the suspension. Reproduces that shape directly: capture a flow's
    /// generation, let the flow end (an error, a cancellation - `cancelTransactionTasks` is what `handleFlowError`
    /// and `reportSignFailure` both do), then attempt the write with the now-stale generation.
    func testRecordConsentSuppressesAStaleWriteAfterTheFlowEndedWhileSelectionWasSuspended() async throws {
        let keystore = RecordingKeystoreManager()
        let w = await wallet(keystore: keystore)
        let token = try XCTUnwrap(w.currentTeardownToken())
        let epoch = w.currentTaskEpoch()
        let flowSeq = w.currentFlowEndSeq("f7")   // 0: nothing has happened to this flow yet

        // The flow ends (e.g. a sign error, a cancellation) while this round's consent UI is imagined to still be
        // showing - exactly what `cancelTransactionTasks`/`reportSignFailure` do for a terminated flow.
        w.cancelTransactionTasks(flowId: "f7")

        let recorded = w.recordConsent(
            flowId: "f7",
            matchResults: [CredentialMatcher.MatchResult(queryId: "q1", format: "dc+sd-jwt", candidates: [await w.credentialStore.getAll()[0]], requestedClaims: [["given_name"]])],
            selectedIds: [7],
            token: token, epoch: epoch, flowSeq: flowSeq
        )
        XCTAssertFalse(recorded, "the flow ended since flowSeq was captured - this write must be suppressed, not applied")

        let sender = RecordingSender()
        await w.handleSignRequest(engine: sender, msg: try signPresentationMessage(flowId: "f7", disclosedClaims: ["given_name"]))
        XCTAssertNotNil(sender.sent.first?.error, "nothing was actually recorded for this (ended) flow - must still refuse")
    }

    /// Review finding (second pass): a REPLACEMENT round of selection for a flow that already has a recorded
    /// consent must not leave that earlier grant usable if the replacement is declined, matches nothing, or errors
    /// before its own `recordConsent` call - `handleCredentialSelection`/`handleMatchRequest` call
    /// `revokePreviousConsent` up front, before their own first `await`, for exactly this reason.
    func testRevokePreviousConsentLeavesNoGrantForAReplacementRoundThatIsThenDeclined() async throws {
        let keystore = RecordingKeystoreManager()
        let w = await wallet(keystore: keystore)
        w.recordConsent(
            flowId: "f8",
            matchResults: [CredentialMatcher.MatchResult(queryId: "q1", format: "dc+sd-jwt", candidates: [await w.credentialStore.getAll()[0]], requestedClaims: [["given_name"]])],
            selectedIds: [7]
        )
        // A later round for the same flow starts (revoking up front, as the real handlers do) and is then
        // declined/matches nothing - it never reaches `recordConsent` again.
        w.revokePreviousConsent(flowId: "f8")

        let sender = RecordingSender()
        await w.handleSignRequest(engine: sender, msg: try signPresentationMessage(flowId: "f8", disclosedClaims: ["given_name"]))
        XCTAssertNotNil(sender.sent.first?.error, "the first round's grant must not survive a revoked, declined replacement round")
    }
}
