// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import SirosCredentials

/// Context provided when a verifier requests credential presentation.
public struct PresentationRequest: Sendable {
    public var verifierName: String?
    /// Trust evaluation result with full metadata. Nil if trust was not evaluated.
    public var trustResult: TrustResult?
    public var candidates: [StoredCredential]
    public var requestedClaims: [[String]]
    /// Lossless DCQL paths for consent answers and signing. Unlike the legacy
    /// display-oriented `requestedClaims`, array indexes/wildcards survive.
    public var requestedClaimPaths: [DcqlClaimPath]
    /// The claim paths belonging to each matched credential/query, so a UI
    /// never returns another credential's paths for its selection.
    public var requestedClaimPathsByCredentialId: [Int64: [DcqlClaimPath]]

    public init(
        verifierName: String? = nil,
        trustResult: TrustResult? = nil,
        candidates: [StoredCredential],
        requestedClaims: [[String]] = [],
        requestedClaimPaths: [DcqlClaimPath]? = nil,
        requestedClaimPathsByCredentialId: [Int64: [DcqlClaimPath]] = [:]
    ) {
        self.verifierName = verifierName
        self.trustResult = trustResult
        self.candidates = candidates
        self.requestedClaims = requestedClaims
        self.requestedClaimPaths = requestedClaimPaths ?? requestedClaims.compactMap {
            try? DcqlClaimPath(names: $0)
        }
        self.requestedClaimPathsByCredentialId = requestedClaimPathsByCredentialId
    }
}

/// One matched credential a WMP consent ask covers (issue #277's groupings).
public struct WmpConsentSelection: Sendable {
    /// The wallet's own credential id (the store's).
    public let credentialId: Int64
    /// The credential's title (type — holder), the picker/consent label.
    public let credentialName: String?
    /// THIS credential's claim names for display; nil = the whole credential.
    public let claims: [String]?
    /// The exact full paths authorized by the user; empty shares no claims.
    public let claimPaths: [DcqlClaimPath]?
    public init(
        credentialId: Int64,
        credentialName: String?,
        claims: [String]?,
        claimPaths: [DcqlClaimPath]? = nil
    ) {
        self.credentialId = credentialId
        self.credentialName = credentialName
        self.claims = claims
        self.claimPaths = claimPaths ?? claims?.compactMap { try? DcqlClaimPath(names: [$0]) }
    }
}

/// The WMP consent answer, including the exact claim scope when accepted.
public enum WmpConsentDecision: Sendable {
    case declined
    case consented([WmpConsentSelection])
}

/// The `onCredentialAmbiguity` answer: who picks among several matches.
public enum WmpCredentialAmbiguity: Sendable {
    /// The wallet proceeds with its own first match. The default.
    case walletChoice
    /// The user chose these matches; the wallet proceeds with exactly them.
    case userChoice([WmpConsentSelection])
    /// The user refused the presentation outright.
    case declined
}

/// The credential and exact claim paths the user approved for presentation.
/// `claimPaths == nil` means an unrestricted credential only when the request
/// itself had no claim restriction; an explicitly empty array shares nothing.
public struct PresentationSelection: Sendable, Equatable {
    public let credentialId: Int64
    public let claimPaths: [DcqlClaimPath]?

    public init(credentialId: Int64, claimPaths: [DcqlClaimPath]? = nil) {
        self.credentialId = credentialId
        self.claimPaths = claimPaths
    }
}

/// Callback protocol for wallet events that require user interaction.
///
/// Implement this and pass it to `SirosWallet.setEventListener()`.
public protocol WalletEventListener: AnyObject, Sendable {
    /// A verifier has requested credentials. Return the exact credential and
    /// claim-path selections the user consented to share. Return an empty list
    /// to cancel the presentation.
    func onCredentialSelectionRequired(request: PresentationRequest) async -> [PresentationSelection]

    /// A new credential has been received from an issuer.
    func onCredentialReceived(credential: StoredCredential)

    /// Called when a flow completes.
    ///
    /// - Parameter redirectUri: For an OID4VP `direct_post.jwt` presentation,
    ///   some verifiers (e.g. verifier.multipaz.org) return a `redirect_uri`
    ///   in their response so the user's browser/session can be returned to
    ///   the verifier's own page to see the result. When present, open it
    ///   (e.g. via `UIApplication.shared.open`), matching
    ///   `onAuthorizationRequired`'s pattern. Nil when the verifier didn't
    ///   return one (also true for every OID4VCI issuance completion).
    func onFlowComplete(flowId: String, redirectUri: String?, matchedNothing: Bool)

    /// Called when a presentation completes carrying the §14.2 Response Code —
    /// the verifier's one-time completion-gate code (wallet-core #138 relays
    /// the engine's `response_code` beside the `redirect_uri`; the code's only
    /// source is the verifier's answer - the SDK never generates or caches it).
    /// The cross-device relay: the code must reach the STARTING browser
    /// out-of-band - display it, or render the `redirectUri` (whose query
    /// carries it) as a QR. Opening the `redirectUri` on the wallet's own
    /// browser only completes the flow same-device (the §14.2 gate contract,
    /// verifier-core #136: the flow cookie is on the starting browser). Fires
    /// beside `onFlowComplete` when the completion payload carried the code.
    ///
    /// - Parameters:
    ///   - responseCode: The one-time gate code (URL-safe base64), exactly as
    ///     the verifier's answer carried it.
    ///   - redirectUri: The completion URL the code rides - the QR the starting
    ///     browser scans; the same-device open still works.
    func onPresentationResponseCode(flowId: String, responseCode: String, redirectUri: String?)

    /// Called when a flow fails.
    ///
    /// - Parameter redirectUri: Some verifiers return a `redirect_uri` even
    ///   from their error-response endpoint (e.g. when the user declines an
    ///   OID4VP presentation) - see `onFlowComplete`'s equivalent parameter.
    ///   Nil unless the verifier provided one.
    func onFlowError(flowId: String, errorMessage: String, redirectUri: String?)

    /// The verifier asked for a credential this wallet cannot present, and the
    /// flow ended there (engine error code `NO_MATCHING_CREDENTIAL`). Fires
    /// immediately before `onFlowError` for the same failure - implement this
    /// one to say *which* credential is missing ("you need a PID first")
    /// instead of showing the generic message, and leave the generic path to
    /// apps that don't.
    ///
    /// - Parameters:
    ///   - requestedTypes: the credential types the verifier's DCQL query
    ///     asked for (SD-JWT VC `vct` values, mdoc doctypes), as the engine
    ///     derived them. Empty for a query naming none.
    ///   - reason: this wallet's own explanation of why nothing matched, as
    ///     sent with the empty match set - e.g. which types it looked for, or
    ///     that the matching credentials have no unused copies left.
    func onNoMatchingCredential(flowId: String, requestedTypes: [String], reason: String?, redirectUri: String?)

    /// An issuer requires user authorization (OAuth consent).
    func onAuthorizationRequired(flowId: String, authorizationUrl: String, redirectUri: String, state: String)

    /// An issuer requires a transaction code (PIN).
    /// Return the PIN value, or nil to cancel.
    func onTxCodeRequired(flowId: String, description: String?) -> String?

    /// The current session could not be silently refreshed and is no longer
    /// valid - e.g. the engine WebSocket's token refresh failed before a
    /// reconnect, or repeated REST calls were rejected as unauthenticated.
    /// Unlike `onFlowError` (a specific flow's failure, session otherwise
    /// fine), this means the whole session is gone - route the user to the
    /// login screen rather than surfacing a generic error message.
    ///
    /// Since SID-AUTH-06 the SDK attempts exactly one login itself right after
    /// this fires: a lifecycle cut-off is indistinguishable from an expired
    /// session until that login is refused with `WALLET_SUSPENDED` /
    /// `WALLET_REVOKED`, which is what turns it into
    /// `WalletState.lifecycleBlocked` rather than an endless reauth loop. So
    /// an implementation should show its login/progress screen and wait for
    /// the state to change - it must NOT call `login()` itself, or two
    /// WebAuthn ceremonies race on the session store, the wallet state and the
    /// engine session.
    func onReauthenticationRequired()

    /// The backend refuses this installation because of its wallet instance's
    /// lifecycle (SID-AUTH-06): the instance was suspended, the instance was
    /// revoked, or the whole wallet was deactivated and its data erased. Fired
    /// when `SirosWallet` enters `WalletState.lifecycleBlocked` - from a login,
    /// a keystore unlock, a session resume, or the SDK's own single re-login
    /// after a token cut-off.
    ///
    /// Unlike `onReauthenticationRequired()` this is not "prompt again":
    /// another login attempt with the same passkey is refused the same way
    /// until someone else acts. `.suspended` is lifted by reactivating the
    /// instance from another device; `.revoked` is terminal *for this
    /// installation's instance* and needs a fresh enrollment; `.deactivated`
    /// is terminal for the whole wallet in this tenant.
    ///
    /// `.revoked` does **not** imply the wallet was deactivated and erased -
    /// the account's other passkeys and devices keep working - so nothing
    /// local is discarded for it or for `.suspended`, and this callback is not
    /// licence to drop account state. Only `.deactivated` says the wallet is
    /// gone, and by then the SDK has forgotten the cached account itself - if
    /// it could tell which one. A login refused before its passkey resolved to
    /// a known account leaves every cached account in place rather than delete
    /// one the refusal was not about, so read
    /// `WalletState.lifecycleBlocked`'s `cachedAccounts` for what is left
    /// instead of assuming the login picker is now empty.
    ///
    /// The three are told apart by the refusal's `scope`
    /// (go-wallet-backend#340), not by `message`, which is prose for the user.
    /// Apps that already render `WalletState.lifecycleBlocked` need not
    /// implement this.
    func onWalletLifecycleBlocked(reason: SirosError.WalletLifecycleRefusal, message: String?)

    /// A credential batch was renewed (credential re-issuance/renewal plan,
    /// Phase 2, `AttributeDiffService`-equivalent, ISSU_59) and at least one
    /// claim differs from the batch it replaced. The renewal's own network
    /// round-trip was silent (no user interaction), but ISSU_59 mandates
    /// notifying the user of any claim change - the app should surface this
    /// (e.g. wallet-frontend #73's consent/notification popup) even though
    /// `onCredentialReceived` already fired for the new credential.
    ///
    /// Not called when a renewal completes with identical claims (the fully
    /// silent case per plan §4.4) - only when `CredentialAttributeDiff.hasChanges`
    /// is true.
    func onCredentialRenewedWithAttributeDiff(credential: StoredCredential, diff: CredentialAttributeDiff)

    /// A credential batch's eligible (unused) instance count has dropped to
    /// or below its renew threshold (credential re-issuance/renewal plan
    /// §4.3/wallet-frontend #72 parity - EUDI ARF ISSU_50/54's proactive
    /// renewal trigger). The app should surface this as a near-expiry
    /// banner/nudge (Phase 3 UX, not yet built here) rather than waiting for
    /// the reactive fully-exhausted case. Fires at most once per drop below
    /// threshold per `SirosWallet.recordPresentation` call - not repeated on
    /// every recomposition.
    func onCredentialNearExpiry(credential: StoredCredential, eligibleRemaining: Int, threshold: Int)

    /// A transaction-log record (EC TS12 section 5.3) could not be made
    /// durable. The record is still held for the running session.
    func onTransactionLogFailure()

    /// A transaction-data request was refused before anything was matched
    /// or signed (EC TS12): TS12 handling not in effect, an entry that
    /// does not decode, a schema violation, the user's own decline — the
    /// Kotlin twin's exact shape (`onTransactionDataRefused`). The reason
    /// class carries the local wording; a `.declined` is a user choice,
    /// never an error in the UI. Fires alongside (not instead of)
    /// `onFlowError` when the refusal ends the flow.
    func onTransactionDataRefused(flowId: String, reason: TransactionDataError.Reason)

    /// An issuance was refused because the issuer's trust could not be
    /// established: the wallet backend's evaluation was negative, or an mdoc's
    /// `issuerAuth` was missing, unverifiable, or not trusted (negative, or the
    /// trust service was unreachable and no configured local root vouched for
    /// it). Nothing was stored, no refresh token was captured, a renewal's old
    /// credentials were kept, and the issuer was sent an OID4VCI
    /// `credential_failure` notification if it asked for one. Fired just before
    /// `onFlowError` (which carries user-facing text).
    /// - Parameters:
    ///   - issuer: the issuer identifier, when known.
    ///   - reason: a short non-secret reason for logs.
    func onIssuerNotTrusted(flowId: String, issuer: String?, reason: String)
}

/// Default implementations for optional callbacks.
public extension WalletEventListener {
    func onCredentialReceived(credential: StoredCredential) {}
    /// The flow-completion requirement's own default - a no-op, like
    /// `onFlowError`'s. It was missing from the consent-plumbing round
    /// (only the two-argument convenience below shipped), which left every
    /// conformer that predates the three-argument shape unable to compile -
    /// invisible until the iOS test target next built (the v0.10.0 release
    /// bump, the first build of the merged tree).
    func onFlowComplete(flowId: String, redirectUri: String?, matchedNothing: Bool) {}
    /// The §14.2 relay's own default - a no-op like the completion's, so
    /// conformers never break when the payload carries the code.
    func onPresentationResponseCode(flowId: String, responseCode: String, redirectUri: String?) {}
    /// The pre-#277 two-argument conformance shape: matchedNothing false.
    func onFlowComplete(flowId: String, redirectUri: String?) {
        onFlowComplete(flowId: flowId, redirectUri: redirectUri, matchedNothing: false)
    }
    func onFlowError(flowId: String, errorMessage: String, redirectUri: String?) {}
    func onNoMatchingCredential(flowId: String, requestedTypes: [String], reason: String?, redirectUri: String?) {}
    func onAuthorizationRequired(flowId: String, authorizationUrl: String, redirectUri: String, state: String) {}
    func onTxCodeRequired(flowId: String, description: String?) -> String? { nil }

    /// A verifier's presentation requires the user's explicit consent (the Rust
    /// engine's `consent` ask — the OID4VP consent-check in enforce mode).
    ///
    /// Different from ``onCredentialSelectionRequired(request:)``: that one picks
    /// WHICH credentials to offer (a DCQL match); this one is the YES/NO on what was
    /// already matched — the scope the verifier asked for and the claims the query
    /// would disclose.
    ///
    /// The default declines (fail closed): a host app that has not built a consent
    /// UI must not have presentations proceed unconsented. Deployments that do not
    /// run the consent-check in enforce mode never fire this.
    ///
    /// - Parameters:
    ///   - flowId: The presentation flow asking.
    ///   - purpose: The scope the verifier asked for.
    ///   - requestedClaims: The claim names the query would disclose.
    /// - Returns: The user's decision and, when accepted, the exact per-
    ///   credential claim paths approved. The default declines.
    ///
    ///   `async`, the Kotlin `suspend` twin's shape: the answer comes from
    ///   the user, and the engine's call site already awaited it.
    func onConsentRequested(
        flowId: String,
        purpose: String?,
        requestedClaims: [String],
        verifierName: String?,
        verifierId: String?,
        selections: [WmpConsentSelection]
    ) async -> WmpConsentDecision { .declined }

    /// A WMP credential match produced more than one candidate: the wallet may
    /// keep its own first pick (`.walletChoice`, the default - the
    /// pre-#277 behaviour) or hand the choice to the user (`.userChoice`,
    /// the picks becoming the match answer's entirety) — or the user refused
    /// outright (`.declined`).
    func onCredentialAmbiguity(flowId: String, matches: [WmpConsentSelection]) async -> WmpCredentialAmbiguity { .walletChoice }
    func onReauthenticationRequired() {
        // No-op by default: implementers only need to override this if they
        // want to route the user to a login screen on forced logout.
    }
    func onWalletLifecycleBlocked(reason: SirosError.WalletLifecycleRefusal, message: String?) {
        // No-op by default: the state change is the primary signal.
    }
    func onCredentialRenewedWithAttributeDiff(credential: StoredCredential, diff: CredentialAttributeDiff) {}
    func onCredentialNearExpiry(credential: StoredCredential, eligibleRemaining: Int, threshold: Int) {}
    func onTransactionLogFailure() {
        // No-op by default; the record is still held for the session.
    }
    func onTransactionDataRefused(flowId: String, reason: TransactionDataError.Reason) {
        // No-op by default: a `.declined` reason is a user choice, not an
        // error in the UI; implementers override to word the refusal class.
    }
    func onIssuerNotTrusted(flowId: String, issuer: String?, reason: String) {
        // No-op by default: onFlowError follows with user-facing text.
    }
}
