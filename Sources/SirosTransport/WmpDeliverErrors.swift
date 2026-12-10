// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// Why the responder refused a `wmp.message.deliver` request (WMP Core
/// Section 5.1, after spec #29) — the two facts a caller shows differently,
/// and everything else. In every case the message was NOT delivered: the
/// responder neither handed it to its flow engine nor acknowledged it.
public enum WmpDeliverRefusal: Equatable, Sendable {
    /// `-31005` (Capability not supported) with `data`
    /// `{"unsupported": "messaging"}` (Core Sections 5.1 and 3.8.1): the
    /// session did not negotiate `messaging` — an orchestrator-only
    /// responder (a wallet backend in a `tls` session with the wallet as
    /// the only participant) runs flows and routes no messages at all.
    case messagingNotSupported

    /// `-31008` (Participant not found): the session negotiated `messaging`
    /// but holds no participant the message can be delivered to.
    case noRecipient

    /// Any other refusal (Core Section 3.8's table): the code and message as
    /// answered.
    case other(code: Int, message: String)
}

/// Recognizes the deliver errors of WMP Core Section 5.1 (spec #29) in the
/// error response to a `wmp.message.deliver` REQUEST: the new error shape
/// from the responder, `-31005 {"unsupported": "messaging"}` for a session
/// that negotiated no `messaging`, apart from `-31008` for one that
/// negotiated it and has no recipient.
public enum WmpDeliverErrors {
    /// The `unsupported` member a `-31005` answer names `messaging` by
    /// (Core Section 3.8.1).
    public static let unsupportedMessaging = "messaging"

    /// Classifies an error of the response to a deliver request: nil when the
    /// response carries none (the message was accepted).
    public static func classify(_ error: JsonRpcError?) -> WmpDeliverRefusal? {
        guard let error else { return nil }
        if error.code == WmpErrorCodes.capabilityNotSupported,
           case .object_(let data)? = error.data,
           case .string(let unsupported)? = data["unsupported"],
           unsupported == unsupportedMessaging {
            return .messagingNotSupported
        }
        if error.code == WmpErrorCodes.participantNotFound {
            return .noRecipient
        }
        return .other(code: error.code, message: error.message)
    }
}
