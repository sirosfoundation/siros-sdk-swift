// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// The key policy a HOST supplies for a Secure Enclave generation
/// (siros-wscd-manager #185, the apple-se twin of #183): the manager
/// never invents one — the backend bakes exactly this into the key's
/// `SecAccessControl` at creation (CryptoKit has no post-creation
/// policy), and the backend's instance-key gate reads the attested shape
/// back and decides. What the trust decision reads is what the host
/// chose.
///
/// This is a SETTINGS surface (the tree-root AGENTS.md rule): the SDK
/// exposes it on its `WalletConfig`, the sample app exposes the knob in
/// its settings UI.
///
/// The platform constraint, documented rather than worked around: a
/// Secure Enclave key with `.userPresence` prompts on every use (the iOS
/// face of the per-ceremony cost), and removing user presence trades
/// prompts for a weaker attestation — the weaker shape is honestly
/// disclosed for the backend's gate to judge, which is the point.
public struct WscdKeyPolicy: Sendable, Equatable {
    /// The wire name of the Secure Enclave's one per-use method — the
    /// exact string siros-wscd-manager's `KeyPolicy::validate_apple_se`
    /// accepts (v0.19.0). The manager is the authority: this vocabulary
    /// changes in the manager first, never locally.
    public static let userPresenceWireName = "user_presence"

    /// Whether the key demands user presence — a prompt (Face ID /
    /// passcode) on every use. The strict shape every hardware WSCD
    /// plugin's key carries by platform design; its cost on a flow that
    /// signs N times is N prompts.
    public let requireUserPresence: Bool

    init(requireUserPresence: Bool) {
        self.requireUserPresence = requireUserPresence
    }

    /// The strictest shape the Secure Enclave offers: user presence on
    /// every use. The default — the ceremony always exists unless
    /// deliberately refused.
    public static func strictPerUse() -> WscdKeyPolicy {
        WscdKeyPolicy(requireUserPresence: true)
    }

    /// The deliberate weaker shape: no per-use prompt, a weaker
    /// attestation the backend's instance-key gate reads and judges.
    /// Never the default; the sample's device-key card discloses the
    /// trade.
    public static func noUserPresence() -> WscdKeyPolicy {
        WscdKeyPolicy(requireUserPresence: false)
    }

}

extension WscdKeyPolicy {
    /// The manager's wire form: exactly the members `FfiKeyPolicy`
    /// carries. The Secure Enclave's only per-use method vocabulary is
    /// `user_presence`; a window and an unlocked-device rule are not
    /// expressible on this platform (the manager refuses them, never a
    /// silent drop). The FFI record is iOS-only (the XCFramework ships no
    /// other slice), so the conversion is too.
    #if os(iOS)
    public func toFfi() -> FfiKeyPolicy {
        FfiKeyPolicy(
            userAuthenticationMethods: requireUserPresence
                ? [Self.userPresenceWireName]
                : [],
            authenticationValiditySeconds: 0,
            unlockedDeviceRequired: false
        )
    }
    #endif
}
