// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import SwiftUI
import SirosCredentials

/// How a ``CredentialStatus`` is shown.
///
/// Only the presentation lives here - which words and which colour. Whether a
/// credential *has* a status is the SDK's answer (see
/// `SirosWallet.refreshCredentialStatuses`), because establishing it means
/// reading a validity window and fetching the issuer's Token Status List.
extension CredentialStatus {

    /// The one-word ribbon label.
    var ribbonLabel: String {
        switch self {
        case .valid: return ""
        case .expired: return localizedString("credentials.statusExpired")
        case .notYetValid: return localizedString("credentials.statusNotYetValid")
        case .revoked: return localizedString("credentials.statusRevoked")
        case .suspended: return localizedString("credentials.statusSuspended")
        case .unknown: return localizedString("credentials.statusUnknown")
        }
    }

    /// The sentence shown on the detail screen, rather than the one-word
    /// ribbon.
    var detailMessage: String {
        switch self {
        case .valid: return ""
        case .expired: return localizedString("credentials.statusExpiredDetail")
        case .notYetValid: return localizedString("credentials.statusNotYetValidDetail")
        case .revoked: return localizedString("credentials.statusRevokedDetail")
        case .suspended: return localizedString("credentials.statusSuspendedDetail")
        case .unknown: return localizedString("credentials.statusUnknownDetail")
        }
    }

    /// Error colouring for the permanent outcomes, warning colouring for the
    /// ones that may resolve on their own - a suspended credential can be
    /// reinstated by its issuer, and one that is not yet valid simply becomes
    /// valid.
    var ribbonColor: Color {
        switch self {
        case .expired, .revoked: return SirosTheme.error
        case .notYetValid, .suspended, .unknown: return SirosTheme.warning
        case .valid: return SirosTheme.success
        }
    }
}
