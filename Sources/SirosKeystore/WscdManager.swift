// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// Hardware-key-specific WSCD operations not part of the generic
/// ``Signer``/``KeystoreManager`` surface: additional-plugin registration
/// (FIDO2 rawSign, R2PS remote HSM) and hardware-key lifecycle
/// (enroll/rotate/destroy).
///
/// Only a WSCD-backed keystore (one wrapping a ``UniFFISigner``) supports
/// this - obtain it via `SirosWallet.wscdManager`, which is `nil` for the
/// default JWE-encrypted keystore or any other ``KeystoreManager`` that
/// isn't WSCD-backed.
public protocol WscdManager: SignerLifecycleManager {
    /// Register the FIDO2 previewSign (rawSign) plugin for hardware
    /// authenticators (e.g. a YubiKey). All CTAP2 CBOR request-building/
    /// response-parsing happens in Rust - `transport` only needs to move
    /// raw command/response bytes over USB/BLE/NFC.
    func registerFido2Plugin(transport: Ctap2TransportProvider) throws

    /// Register the FIDO2 previewSign plugin, restoring a previously-
    /// enrolled key's metadata (`state`, from a prior `exportFido2State()`
    /// call - possibly on a different device sharing this account, since
    /// CTAP2 roaming authenticators aren't tied to one device) instead of
    /// starting with no known keys.
    func registerFido2PluginWithState(transport: Ctap2TransportProvider, state: Data, stateKey: Data) throws

    /// Export the FIDO2 plugin's current key metadata (key handles + public
    /// keys only, never private key material) for persisting via
    /// `SirosWallet.saveWscdCredentials`, so it survives to the next
    /// `registerFido2PluginWithState` call on any device sharing this
    /// account.
    func exportFido2State(stateKey: Data) throws -> Data

    /// Register the R2PS remote HSM plugin.
    func registerR2psPlugin(config: R2psConfig, transport: R2psTransportProvider) throws

    /// Register the Apple Secure Enclave (`apple-se`) plugin.
    ///
    /// `backend` drives CryptoKit's `SecureEnclave.P256.Signing.PrivateKey` +
    /// Keychain directly (`SystemSecureEnclaveKeyStore` in production).
    /// **Staged release:** keys this plugin generates carry no per-key
    /// attestation chain yet - see `SecureEnclaveKeystoreBackend`'s and
    /// `siros-wscd-manager`'s `SecureEnclaveCallback`'s doc comments.
    func registerAppleSecureEnclavePlugin(backend: SecureEnclaveKeystoreBackend) throws

    /// Register the Apple Secure Enclave plugin, restoring a previously-
    /// enrolled key's metadata (`state`, from a prior
    /// `exportAppleSecureEnclaveState()` call) instead of starting with no
    /// known keys. The Secure Enclave keys themselves live in `backend`'s
    /// own Keychain storage and are unaffected by this call - `state` only
    /// restores the Rust plugin's `kid -> key_tag` registry.
    func registerAppleSecureEnclavePluginWithState(backend: SecureEnclaveKeystoreBackend, state: Data, stateKey: Data) throws

    /// Export the Apple Secure Enclave plugin's current key metadata
    /// (Keychain tags + public keys only, never private key material) for
    /// persisting via `SirosWallet.saveWscdCredentials`, so it survives to
    /// the next `registerAppleSecureEnclavePluginWithState` call.
    func exportAppleSecureEnclaveState(stateKey: Data) throws -> Data

    /// Generate a Secure Enclave signing key under the HOST's key policy —
    /// WIA's iOS instance-key path (siros-wscd-manager #185, #183's twin).
    /// The policy is REQUIRED and never invented: the backend bakes its
    /// user-presence bit into the key's `SecAccessControl` at creation,
    /// and the backend's instance-key gate reads the attested shape back
    /// and decides. The generic policy-less generate path refuses for this
    /// plugin — a key generated without the host's explicit choice would
    /// silently bake one.
    ///
    /// No attestation challenge exists here (the twin's
    /// `generateAndroidKeystoreKeyWithChallenge` binds Android's Key
    /// Attestation to `SHA-256("siros-instance-key-v1" || C)`): the
    /// Secure Enclave has no per-key attestation, and WIA's iOS evidence
    /// is the App Attest assertion over its own challenge, at
    /// attestation-chain reading time.
    #if os(iOS)
    func generateSecureEnclaveKey(policy: WscdKeyPolicy) throws -> FfiGeneratedKey
    #endif
}

/// R2PS server connection parameters.
public struct R2psConfig: Sendable {
    public var serverUrl: String
    public var clientId: String
    public var context: String
    /// PEM-encoded P-256 client private key for the R2PS message envelope's
    /// JWS signing. Required for every session regardless of `authMode` -
    /// this identifies the client's own message channel, not the
    /// user-level authentication factor.
    public var clientKeyPem: String
    /// PEM-encoded P-256 server public key for JWE envelope encryption.
    /// Required for every session regardless of `authMode`.
    public var serverPublicKeyPem: String
    public var authMode: R2psAuthMode

    public init(
        serverUrl: String,
        clientId: String,
        context: String,
        clientKeyPem: String,
        serverPublicKeyPem: String,
        authMode: R2psAuthMode
    ) {
        self.serverUrl = serverUrl
        self.clientId = clientId
        self.context = context
        self.clientKeyPem = clientKeyPem
        self.serverPublicKeyPem = serverPublicKeyPem
        self.authMode = authMode
    }
}

/// R2PS user-authentication mode. OPAQUE (RFC 9807) PAKE crypto is handled
/// entirely in Rust (`r2ps-client`) - no PAKE client is needed here.
public enum R2psAuthMode: Sendable {
    /// Password-based OPAQUE authentication.
    case opaque
    /// WebAuthn/FIDO2-based authentication (SCAL2-compliant SAD binding).
    case webAuthn(rpId: String, allowedCredentialIds: [String])
}

/// HTTP transport for R2PS protocol messages.
public protocol R2psTransportProvider: Sendable {
    func send(body: Data) async throws -> Data
}
