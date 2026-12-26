// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// Low-level access to Apple's Secure Enclave for the `apple-se` WSCD
/// plugin (siros-wscd-manager's `SecureEnclaveCallback` host side).
///
/// Extracted as a protocol - mirroring `AppAttestServiceProviding`'s role
/// for `AppAttestProvider` - so `SecureEnclaveWscdCallbackBridge` can be
/// unit-tested with a fake instead of needing a real Secure Enclave:
/// `SecureEnclave.isAvailable` is `false` in CI/Simulator, the same
/// limitation `AppAttestServiceProviding`'s doc comment already notes for
/// App Attest.
///
/// This is deliberately separate from, and does not touch,
/// `NativeAttestationProvider`/`AppAttestProvider` (the existing WIA path):
/// App Attest is a single non-repeatable per-install attestation ceremony
/// over one special-purpose key, not a general-purpose signer, so it has
/// no twin to port here - this protocol and its real implementation
/// (`SystemSecureEnclaveKeyStore`) are genuinely new.
public protocol SecureEnclaveKeystoreBackend: Sendable {
    /// Whether this device has a Secure Enclave available right now.
    var isAvailable: Bool { get }

    /// Generate a new P-256 signing key in the Secure Enclave, persisted
    /// so a later `sign`/`deleteKey` call for the same `keyTag` finds the
    /// same key.
    ///
    /// - Parameters:
    ///   - keyTag: The Keychain tag for the new key.
    ///   - requireUserPresence: The HOST's key policy (siros-wscd-manager
    ///     #185, #183's twin), resolved from the required policy the
    ///     generation entry validated. `true` bakes `.userPresence` into
    ///     the key's `SecAccessControl` (a prompt on every use — the iOS
    ///     face of the per-ceremony cost); `false` generates a key with no
    ///     access control, trading prompts for a weaker attestation the
    ///     backend's instance-key gate reads and judges. The manager never
    ///     invents this bit; `nil` is not expressible through the FFI.
    /// - Returns: The public key's raw (x, y) coordinates, 32 bytes each -
    ///   `CryptoKit.P256.Signing.PublicKey.rawRepresentation`, confirmed on
    ///   real Xcode 26.6 / iOS 26.5 SDK headers (2026-10-29) to be exactly
    ///   `x || y` with no leading format byte (unlike `x963Representation`,
    ///   which has a leading `0x04`).
    func generateKey(keyTag: String, requireUserPresence: Bool) throws -> (x: Data, y: Data)

    /// Read the persisted key's public coordinates without creating a key.
    func publicKey(keyTag: String) throws -> (x: Data, y: Data)

    /// Sign `data` with the Secure Enclave key stored under `keyTag`.
    ///
    /// `SecureEnclave.P256.Signing.PrivateKey.signature(for:)` hashes its
    /// input with SHA-256 internally, so `data` is the exact signing
    /// input here, not pre-hashed - matches
    /// `siros-wscd-manager`'s `Algorithm::ES256` contract
    /// (`Algorithm::signs_prehashed_input`).
    /// - Returns: A raw `r || s` ECDSA signature, 64 bytes -
    ///   `P256.Signing.ECDSASignature.rawRepresentation`.
    func sign(keyTag: String, data: Data) throws -> Data

    /// Delete the Secure Enclave key stored under `keyTag`.
    /// - Throws: `SecureEnclaveKeystoreError.keyNotFound` if no key is
    ///   stored under `keyTag` - callers must be able to tell "deleted"
    ///   from "was never there", which a bare Keychain delete can't do on
    ///   its own.
    func deleteKey(keyTag: String) throws
}

/// Errors specific to `SecureEnclaveKeystoreBackend` operations.
public enum SecureEnclaveKeystoreError: Error, Sendable {
    case notAvailable
    case keyNotFound(String)
    /// A raw Keychain `OSStatus` code (`Security.framework`'s `OSStatus` IS
    /// `Int32` - a typealias, not a distinct type - so this stays portable:
    /// `SecureEnclaveKeystoreBackend`/this error type are referenced from
    /// cross-platform code like `WscdManager.swift`, which must still
    /// compile on Linux, where `Security` (and the real `OSStatus` name)
    /// doesn't exist at all).
    case keychainError(Int32)
    /// Carries the original error (an `LAError` for a declined biometric/
    /// passcode prompt, most commonly), not a stringified description - a
    /// Copilot review finding on this PR: `SecureEnclaveCallbackBridge.mapError`
    /// needs the real typed error to classify a cancellation as
    /// `AuthCancelled`/`AuthRequired` rather than a generic `Callback`
    /// failure, and `error as? LAError` can never succeed once the error
    /// has already been flattened to a `String`. Same precedent as
    /// `AppAttestProvider.AppAttestError.keyGenerationFailed(Error)`.
    case keyGenerationFailed(Error)
    /// See `keyGenerationFailed`'s doc comment - same reasoning.
    case signingFailed(Error)
}

extension SecureEnclaveKeystoreError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .notAvailable:
            return "Secure Enclave is not available on this device"
        case .keyNotFound(let tag):
            return "Secure Enclave key not found: \(tag)"
        case .keychainError(let status):
            return "Keychain error: \(status)"
        case .keyGenerationFailed(let error):
            return "Secure Enclave key generation failed: \(error.localizedDescription)"
        case .signingFailed(let error):
            return "Secure Enclave signing failed: \(error.localizedDescription)"
        }
    }
}

/// Cross-platform validation/splitting of a raw P-256 public point.
enum SecureEnclaveKeyCoordinates {
    static func split(_ raw: Data) throws -> (x: Data, y: Data) {
        guard raw.count == 64 else {
            throw SecureEnclaveKeystoreError.signingFailed(
                NSError(domain: "org.siros.wscd.apple-se", code: -2, userInfo: [
                    NSLocalizedDescriptionKey: "P-256 public key was not x || y (64 bytes)"
                ])
            )
        }
        return (x: raw.prefix(32), y: raw.suffix(32))
    }
}

#if canImport(CryptoKit)
import CryptoKit
import Security

/// Real Secure-Enclave-backed implementation of `SecureEnclaveKeystoreBackend`.
///
/// Generates a `SecureEnclave.P256.Signing.PrivateKey` per `generateKey`
/// call and persists its `dataRepresentation` - an opaque Keychain-wrapped
/// blob, NOT raw key material, and the only way CryptoKit allows this key
/// to be reconstructed later - as a `kSecClassGenericPassword` Keychain
/// item keyed by `keyTag`, mirroring `KeychainSessionStore`'s existing
/// read/write pattern (SecItemDelete-then-SecItemAdd on write).
///
/// Confirmed against the real iOS 26.5 SDK's CryptoKit swiftinterface
/// (2026-10-29): `SecureEnclave.P256.Signing.PrivateKey` has no "find by
/// tag" lookup of its own - its only two initializers are "generate a new
/// key" (`init(compactRepresentable:accessControl:authenticationContext:)`)
/// and "reconstruct from a previously-saved `dataRepresentation`"
/// (`init(dataRepresentation:authenticationContext:)`). Persisting that
/// blob ourselves, the way this class does, is the only way to use the
/// same Secure Enclave key across calls or process restarts.
///
/// Also confirmed on the same SDK: `SecKeyCreateAttestation` does not
/// exist in `Security/SecKey.h` on this Xcode/SDK version, and no
/// CryptoKit type exposes any attestation-shaped API - see
/// `SecureEnclaveCallback`'s doc comment on the Rust side (siros-wscd-manager)
/// for why this class reports no per-key attestation chain.
public final class SystemSecureEnclaveKeyStore: SecureEnclaveKeystoreBackend, @unchecked Sendable {
    private let service: String
    private let accessGroup: String?
    private let lock = NSLock()

    /// - Parameters:
    ///   - service: Keychain service identifier scoping this store's
    ///     items, deliberately separate from `KeychainSessionStore`'s own
    ///     default service so the two never collide on `(service, account)`.
    ///   - accessGroup: Optional Keychain access group for sharing across apps.
    public init(service: String = "org.siros.wscd.apple-se", accessGroup: String? = nil) {
        self.service = service
        self.accessGroup = accessGroup
    }

    public var isAvailable: Bool {
        SecureEnclave.isAvailable
    }

    public func generateKey(keyTag: String, requireUserPresence: Bool) throws -> (x: Data, y: Data) {
        guard isAvailable else { throw SecureEnclaveKeystoreError.notAvailable }
        // The host's policy (siros-wscd-manager #185): the presence bit is
        // baked into the key's `SecAccessControl` at creation — CryptoKit
        // has no post-creation policy. Absent it, the key signs silently
        // (a weaker attestation the backend's gate reads and judges).
        let accessControl: SecAccessControl? = requireUserPresence
            ? try Self.userPresenceAccessControl()
            : nil
        let key: SecureEnclave.P256.Signing.PrivateKey
        do {
            // `.userPresence` (not `.biometryCurrentSet`, matching
            // `LocalAuthProvider.register`'s exact precedent/reasoning): a
            // bare `SecureEnclave.P256.Signing.PrivateKey()` uses CryptoKit's
            // own default access control, which has NO authentication
            // requirement at all (confirmed on the real iOS 26.5 SDK
            // swiftinterface - the default flags are empty) - every sign
            // would otherwise succeed unconditionally, with zero
            // device-authentication guarantee, unlike every other hardware
            // WSCD plugin (FIDO2 requires a PIN/UV by the CTAP2 protocol
            // itself). `.userPresence` isn't invalidated by biometry
            // re-enrollment and still allows passcode fallback.
            if let accessControl {
                key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl)
            } else {
                key = try SecureEnclave.P256.Signing.PrivateKey()
            }
        } catch {
            throw SecureEnclaveKeystoreError.keyGenerationFailed(error)
        }
        try writeDataRepresentation(key.dataRepresentation, forTag: keyTag, accessControl: accessControl)
        let raw = key.publicKey.rawRepresentation
        precondition(raw.count == 64, "P-256 rawRepresentation must be x || y, 64 bytes")
        return (x: raw.prefix(32), y: raw.suffix(32))
    }

    public func publicKey(keyTag: String) throws -> (x: Data, y: Data) {
        guard isAvailable else { throw SecureEnclaveKeystoreError.notAvailable }
        let raw = try loadKey(forTag: keyTag).publicKey.rawRepresentation
        return try SecureEnclaveKeyCoordinates.split(raw)
    }

    /// `.userPresence`-gated access control, shared by the Secure Enclave
    /// key itself and the Keychain item wrapping its `dataRepresentation` -
    /// see `generateKey`'s doc comment for why both need it, not just the
    /// key.
    private static func userPresenceAccessControl() throws -> SecAccessControl {
        var acError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .userPresence,
            &acError
        ) else {
            throw SecureEnclaveKeystoreError.keyGenerationFailed(
                acError?.takeRetainedValue() ?? NSError(
                    domain: "org.siros.wscd.apple-se",
                    code: -1,
                    userInfo: [NSLocalizedDescriptionKey: "SecAccessControlCreateWithFlags failed"]
                )
            )
        }
        return accessControl
    }

    public func sign(keyTag: String, data: Data) throws -> Data {
        guard isAvailable else { throw SecureEnclaveKeystoreError.notAvailable }
        let key = try loadKey(forTag: keyTag)
        do {
            return try key.signature(for: data).rawRepresentation
        } catch {
            throw SecureEnclaveKeystoreError.signingFailed(error)
        }
    }

    public func deleteKey(keyTag: String) throws {
        // Checked via `keyExists` (an attributes-only query), not
        // `readDataRepresentation`/`loadKey` - now that the wrapper item is
        // `.userPresence`-gated (see `writeDataRepresentation`'s doc
        // comment), requesting the actual VALUE would prompt for
        // biometry/passcode just to check presence. An attributes-only
        // query never touches the protected value, so it needs no
        // authentication - confirmed Apple Keychain behavior: access
        // control only gates `kSecReturnData`, not existence/attribute
        // queries.
        guard try keyExists(forTag: keyTag) else {
            throw SecureEnclaveKeystoreError.keyNotFound(keyTag)
        }
        try deleteDataRepresentation(forTag: keyTag)
    }

    // MARK: - Reconstructing a key from its persisted `dataRepresentation`

    private func loadKey(forTag tag: String) throws -> SecureEnclave.P256.Signing.PrivateKey {
        guard let data = try readDataRepresentation(forTag: tag) else {
            throw SecureEnclaveKeystoreError.keyNotFound(tag)
        }
        do {
            return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data)
        } catch {
            // Not `.keyNotFound` - the Keychain item exists but CryptoKit
            // rejected it (corrupt blob, wrong device/Secure Enclave,
            // biometry/access-control failure) - a different failure mode
            // the caller should not treat as "retry generate instead".
            throw SecureEnclaveKeystoreError.signingFailed(error)
        }
    }

    // MARK: - Keychain storage of `dataRepresentation`

    /// Whether a Keychain item exists under `tag`, without ever requesting
    /// its (access-control-gated) value - see `deleteKey`'s doc comment.
    ///
    /// Throwing (not just returning `false`) on any status other than
    /// success/not-found matters, not just style - a Copilot review finding
    /// on this PR: a query failure for another reason entirely (missing
    /// entitlements, a transient Keychain error) previously looked
    /// identical to "genuinely absent", so `deleteKey` would treat the key
    /// as already gone and `AppleSecureEnclavePlugin::delete_key`'s
    /// idempotent-on-`KeyNotFound` fix (Rust side) would then drop the
    /// registry entry for a key that's still actually there - permanently
    /// orphaning it.
    private func keyExists(forTag tag: String) throws -> Bool {
        lock.lock(); defer { lock.unlock() }
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: tag,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        switch status {
        case errSecSuccess: return true
        case errSecItemNotFound: return false
        default: throw SecureEnclaveKeystoreError.keychainError(status)
        }
    }

    /// Returns `nil` only when the item is genuinely absent
    /// (`errSecItemNotFound`) - any other status is thrown as
    /// `keychainError`, not silently treated as "not found". Same reasoning
    /// as `keyExists`'s doc comment: callers (`loadKey`, and transitively
    /// `sign`) must be able to tell "this key doesn't exist" from "this
    /// key's Keychain item exists but couldn't be read right now".
    private func readDataRepresentation(forTag tag: String) throws -> Data? {
        lock.lock(); defer { lock.unlock() }
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: tag,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        switch status {
        case errSecSuccess:
            guard let data = result as? Data else {
                throw SecureEnclaveKeystoreError.keychainError(status)
            }
            return data
        case errSecItemNotFound:
            return nil
        default:
            throw SecureEnclaveKeystoreError.keychainError(status)
        }
    }

    /// `accessControl` is required (not defaulted to plain
    /// `kSecAttrAccessible`, the way `KeychainSessionStore` stores its own
    /// items): a SonarCloud finding on this PR flagged the earlier
    /// no-authentication version of this exact line ("This keychain item
    /// will not require authentication to be used") - this wrapper item
    /// holds the handle to a Secure Enclave key, not an arbitrary token, so
    /// it is gated the same way the key itself now is (`generateKey`'s
    /// `.userPresence` access control), not left open.
    private func writeDataRepresentation(_ data: Data, forTag tag: String, accessControl: SecAccessControl?) throws {
        lock.lock(); defer { lock.unlock() }
        var deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: tag,
        ]
        if let accessGroup { deleteQuery[kSecAttrAccessGroup as String] = accessGroup }
        SecItemDelete(deleteQuery as CFDictionary)

        var addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: tag,
            kSecValueData as String: data,
        ]
        if let accessControl { addQuery[kSecAttrAccessControl as String] = accessControl }
        if let accessGroup { addQuery[kSecAttrAccessGroup as String] = accessGroup }
        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw SecureEnclaveKeystoreError.keychainError(status)
        }
    }

    private func deleteDataRepresentation(forTag tag: String) throws {
        lock.lock(); defer { lock.unlock() }
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: tag,
        ]
        if let accessGroup { query[kSecAttrAccessGroup as String] = accessGroup }
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SecureEnclaveKeystoreError.keychainError(status)
        }
    }
}
#endif
