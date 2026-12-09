// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import SirosCredentials

// The non-Apple half of `JweKeystore`: with no CryptoKit there is nothing
// this keystore can do - no key to unwrap the container with, no key pair
// to name - so every `KeystoreManager` and `ExtensionStore` member throws
// rather than degrading to a software implementation that would silently
// store key material unencrypted. This is the `#else` the class's own
// `#if canImport(CryptoKit)` used to carry inline; it moved here so the
// Apple implementation file stays under SwiftLint's file_length error cap.
// Same gate, inverted, and the same members in the same shape - nothing
// about the Linux build changes. (The stub `init()` stays in the class
// body itself, because an extension cannot declare one for a class.)
#if !canImport(CryptoKit)
extension JweKeystore {
    public var isUnlocked: Bool { false }
    public func unlock(prfOutput: Data, encryptedContainer: Data, hkdfSalt: Data, hkdfInfo: Data) async throws {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func lock() {}
    public func preparePrfKey(
        credentialId: Data, prfOutput: Data, prfSalt: Data, hkdfSalt: Data, hkdfInfo: Data
    ) async throws -> PreparedPrfKey {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func commitPrfKey(_ prepared: PreparedPrfKey) async throws {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func generateKey(algorithm: String = "ES256") async throws -> String {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func sign(keyId: String, payload: Data, algorithm: String = "ES256") async throws -> Data {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func generateProof(audience: String, nonce: String, freshKey: Bool) async throws -> String {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func generateProof(
        audience: String,
        nonce: String,
        freshKey: Bool,
        holderBinding: HolderBinding?
    ) async throws -> String {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func signPresentation(nonce: String, audience: String, credentialIds: [Int64], kid: String?) async throws -> String {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func signVpToken(credential: String, disclosedClaims: [String]?, nonce: String, audience: String, kid: String?) async throws -> String {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func exportEncryptedContainer() async throws -> Data {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func listKeys() -> [KeyInfo] { [] }
    public var unsupportedSchemaVersion: UnsupportedSchemaVersion? { nil }
    public func exportWscdCredentials() async -> [String: String] { [:] }
    public func setWscdCredentials(pluginId: String, state: String) async {}
    public func extensionEntries(namespace: String) async -> [String: String] { [:] }
    public func setExtensionEntry(namespace: String, key: String, value: String) async throws {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func removeExtensionEntry(namespace: String, key: String) async throws {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func saveCredential(id: Int64, json: String) async throws {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func getCredential(id: Int64) async throws -> String? {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func getAllCredentials() async throws -> [Int64: String] {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func deleteCredential(id: Int64) async throws {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func clearCredentials() async throws {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func savePresentationRecord(id: Int64, json: String) async throws {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func getAllPresentationRecords() async throws -> [Int64: String] {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func clearPresentationRecords() async throws {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
    public func generateKeypairs(count: Int) async throws -> [KeypairInfo] {
        throw KeystoreError.cryptoError("CryptoKit not available on this platform")
    }
}
#endif
