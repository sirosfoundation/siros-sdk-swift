// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
@testable import SirosKeystore

// The bridge to the UniFFI callback and error types exists on iOS only (the XCFramework has no other slice).
// Secure Enclave key generation needs a real interactive user session (confirmed failing the same way
// `LocalAuthProviderTests` already does over SSH) - these tests drive the Rust<->Swift wiring and the error-mapping
// contract with a fake `SecureEnclaveKeystoreBackend`, not a real Secure Enclave, the same split
// `UniFFIPinBridgeTests` already has for the PIN bridge.
#if os(iOS)
import siros_wscd_managerFFI
import LocalAuthentication
import CryptoKit

final class SecureEnclaveWscdBridgeTests: XCTestCase {

    private final class FakeBackend: SecureEnclaveKeystoreBackend, @unchecked Sendable {
        private let lock = NSLock()
        private var keys: [String: (x: Data, y: Data)] = [:]
        var failWith: Error?

        var isAvailable: Bool { true }

        func generateKey(keyTag: String, requireUserPresence: Bool) throws -> (x: Data, y: Data) {
            if let failWith { throw failWith }
            lock.lock(); defer { lock.unlock() }
            // v0.16 restore validates the public point. Use a real P-256
            // public key rather than synthetic coordinates that Rust rejects.
            let raw = P256.Signing.PrivateKey().publicKey.rawRepresentation
            let pair = (x: raw.prefix(32), y: raw.suffix(32))
            keys[keyTag] = pair
            return pair
        }

        func publicKey(keyTag: String) throws -> (x: Data, y: Data) {
            if let failWith { throw failWith }
            lock.lock(); defer { lock.unlock() }
            guard let pair = keys[keyTag] else {
                throw SecureEnclaveKeystoreError.keyNotFound(keyTag)
            }
            return pair
        }

        func sign(keyTag: String, data: Data) throws -> Data {
            if let failWith { throw failWith }
            lock.lock(); defer { lock.unlock() }
            guard keys[keyTag] != nil else {
                throw SecureEnclaveKeystoreError.keyNotFound(keyTag)
            }
            // Not a real signature - echoes `data` padded to 64 bytes, just
            // to prove the right bytes reached the callback.
            var out = Data(count: 64)
            out.replaceSubrange(0..<min(data.count, 64), with: data.prefix(64))
            // v0.16 validates the signature shape: r and s must be nonzero.
            out[31] = 1
            out[63] = 1
            return out
        }

        func deleteKey(keyTag: String) throws {
            if let failWith { throw failWith }
            lock.lock(); defer { lock.unlock() }
            guard keys.removeValue(forKey: keyTag) != nil else {
                throw SecureEnclaveKeystoreError.keyNotFound(keyTag)
            }
        }

        /// Test-only: lets a test confirm `deleteKey` actually reached this
        /// fake and removed its entry, not just that the plugin-level call
        /// returned success - a Copilot review finding on this PR: without
        /// this, a bug passing the wrong identifier to the delete callback
        /// (or not calling it at all) could still leave every assertion in
        /// `testGenerateSignDeleteRoundTripThroughTheRealFfiBoundary` green.
        var keyCount: Int {
            lock.lock(); defer { lock.unlock() }
            return keys.count
        }
    }

    private func signer(_ backend: SecureEnclaveKeystoreBackend) throws -> UniFFISigner {
        let signer = try UniFFISigner(config: FfiWscdConfig(defaultPlugin: "apple-se", softkeyKeysFile: "", allowPlaintextSoftkeyFile: false))
        try signer.registerAppleSecureEnclavePlugin(backend: backend)
        return signer
    }

    // MARK: - Happy path: real UniFFI round trip, fake backend

    func testGenerateSignDeleteRoundTripThroughTheRealFfiBoundary() async throws {
        let backend = FakeBackend()
        let signer = try signer(backend)

        // v0.19.0 (#185): the apple-se plugin's generation is the
        // policy-carrying entry — the generic path refuses (no policy
        // source; a key generated without the host's explicit choice
        // would silently bake one).
        let kid = try signer.generateSecureEnclaveKey(policy: .strictPerUse()).kid
        let signature = try await signer.sign(keyId: kid, data: Data("hello".utf8))
        XCTAssertEqual(signature.prefix(5), Data("hello".utf8))
        XCTAssertEqual(backend.keyCount, 1, "sanity: exactly the one generated key should be live in the backend")

        // v0.16 sealed state: export and restore with the same caller-owned
        // key, then prove the reconstructed public-key callback keeps signing.
        let stateKey = Data((0..<32).map { UInt8($0) })
        let sealedState = try signer.exportAppleSecureEnclaveState(stateKey: stateKey)
        try signer.registerAppleSecureEnclavePluginWithState(backend: backend, state: sealedState, stateKey: stateKey)
        let restoredSignature = try await signer.sign(keyId: kid, data: Data("restored".utf8))
        XCTAssertEqual(restoredSignature.prefix(8), Data("restored".utf8))

        // A key that never existed must fail, not silently succeed.
        do {
            _ = try await signer.sign(keyId: "apple-se-does-not-exist", data: Data())
            XCTFail("signing an unknown kid must fail, not silently succeed")
        } catch {
            // Any error is the right outcome here - KeyNotFound specifically,
            // in practice.
        }

        // The delete itself must actually reach the fake backend and remove
        // its entry - not just report success at the plugin level while
        // leaving the real (fake, here) key material untouched. A bug
        // passing the wrong identifier to the delete callback, or never
        // calling it, would leave `keyCount` at 1 even though `deleteKey`
        // returned without throwing.
        try await signer.deleteKey(keyId: kid)
        XCTAssertEqual(backend.keyCount, 0, "deleteKey must actually remove the key from the backend, not just report success")

        // And the same kid must now fail to sign - proves the deletion was
        // real from the caller's point of view too, not just internally.
        do {
            _ = try await signer.sign(keyId: kid, data: Data("hello".utf8))
            XCTFail("signing a deleted kid must fail, not silently succeed")
        } catch {
            // Any error is the right outcome here - KeyNotFound specifically,
            // in practice.
        }
    }

    // MARK: - Error mapping: the Copilot-review-grade concern this whole bridge exists for

    /// Mirrors the Rust-side fix in siros-wscd-manager PR #132:
    /// `AuthCancelled`/`AuthRequired` must survive the callback boundary,
    /// not collapse into a generic error - verified here from the OTHER
    /// side of that same boundary (Swift throwing into Rust, rather than
    /// Rust's `secure_enclave_callback_error` receiving from the host).
    func testLaErrorCancellationMapsToAuthCancelled() {
        for code: LAError.Code in [.userCancel, .appCancel, .systemCancel] {
            let mapped = SecureEnclaveCallbackBridge.mapError(LAError(code))
            guard case .AuthCancelled = mapped else {
                return XCTFail("\(code) must map to AuthCancelled, got \(mapped)")
            }
        }
    }

    func testOtherLaErrorsMapToAuthRequired() {
        let mapped = SecureEnclaveCallbackBridge.mapError(LAError(.biometryNotEnrolled))
        guard case .AuthRequired = mapped else {
            return XCTFail("expected AuthRequired, got \(mapped)")
        }
    }

    func testNotAvailableMapsToUnsupportedNotCallback() {
        let mapped = SecureEnclaveCallbackBridge.mapError(SecureEnclaveKeystoreError.notAvailable)
        guard case .Unsupported = mapped else {
            return XCTFail("expected Unsupported, got \(mapped)")
        }
    }

    func testKeyNotFoundMapsToKeyNotFoundNotCallback() {
        let mapped = SecureEnclaveCallbackBridge.mapError(SecureEnclaveKeystoreError.keyNotFound("some-tag"))
        guard case .KeyNotFound(let msg) = mapped else {
            return XCTFail("expected KeyNotFound, got \(mapped)")
        }
        XCTAssertEqual(msg, "some-tag")
    }

    /// The real end-to-end version of `testLaErrorCancellationMapsToAuthCancelled`:
    /// a backend that throws `LAError.userCancel` from `generateKey` must
    /// surface as `FfiWscdError.AuthCancelled` all the way back through the
    /// real Rust manager, not just at the bridge's own `mapError` unit level.
    func testCancelledBiometricPromptSurvivesTheRoundTripAsAuthCancelled() async throws {
        let backend = FakeBackend()
        backend.failWith = LAError(.userCancel)
        let signer = try signer(backend)

        do {
            _ = try signer.generateSecureEnclaveKey(policy: .strictPerUse())
            XCTFail("the fake backend is configured to always fail")
        } catch let error as FfiWscdError {
            guard case .AuthCancelled = error else {
                return XCTFail("expected AuthCancelled, got \(error)")
            }
        }
    }
}
#endif
