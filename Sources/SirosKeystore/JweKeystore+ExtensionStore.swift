// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

#if canImport(CryptoKit)
extension JweKeystore {
    public func extensionStoreGeneration() async -> UUID {
        mutex.lock()
        defer { mutex.unlock() }
        return unlockToken
    }

    /// The account-stable WSCD v0.16 plugin-state key. Deriving it from the
    /// permanent container key avoids cross-device initialization races: no
    /// random value needs to be synchronized before either device can seal or
    /// restore state, and account switches naturally select another key.
    func wscdStateKey() throws -> Data {
        try deriveSecret(info: Data("org.siros.wscd/plugin-state/v1".utf8), outputByteCount: 32)
    }

    public func setExtensionEntry(namespace: String, key: String, value: String, ifCurrent generation: UUID) async throws -> Bool {
        mutex.lock()
        defer { mutex.unlock() }
        guard unlockToken == generation else { return false }
        try requireUnlocked()
        try requireRewritable()
        // Re-exporting an unchanged snapshot must not grow the container's
        // event history or its backend-sync cost on every routine persist.
        if extensions[namespace]?[key] == value { return true }
        extensions[namespace, default: [:]][key] = value
        pendingExtensionEvents.append(PendingExtensionEvent(namespace: namespace, key: key, value: value))
        return true
    }

    public func removeExtensionEntry(namespace: String, key: String, ifCurrent generation: UUID) async throws -> Bool {
        mutex.lock()
        defer { mutex.unlock() }
        guard unlockToken == generation else { return false }
        try requireUnlocked()
        try requireRewritable()
        guard var ns = extensions[namespace] else { return true }
        ns.removeValue(forKey: key)
        extensions[namespace] = ns.isEmpty ? nil : ns
        pendingExtensionEvents.append(PendingExtensionEvent(namespace: namespace, key: key, value: nil))
        return true
    }
}
#endif
