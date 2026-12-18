// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

#if canImport(CryptoKit)
extension JweKeystore {
    public func extensionStoreGeneration() async -> UUID {
        mutex.lock()
        defer { mutex.unlock() }
        return unlockToken
    }

    public func setExtensionEntry(namespace: String, key: String, value: String, ifCurrent generation: UUID) async throws -> Bool {
        mutex.lock()
        defer { mutex.unlock() }
        guard unlockToken == generation else { return false }
        try requireUnlocked()
        try requireRewritable()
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
