// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// FIFO mutual exclusion for async account/container transitions. An actor
/// alone would be reentrant at each await and could interleave two restores.
final class WscdAsyncMutex: @unchecked Sendable {
    private let lock = NSLock()
    private var held = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    private func acquire() async {
        lock.lock()
        if !held { held = true; lock.unlock(); return }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            waiters.append(continuation)
            lock.unlock()
        }
    }

    private func release() {
        lock.lock()
        if waiters.isEmpty { held = false; lock.unlock(); return }
        let next = waiters.removeFirst()
        lock.unlock()
        next.resume()
    }

    func withLock<T>(_ body: () async throws -> T) async rethrows -> T {
        await acquire()
        defer { release() }
        return try await body()
    }
}
