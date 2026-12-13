// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(os)
import os
#endif

/// Shared plain HTTP GET used by both `Ts11RegistryClient` and
/// `Ts11CredentialDiscovery` to fetch registry/schema/document bodies: 10s
/// timeout, `Accept: application/json`, 200-only success. Each caller keeps
/// its own log category/wording (via `logCategory`/`logPrefix`) so log
/// filtering by category is unaffected by sharing this implementation.
func ts11FetchWithUrlSession(
    _ urlString: String,
    logCategory: String,
    logPrefix: String
) async -> String? {
    guard let url = URL(string: urlString) else { return nil }
    guard let data = await SecureDocumentFetcher().fetch(url, maxBytes: 256 * 1024) else {
        #if canImport(os)
        Logger(subsystem: "org.siros.sdk", category: logCategory)
            .warning("\(logPrefix) refused or failed for \(urlString)")
        #endif
        return nil
    }
    return String(data: data, encoding: .utf8)
}
