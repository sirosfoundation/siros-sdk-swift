// Copyright 2026 SIROS Foundation. BSD-2-Clause License.

import Foundation
import SirosCredentials

/// Transport trust boundaries for an invitation-named WMP provider.
///
/// An invitation is untrusted input. Only HTTPS URLs on the provider's own
/// origin may receive its session traffic; discovery must not redirect the
/// bearer token, resumption token, or messages to another origin.
enum WmpInvitationSecurity {
    static func providerURL(_ rawValue: String) throws -> URL {
        let value = try httpsURL(rawValue)
        let components = try components(for: value)
        guard components.query == nil, components.fragment == nil else {
            throw SirosError.wallet(message: "The invitation provider must not contain a query or fragment")
        }
        return value
    }

    static func endpointURL(_ rawValue: String, provider: String) throws -> URL {
        let provider = try providerURL(provider)
        let endpoint = try httpsURL(rawValue)
        guard origin(of: endpoint) == origin(of: provider) else {
            throw SirosError.wallet(message: "The invitation's WMP endpoints must use the provider's own HTTPS origin")
        }
        return endpoint
    }

    static func authorizationServerURL(_ rawValue: String) throws -> URL {
        try httpsURL(rawValue)
    }

    private static func httpsURL(_ rawValue: String) throws -> URL {
        guard let url = URL(string: rawValue), let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              components.scheme?.lowercased() == "https",
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil else {
            throw SirosError.wallet(message: "The invitation requires HTTPS URLs with no user information")
        }
        return url
    }

    private static func components(for url: URL) throws -> URLComponents {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            throw SirosError.wallet(message: "The invitation contains a malformed URL")
        }
        return components
    }

    private static func origin(of url: URL) -> String? {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let scheme = components.scheme?.lowercased(), let host = components.host?.lowercased() else { return nil }
        let port = components.port ?? (scheme == "https" ? 443 : nil)
        return "\(scheme)://\(host):\(port ?? -1)"
    }
}
