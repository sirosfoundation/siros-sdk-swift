// Copyright 2026 SIROS Foundation. BSD-2-Clause License.

import Foundation

/// Binds a signed DC API request's verified client identity to the platform-
/// attested browser origin that will receive the presentation.
enum DCAPIOriginBinding {
    static func validate(request: DCAPIRequest, origin: String) throws {
        guard request.keyMaterial != nil else { return }
        guard let clientId = request.clientId, !clientId.isEmpty,
              let scheme = request.clientIdScheme, !scheme.isEmpty else {
            throw DCAPIRequestException("A signed DC API request requires client_id and client_id_scheme")
        }
        guard let platformOrigin = normalizedOrigin(origin, requireRootPath: true) else {
            throw DCAPIRequestException("DC API platform origin is not a valid HTTPS origin")
        }

        switch scheme {
        case "redirect_uri", "entity_id", "openid_federation", "https":
            guard normalizedOrigin(clientId) == platformOrigin else {
                throw DCAPIRequestException("Signed DC API client_id is not bound to the browser origin")
            }
        case "x509_san_dns":
            guard let originHost = URLComponents(string: origin)?.host?.lowercased(),
                  clientId.lowercased() == originHost,
                  let names = certificateNames(request.keyMaterial),
                  names.dnsNames.contains(where: { $0.lowercased() == originHost }) else {
                throw DCAPIRequestException("Signed DC API x509 SAN DNS identity does not match the browser origin")
            }
        case "x509_san_uri":
            guard normalizedOrigin(clientId) == platformOrigin,
                  let names = certificateNames(request.keyMaterial),
                  names.uris.contains(clientId) else {
                throw DCAPIRequestException("Signed DC API x509 SAN URI identity does not match the browser origin")
            }
        case "did", "decentralized_identifier":
            // A DID is not implicitly a delegation to every web origin. Only a
            // did:web identifier whose own host is the attested origin is bound.
            guard let didOrigin = didWebOrigin(clientId), didOrigin == platformOrigin else {
                throw DCAPIRequestException("Signed DC API DID is not bound to the browser origin")
            }
        default:
            // Any scheme that intentionally separates client ID and origin
            // needs an authenticated delegation mechanism, not an implicit pass.
            throw DCAPIRequestException("Unsupported DC API client_id_scheme for origin binding: \(scheme)")
        }
    }

    private static func normalizedOrigin(_ value: String, requireRootPath: Bool = false) -> String? {
        guard let components = URLComponents(string: value),
              components.scheme?.lowercased() == "https",
              let host = components.host?.lowercased(), !host.isEmpty,
              components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil,
              !requireRootPath || components.path.isEmpty || components.path == "/" else { return nil }
        let port = components.port ?? 443
        return "https://\(host):\(port)"
    }

    private static func certificateNames(_ keyMaterial: DCAPIRequestKeyMaterial?) -> MdocIssuerIdentity.SubjectAlternativeNames? {
        guard let encoded = keyMaterial?.x5c?.first,
              let der = Data(base64Encoded: paddedBase64(encoded)) else { return nil }
        return MdocIssuerIdentity.subjectAlternativeNames([UInt8](der))
    }

    private static func paddedBase64(_ value: String) -> String {
        value + String(repeating: "=", count: (4 - value.count % 4) % 4)
    }

    private static func didWebOrigin(_ clientId: String) -> String? {
        let did = clientId.hasPrefix("decentralized_identifier:")
            ? String(clientId.dropFirst("decentralized_identifier:".count)) : clientId
        guard did.hasPrefix("did:web:") else { return nil }
        let remainder = did.dropFirst("did:web:".count)
        let host = remainder.split(separator: ":").first.map(String.init) ?? ""
        guard !host.isEmpty, !host.contains("%") else { return nil }
        return normalizedOrigin("https://\(host)")
    }
}
