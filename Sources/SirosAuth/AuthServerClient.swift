// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import SirosCredentials

// MARK: - Response Models

/// Result of a successful login via the AS.
public struct LoginFinishResult: Codable, Sendable {
    public let uuid: String
    public let displayName: String
    public let tenantId: String
    public let tenantDisplayName: String?
}

/// Result of a successful registration via the AS.
public struct RegisterFinishResult: Codable, Sendable {
    public let uuid: String
    public let displayName: String
    public let tenantId: String
    public let tenantDisplayName: String?
}

// MARK: - AuthServerClient

/// HTTP client for the new Authorization Server endpoints.
///
/// Handles passkey login/register flows via `/auth/passkey/` and token
/// requests via `/auth/token`. Uses session cookies for authentication
/// (set by the AS on successful login/register).
///
/// Mirrors the TypeScript `AuthServerClient` from wallet-frontend PR 177.
public final class AuthServerClient: @unchecked Sendable {

    // MARK: - Endpoint Paths

    private static let pathLoginBegin = "/auth/passkey/login/begin"
    private static let pathLoginFinish = "/auth/passkey/login/finish"
    private static let pathRegisterBegin = "/auth/passkey/register/begin"
    private static let pathRegisterFinish = "/auth/passkey/register/finish"
    private static let pathToken = "/auth/token"
    private static let pathSession = "/auth/session"

    private let baseUrl: String
    private let tenantId: String
    private let httpFn: @Sendable (String, URL, [String: String], Data?) async throws -> Data
    private let cache = TokenCache()

    /// Create a client with a custom HTTP function (for testing / custom networking).
    ///
    /// The `httpFn` receives `(method, url, headers, body)` and returns the response body.
    /// It MUST handle cookie storage for session cookies to work.
    public init(
        baseUrl: String,
        tenantId: String = "default",
        httpFn: @escaping @Sendable (String, URL, [String: String], Data?) async throws -> Data
    ) {
        self.baseUrl = baseUrl
        self.tenantId = tenantId
        self.httpFn = httpFn
    }

    #if !os(Linux)
    /// Create a client using a URLSession with persistent cookie storage.
    ///
    /// Uses `HTTPCookieStorage.shared` which persists cookies to disk, so the
    /// session cookie survives app suspension or process termination (e.g., when
    /// the OS offloads the app during an extended issuance or presentation flow).
    public convenience init(baseUrl: String, tenantId: String = "default") {
        let config = URLSessionConfiguration.default
        config.httpCookieAcceptPolicy = .always
        config.httpCookieStorage = HTTPCookieStorage.shared
        let session = URLSession(configuration: config)

        self.init(baseUrl: baseUrl, tenantId: tenantId) { method, url, headers, body in
            var request = URLRequest(url: url)
            request.httpMethod = method
            request.httpBody = body
            for (key, value) in headers {
                request.setValue(value, forHTTPHeaderField: key)
            }
            let (data, response) = try await session.data(for: request)
            guard let httpResponse = response as? HTTPURLResponse,
                  (200..<300).contains(httpResponse.statusCode) else {
                let code = (response as? HTTPURLResponse)?.statusCode ?? 0
                let bodyStr = String(data: data, encoding: .utf8) ?? ""
                throw SirosError.backendApi(code: code, message: "AS request failed: \(code)", body: bodyStr)
            }
            return data
        }
    }
    #endif

    // MARK: - Passkey Login

    /// Begin a passkey login flow.
    ///
    /// - Parameter oidcIdToken: Optional OIDC ID token for pre-authenticated login.
    /// - Returns: Parsed challenge response with `challengeId` and `getOptions`.
    public func loginBegin(oidcIdToken: String? = nil) async throws -> [String: Any] {
        var headers = defaultHeaders()
        if let token = oidcIdToken {
            headers["Authorization"] = "Bearer \(token)"
        }
        let response = try await post(path: Self.pathLoginBegin, body: [:], headers: headers)
        return TaggedBinary.decode(response)
    }

    /// Finish a passkey login flow.
    ///
    /// - Parameters:
    ///   - challengeId: The challenge ID from loginBegin.
    ///   - credential: The serialized WebAuthn credential assertion.
    ///   - oidcIdToken: Optional OIDC ID token.
    /// - Returns: Login result with `uuid`, `displayName`, `tenantId`.
    public func loginFinish(
        challengeId: String,
        credential: [String: Any],
        oidcIdToken: String? = nil
    ) async throws -> LoginFinishResult {
        var headers = defaultHeaders()
        if let token = oidcIdToken {
            headers["Authorization"] = "Bearer \(token)"
        }
        let body: [String: Any] = [
            "challengeId": challengeId,
            "credential": credential,
        ]
        let response = try await post(path: Self.pathLoginFinish, body: body, headers: headers)
        let data = try JSONSerialization.data(withJSONObject: response)
        return try JSONDecoder().decode(LoginFinishResult.self, from: data)
    }

    // MARK: - Passkey Registration

    /// Begin a passkey registration flow.
    ///
    /// - Parameters:
    ///   - inviteCode: Optional invite code for gated registration.
    ///   - oidcIdToken: Optional OIDC ID token for pre-authenticated registration.
    /// - Returns: Parsed challenge response with `challengeId` and `createOptions`.
    public func registerBegin(
        inviteCode: String? = nil,
        oidcIdToken: String? = nil
    ) async throws -> [String: Any] {
        var headers = defaultHeaders()
        if let token = oidcIdToken {
            headers["Authorization"] = "Bearer \(token)"
        }
        var body: [String: Any] = ["tenantId": tenantId]
        if let code = inviteCode {
            body["inviteCode"] = code
        }
        let response = try await post(path: Self.pathRegisterBegin, body: body, headers: headers)
        return TaggedBinary.decode(response)
    }

    /// Finish a passkey registration flow.
    ///
    /// - Parameters:
    ///   - challengeId: The challenge ID from registerBegin.
    ///   - credential: The serialized WebAuthn credential attestation.
    ///   - displayName: Display name for the new user.
    ///   - privateData: Optional initial private data (encrypted keystore, as a string).
    ///   - oidcIdToken: Optional OIDC ID token.
    /// - Returns: Registration result with `uuid`, `displayName`, `tenantId`.
    public func registerFinish(
        challengeId: String,
        credential: [String: Any],
        displayName: String,
        privateData: String? = nil,
        oidcIdToken: String? = nil
    ) async throws -> RegisterFinishResult {
        var headers = defaultHeaders()
        if let token = oidcIdToken {
            headers["Authorization"] = "Bearer \(token)"
        }
        var body: [String: Any] = [
            "challengeId": challengeId,
            "displayName": displayName,
            "credential": credential,
        ]
        if let pd = privateData {
            body["privateData"] = pd
        }
        let response = try await post(path: Self.pathRegisterFinish, body: body, headers: headers)
        let data = try JSONSerialization.data(withJSONObject: response)
        return try JSONDecoder().decode(RegisterFinishResult.self, from: data)
    }

    // MARK: - Token Endpoint

    /// Request an access token from the AS token endpoint.
    /// Caches tokens and returns cached ones if not expired.
    ///
    /// - Parameters:
    ///   - aud: Target audience (e.g., "wallet-backend").
    ///   - tac: Token Access Control string (e.g., "rwlid").
    /// - Returns: Parsed `AccessToken` with claims.
    public func requestAccessToken(aud: String, tac: String? = nil) async throws -> AccessToken {
        let key = "\(tenantId)::\(aud)::\(tac ?? "")"

        // Use actor method to atomically check cache and claim the fetch.
        if let cached = await cache.getIfValid(key) {
            return cached
        }
        // The session this request belongs to; see `TokenCache.generation`.
        let generation = await cache.generation

        var body: [String: Any] = [
            "aud": aud,
            "tenant_id": tenantId,
        ]
        if let tac = tac {
            body["tac"] = tac
        }
        let response = try await post(
            path: Self.pathToken,
            body: body,
            headers: defaultHeaders()
        )
        let data = try JSONSerialization.data(withJSONObject: response)
        let tokenResponse = try JSONDecoder().decode(TokenResponse.self, from: data)
        let token = try AccessToken(jwt: tokenResponse.accessToken)

        await cache.set(key, token, generation: generation)

        return token
    }

    /// Request the pseudonymous engine token (engine-parity.md §8 G3): a real,
    /// authenticated session behind the mint, a fresh random pseudonym in the
    /// token - rotating per mint, so the traffic it carries attributes to the
    /// tenant, never to a person. The server caps the kind to `tac ⊆ "ri"`
    /// (the engine's two flow gates).
    ///
    /// - Parameters:
    ///   - aud: Target audience (`wallet-engine`).
    ///   - tac: Token Access Control string (defaults server-side to "ri").
    /// - Returns: Parsed `AccessToken` with claims.
    public func requestPseudonymousToken(aud: String, tac: String? = nil) async throws -> AccessToken {
        let key = "\(tenantId)::\(aud)::\(tac ?? "")::pseudonymous"

        if let cached = await cache.getIfValid(key) {
            return cached
        }
        // The session this request belongs to; see `TokenCache.generation`.
        let generation = await cache.generation

        var body: [String: Any] = [
            "aud": aud,
            "tenant_id": tenantId,
            "pseudonymous": true,
        ]
        if let tac = tac {
            body["tac"] = tac
        }
        let response = try await post(
            path: Self.pathToken,
            body: body,
            headers: defaultHeaders()
        )
        let data = try JSONSerialization.data(withJSONObject: response)
        let tokenResponse = try JSONDecoder().decode(TokenResponse.self, from: data)
        let token = try AccessToken(jwt: tokenResponse.accessToken)

        await cache.set(key, token, generation: generation)

        return token
    }

    /// Request an anonymous access token (no session cookie required).
    ///
    /// - Parameters:
    ///   - aud: Target audience (e.g., "wallet-backend").
    ///   - tac: Token Access Control string (e.g., "rl").
    /// - Returns: Parsed `AccessToken` with claims.
    public func requestAnonymousToken(aud: String, tac: String? = nil) async throws -> AccessToken {
        let key = "\(tenantId)::\(aud)::\(tac ?? "")::anonymous"

        if let cached = await cache.getIfValid(key) {
            return cached
        }
        // The session this request belongs to; see `TokenCache.generation`.
        let generation = await cache.generation

        var body: [String: Any] = [
            "aud": aud,
            "tenant_id": tenantId,
            "anonymous": true,
        ]
        if let tac = tac {
            body["tac"] = tac
        }
        let response = try await post(
            path: Self.pathToken,
            body: body,
            headers: defaultHeaders()
        )
        let data = try JSONSerialization.data(withJSONObject: response)
        let tokenResponse = try JSONDecoder().decode(TokenResponse.self, from: data)
        let token = try AccessToken(jwt: tokenResponse.accessToken)

        await cache.set(key, token, generation: generation)

        return token
    }

    // MARK: - Logout

    /// Drop every cached access token without touching the server session.
    ///
    /// `logout()` also clears the cache, but it ends the session first, so it
    /// is the wrong tool when the session must survive - after a wallet
    /// lifecycle cut-off the SDK re-logs in, and a token minted before the
    /// cut-off is refused with `401` even though it has not expired. Clearing
    /// here keeps the next `requestAccessToken` from serving that stale token
    /// out of cache.
    public func clearTokenCache() async {
        await cache.clear()
    }

    /// End the current session.
    public func logout() async throws {
        guard let url = URL(string: "\(baseUrl)\(Self.pathSession)") else {
            throw SirosError.auth(message: "Invalid URL")
        }
        _ = try await httpFn("DELETE", url, defaultHeaders(), nil)
        await cache.clear()
    }

    // MARK: - Private

    private func defaultHeaders() -> [String: String] {
        [
            "X-Token-Mode": "session",
            "X-Tenant-ID": tenantId,
        ]
    }

    private func post(
        path: String,
        body: [String: Any],
        headers: [String: String] = [:]
    ) async throws -> [String: Any] {
        guard let url = URL(string: "\(baseUrl)\(path)") else {
            throw SirosError.auth(message: "Invalid URL: \(baseUrl)\(path)")
        }
        var allHeaders = headers
        allHeaders["Content-Type"] = "application/json"
        let bodyData = try JSONSerialization.data(withJSONObject: body)
        // One retry on the transport-level failure — the Kotlin twin's fix
        // (siros-sdk-kotlin #472), the live finding of 2026-12-09: a delete
        // flow's first token mint failed with the request never reaching
        // the AS (the *.fly.dev DNS/TLS flake on the device's network; the
        // AS's logs carried no request at all), the retry seconds later
        // worked. THE INVARIANT: every POST this client makes to the AS is
        // idempotent (the token mints issue a fresh token per call; the
        // login steps are replayed by their callers anyway), so the retry
        // can never duplicate a side effect. THE BOUNDARY: the AS's own HTTP
        // error codes are NOT retried — the server answered, and the
        // session-dead family (the 401, handleAsTokenFailure's contract)
        // must surface immediately.
        let responseData: Data
        do {
            responseData = try await httpFn("POST", url, allHeaders, bodyData)
        } catch let error as SirosError {
            // An HTTP-status failure is the server's answer: never retried.
            throw error
        } catch {
            try await Task.sleep(nanoseconds: 250_000_000)
            do {
                responseData = try await httpFn("POST", url, allHeaders, bodyData)
            } catch {
                // The second transport failure surfaces — never swallowed.
                throw error
            }
        }
        guard let json = try JSONSerialization.jsonObject(with: responseData) as? [String: Any] else {
            throw SirosError.auth(message: "Invalid JSON response")
        }
        return json
    }
}

// MARK: - Token Cache

/// Actor-isolated cache for access tokens.
private actor TokenCache {
    private var tokens: [String: AccessToken] = [:]

    /// Bumped by every ``clear()``. A token minted before a clear belongs to
    /// the session that clear ended, so storing it afterwards would put a
    /// pre-cut-off token back in the cache for the session that replaced it -
    /// which is exactly what a lifecycle cut-off means to invalidate.
    /// Requesters capture this before their network call and hand it back to
    /// ``set(_:_:generation:)``.
    private(set) var generation = 0

    func get(_ key: String) -> AccessToken? { tokens[key] }

    /// Returns cached token if valid (not expired), otherwise nil.
    func getIfValid(_ key: String) -> AccessToken? {
        guard let token = tokens[key], !token.isExpired() else {
            tokens.removeValue(forKey: key)
            return nil
        }
        return token
    }

    /// Stores [token] only if the cache has not been cleared since
    /// [generation] was read. Returns false when the token was dropped.
    @discardableResult
    func set(_ key: String, _ token: AccessToken, generation: Int) -> Bool {
        guard generation == self.generation else { return false }
        tokens[key] = token
        return true
    }

    func clear() {
        tokens.removeAll()
        generation += 1
    }
}
