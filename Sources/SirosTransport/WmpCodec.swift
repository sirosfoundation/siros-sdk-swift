// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// JSON-RPC 2.0 codec for WMP messages.
/// Handles serialization/deserialization and message ID generation.
public final class WmpCodec: Sendable {
    /// Hard receive bound for one JSON-RPC message (1 MiB).
    public static let maximumMessageBytes = 1024 * 1024

    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public init() {
        self.encoder = JSONEncoder()
        self.decoder = JSONDecoder()
    }

    /// Encode a JSON-RPC request. If `id` is nil, generates a UUID.
    /// Pass `id: nil` explicitly (with `omitId: true`) for notifications.
    public func encodeRequest(
        method: String,
        params: [String: AnyCodable]? = nil,
        id: String? = UUID().uuidString,
        omitId: Bool = false
    ) throws -> Data {
        let request = JsonRpcRequest(
            id: omitId ? nil : id,
            method: method,
            params: params
        )
        return try encoder.encode(request)
    }

    /// Encode a JSON-RPC notification (request with no id).
    public func encodeNotification(method: String, params: [String: AnyCodable]? = nil) throws -> Data {
        return try encodeRequest(method: method, params: params, id: nil, omitId: true)
    }

    /// Encode a JSON-RPC success response.
    public func encodeResponse(id: String, result: [String: AnyCodable]?) throws -> Data {
        let response = JsonRpcResponse(id: id, result: result, error: nil)
        return try encoder.encode(response)
    }

    /// Encode a JSON-RPC error response.
    ///
    /// `data` carries the error's structured member when it has one (WMP Core
    /// Section 3.8.1's `{"unsupported": …}`, a flow error's `reason`): it
    /// names a member or a rule, never a value from the request.
    public func encodeErrorResponse(id: String, code: Int, message: String, data: AnyCodable? = nil) throws -> Data {
        let response = JsonRpcResponse(id: id, result: nil, error: JsonRpcError(code: code, message: message, data: data))
        return try encoder.encode(response)
    }

    /// Decode a JSON-RPC response.
    public func decodeResponse(_ data: Data) throws -> JsonRpcResponse {
        guard data.count <= Self.maximumMessageBytes else { throw WmpCodecError.messageTooLarge }
        return try decoder.decode(JsonRpcResponse.self, from: data)
    }

    /// Decode a JSON-RPC request.
    public func decodeRequest(_ data: Data) throws -> JsonRpcRequest {
        guard data.count <= Self.maximumMessageBytes else { throw WmpCodecError.messageTooLarge }
        return try decoder.decode(JsonRpcRequest.self, from: data)
    }

    /// Discriminate an incoming message into Request, Notification, or Response.
    public func decodeMessage(_ data: Data) throws -> WmpMessage {
        guard data.count <= Self.maximumMessageBytes else { throw WmpCodecError.messageTooLarge }
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw WmpCodecError.invalidJSON
        }

        if json["method"] != nil {
            let request = try decoder.decode(JsonRpcRequest.self, from: data)
            if request.id != nil {
                return .request(request)
            } else {
                return .notification(request)
            }
        } else {
            let response = try decoder.decode(JsonRpcResponse.self, from: data)
            return .response(response)
        }
    }

    /// Encode a typed params value into a dictionary for inclusion in a request.
    public func encodeParams<T: Encodable>(_ value: T) throws -> [String: AnyCodable] {
        let data = try encoder.encode(value)
        return try decoder.decode([String: AnyCodable].self, from: data)
    }
}

/// Discriminated union of incoming WMP messages.
public enum WmpMessage: Sendable {
    case request(JsonRpcRequest)
    case notification(JsonRpcRequest)
    case response(JsonRpcResponse)
}

/// Errors from the WMP codec.
public enum WmpCodecError: Error, Sendable {
    case invalidJSON
    case messageTooLarge
}

extension WmpCodecError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .invalidJSON: return "Invalid JSON in WMP message"
        case .messageTooLarge: return "WMP message exceeds the receive limit"
        }
    }
}
