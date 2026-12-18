// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
@preconcurrency import SwiftCBOR

/// Bounds and validates attacker-supplied CBOR before SwiftCBOR decodes it.
/// SwiftCBOR traps on duplicate map keys and recurses without a depth limit;
/// both are typed refusals here. Map-key fingerprints are semantic (indefinite
/// and definite strings of the same content compare equal).
public enum SafeCbor {
    public static let maximumDepth = 16

    public static func decode(_ bytes: [UInt8]) throws -> CBOR? {
        guard !bytes.isEmpty else { return nil }
        var reader = Reader(bytes: bytes)
        _ = try reader.item(depth: 0)
        guard reader.offset == bytes.count else { throw MdocError.malformed("trailing CBOR data") }
        return try CBOR.decode(bytes)
    }

    private struct Reader {
        let bytes: [UInt8]
        var offset = 0

        mutating func byte() throws -> UInt8 {
            guard offset < bytes.count else { throw MdocError.malformed("truncated CBOR") }
            defer { offset += 1 }
            return bytes[offset]
        }

        mutating func take(_ count: UInt64) throws -> [UInt8] {
            guard let count = Int(exactly: count), count <= bytes.count - offset else {
                throw MdocError.malformed("truncated CBOR value")
            }
            defer { offset += count }
            return Array(bytes[offset..<(offset + count)])
        }

        mutating func argument(_ additional: UInt8) throws -> UInt64? {
            switch additional {
            case 0...23: return UInt64(additional)
            case 24: return UInt64(try byte())
            case 25: return try integer(bytes: 2)
            case 26: return try integer(bytes: 4)
            case 27: return try integer(bytes: 8)
            case 31: return nil
            default: throw MdocError.malformed("reserved CBOR additional information")
            }
        }

        mutating func integer(bytes count: Int) throws -> UInt64 {
            var value: UInt64 = 0
            for _ in 0..<count { value = (value << 8) | UInt64(try byte()) }
            return value
        }

        mutating func item(depth: Int) throws -> String {
            guard depth <= SafeCbor.maximumDepth else { throw MdocError.malformed("CBOR nesting is too deep") }
            let initial = try byte()
            let major = initial >> 5
            let additional = initial & 0x1f
            let argument = try self.argument(additional)

            switch major {
            case 0, 1:
                guard let argument else { throw MdocError.malformed("indefinite integer") }
                return "\(major):\(argument)"
            case 2, 3:
                return try "\(major):\(hex(string(major: major, argument: argument)))"
            case 4:
                var fingerprints: [String] = []
                if let argument {
                    for _ in 0..<argument { fingerprints.append(try item(depth: depth + 1)) }
                } else {
                    while try !finishIndefinite() { fingerprints.append(try item(depth: depth + 1)) }
                }
                return "4:[\(fingerprints.joined(separator: ","))]"
            case 5:
                var keys = Set<String>()
                var pairs: [String] = []
                if let argument {
                    for _ in 0..<argument { try pair(depth: depth + 1, keys: &keys, pairs: &pairs) }
                } else {
                    while try !finishIndefinite() { try pair(depth: depth + 1, keys: &keys, pairs: &pairs) }
                }
                return "5:{\(pairs.sorted().joined(separator: ","))}"
            case 6:
                guard let argument else { throw MdocError.malformed("indefinite tag") }
                return "6:\(argument):\(try item(depth: depth + 1))"
            case 7:
                guard additional != 31 else { throw MdocError.malformed("unexpected CBOR break") }
                return "7:\(additional):\(argument.map(String.init) ?? "")"
            default:
                throw MdocError.malformed("unknown CBOR major type")
            }
        }

        mutating func pair(depth: Int, keys: inout Set<String>, pairs: inout [String]) throws {
            let key = try item(depth: depth)
            guard keys.insert(key).inserted else { throw MdocError.malformed("duplicate CBOR map key") }
            let value = try item(depth: depth)
            pairs.append("\(key)=\(value)")
        }

        mutating func finishIndefinite() throws -> Bool {
            guard offset < bytes.count else { throw MdocError.malformed("unterminated indefinite CBOR item") }
            guard bytes[offset] == 0xff else { return false }
            offset += 1
            return true
        }

        mutating func string(major: UInt8, argument: UInt64?) throws -> [UInt8] {
            if let argument { return try take(argument) }
            var result: [UInt8] = []
            while true {
                if try finishIndefinite() { return result }
                let initial = try byte()
                guard initial >> 5 == major else { throw MdocError.malformed("mixed indefinite string chunks") }
                let additional = initial & 0x1f
                guard additional != 31 else { throw MdocError.malformed("nested indefinite string") }
                let length = try self.argument(additional)
                guard let length else { throw MdocError.malformed("nested indefinite string") }
                result += try take(length)
            }
        }

        func hex(_ bytes: [UInt8]) -> String {
            bytes.map { String(format: "%02x", $0) }.joined()
        }
    }
}
