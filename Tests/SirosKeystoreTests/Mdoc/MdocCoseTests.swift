// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation
import XCTest
@preconcurrency import SwiftCBOR
@testable import SirosKeystore

#if canImport(CryptoKit)
import CryptoKit
#endif

/// Round-trips `MdocCose.sign1Detached`/`MdocCose.verify1` against a real
/// ECDSA P-256 key pair. Ported from the Kotlin SDK's `MdocCoseTest.kt`.
///
/// Unlike the Kotlin/JDK port, no raw<->DER signature conversion test
/// scaffolding is needed - CryptoKit's `ECDSASignature.rawRepresentation`
/// already matches the COSE/JOSE wire format directly.
final class MdocCoseTests: XCTestCase {

    /// sirosfoundation/siros-sdk-swift#331: an unknown algorithm used to be
    /// written as ES256 (-7). It must be refused before anything is signed.
    func testSign1Detached_refusesAnUnknownAlgorithm_withoutSigning() async {
        for algorithm in ["RS256", "ML-DSA-44", "", "ES256K"] {
            let signed = SignCounter()
            do {
                _ = try await MdocCose.sign1Detached(algorithm: algorithm, payload: [1, 2, 3]) { _ in
                    await signed.increment()
                    return [UInt8](repeating: 0, count: 64)
                }
                XCTFail("\(algorithm) was mapped to a COSE alg")
            } catch KeystoreError.invalidParameter(let message) {
                XCTAssertTrue(message.hasSuffix(": \(algorithm)"), message)
            } catch {
                XCTFail("unexpected error \(error)")
            }
            let count = await signed.count
            XCTAssertEqual(count, 0, "\(algorithm) reached the signer")
        }
    }

    func testSign1Detached_writesTheCoseAlgOfEachKnownAlgorithm() async throws {
        let expected: [(String, CBOR)] = [
            ("ES256", .negativeInt(6)), // -7
            ("ES384", .negativeInt(34)), // -35
            ("ES512", .negativeInt(35)), // -36
            ("EdDSA", .negativeInt(7)), // -8
        ]
        for (algorithm, alg) in expected {
            let sign1 = try await MdocCose.sign1Detached(algorithm: algorithm, payload: [1]) { _ in [0] }
            guard case .array(let arr) = sign1, case .byteString(let protectedBytes) = arr[0],
                  let protected = try CBOR.decode(protectedBytes) else {
                return XCTFail("not a COSE_Sign1")
            }
            XCTAssertEqual(protected[.unsignedInt(1)], alg, algorithm)
        }
    }

    #if canImport(CryptoKit)
    func testVerify1_acceptsASignatureProducedBySign1Detached() async throws {
        let keyPair = P256.Signing.PrivateKey()
        let payload = Array("ReaderAuthentication test payload".utf8)

        let sign1 = try await MdocCose.sign1Detached(algorithm: "ES256", payload: payload) { toBeSigned in
            let signature = try keyPair.signature(for: Data(toBeSigned))
            return Array(signature.rawRepresentation)
        }

        let publicKeyX963 = Array(keyPair.publicKey.x963Representation)
        XCTAssertTrue(MdocCose.verify1(sign1, payload: payload, publicKeyX963: publicKeyX963))
    }

    func testVerify1_rejectsATamperedPayload() async throws {
        let keyPair = P256.Signing.PrivateKey()
        let payload = Array("ReaderAuthentication test payload".utf8)

        let sign1 = try await MdocCose.sign1Detached(algorithm: "ES256", payload: payload) { toBeSigned in
            let signature = try keyPair.signature(for: Data(toBeSigned))
            return Array(signature.rawRepresentation)
        }

        let tamperedPayload = Array("different payload entirely".utf8)
        let publicKeyX963 = Array(keyPair.publicKey.x963Representation)
        XCTAssertFalse(MdocCose.verify1(sign1, payload: tamperedPayload, publicKeyX963: publicKeyX963))
    }

    func testVerify1_rejectsASignatureFromTheWrongKey() async throws {
        let signingKeyPair = P256.Signing.PrivateKey()
        let otherKeyPair = P256.Signing.PrivateKey()
        let payload = Array("ReaderAuthentication test payload".utf8)

        let sign1 = try await MdocCose.sign1Detached(algorithm: "ES256", payload: payload) { toBeSigned in
            let signature = try signingKeyPair.signature(for: Data(toBeSigned))
            return Array(signature.rawRepresentation)
        }

        let otherPublicKeyX963 = Array(otherKeyPair.publicKey.x963Representation)
        XCTAssertFalse(MdocCose.verify1(sign1, payload: payload, publicKeyX963: otherPublicKeyX963))
    }
    #endif
}

private actor SignCounter {
    private(set) var count = 0
    func increment() { count += 1 }
}

