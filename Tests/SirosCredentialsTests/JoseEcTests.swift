// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import XCTest
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
@testable import SirosCredentials

final class JoseEcTests: XCTestCase {

    private func hex(_ s: String) -> Data {
        var bytes = [UInt8]()
        var index = s.startIndex
        while index < s.endIndex {
            let next = s.index(index, offsetBy: 2)
            bytes.append(UInt8(s[index..<next], radix: 16)!)
            index = next
        }
        return Data(bytes)
    }

    /// RFC 6979 A.2.6: the NIST P-384 key pair.
    private var rfc6979P384PublicKey: Data {
        hex("04"
            + "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13"
            + "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720")
    }

    /// RFC 6979 A.2.6, SHA-384: (message, r || s). An ES384 JWS signature is exactly this raw `r || s` (RFC 7518 §3.4).
    private var rfc6979Es384: [(String, Data)] {
        [
            ("sample", hex("94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46"
                           + "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8")),
            ("test", hex("8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB"
                         + "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5")),
        ]
    }

    func testRfc6979P384VectorsVerifyAsEs384() throws {
        for (message, signature) in rfc6979Es384 {
            XCTAssertEqual(signature.count, 96)
            XCTAssertTrue(try JoseEcdsa.verify(
                alg: "ES384", publicKeyX963: rfc6979P384PublicKey, signature: signature, signingInput: Data(message.utf8)
            ), message)
            XCTAssertFalse(try JoseEcdsa.verify(
                alg: "ES384", publicKeyX963: rfc6979P384PublicKey, signature: signature, signingInput: Data((message + "!").utf8)
            ), message)
        }
    }

    func testAP384SignatureNeverVerifiesAsEs256() throws {
        let (message, signature) = rfc6979Es384[0]
        XCTAssertFalse(try JoseEcdsa.verify(
            alg: "ES256", publicKeyX963: rfc6979P384PublicKey, signature: signature, signingInput: Data(message.utf8)
        ))
    }

    func testAnUnsupportedOrMissingAlgorithmIsRefused() {
        for alg in ["ES512", "EdDSA", "RS256", "ML-DSA-44", "none", nil] {
            XCTAssertThrowsError(try JoseEcdsa.verify(
                alg: alg, publicKeyX963: rfc6979P384PublicKey, signature: Data(count: 96), signingInput: Data()
            )) { XCTAssertEqual($0 as? JoseEcError, .unsupportedAlgorithm(alg ?? "<missing>")) }
        }
    }

    func testX963FromJwkChecksCurveAndWidth() {
        let point = rfc6979P384PublicKey
        let jwk: [String: Any] = [
            "kty": "EC", "crv": "P-384",
            "x": JoseEcdsa.base64UrlEncode(point[1..<49]), "y": JoseEcdsa.base64UrlEncode(point[49..<97]),
        ]
        XCTAssertEqual(JoseEcdsa.x963(fromJwk: jwk, curve: .p384), point)
        XCTAssertNil(JoseEcdsa.x963(fromJwk: jwk, curve: .p256))
        var mislabelled = jwk
        mislabelled["crv"] = "P-256"
        XCTAssertNil(JoseEcdsa.x963(fromJwk: mislabelled, curve: .p256))
        XCTAssertEqual(JoseEcCurve(x963PointLength: 97), .p384)
        XCTAssertEqual(JoseEcCurve(x963PointLength: 65), .p256)
        XCTAssertNil(JoseEcCurve(x963PointLength: 133))
        XCTAssertNil(JoseEcCurve(jwsAlgorithm: "ES512"))
        XCTAssertNil(JoseEcCurve(jwkCrv: "P-521"))
    }

    func testEcdhAgreesOnTheRecipientsCurve() throws {
        for curve in JoseEcCurve.allCases {
            let recipient = JoseEcdhPrivateKey(curve: curve)
            let agreement = try JoseEcdh.agree(withRecipient: recipient.publicJwk)
            XCTAssertEqual(agreement.curve, curve)
            XCTAssertEqual(agreement.epk["crv"], curve.jwkCrv)
            let epk = try XCTUnwrap(JoseEcdsa.x963(fromJwk: agreement.epk, curve: curve))
            XCTAssertEqual(try recipient.sharedSecret(withEphemeralX963: epk), agreement.sharedSecret)
        }
    }

    func testEcdhRefusesAnUnsupportedCurve() {
        let p521: [String: Any] = ["kty": "EC", "crv": "P-521", "x": "AA", "y": "AA"]
        XCTAssertThrowsError(try JoseEcdh.agree(withRecipient: p521))
        XCTAssertThrowsError(try JoseEcdh.agree(withRecipient: ["kty": "OKP", "crv": "X25519", "x": "AA"]))
    }
}
