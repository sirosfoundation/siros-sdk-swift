// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// Fuzz target: holder-side decryption of an untrusted issuer Credential
// Response JWE. The recipient is fixed; every other byte is attacker-shaped.
// A malformed response, a wrong key and authentication failure are all typed
// refusals. A trap, signal or hang is a finding.
import Foundation
import SirosCredentials
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

@_cdecl("LLVMFuzzerTestOneInput")
func llvmFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt {
    let input = Data(UnsafeBufferPointer(start: data, count: size))
    guard let compact = String(data: input, encoding: .utf8),
          let recipient = try? P256.KeyAgreement.PrivateKey(
              rawRepresentation: Data([
                  0x5e, 0xfb, 0x72, 0x79, 0x62, 0xae, 0x48, 0x10, 0x45, 0x92, 0x08, 0x5f, 0x21, 0x23, 0xe2, 0x3d,
                  0x11, 0x36, 0x1d, 0xf5, 0x6b, 0x95, 0x94, 0xaf, 0x4f, 0x64, 0x83, 0xa1, 0xf6, 0xd3, 0x29, 0xe7, 0x55,
              ])
          ) else { return 0 }
    do {
        _ = try CredentialResponseJwe.decrypt(compact, recipient: recipient)
    } catch {
        // Typed refusal - the decrypter's documented failure channel.
    }
    return 0
}
