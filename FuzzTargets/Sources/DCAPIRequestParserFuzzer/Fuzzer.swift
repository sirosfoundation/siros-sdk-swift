// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// Fuzz target: the Digital Credentials API request parser - wallet-side
// ingestion of the merchant/verifier's W3C DC-API OpenID4VP request,
// including the signed/multisigned JWS (JAR) variants with `x5c`/`jwk` key
// material. The single hottest untrusted-input surface in the wallet: this
// is the request that decides which credentials get disclosed. Every input
// must either parse (signature verification included - failing closed on
// bad keys/signatures) or be refused with a typed error; a trap or signal is
// a finding.
import Foundation
import SirosWallet

@_cdecl("LLVMFuzzerTestOneInput")
func llvmFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt {
    let bytes = UnsafeBufferPointer(start: data, count: size)
    let exercise = {
        do {
            _ = try DCAPIRequestParser.parse(String(decoding: bytes, as: UTF8.self))
        } catch {
            // Typed refusal - the parser's documented failure channel (a
            // signature that fails verification refuses here too, which is the
            // fail-closed behavior we want).
        }
    }
    // JSONSerialization autoreleases its errors on Apple platforms. Drain
    // them per input; without this pool millions of rejected inputs grow the
    // process until libFuzzer reports an out-of-memory finding.
    #if canImport(ObjectiveC)
    autoreleasepool(invoking: exercise)
    #else
    exercise()
    #endif
    return 0
}
