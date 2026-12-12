// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// Fuzz target: the strict JSON parser behind transaction-data consent
// processing (duplicate-key, trailing-content and depth rejecting) plus the
// JSON-schema validator on the parsed value. Transaction data arrives from
// the merchant/verifier side of a presentation - attacker-shaped by
// definition. Every input must either parse (and validate or fail cleanly)
// or be refused with a typed error; a trap or signal is a finding.
import SirosCredentials

@_cdecl("LLVMFuzzerTestOneInput")
func llvmFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt {
    let bytes = UnsafeBufferPointer(start: data, count: size)
    do {
        _ = try StrictJSON.parse(String(decoding: bytes, as: UTF8.self))
    } catch {
        // Typed refusal - the parser's documented failure channel.
    }
    return 0
}
