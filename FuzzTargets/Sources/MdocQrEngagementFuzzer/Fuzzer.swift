// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// Fuzz target: the `mdoc:` QR engagement parser - verifier-side ingestion of
// an untrusted QR string (ISO 18013-5 DeviceEngagement). Every input must
// either parse or be refused with the parser's typed error; a trap
// (precondition failure, force unwrap, array OOB) or signal crashes the
// process, which libFuzzer records as a finding.
//
// This also exercises StrictCBOR (the internal hand-written bounded CBOR
// reader) through its only production entry points.
import SirosVerifier

@_cdecl("LLVMFuzzerTestOneInput")
func llvmFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt {
    let bytes = UnsafeBufferPointer(start: data, count: size)
    // UTF-8 with replacement - the same decoding a QR scanner produces from
    // malformed payloads (and the Kotlin twin harness's Charsets.UTF_8).
    let mdocUri = String(decoding: bytes, as: UTF8.self)
    do {
        _ = try MdocQrEngagement.parse(mdocUri)
    } catch {
        // Typed refusal - the parser's documented failure channel.
    }
    return 0
}
