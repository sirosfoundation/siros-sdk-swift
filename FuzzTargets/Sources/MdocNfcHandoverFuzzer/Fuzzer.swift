// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// Fuzz target: the NFC Handover Select parser - verifier-side ingestion of
// raw NDEF bytes read off an NFC Type 4 tag during proximity engagement
// (ISO 18013-5 §7.1). Every input must either parse or be refused with the
// parser's typed error; a trap or signal is a finding. Also exercises
// StrictCBOR and the NDEF record walk through their production entry point.
import SirosVerifier

@_cdecl("LLVMFuzzerTestOneInput")
func llvmFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt {
    let bytes = [UInt8](UnsafeBufferPointer(start: data, count: size))
    do {
        _ = try MdocNfcHandoverParser.parse(bytes)
    } catch {
        // Typed refusal - the parser's documented failure channel.
    }
    return 0
}
