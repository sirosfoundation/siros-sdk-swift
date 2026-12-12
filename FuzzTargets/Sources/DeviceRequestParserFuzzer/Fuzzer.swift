// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// Fuzz target: the ISO 18013-5 §8.3.2 `DeviceRequest` parser - holder-side
// ingestion of the reader's request, decrypted from an incoming proximity
// `SessionEstablishment`/`SessionData` message. Reader-produced bytes,
// attacker-shaped by definition. Every input must either parse or be refused
// with a typed error; a trap or signal is a finding.
import SirosKeystore

@_cdecl("LLVMFuzzerTestOneInput")
func llvmFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt {
    let bytes = [UInt8](UnsafeBufferPointer(start: data, count: size))
    do {
        _ = try DeviceRequestParser.parse(bytes)
    } catch {
        // Typed refusal - the parser's documented failure channel.
    }
    return 0
}
