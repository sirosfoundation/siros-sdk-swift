// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// Fuzz target: the stored mdoc credential parser - holder-side ingestion of
// issuer-produced credential bytes (the `documents[]` envelope or a bare
// `IssuerSigned` structure). Every input must either parse or be refused
// with a typed error; a trap or signal is a finding.
import SirosCredentials

@_cdecl("LLVMFuzzerTestOneInput")
func llvmFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt {
    let bytes = [UInt8](UnsafeBufferPointer(start: data, count: size))
    do {
        _ = try MdocCbor.parseStoredCredential(bytes)
    } catch {
        // Typed refusal - the parser's documented failure channel.
    }
    return 0
}
