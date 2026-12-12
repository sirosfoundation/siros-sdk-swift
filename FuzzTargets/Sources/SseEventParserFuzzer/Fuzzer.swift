// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// Fuzz target: the incremental `text/event-stream` parser - the SSE wire
// feed of WMP engine events (SSE data can carry secrets, which is why this
// parser is deliberately pure and testable off-Apple). The input is split
// into lines and fed through the parser's line protocol, which is the shape
// the real transport drives. Every line must either yield an event or be
// buffered/refused cleanly; a trap or signal is a finding.
import SirosTransport

@_cdecl("LLVMFuzzerTestOneInput")
func llvmFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt {
    let bytes = UnsafeBufferPointer(start: data, count: size)
    let text = String(decoding: bytes, as: UTF8.self)
    var parser = SseEventParser()
    parser.beginResponse()
    for line in text.split(separator: "\n", omittingEmptySubsequences: false) {
        _ = parser.feed(line: String(line))
    }
    return 0
}
