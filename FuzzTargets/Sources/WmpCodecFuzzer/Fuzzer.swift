// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
// Fuzz target: the WMP wire codec (JSON-RPC 2.0 over WebSocket/SSE - bytes
// that arrive from the network, so attacker-shaped by definition). All
// three decode paths are driven per input. Every input must either decode
// or be refused with a typed error; a trap or signal is a finding.
import Foundation
import SirosTransport

@_cdecl("LLVMFuzzerTestOneInput")
func llvmFuzzerTestOneInput(_ data: UnsafePointer<UInt8>, _ size: Int) -> CInt {
    let bytes = [UInt8](UnsafeBufferPointer(start: data, count: size))
    let codec = WmpCodec()
    do {
        _ = try codec.decodeMessage(Data(bytes))
    } catch {
        // Typed refusal - the codec's documented failure channel.
    }
    do {
        _ = try codec.decodeRequest(Data(bytes))
    } catch {
        // Typed refusal.
    }
    do {
        _ = try codec.decodeResponse(Data(bytes))
    } catch {
        // Typed refusal.
    }
    return 0
}
