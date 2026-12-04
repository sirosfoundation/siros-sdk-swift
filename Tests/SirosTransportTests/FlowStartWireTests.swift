// Copyright 2026 SIROS Foundation. BSD 2-Clause License.
import Foundation
import SirosTransport
import Testing

/// The flow_start on the wire — the Kotlin twin's guard (the
/// flow_start-rejection report, 2026-12-04): the 0.26.2 regression sent
/// `"state": null, "iss": null` on every FIRST flow_start because the
/// encoder wrote the null defaults out, and go-wallet-backend's RFC 9207
/// issuer parse rejects a present null iss. Swift's synthesized Codable
/// omits nil optionals (`encodeIfPresent`), so the wire was never
/// affected — this test pins that guarantee against a future custom
/// encoder or a non-optional default: the first flow_start carries NO
/// state/iss keys; the stateless resume carries both with the redirect's
/// real values.
@Suite struct FlowStartWireTests {
    private func encode(_ message: FlowStartMessage) throws -> [String: Any] {
        let data = try JSONEncoder().encode(message)
        return try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
    }

    @Test func theFirstFlowStartCarriesNoStateAndNoIssKeys() throws {
        let wire = try encode(
            FlowStartMessage(
                protocol: "oid4vci",
                credentialOfferUri: "https://issuer.example.com/offer.json"
            )
        )
        #expect(wire["type"] as? String == "flow_start")
        #expect(wire["credential_offer_uri"] as? String != nil)
        // The regression's exact shape: the null fields MUST NOT be
        // written, present-but-null least of all.
        #expect(wire["state"] == nil, "the first flow_start writes no state key: \(wire)")
        #expect(wire["iss"] == nil, "the first flow_start writes no iss key: \(wire)")
    }

    @Test func theStatelessResumeCarriesBothWithTheRedirectsRealValues() throws {
        let wire = try encode(
            FlowStartMessage(
                protocol: "oid4vci",
                authCode: "auth-code-xyz",
                state: "state-from-url",
                iss: "https://issuer.example.com-as"
            )
        )
        // The resume MUST carry both (the 3-Dec state-mismatch fix): the
        // backend compares the state against the original transaction's
        // and requires the iss when the AS demands it.
        #expect(wire["state"] as? String == "state-from-url")
        #expect(wire["iss"] as? String == "https://issuer.example.com-as")
    }
}
