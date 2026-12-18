// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import SwiftUI

/// The §14.2 completion gate (verifier-core #136's contract, the SDK's
/// `onPresentationResponseCode` relay): a gated presentation's answer
/// carried a one-time code, and the code must reach the STARTING browser
/// out-of-band. A QR-scanned presentation's starting browser is on
/// ANOTHER device - the wallet's own open collects nothing (the flow
/// cookie is there, not here) - so the sheet shows the code as text and
/// the completion URL as a QR for the other screen to scan. The open
/// button stays for the same-device case (an in-app started flow whose
/// browser sits on this phone).
struct ResponseCodeSheet: View {
    let gate: WalletViewModel.PresentationGate
    let onDismiss: () -> Void

    var body: some View {
        VStack(spacing: 16) {
            Text(localizedString("flow.responseCode.title"))
                .font(.headline)
            Text(localizedString("flow.responseCode.explainer"))
                .font(.subheadline)
                .multilineTextAlignment(.center)
                .padding(.horizontal)
            Text(gate.code)
                .font(.system(.title, design: .monospaced))
                .lineLimit(2)
                .minimumScaleFactor(0.4)
                .padding(.horizontal)
            if let uri = gate.redirectUri {
                Text(localizedString("flow.responseCode.scanHint"))
                    .font(.caption)
                if let image = QrCodeGenerator.generate(uri, sizePx: 600) {
                    Image(uiImage: image)
                        .interpolation(.none)
                        .resizable()
                        .scaledToFit()
                        .frame(maxWidth: 280)
                        .accessibilityLabel(Text(localizedString("flow.responseCode.qrDescription")))
                }
                Button(localizedString("flow.responseCode.openHere")) {
                    // The same-device case: this phone IS the starting
                    // browser's device, so the open collects the gate.
                    if let url = URL(string: uri) {
                        #if canImport(UIKit)
                        UIApplication.shared.open(url)
                        #endif
                    }
                    onDismiss()
                }
                .buttonStyle(.bordered)
            }
            Button(localizedString("common.done")) { onDismiss() }
                .buttonStyle(.borderedProminent)
        }
        .padding()
        .interactiveDismissDisabled()
    }
}
