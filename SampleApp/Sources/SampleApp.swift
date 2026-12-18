// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import SwiftUI
import UIKit
import SirosWallet

@main
struct SirosSampleApp: App {
    @StateObject private var viewModel = WalletViewModel()
    @StateObject private var verifierViewModel = VerifierViewModel()
    /// The user's appearance choice (Settings); `system` follows the device.
    @AppStorage(ThemeMode.storageKey) private var themeMode = ThemeMode.system.rawValue

    init() {
        #if DEBUG
        // iOS cannot merge an SDK's Info.plist needs into the host app the
        // way Android merges manifests, so the SDK states them and this
        // checks the bundle against that list. Anything reported here is a
        // feature that will fail at runtime, not at build time.
        for finding in HostAppRequirements.audit(callbackScheme: "siros-sample") {
            print("HostAppRequirements: \(finding)")
        }
        #endif
    }

    private var statusBarStyle: UIStatusBarStyle {
        viewModel.homeBrandHeaderVisible && !verifierViewModel.isPresented ? .lightContent : .default
    }

    var body: some Scene {
        WindowGroup {
            StatusBarContainer(style: statusBarStyle) {
                ContentView()
            }
            .environmentObject(viewModel)
            .environmentObject(verifierViewModel)
            .onOpenURL { url in
                viewModel.handleDeepLink(url)
            }
            .tint(SirosTheme.brand)
            .preferredColorScheme(ThemeMode.fromStored(themeMode).colorScheme)
        }
    }
}
