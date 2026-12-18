// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import SwiftUI
import UIKit

/// A hosting controller with an explicitly updateable status-bar style.
/// SwiftUI has no per-view status-bar modifier outside a navigation bar.
private final class StatusBarHostingController<Content: View>: UIHostingController<Content> {
    var style: UIStatusBarStyle = .default {
        didSet { setNeedsStatusBarAppearanceUpdate() }
    }

    override var preferredStatusBarStyle: UIStatusBarStyle { style }
}

/// Installs a real UIKit status-bar style at the app root. Home uses
/// `.lightContent` over its brand-blue header; every other screen uses
/// `.default`, preserving the system light/dark appearance behaviour.
struct StatusBarContainer<Content: View>: UIViewControllerRepresentable {
    let style: UIStatusBarStyle
    let content: Content

    init(style: UIStatusBarStyle, @ViewBuilder content: () -> Content) {
        self.style = style
        self.content = content()
    }

    func makeUIViewController(context: Context) -> StatusBarHostingController<Content> {
        let controller = StatusBarHostingController(rootView: content)
        controller.style = style
        return controller
    }

    func updateUIViewController(_ controller: StatusBarHostingController<Content>, context: Context) {
        controller.rootView = content
        controller.style = style
    }
}
