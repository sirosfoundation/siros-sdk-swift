// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import SwiftUI
import UIKit

/// SIROS brand theme colors — adaptive for light and dark mode.
/// The mobile landing/navigation design supplies the brand and wallet-screen
/// colors. Adaptive surfaces retain the existing light/dark behavior.
enum SirosTheme {
    // Brand palette (the new mobile design's #1B4A8F and its supporting tones)
    static let brand = Color(red: 0.106, green: 0.290, blue: 0.561)           // #1B4A8F
    static let brandLight = Color(red: 0.239, green: 0.400, blue: 0.655)      // #3D66A7
    static let brandLighter = Color(red: 0.490, green: 0.573, blue: 0.706)    // #7D92B4
    static let brandDark = Color(red: 0.243, green: 0.376, blue: 0.596)       // #3E6098

    // Adaptive Surface/Background
    static let background = Color("SirosBackground", bundle: nil)
    static let surface = Color("SirosSurface", bundle: nil)
    static let surfaceVariant = Color("SirosSurfaceVariant", bundle: nil)

    // Adaptive On colors
    static let onSurface = Color("SirosOnSurface", bundle: nil)
    static let onSurfaceVariant = Color("SirosOnSurfaceVariant", bundle: nil)
    static let onPrimary = Color.white

    // Semantic
    static let error = Color(red: 0.933, green: 0.267, blue: 0.267)           // #EE4444
    // For outcomes that may resolve on their own - a suspended credential can
    // be reinstated, one that is not yet valid simply becomes valid - which
    // should not read as the same finality as `error`.
    static let warning = Color(red: 0.918, green: 0.588, blue: 0.129)         // #EA9621
    static let success = Color(red: 0.133, green: 0.694, blue: 0.298)         // #22B14C
    static let border = Color("SirosBorder", bundle: nil)

    // MARK: - Wallet design ("Mobile Landing & Navigation")
    //
    // Colours of the wallet's own screens: the header, the bottom bar, Home,
    // the menu and the screens they lead to. A credential card is drawn from
    // its registry design and reads none of these; every colour above this
    // mark is as it was.

    /// Page background of the designed screens.
    static let screenBackground = adaptive(light: 0xFFFFFF, dark: 0x131B29)
    /// Primary text (#0C0E11).
    static let ink = adaptive(light: 0x0C0E11, dark: 0xEEF0F3)
    /// Secondary text and unselected bar items: #69707D, a step darker than
    /// the design's #6E7582 so it reads at 4.7:1 on the alternate surface
    /// (the design's value reaches 4.4:1 there).
    static let secondaryText = adaptive(light: 0x69707D, dark: 0xB3BBC6)
    /// The alternate, faintly grey surface (#F8F9F9).
    static let altSurface = adaptive(light: 0xF8F9F9, dark: 0x1C2433)
    /// Card borders and rules (#E0E1E4).
    static let hairline = adaptive(light: 0xE0E1E4, dark: 0x333A48)
    /// Pale-blue icon tile and its icon (#E5EEFD / brand).
    static let iconTile = adaptive(light: 0xE5EEFD, dark: 0x24365A)
    static let iconTileContent = adaptive(light: 0x1B4587, dark: 0xC9D8F5)
    /// Grey icon tile of a Home prompt card (#EDEDEF).
    static let promptTile = adaptive(light: 0xEDEDEF, dark: 0x2A3244)
    /// Highlight of the current row in the menu (#E0E1E4).
    static let menuHighlight = adaptive(light: 0xE0E1E4, dark: 0x2A3244)
    /// The authentication (login/registration) card: the pre-login screen's
    /// white surface and its dark content color, FIXED in both modes - the
    /// branded pre-login page keeps its white card and #172033 ink when the
    /// device is dark, exactly as the Kotlin login card does
    /// (`Card(containerColor = Color.White)` with
    /// `LocalContentColor provides Color(0xFF172033)`). The registration
    /// field's input, label, cursor and counter draw in `authCardInk` -
    /// never in the system text-field defaults, which in dark mode put a
    /// dark system field with white text on this card (Kotlin 0.32.1 #504's
    /// registration-field contrast fix, mirrored).
    static let authCardSurface = Color.white
    static let authCardInk = Color(red: 0.090, green: 0.125, blue: 0.200)  // #172033
    /// The authentication card's field outline - the Kotlin field's
    /// Material outline, read against the fixed white surface.
    static let authCardFieldBorder = Color(red: 0xD1 / 255, green: 0xD5 / 255, blue: 0xDB / 255)  // #D1D5DB
    /// A rule INSIDE the fixed-white auth card (Kotlin's `HorizontalDivider`
    /// outline #E0E1E4): fixed light, since the card's surface is fixed
    /// white even in dark mode - the system separator would all but
    /// disappear there.
    static let authCardRule = Color(red: 0xE0 / 255, green: 0xE1 / 255, blue: 0xE4 / 255)  // #E0E1E4
    /// Brand-coloured text and icons on a page background.
    static let brandOnPage = adaptive(light: 0x1B4A8F, dark: 0x9DB8EC)
    /// Amber icon, banner and text from the new mobile design.
    static let attention = Color(red: 0.961, green: 0.757, blue: 0.298) // #F5C14C
    static let attentionSurface = Color(red: 1, green: 0.831, blue: 0.475) // #FFD479
    static let attentionInk = Color(red: 0.090, green: 0.125, blue: 0.200) // #172033
    static let credentialPlaceholder = Color(red: 0.863, green: 0.937, blue: 0.937) // #DCEFEF
    /// The Scan QR button at the centre of the white bottom bar.
    static let scanButton = Color(red: 0.106, green: 0.290, blue: 0.561) // #1B4A8F
    static let onScanButton = Color.white

    /// Horizontal page margin and corner radius shared by the designed screens.
    static let screenMargin: CGFloat = 24
    static let cardCorner: CGFloat = 16

    private static func adaptive(light: UInt32, dark: UInt32) -> Color {
        Color(uiColor: UIColor { traits in
            let rgb = traits.userInterfaceStyle == .dark ? dark : light
            return UIColor(
                red: CGFloat((rgb >> 16) & 0xFF) / 255,
                green: CGFloat((rgb >> 8) & 0xFF) / 255,
                blue: CGFloat(rgb & 0xFF) / 255,
                alpha: 1
            )
        })
    }
}
