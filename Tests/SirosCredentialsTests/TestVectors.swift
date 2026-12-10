// Copyright 2026 SIROS Foundation. BSD 2-Clause License.

import Foundation

/// The published key vectors the generic-key tests pin against (#341) —
/// one place, so the long member values are transcribed exactly once.
///
/// Every value here is from a published RFC example (or derived from one
/// with an independent tool, noted per member), never from a run of this
/// SDK's own code.
enum TestVectors {

    /// RFC 8037 §A.2's Ed25519 public JWK (§A.3 publishes its
    /// thumbprint).
    static let ed25519Jwk: [String: String] = [
        "kty": "OKP",
        "crv": "Ed25519",
        "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    ]

    /// RFC 8037 §A.3's published thumbprint of ``ed25519Jwk``.
    static let ed25519Thumbprint = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"

    /// RFC 8032 §7.4's first Ed448 test vector's public key (the blank
    /// message's 57-octet key) as the OKP JWK it takes (RFC 8037 §2).
    /// The base64url is derived from the RFC's published hex with an
    /// independent tool.
    static let ed448Jwk: [String: String] = [
        "kty": "OKP",
        "crv": "Ed448",
        "x": "X9dEm1m0Yf0s54fsYWrUah2hNCSFpw4fig6nXYDpZ3jt8SR2m0bHBhvWeD3x5Q9s0foavq_oJWGA",
    ]

    /// The thumbprint of ``ed448Jwk``, computed by hand over its
    /// canonical form with an independent tool (sha256sum + base64url) —
    /// the same anchoring wallet-core #353 used for its Ed448 digest.
    static let ed448Thumbprint = "zQstisLFDWZb-FiVsZl6490ATVgxw_63L-xYldKyuUY"

    /// RFC 9964 §A.1's all-zeros-seed ML-DSA-44 worked example, as the
    /// AKP JWK: `pub` is built from the appendix's own `raw_public_key`
    /// hex (1,312 bytes, the parameter set's public-key size in §5
    /// Table 1) because the appendix's JWK display truncates it — the
    /// published `kid` below is the oracle that proves the transcription
    /// (the same pin wmp-js #64 carries).
    static let mlDsa44Jwk: [String: String] = [
        "kty": "AKP",
        "alg": "ML-DSA-44",
        "pub": ""
            + "unH59k4RuutY-pxvu24U5h8YZD2rSVtHU5qRZsoBmBMcRPgmu9VuNOVdteXi1zNIXjnqJg_GAAxepLqA00Vc3lO0bzRIKu39VFD8"
            + "Lhuk8l0V-cFEJC-zm7UihxiQMMUEmOFxe3x1ixkKZ0jqmqP3rKryx8tSbtcXyfea64QhT6XNje2SoMP6FViBDxLHBQo2dwjRls0k"
            + "5a-XSQSu2OTOiHLoaWsLe8pQ5FLNfTDqmkrawDEdZyxr3oSWJAsHQxRjcIiVzZuvwxYy1zl2STiP2vy_fTBaPemkleynQzqPg7oP"
            + "CyXEE8bjnJbrfWkbNNN8438e6tHPIX4l7zTuzz98YPhLjt_d6EBdT4MldsYe-Y4KLyjaGHcAlTkk9oa5RhRwW89T0z_t1DSO3dvf"
            + "KLUGXh8gd1BD6Fz5MfgpF5NjoafnQEqDjsAAhrCXY4b-Y3yYJEdX4_dp3dRGdHG_rWcPmgX4JG7lCnser4f8QGnDriqiAzJYEXeS"
            + "8LzUngg_0bx0lqv_KcyU5IaLISFO0xZSU5mmEPvdSoDnyAcV8pV44qhLtAvd29n0ehG259oRihtljTWeiu9V60a1N2tbZVl5mEqS"
            + "K-6_xZvNYA1TCdzNctvweH24unV7U3wer9XA9Q6kvJWDVJ4oKaQsKMrCSMlteBJMRxWbGK7ddUq6F7GdQw-3j2M-qdJvVKm9UPjY"
            + "9rc1lPgol25-oJxTu7nxGlbJUH-4m5pevAN6NyZ6lfhbjWTKlxkrEKZvQXs_Yf6cpXEwpI_ZJeriq1UC1XHIpRkDwdOY9MH3an4R"
            + "dDl2r9vGl_IwlKPNdh_5aF3jLgn7PCit1FNJAwC8fIncAXgAlgcXIpRXdfJk4bBiO89GGccSyDh2EgXYdpG3XvNgGWy7npuSoNTE"
            + "7WIyblAk13UQuO4sdCbMIuriCdyfE73mvwj15xgb07RZRQtFGlFTmnFcIdZ90zDrWXDbANntv7KCKwNvoTuv64bY3HiGbj-NQ-U9"
            + "eMylWVpvr4hrXcES8c9K3PqHWADZC0iIOvlzFv4VBoc_wVflcOrL_SIoaNFCNBAZZq-2v5lAgpJTqVOtqJ_HVraoSfcKy5g45p-q"
            + "ULunXj6Jwq21fobQiKubBKKOZwcJFyJD7F4ACKXOrz-HIvSHMCWW_9dVrRuCpJw0s0aVFbRqopDNhu446nqb4_EDYQM1tTHMozPd"
            + "_jKxRRD0sH75X8ZoToxFSpLBDbtdWcenxj-zBf6IGWfZnmaetjKEBYJWC7QDQx1A91pJVJCEgieCkoIfTqkeQuePpIyu48g2FG3P"
            + "1zjRF-kumhUTfSjo5qS0YiZQy0E1BMs6M11EvuxXRsHClLHoy5nLYI2Sj4zjVjYyxSHyPRPGGo9hwB34yWxzYNtPPGiqXS_dNCpi"
            + "_zRZwRY4lCGrQ-hYTEWIK1Dm5OlttvC4_eiQ1dv63NiGkLRJ5kJA3bICN0fzCDY-MBqnd1cWn8YVBijVkgtaoascjL9EywDgJdeH"
            + "nXK0eeOvUxHHhXJVkNqcibn8O4RQdpVU60TSA-uiu675ytIjcBHC6kTv8A8pmkj_4oypPd-F92YIJC741swkYQoeIHj8rE-ThcMU"
            + "kF7KqC5VORbZTRp8HsZSqgiJcIPaouuxd1-8Rxrid3fXkE6p8bkrysPYoxWEJgh7ZFsRCPDWX-yTeJwFN0PKFP1j0F6YtlLfK5wv"
            + "-c4F8ZQHA_-yc_gODicy7KmWDZgbTP07e7gEWzw4MFRrndjbDQ",
    ]

    /// RFC 9964 §A.1's published `kid` for ``mlDsa44Jwk`` — which IS the
    /// RFC 7638 thumbprint over `alg`/`kty`/`pub` (§6).
    static let mlDsa44Kid = "T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o"
}
