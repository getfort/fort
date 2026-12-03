use super::{PROXY_NAMES, RESERVED_NAMES, RESERVED_PREFIXES, reserved_env};

#[test]
fn reserved_env_matches_design_01() {
    // design/01 §2.4.3, the `env` row: the fixed part of E0605's list.
    assert_eq!(RESERVED_PREFIXES, ["OPENSHELL_", "FORT_"]);
    assert_eq!(
        PROXY_NAMES,
        ["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"]
    );
    assert_eq!(
        RESERVED_NAMES,
        [
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "NODE_EXTRA_CA_CERTS",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
        ]
    );
    for name in PROXY_NAMES.iter().chain(RESERVED_NAMES) {
        assert!(reserved_env(name).is_some(), "{name}");
    }
    for name in ["Https_Proxy", "no_proxy", "FORT_ANY", "OPENSHELL_TOKEN"] {
        assert!(reserved_env(name).is_some(), "{name}");
    }
    for name in [
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "PATH",
        "FORTUNE",
        "LD_PRELOADX",
    ] {
        assert_eq!(reserved_env(name), None, "{name}");
    }
}
