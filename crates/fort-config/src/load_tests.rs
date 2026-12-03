use super::*;

#[test]
fn expand_replaces_known_variables_only() {
    let vars = BTreeMap::from([("data_dir", "/d".to_owned())]);
    assert_eq!(
        expand("${data_dir}/x/${data_dir}", &vars),
        Some("/d/x//d".to_owned())
    );
    assert_eq!(expand("plain", &vars), Some("plain".to_owned()));
    assert_eq!(expand("${run_dir}", &vars), None);
    assert_eq!(expand("${data_dir", &vars), None);
}

#[test]
fn merge_keeps_defaults_beside_file_keys() {
    let mut base: Table = toml::from_str("[a]\nx = 1\ny = 2\n").unwrap_or_default();
    let over: Table = toml::from_str("[a]\ny = 3\n[b]\nz = 4\n").unwrap_or_default();
    merge(&mut base, over);
    let want: Table = toml::from_str("[a]\nx = 1\ny = 3\n[b]\nz = 4\n").unwrap_or_default();
    assert_eq!(base, want);
}

#[test]
fn cli_config_loads_contexts_and_mcp_overrides() {
    let text = "[contexts.prod]\nserver = \"fort.example:7443\"\nproject = \"ops\"\noutput = \"json\"\n\
                [mcp]\nrpc_timeout_secs = 20\n";
    let env = Env::from([("FORT_MCP_CONFIRM_TTL_SECS".to_owned(), "120".to_owned())]);
    let cfg = match load_cli_str(text, "config.toml", &env) {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    assert_eq!(cfg.context("prod").server, "fort.example:7443");
    assert_eq!(cfg.context("prod").project.as_deref(), Some("ops"));
    assert_eq!(cfg.context("missing").server, "127.0.0.1:7443");
    assert_eq!(cfg.mcp.rpc_timeout_secs, 20);
    assert_eq!(cfg.mcp.confirm_ttl_secs, 120);
    let path = crate::CliContext::credentials_path(Path::new("/h/.config/fort"), "prod");
    assert_eq!(
        path.as_deref(),
        Some(Path::new("/h/.config/fort/credentials/prod.json"))
    );
    let escape = crate::CliContext::credentials_path(Path::new("/h"), "../../etc/x");
    assert_eq!(escape, None);
}

#[test]
fn cli_config_rejects_bad_values_and_unknown_keys() {
    for text in [
        "[mcp]\nrpc_timeout_secs = 0\n",
        "[mcp]\npolicy_roots = [\"relative\"]\n",
        "[contexts.a]\nserver = \"\"\n",
        "[contexts.\"../x\"]\nserver = \"h:1\"\n",
        "[contexts.a]\nprofile = \"x\"\n",
        "current = 1\n",
    ] {
        let e = load_cli_str(text, "config.toml", &Env::new());
        let Err(e) = e else {
            panic!("{text} must fail")
        };
        assert_eq!(e.exit_code(), 78);
    }
    let missing = load_cli(Path::new("/nonexistent/fort/config.toml"));
    assert_eq!(missing.ok(), Some(CliConfig::default()));
}

#[test]
fn gate_deny_mode_key_refused() {
    // `[gate] deny_mode` was removed (SPA-359): the key is now an unknown field.
    let base = "[openshell]\ndocker0_ip = \"172.17.0.1\"\n[console]\nenabled = false\n\
                [gate]\nmax_inflight_total = 1024\n";
    assert!(load_str(base, "fortd.toml", &Env::new()).is_ok());
    let with = format!("{base}deny_mode = \"http_403\"\n");
    let Err(e) = load_str(&with, "fortd.toml", &Env::new()) else {
        panic!("deny_mode must be refused")
    };
    assert_eq!(e.exit_code(), 78);
    assert!(e.to_string().contains("deny_mode"), "{e}");
}
