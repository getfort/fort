use crate::{Ctx, DaemonConfig};

#[test]
fn auth_014_disabled_by_default() {
    // contract: AUTH-014
    let mut config = DaemonConfig::default();
    assert!(!config.auth.local.enabled);
    config.auth.local.enabled = true;
    // The console is on by default (#324); local sign-in is refused only as an incomplete
    // enablement when the operator turns the console off.
    config.console.enabled = false;
    let err = config.validate(Ctx::default()).unwrap_err().to_string();
    assert!(err.contains("auth.local.enabled"));
    assert!(err.contains("needs console.enabled"));
}

/// A local-only console (no OIDC issuer at all) loads through normal parsing and validation;
/// without `auth.local` the same file still needs an issuer, and a named issuer must exist.
#[test]
fn auth_014_local_only_config_loads() {
    // contract: AUTH-014
    use crate::error::ConfigError;
    use crate::load::{Env, load_str};
    // MINIMAL opts out of the console (#324 made it on by default); these cases set it.
    use crate::tests::MINIMAL_WITHOUT_CONSOLE as base;

    let local_only = format!("{base}[auth.local]\nenabled = true\n[console]\nenabled = true\n");
    let cfg = match load_str(&local_only, "t.toml", &Env::new()) {
        Ok(cfg) => cfg,
        Err(e) => panic!("{local_only}: {e}"),
    };
    assert!(cfg.auth.local.enabled && cfg.console.enabled);
    assert!(cfg.auth.oidc.issuers.is_empty());
    assert_eq!(cfg.auth.local.account_attempts_per_minute, 5);

    let issuer_keys = |text: &str| match load_str(text, "t.toml", &Env::new()) {
        Ok(_) => Vec::new(),
        Err(ConfigError::Invalid(v)) => v.into_iter().map(|x| x.key).collect(),
        Err(e) => panic!("{text}: {e}"),
    };
    let oidc_only = format!("{base}[console]\nenabled = true\n");
    assert!(
        issuer_keys(&oidc_only)
            .iter()
            .any(|k| k == "console.oidc.issuer")
    );
    let dangling = format!(
        "{base}[auth.local]\nenabled = true\n[console]\nenabled = true\n\
         [console.oidc]\nissuer = \"corp\"\n"
    );
    assert!(
        issuer_keys(&dangling)
            .iter()
            .any(|k| k == "console.oidc.issuer")
    );
    let no_console = format!("{base}[auth.local]\nenabled = true\n[console]\nenabled = false\n");
    assert!(
        issuer_keys(&no_console)
            .iter()
            .any(|k| k == "auth.local.enabled")
    );
}

#[test]
fn auth_018_local_limits_are_bounded() {
    // contract: AUTH-018
    let mut config = DaemonConfig::default();
    config.auth.local.account_attempts_per_minute = 0;
    config.auth.local.source_attempts_per_minute = 1001;
    config.auth.local.max_concurrent_hashes = 65;
    config.auth.local.cooldown = crate::duration::ConfigDuration::from_secs(1);
    config.auth.local.hash_queue_timeout = crate::duration::ConfigDuration::from_secs(31);
    let err = config.validate(Ctx::default()).unwrap_err().to_string();
    for key in [
        "auth.local.account_attempts_per_minute",
        "auth.local.source_attempts_per_minute",
        "auth.local.max_concurrent_hashes",
        "auth.local.cooldown",
        "auth.local.hash_queue_timeout",
    ] {
        assert!(err.contains(key), "{key}: {err}");
    }
}
