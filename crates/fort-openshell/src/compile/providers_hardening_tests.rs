//! SPA-346: a plain-HTTP provider deploys only while `providers.allow_insecure_http` is on now
//! (design/08 §2.6), and no provider sets a reserved env name (design/01 §2.4.3).

use fort_config::DaemonConfig;
use fort_core::policy_ir::{EnvName, RuntimeIntent};
use fort_core::provider::{ProviderParams as P, ProviderRecord};

use super::providers_tests::compat;
use super::tests::{ctx, sre};
use super::{CompileError, DeployContext, HostEnv, compile_runtime_policy};
use crate::client::ClientConfig;

const HTTP: &str = "http://10.1.2.3:8080/v1";
const HTTPS: &str = "https://llm.acme.internal/v1";
const PRIVATE: &[&str] = &["10.1.0.0/16"];

fn run(host: &HostEnv, record: ProviderRecord) -> Result<(), CompileError> {
    let mut intent: RuntimeIntent = sre();
    intent.providers = [record.name.clone()].into_iter().collect();
    let mut c: DeployContext = ctx();
    c.host = host.clone();
    c.providers = [(record.name.clone(), record)].into_iter().collect();
    compile_runtime_policy(&intent, &c).map(|_| ())
}

fn host(allow_insecure_http: bool) -> HostEnv {
    HostEnv {
        allow_insecure_http,
        ..ctx().host
    }
}

fn insecure(r: &Result<(), CompileError>) -> bool {
    matches!(r, Err(CompileError::ProviderInsecureHttp { name }) if name == "local")
}

#[test]
fn prv_insecure_http_refused_when_flag_off() {
    assert_eq!(run(&host(true), compat("local", HTTP, PRIVATE)), Ok(()));
    let off = run(&host(false), compat("local", HTTP, PRIVATE));
    assert!(insecure(&off), "{off:?}");
    let message = off.unwrap_err().to_string();
    assert!(
        message.contains("providers.allow_insecure_http"),
        "{message}"
    );
    for allow in [true, false] {
        assert_eq!(run(&host(allow), compat("local", HTTPS, PRIVATE)), Ok(()));
    }
}

#[test]
fn prv_insecure_http_flag_wired_from_config() {
    for allow in [true, false] {
        let mut d = DaemonConfig::default();
        d.openshell.docker0_ip = "172.17.0.1".to_owned();
        d.providers.allow_insecure_http = allow;
        let built = ClientConfig::from_config(&d).unwrap().host;
        assert_eq!(built.allow_insecure_http, allow);
        let r = run(&built, compat("local", HTTP, PRIVATE));
        assert_eq!(r.is_ok(), allow, "{r:?}");
        assert_eq!(insecure(&r), !allow);
    }
}

/// `compat` at https with `key_env` and `base_url_env` replaced.
fn named(key_env: &str, base_url_env: &str) -> ProviderRecord {
    let mut r = compat("local", HTTPS, PRIVATE);
    if let P::OpenaiCompatible {
        key_env: k,
        base_url_env: b,
        ..
    } = &mut r.params
    {
        *k = EnvName::new(key_env).unwrap();
        *b = EnvName::new(base_url_env).unwrap();
    }
    r.env.credential = vec![EnvName::new(key_env).unwrap()];
    r
}

#[test]
fn prv_reserved_env_refused_at_compile() {
    let on = host(true);
    assert_eq!(run(&on, named("OPENAI_API_KEY", "OPENAI_BASE_URL")), Ok(()));
    for (key_env, base_url_env, reserved) in [
        ("OPENAI_API_KEY", "HTTPS_PROXY", "HTTPS_PROXY"),
        ("OPENAI_API_KEY", "https_proxy", "https_proxy"),
        ("OPENAI_API_KEY", "LD_PRELOAD", "LD_PRELOAD"),
        ("OPENSHELL_TOKEN", "OPENAI_BASE_URL", "OPENSHELL_TOKEN"),
        ("SSL_CERT_FILE", "OPENAI_BASE_URL", "SSL_CERT_FILE"),
    ] {
        let r = run(&on, named(key_env, base_url_env));
        let Err(CompileError::ProviderEnvReserved { name, env, .. }) = &r else {
            panic!("{key_env}/{base_url_env}: {r:?}");
        };
        assert_eq!((name.as_str(), env.as_str()), ("local", reserved));
        assert!(r.unwrap_err().to_string().contains(reserved));
    }
}
