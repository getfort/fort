//! `fort doctor`'s file checks on a host `fort up` installed (M15d, design/11 §3.6): D02
//! versions, D07 config drift (OPS-007), D09 key file modes, D10 certificate expiry and D11
//! docker0.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

#[path = "common/doctor.rs"]
mod doctor_host;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use doctor_host::{FakeDoctorApi, Installed};
use fort_cli::ops::doctor::{Check, DoctorApi, Level, Report};
use fort_cli::ops::sys::Sys;
use fort_config::keys;
use fort_proto::v1::ServingStatus;
use x509_parser::pem::parse_x509_pem;

const DAY_MS: i64 = 86_400_000;

fn doctor(host: &Installed, api: &FakeDoctorApi) -> Report {
    let api: &dyn DoctorApi = api;
    host.doctor(Ok(api), Err("no store in this test".into()), false)
}

fn check<'a>(report: &'a Report, id: &str) -> &'a Check {
    report
        .checks
        .iter()
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("no {id}"))
}

fn assert_level(report: &Report, id: &str, want: Level) -> Check {
    let c = check(report, id).clone();
    assert_eq!(c.result, want, "{c:?}");
    c
}

/// `notAfter` of the certificate at `abs`, in ms.
fn not_after_ms(host: &Installed, abs: &str) -> i64 {
    let pem = fs::read(host.root.0.path(abs)).unwrap();
    let (_, block) = parse_x509_pem(&pem).unwrap();
    let cert = block.parse_x509().unwrap();
    cert.validity().not_after.timestamp() * 1000
}

// contract: OPS-007
#[test]
fn ops_007_doctor_d07_fails_on_drift() {
    let (host, api) = (Installed::new(), FakeDoctorApi::default());
    assert_level(&doctor(&host, &api), "D07", Level::Ok);

    let path = host.root.0.path("/etc/openshell/gateway.toml");
    let mut text = fs::read_to_string(&path).unwrap();
    text.push_str("# edited by hand\n");
    fs::write(&path, text).unwrap();

    let report = doctor(&host, &api);
    let d07 = assert_level(&report, "D07", Level::Fail);
    assert!(
        d07.detail.contains("/etc/openshell/gateway.toml"),
        "{d07:?}"
    );
    assert!(d07.fix.contains("fort up"), "{d07:?}");
    assert!(
        !d07.detail.contains("edited by hand"),
        "no file contents: {d07:?}"
    );
    assert_eq!(report.exit_code(), 1);
}

#[test]
fn doctor_files_checks() {
    let (host, api) = (Installed::new(), FakeDoctorApi::default());
    let report = doctor(&host, &api);
    for id in ["D02", "D07", "D09", "D10", "D11"] {
        assert_level(&report, id, Level::Ok);
    }

    // D02: a gateway other than the recorded one.
    api.runtime_info
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .gateway_version = "0.0.9".into();
    let d02 = assert_level(&doctor(&host, &api), "D02", Level::Fail);
    assert!(d02.detail.contains("0.0.9"), "{d02:?}");
    *api.runtime_info.lock().unwrap() = FakeDoctorApi::default().runtime_info.into_inner().unwrap();
    // fortd answering Health but not SERVING (readiness failed) fails.
    api.health.lock().unwrap().as_mut().unwrap().status = ServingStatus::Starting as i32;
    let d02 = assert_level(&doctor(&host, &api), "D02", Level::Fail);
    assert!(d02.detail.contains("not serving"), "{d02:?}");
    assert!(d02.fix.contains("journalctl"), "{d02:?}");
    assert!(!d02.fix.contains("fort logs"), "{d02:?}");
    *api.health.lock().unwrap() = FakeDoctorApi::default().health.into_inner().unwrap();
    *api.runtime_info.lock().unwrap() = FakeDoctorApi::default().runtime_info.into_inner().unwrap();

    // D09: a world-readable secret key.
    let key = host.root.0.path(keys::ATTEST_KEY);
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    let d09 = assert_level(&doctor(&host, &api), "D09", Level::Fail);
    assert!(d09.detail.contains(keys::ATTEST_KEY), "{d09:?}");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    assert_level(&doctor(&host, &api), "D09", Level::Ok);

    // D10: the API certificate under 30 days from expiry warns, under 14 fails.
    let expiry = not_after_ms(&host, keys::API_TLS_CERT);
    let now = Sys::now(&host.fake).as_millis();
    host.fake.advance(expiry - now - 20 * DAY_MS);
    let d10 = assert_level(&doctor(&host, &api), "D10", Level::Warn);
    assert!(d10.detail.contains(keys::API_TLS_CERT), "{d10:?}");
    host.fake.advance(10 * DAY_MS);
    assert_level(&doctor(&host, &api), "D10", Level::Fail);

    // D11: gateway.toml naming another docker0.
    let path = host.root.0.path("/etc/openshell/gateway.toml");
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("\"172.17.0.1\""), "fixture docker0");
    fs::write(&path, text.replace("\"172.17.0.1\"", "\"172.18.0.1\"")).unwrap();
    let d11 = assert_level(&doctor(&host, &api), "D11", Level::Fail);
    assert!(d11.detail.contains("172.18.0.1"), "{d11:?}");
}

#[test]
fn doctor_files_non_root() {
    let (host, api) = (Installed::new(), FakeDoctorApi::default());
    host.as_uid(1000);
    let report = doctor(&host, &api);
    assert_level(&report, "D09", Level::Skip);
    // The fake root is readable to the test user, so the other file checks still run.
    assert_level(&report, "D07", Level::Ok);
}

#[test]
fn doctor_d02_without_fortd_fails() {
    let host = Installed::new();
    let report = host.doctor(
        Err("fortd is not reachable".into()),
        Err("no store".into()),
        false,
    );
    let d02 = assert_level(&report, "D02", Level::Fail);
    assert!(d02.detail.contains("not reachable"), "{d02:?}");
}

/// D09 covers the Slack token files `fortd.toml` names (SEC-001, SEC-005): a world-readable
/// one fails wherever it is; a missing one fails only while Slack is on.
#[test]
fn doctor_d09_slack_tokens() {
    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let token = host.root.0.path("/etc/fort/secrets/slack.bot_token");
    fs::write(&token, "xoxb-test").unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o644)).unwrap();
    let d09 = assert_level(&doctor(&host, &api), "D09", Level::Fail);
    assert!(d09.detail.contains("slack.bot_token"), "{d09:?}");
    assert!(!d09.detail.contains("xoxb"), "no token text: {d09:?}");
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    assert_level(&doctor(&host, &api), "D09", Level::Ok);

    // Slack on with the app token missing.
    let toml = host.root.0.path("/etc/fort/fortd.toml");
    let text = fs::read_to_string(&toml).unwrap();
    let on = text.replacen(
        "[slack]\nenabled = false",
        "[slack]\nenabled = true\napp_id = \"A1\"\nteam_id = \"T1\"\ndefault_channel = \"C1\"",
        1,
    );
    assert_ne!(on, text, "fortd.toml has a [slack] section");
    fs::write(&toml, on).unwrap();
    assert!(fort_config::load(&toml).is_ok(), "Slack on still loads");
    let d09 = assert_level(&doctor(&host, &api), "D09", Level::Fail);
    assert!(d09.detail.contains("slack.app_token"), "{d09:?}");
}

/// D09 covers the step-up client secret while `fortd.toml` names one (SPA-435; SEC-001,
/// SEC-005): missing or world-readable fails, `fort`-owned 0600 passes, no key means no check.
// contract: SEC-001, SEC-005
#[test]
fn doctor_d09_checks_the_step_up_secret() {
    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let secret = host.root.0.path("/etc/fort/secrets/step_up.client_secret");
    // No key in fortd.toml: a stray file is not D09's business.
    assert_level(&doctor(&host, &api), "D09", Level::Ok);
    let toml = host.root.0.path("/etc/fort/fortd.toml");
    let text = fs::read_to_string(&toml).unwrap();
    let named = text.replacen(
        "[step_up.oidc]\n",
        "[step_up.oidc]\nclient_secret_path = \"/etc/fort/secrets/step_up.client_secret\"\n",
        1,
    );
    assert_ne!(named, text, "fortd.toml has a [step_up.oidc] section");
    fs::write(&toml, named).unwrap();
    let d09 = assert_level(&doctor(&host, &api), "D09", Level::Fail);
    assert!(d09.detail.contains("step_up.client_secret"), "{d09:?}");
    fs::write(&secret, "GOCSPX-test\n").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
    let d09 = assert_level(&doctor(&host, &api), "D09", Level::Fail);
    assert!(!d09.detail.contains("GOCSPX"), "no secret text: {d09:?}");
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    assert_level(&doctor(&host, &api), "D09", Level::Ok);
}

/// D09 covers each issuer's own step-up client secret too (SPA-456; SEC-001, SEC-005).
// contract: SEC-001, SEC-005
#[test]
fn d09_checks_each_issuers_secret_file() {
    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let secret = host.root.0.path("/etc/fort/secrets/corp.step_up_secret");
    let toml = host.root.0.path("/etc/fort/fortd.toml");
    let text = fs::read_to_string(&toml).unwrap();
    let issuer = "issuers = [{ name = \"corp\", issuer = \"https://idp.example\", \
                  client_id = \"fort\", default = true, \
                  step_up_client_secret_path = \"/etc/fort/secrets/corp.step_up_secret\" }]";
    let named = text.replacen("issuers = []", issuer, 1);
    assert_ne!(named, text, "fortd.toml has an empty issuer list");
    fs::write(&toml, named).unwrap();
    assert!(fort_config::load(&toml).is_ok(), "the issuer still loads");
    // Named and missing: fails, naming the file; `fort up` does not manage this file, so the hint
    // says what to do by hand instead.
    let d09 = assert_level(&doctor(&host, &api), "D09", Level::Fail);
    assert!(d09.detail.contains("corp.step_up_secret"), "{d09:?}");
    assert!(d09.fix.contains("chmod 600"), "{d09:?}");
    assert!(!d09.fix.starts_with("run: fort up"), "{d09:?}");
    // World-readable: fails, never showing the secret.
    fs::write(&secret, "GOCSPX-issuer\n").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
    let d09 = assert_level(&doctor(&host, &api), "D09", Level::Fail);
    assert!(!d09.detail.contains("GOCSPX"), "no secret text: {d09:?}");
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    assert_level(&doctor(&host, &api), "D09", Level::Ok);
}

/// D07 fails on a record that lists no rendered files: nothing compared is not a match.
#[test]
fn doctor_d07_empty_record_fails() {
    use fort_config::install_record::{INSTALL_RECORD, InstallRecord};

    let host = Installed::new();
    let api = FakeDoctorApi::default();
    let path = host.root.0.path(INSTALL_RECORD);
    let mut record = InstallRecord::parse(&fs::read_to_string(&path).unwrap()).unwrap();
    record.rendered.clear();
    fs::write(&path, record.to_json().unwrap()).unwrap();
    let d07 = assert_level(&doctor(&host, &api), "D07", Level::Fail);
    assert!(d07.detail.contains("no rendered files"), "{d07:?}");
}
