//! A foreign operator certificate (ICP-001, Q5): a test CA and an `OU=operator` client leaf
//! made with `openssl`, and the real gateway's `client_ca_path` pointed for a while at a bundle
//! of Fort's CA and the test CA. `untrust_foreign` puts `gateway.toml` back byte for byte
//! (sha256 checked) and restarts the gateway; `ctx::restore` does it too if a step failed.

use std::path::{Path, PathBuf};

use crate::util::{Context as _, Res, ensure, stdout};

/// The gateway's config.
pub use fort_e2e::supervisor::GATEWAY_TOML;
const BUNDLE: &str = "/etc/openshell/tls/e2e-client-ca.pem";
const BACKUP: &str = "/run/fort-e2e/gateway.toml.orig";
const CLIENT_CA_LINE: &str = "client_ca_path = \"/etc/openshell/tls/ca.pem\"";

/// The foreign leaf's certificate and key.
pub struct Foreign {
    pub cert: PathBuf,
    pub key: PathBuf,
}

fn openssl(args: &[&str]) -> Res<()> {
    stdout("openssl", args).map(drop)
}

const EC: [&str; 5] = [
    "-newkey",
    "ec",
    "-pkeyopt",
    "ec_paramgen_curve:P-256",
    "-nodes",
];

/// `openssl req` with a fresh P-256 key.
fn req(args: &[&str]) -> Res<()> {
    let mut all = vec!["req"];
    all.extend(args);
    all.extend(EC);
    openssl(&all)
}

/// The test CA and its `OU=operator` leaf, under `dir` (fresh keys each run).
pub fn make_foreign(dir: &Path) -> Res<(Foreign, PathBuf)> {
    std::fs::create_dir_all(dir).ctx("cert dir")?;
    let p = |n: &str| dir.join(n).to_string_lossy().into_owned();
    let (ca, ca_key, key, csr, cert, ext) = (
        p("ca.pem"),
        p("ca.key"),
        p("leaf.key"),
        p("leaf.csr"),
        p("leaf.pem"),
        p("leaf.ext"),
    );
    req(&[
        "-x509",
        "-days",
        "1",
        "-subj",
        "/CN=fort-e2e foreign CA",
        "-keyout",
        &ca_key,
        "-out",
        &ca,
    ])?;
    req(&[
        "-new",
        "-subj",
        "/OU=operator/CN=fort-e2e-foreign-operator",
        "-keyout",
        &key,
        "-out",
        &csr,
    ])?;
    std::fs::write(
        &ext,
        "extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n",
    )
    .ctx("ext")?;
    let sign = [
        "-in",
        &csr,
        "-CA",
        &ca,
        "-CAkey",
        &ca_key,
        "-CAcreateserial",
        "-extfile",
        &ext,
        "-out",
        &cert,
    ];
    let mut x509 = vec!["x509", "-req", "-days", "1"];
    x509.extend(sign);
    openssl(&x509)?;
    Ok((
        Foreign {
            cert: cert.into(),
            key: key.into(),
        },
        ca.into(),
    ))
}

/// Trusts `foreign_ca` as a second client CA and restarts the gateway.
pub fn trust_foreign(foreign_ca: &Path) -> Res<()> {
    let original = std::fs::read_to_string(GATEWAY_TOML).ctx("gateway.toml")?;
    ensure(
        original.contains(CLIENT_CA_LINE),
        "gateway.toml has no expected client_ca_path line",
    )?;
    std::fs::create_dir_all("/run/fort-e2e").ctx("backup dir")?;
    std::fs::write(BACKUP, &original).ctx("backup gateway.toml")?;
    let fort_ca = std::fs::read_to_string(crate::grpc::GATEWAY_CA).ctx("gateway CA")?;
    let test_ca = std::fs::read_to_string(foreign_ca).ctx("test CA")?;
    std::fs::write(BUNDLE, format!("{fort_ca}\n{test_ca}")).ctx("bundle")?;
    stdout("chmod", &["0644", BUNDLE])?;
    let edited = original.replace(CLIENT_CA_LINE, &format!("client_ca_path = \"{BUNDLE}\""));
    std::fs::write(GATEWAY_TOML, edited).ctx("edit gateway.toml")?;
    stdout("systemctl", &["restart", "openshell-gateway"]).map(drop)
}

/// Restores `gateway.toml` byte for byte and removes the bundle and the backup; no restart.
/// The running gateway keeps the CAs it loaded until it is next restarted.
pub fn restore_gateway_toml() -> Res<()> {
    let sha256 = |p: &str| crate::steplog::sha256_file(Path::new(p));
    let want = sha256(BACKUP);
    ensure(!want.is_empty(), "no gateway.toml backup to restore")?;
    std::fs::copy(BACKUP, GATEWAY_TOML).ctx("restore gateway.toml")?;
    ensure(
        sha256(GATEWAY_TOML) == want,
        "gateway.toml differs from its backup",
    )?;
    let _ = std::fs::remove_file(BUNDLE);
    let _ = std::fs::remove_file(BACKUP);
    Ok(())
}

/// Restores `gateway.toml` byte for byte and restarts the gateway. Only once the gateway has
/// settled (`settle::wait_settled`): a restart while it still starts a sandbox can leave that
/// sandbox stuck for good (SPA-686).
pub fn untrust_foreign() -> Res<()> {
    restore_gateway_toml()?;
    stdout("systemctl", &["restart", "openshell-gateway"]).map(drop)
}

/// [`restore_gateway_toml`] when a backup is still there (a step failed in between): `true`
/// when the file was put back. No restart: `settle::restore_gateway` decides that.
pub fn restore_gateway_toml_if_left() -> Res<bool> {
    if Path::new(BACKUP).exists() {
        restore_gateway_toml().map(|()| true)
    } else {
        Ok(false)
    }
}
