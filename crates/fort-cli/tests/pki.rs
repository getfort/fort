//! Certificates: the one operator certificate, coherent sets and rotation (design/11 §3.5).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::fmt::Write as _;
use std::fs;

use common::{Root, cert_key, input, operator_certs, verifies, with_cert};
use fort_cli::cmd::ops::RotateKey;
use fort_cli::ops::keys::{OpsError, ensure_keys};
use fort_cli::ops::pki::{
    PkiInput, ensure_gateway_jwt, ensure_leaves, ensure_openshell_pki, ensure_pki,
};
use fort_cli::ops::rotate::{FollowUp, rotate};
use fort_config::keys;
use fort_core::time::TimestampMs;
use rcgen::{CertificateParams, KeyPair};
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::FromDer as _;
use x509_parser::x509::SubjectPublicKeyInfo;

fn setup() -> Root {
    let root = Root::new();
    let owners = root.owners();
    ensure_keys(&root.layout, &owners).unwrap();
    ensure_pki(&root.layout, &owners, &input()).unwrap();
    root
}

/// Every PEM or DER private key under the root, as its raw public key.
fn private_keys(root: &Root) -> Vec<Vec<u8>> {
    common::files_under(&root.layout.root)
        .into_iter()
        .filter_map(|p| {
            let bytes = fs::read(&p).unwrap();
            let pem = std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| KeyPair::from_pem(s).ok());
            pem.or_else(|| KeyPair::try_from(bytes.as_slice()).ok())
                .map(|k| k.public_key_raw().to_vec())
        })
        .collect()
}

/// Exactly one `OU=operator` certificate chains to the gateway's client CA, under the key
/// directories and under the whole root (backups included), and no file holds the CA's key.
fn assert_one_operator_no_ca_key(root: &Root) -> Vec<u8> {
    let ca = fs::read(root.path(keys::OPENSHELL_CA_CERT)).unwrap();
    let everywhere = operator_certs(&root.layout.root, &ca);
    assert_eq!(everywhere, vec![root.path(keys::OPERATOR_CERT)]);
    let in_key_dirs: usize = ["/var/lib/fort", "/etc/fort", "/etc/openshell"]
        .iter()
        .map(|d| {
            common::files_under(&root.path(d))
                .iter()
                .filter(|p| common::is_operator(&fs::read(p).unwrap()))
                .count()
        })
        .sum();
    assert_eq!(in_key_dirs, 1);
    let ca_key = cert_key(&ca);
    let keys = private_keys(root);
    assert!(keys.len() >= 6, "the scan must see the written keys");
    assert!(!keys.contains(&ca_key), "the OpenShell CA key was written");
    ca
}

// contract: OPS-008
#[test]
fn ops_008_one_operator_cert_ca_key_never_written() {
    let root = setup();
    let owners = root.owners();
    let ca1 = assert_one_operator_no_ca_key(&root);
    let operator = fs::read(root.path(keys::OPERATOR_CERT)).unwrap();
    assert!(
        with_cert(&operator, |c| {
            let s = c.subject();
            s.iter_common_name().any(|v| v.as_str() == Ok("fortd"))
                && s.iter_organization().any(|v| v.as_str() == Ok("Fort"))
        })
        .unwrap()
    );

    // A second run issues nothing.
    let again = ensure_pki(&root.layout, &owners, &input()).unwrap();
    assert!(again.created.is_empty());
    assert_eq!(assert_one_operator_no_ca_key(&root), ca1);

    // Rotation gives a new CA and still exactly one operator certificate; the old one's backup
    // does not chain to the new CA.
    let rotated = rotate(RotateKey::OpenshellPki, &root.layout, &owners, &input()).unwrap();
    assert_eq!(
        rotated.follow_up,
        vec![FollowUp::RestartFortd, FollowUp::RestartGateway]
    );
    let ca2 = assert_one_operator_no_ca_key(&root);
    assert_ne!(cert_key(&ca2), cert_key(&ca1));
    let old_operators = operator_certs(&root.layout.root, &ca1);
    assert_eq!(old_operators.len(), 1);
    assert!(old_operators[0].starts_with(root.path("/var/backups/fort")));
    ensure_pki(&root.layout, &owners, &input()).unwrap();
}

/// A fresh self-signed CA certificate, standing in for a half-finished rotation.
fn other_ca() -> String {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.self_signed(&key).unwrap().pem()
}

#[test]
fn pki_mixed_set_after_interrupted_rotation_refuses() {
    let root = setup();
    let owners = root.owners();
    let ca_path = root.path(keys::OPENSHELL_CA_CERT);
    fs::write(&ca_path, other_ca()).unwrap();
    let before = fs::read(root.path(keys::OPERATOR_CERT)).unwrap();
    assert_eq!(
        ensure_openshell_pki(&root.layout, &owners, &input()),
        Err(OpsError::IncoherentPki {
            set: "openshell-pki"
        })
    );
    assert_eq!(fs::read(root.path(keys::OPERATOR_CERT)).unwrap(), before);
    rotate(RotateKey::OpenshellPki, &root.layout, &owners, &input()).unwrap();
    ensure_openshell_pki(&root.layout, &owners, &input()).unwrap();
    assert_one_operator_no_ca_key(&root);

    // A missing file is partial; only rotation replaces the set.
    fs::remove_file(root.path(keys::OPENSHELL_SERVER_KEY)).unwrap();
    assert_eq!(
        ensure_openshell_pki(&root.layout, &owners, &input()),
        Err(OpsError::PartialPki {
            set: "openshell-pki"
        })
    );
    rotate(RotateKey::OpenshellPki, &root.layout, &owners, &input()).unwrap();

    // A swapped API key refuses the same way; `ca-leaves` re-issues both leaves.
    let api_key = root.path(keys::API_TLS_KEY);
    fs::copy(root.path(keys::GATE_TLS_KEY), &api_key).unwrap();
    assert_eq!(
        ensure_leaves(&root.layout, &owners, &input()),
        Err(OpsError::IncoherentPki { set: "api-tls" })
    );
    rotate(RotateKey::CaLeaves, &root.layout, &owners, &input()).unwrap();
    ensure_leaves(&root.layout, &owners, &input()).unwrap();
    let fort_ca = fs::read(root.path(keys::CA_CERT)).unwrap();
    assert!(verifies(
        &fs::read(root.path(keys::API_TLS_CERT)).unwrap(),
        &fort_ca
    ));

    // A leaf the Fort CA did not sign refuses.
    let gate = root.path(keys::GATE_TLS_CERT);
    let key =
        KeyPair::from_pem(&fs::read_to_string(root.path(keys::GATE_TLS_KEY)).unwrap()).unwrap();
    let forged = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    fs::write(&gate, forged.self_signed(&key).unwrap().pem()).unwrap();
    assert_eq!(
        ensure_leaves(&root.layout, &owners, &input()),
        Err(OpsError::IncoherentPki {
            set: "mcp-gate-tls"
        })
    );
}

#[test]
fn jwt_kid_and_gate_san() {
    let root = setup();
    let owners = root.owners();
    let kid = fs::read_to_string(root.path(keys::GATEWAY_JWT_KID)).unwrap();
    let kid = kid.strip_suffix('\n').unwrap();
    assert_eq!(kid.len(), 16);
    assert!(
        kid.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    );
    let public = fs::read(root.path(keys::GATEWAY_JWT_PUBLIC)).unwrap();
    let (_, pem) = parse_x509_pem(&public).unwrap();
    assert_eq!(pem.label, "PUBLIC KEY");
    let (_, spki) = SubjectPublicKeyInfo::from_der(&pem.contents).unwrap();
    let digest = Sha256::digest(spki.subject_public_key.data.as_ref());
    let expected = digest[..8].iter().fold(String::new(), |mut out, b| {
        write!(out, "{b:02x}").unwrap();
        out
    });
    assert_eq!(kid, expected);

    // `public.pem` and `kid` are derived from `signing.pem` when missing, refused when foreign.
    fs::remove_file(root.path(keys::GATEWAY_JWT_PUBLIC)).unwrap();
    fs::remove_file(root.path(keys::GATEWAY_JWT_KID)).unwrap();
    ensure_gateway_jwt(&root.layout, &owners).unwrap();
    assert_eq!(
        fs::read(root.path(keys::GATEWAY_JWT_PUBLIC)).unwrap(),
        public
    );
    fs::write(root.path(keys::GATEWAY_JWT_KID), "0123456789abcdef\n").unwrap();
    assert_eq!(
        ensure_gateway_jwt(&root.layout, &owners),
        Err(OpsError::IncoherentPki { set: "gateway-jwt" })
    );

    let gate = fs::read(root.path(keys::GATE_TLS_CERT)).unwrap();
    let sans = with_cert(&gate, |c| {
        let ext = c.subject_alternative_name().unwrap().unwrap();
        ext.value
            .general_names
            .iter()
            .map(|n| match n {
                GeneralName::IPAddress(ip) => ip.to_vec(),
                other => panic!("unexpected SAN {other:?}"),
            })
            .collect::<Vec<_>>()
    })
    .unwrap();
    assert_eq!(sans, vec![vec![127, 0, 0, 1]]);
}

const DAY_MS: i64 = 86_400_000;
const LEAVES: [(&str, &str); 2] = [
    (keys::API_TLS_CERT, keys::API_TLS_KEY),
    (keys::GATE_TLS_CERT, keys::GATE_TLS_KEY),
];

fn at(base: &PkiInput, days: i64) -> PkiInput {
    PkiInput {
        now: TimestampMs(base.now.0 + days * DAY_MS),
        ..base.clone()
    }
}

fn not_after(bytes: &[u8]) -> i64 {
    with_cert(bytes, |c| c.validity().not_after.timestamp()).unwrap()
}

/// The leaves' certificates and keys (api cert, api key, gate cert, gate key), then the Fort CA
/// and the OpenShell CA and operator certificate.
fn pki_files(root: &Root) -> Vec<Vec<u8>> {
    let mut paths: Vec<&str> = LEAVES.iter().flat_map(|(c, k)| [*c, *k]).collect();
    paths.extend([
        keys::CA_KEY,
        keys::CA_CERT,
        keys::OPENSHELL_CA_CERT,
        keys::OPERATOR_CERT,
    ]);
    paths
        .iter()
        .map(|p| fs::read(root.path(p)).unwrap())
        .collect()
}

/// After a renewal at `now`: each leaf keeps its key, is valid 397 days from `now`, verifies
/// against the Fort CA, and its old certificate is in this run's backup directory.
fn assert_renewed(root: &Root, before: &[Vec<u8>], now: &PkiInput) {
    let fort_ca = fs::read(root.path(keys::CA_CERT)).unwrap();
    for (i, (cert, key)) in LEAVES.iter().enumerate() {
        let old_cert = before.get(2 * i).unwrap();
        let new_cert = fs::read(root.path(cert)).unwrap();
        assert_eq!(
            cert_key(&new_cert),
            cert_key(old_cert),
            "{cert} keeps its key"
        );
        assert_eq!(
            fs::read(root.path(key)).unwrap(),
            *before.get(2 * i + 1).unwrap()
        );
        assert_eq!(not_after(&new_cert), now.now.0 / 1000 + 397 * 86_400);
        assert!(not_after(&new_cert) > not_after(old_cert));
        assert!(verifies(&new_cert, &fort_ca));
        let backup = root
            .path("/var/backups/fort")
            .join(now.now.0.to_string())
            .join(cert.trim_start_matches('/'));
        assert_eq!(&fs::read(backup).unwrap(), old_cert);
    }
}

#[test]
fn tls_leaves_renew_within_30_days() {
    let root = Root::new();
    let owners = root.owners();
    ensure_keys(&root.layout, &owners).unwrap();
    let t0 = input();
    ensure_pki(&root.layout, &owners, &t0).unwrap();
    let before = pki_files(&root);
    let certs: Vec<_> = LEAVES.iter().map(|(c, _)| root.path(c)).collect();

    // 300 days in, and 366 (31 days left of 397): nothing changes.
    for days in [300, 366] {
        let report = ensure_pki(&root.layout, &owners, &at(&t0, days)).unwrap();
        assert!(report.renewed.is_empty(), "day {days}");
        assert_eq!(pki_files(&root), before, "day {days}");
    }

    // 368 days in (29 left): both leaves are re-issued over their keys.
    let now = at(&t0, 368);
    let report = ensure_pki(&root.layout, &owners, &now).unwrap();
    assert_eq!(report.renewed, certs);
    assert!(certs.iter().all(|c| !report.unchanged.contains(c)));
    assert_renewed(&root, &before, &now);
    assert_eq!(
        pki_files(&root)[4..],
        before[4..],
        "CA and OpenShell untouched"
    );
    let again = ensure_pki(&root.layout, &owners, &at(&t0, 368)).unwrap();
    assert!(again.renewed.is_empty());

    // Long-expired leaves renew too. A Fort CA a day from expiry and an expired OpenShell set
    // are never renewed here (a deliberate rotation; `doctor` warns), and nothing refuses.
    let late = ensure_pki(&root.layout, &owners, &at(&t0, 3649)).unwrap();
    assert_eq!(late.renewed, certs);
    assert_eq!(pki_files(&root)[4..], before[4..]);
}

/// One PKI set made partial, the files its recovery moves aside, and what to run.
struct Recovery {
    set: &'static str,
    /// The file to delete to make the set partial.
    partial: &'static str,
    /// The files the recovery moves aside.
    files: &'static [&'static str],
}

const RECOVERIES: [Recovery; 5] = [
    Recovery {
        set: "fort-ca",
        partial: keys::CA_CERT,
        files: &[
            keys::CA_KEY,
            keys::CA_CERT,
            keys::API_TLS_CERT,
            keys::API_TLS_KEY,
            keys::GATE_TLS_CERT,
            keys::GATE_TLS_KEY,
        ],
    },
    Recovery {
        set: "api-tls",
        partial: keys::API_TLS_CERT,
        files: &[keys::API_TLS_CERT, keys::API_TLS_KEY],
    },
    Recovery {
        set: "mcp-gate-tls",
        partial: keys::GATE_TLS_CERT,
        files: &[keys::GATE_TLS_CERT, keys::GATE_TLS_KEY],
    },
    Recovery {
        set: "openshell-pki",
        partial: keys::OPENSHELL_SERVER_CERT,
        files: &[
            keys::OPENSHELL_CA_CERT,
            keys::OPENSHELL_SERVER_CERT,
            keys::OPENSHELL_SERVER_KEY,
            keys::OPERATOR_CERT,
            keys::OPERATOR_KEY,
        ],
    },
    Recovery {
        set: "gateway-jwt",
        partial: keys::GATEWAY_JWT_SIGNING,
        files: &[
            keys::GATEWAY_JWT_SIGNING,
            keys::GATEWAY_JWT_PUBLIC,
            keys::GATEWAY_JWT_KID,
        ],
    },
];

fn partial_install(r: &Recovery) -> (Root, OpsError) {
    let root = setup();
    fs::remove_file(root.path(r.partial)).unwrap();
    let e = ensure_pki(&root.layout, &root.owners(), &input()).unwrap_err();
    (root, e)
}

#[test]
fn pki_missing_ca_cert_with_existing_leaves_refuses() {
    let root = setup();
    fs::remove_file(root.path(keys::CA_CERT)).unwrap();
    let before = pki_files_any(&root);
    let e = ensure_pki(&root.layout, &root.owners(), &input()).unwrap_err();
    assert!(
        matches!(e, OpsError::PartialPki { set: "fort-ca" }),
        "{e:?}"
    );
    assert_eq!(pki_files_any(&root), before, "a refusal changed a file");
}

/// Every PKI file that exists, by path, for a before/after comparison.
fn pki_files_any(root: &Root) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for r in &RECOVERIES {
        for f in r.files {
            if let Ok(b) = fs::read(root.path(f)) {
                out.push(((*f).to_owned(), b));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

#[test]
fn pki_recovery_steps_work_for_each_set() {
    for r in &RECOVERIES {
        let (root, e) = partial_install(r);
        assert!(
            matches!(
                e,
                OpsError::PartialPki { .. } | OpsError::IncoherentPki { .. }
            ),
            "{}: {e:?}",
            r.set
        );
        let aside = root.path("/var/backups/fort/manual-test");
        fs::create_dir_all(&aside).unwrap();
        for f in r.files {
            let from = root.path(f);
            if from.exists() {
                fs::rename(
                    &from,
                    aside.join(f.trim_start_matches('/').replace('/', "_")),
                )
                .unwrap();
            }
        }
        ensure_pki(&root.layout, &root.owners(), &input())
            .unwrap_or_else(|e| panic!("{}: the recovery steps do not work: {e}", r.set));
        for f in r.files {
            assert!(root.path(f).exists(), "{}: {f} was not recreated", r.set);
        }
    }
}

#[test]
fn pki_recovery_of_the_ca_must_move_the_leaves_too() {
    let r = &RECOVERIES[0];
    let (root, _) = partial_install(r);
    // Moving only the CA's own files is not enough: the old leaves do not verify against it.
    for f in [keys::CA_KEY, keys::CA_CERT] {
        let _ = fs::remove_file(root.path(f));
    }
    let e = ensure_pki(&root.layout, &root.owners(), &input()).unwrap_err();
    assert!(matches!(e, OpsError::IncoherentPki { .. }), "{e:?}");
}

#[test]
fn pki_partial_messages_name_each_sets_files() {
    for r in &RECOVERIES {
        let (_, e) = partial_install(r);
        let text = e.to_string();
        for f in r.files {
            assert!(
                text.contains(f),
                "{}: the message names no {f}: {text}",
                r.set
            );
        }
        assert!(text.contains("sudo fort up"), "{}: {text}", r.set);
    }
    let (_, e) = partial_install(&RECOVERIES[0]);
    assert!(e.to_string().contains("--reset-trust"), "{e}");
}

/// `(is a CA, path length, key-usage bits, server auth, client auth, any other usage)` of the
/// certificate in `bytes`.
type Extensions = (
    Option<(bool, Option<u32>)>,
    Option<u16>,
    Option<(bool, bool, bool)>,
);

fn extensions(bytes: &[u8]) -> Extensions {
    with_cert(bytes, |c| {
        let bc = c
            .basic_constraints()
            .unwrap()
            .map(|e| (e.value.ca, e.value.path_len_constraint));
        let ku = c.key_usage().unwrap().map(|e| e.value.flags);
        let eku = c.extended_key_usage().unwrap().map(|e| {
            let v = e.value;
            let other = v.any
                || v.code_signing
                || v.email_protection
                || v.time_stamping
                || v.ocsp_signing
                || !v.other.is_empty();
            (v.server_auth, v.client_auth, other)
        });
        (bc, ku, eku)
    })
    .unwrap()
}

/// `keyCertSign` (bit 5) and `cRLSign` (bit 6): the key usage of a CA, and nothing else.
const CA_USAGE: u16 = (1 << 5) | (1 << 6);
/// `digitalSignature` (bit 0): the key usage of a leaf, and nothing else.
const LEAF_USAGE: u16 = 1;

#[test]
fn pki_ca_is_a_constrained_ca_with_cert_sign_only() {
    let root = setup();
    for ca in [keys::CA_CERT, keys::OPENSHELL_CA_CERT] {
        let (bc, ku, eku) = extensions(&fs::read(root.path(ca)).unwrap());
        assert_eq!(bc, Some((true, Some(0))), "{ca}: a CA with path length 0");
        assert_eq!(ku, Some(CA_USAGE), "{ca}: certSign and cRLSign only");
        assert_eq!(eku, None, "{ca}: no extended key usage");
    }
}

#[test]
fn pki_leaves_are_not_cas_and_have_the_right_eku() {
    let root = setup();
    let leaves = [
        (keys::API_TLS_CERT, (true, false)),
        (keys::GATE_TLS_CERT, (true, false)),
        (keys::OPENSHELL_SERVER_CERT, (true, false)),
        (keys::OPERATOR_CERT, (false, true)),
    ];
    for (cert, (server, client)) in leaves {
        let (bc, ku, eku) = extensions(&fs::read(root.path(cert)).unwrap());
        assert_eq!(
            bc.map(|b| b.0),
            Some(false),
            "{cert}: basicConstraints cA=false"
        );
        assert_eq!(ku, Some(LEAF_USAGE), "{cert}: digitalSignature only");
        assert_eq!(eku, Some((server, client, false)), "{cert}: one usage");
    }
}
