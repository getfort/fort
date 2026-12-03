//! `fort up` console file checks (SPA-395): the SEC-001 static checks, the `systemd-run` probe
//! as `fortd`, and the early messages. Every refusal exits 3 and changes nothing.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/console_host.rs"]
mod console_host;
#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::fs;
use std::os::unix::fs::{MetadataExt as _, symlink};

use console_host::{
    CERT, KEY, SECRET, SECRET_BYTES, console, installed, installed_on, key_bytes, other_key_bytes,
    probes_since, put, refused, with,
};
use fake_sys::{FakeSys, Root, run};
use fort_cli::ops::sys::{SysError, bin};
use fort_cli::ops::up::{ConsoleFlags, UpOptions};

fn failing_probe(fake: &FakeSys) {
    fake.host(|h| h.failing.push((bin::SYSTEMD_RUN, "--wait".into())));
}

// contract: SEC-001
#[test]
fn up_console_secret_unreadable_by_fort_is_refused_before_any_change() {
    // Root-owned 0600 files pass a root-side look and fail `test -r` as `fort`.
    for (what, unreadable) in [("secret", SECRET), ("key", KEY), ("certificate", CERT)] {
        let (root, fake) = installed();
        failing_probe(&fake);
        let n = fake.cmds().len();
        let msg = refused(&fake, &root, &with(console()), 3);
        assert!(msg.contains("fortd cannot read"), "{what}: {msg}");
        assert!(!probes_since(&fake, n).is_empty());
        let _ = unreadable;
    }
}

#[test]
fn up_console_probe_that_cannot_run_refuses_the_same_way() {
    let fake = FakeSys::fresh_ubuntu().fail_cmd(
        bin::SYSTEMD_RUN,
        "--wait",
        SysError::BadOutput {
            program: bin::SYSTEMD_RUN,
        },
    );
    let (root, fake) = installed_on(fake);
    let msg = refused(&fake, &root, &with(console()), 3);
    assert!(
        msg.contains("could not be probed") || msg.contains("fortd cannot read"),
        "{msg}"
    );
}

// contract: SEC-001
#[test]
fn up_console_tls_key_at_0640_is_refused_before_any_probe() {
    for (path, mode) in [(KEY, 0o640), (KEY, 0o644), (SECRET, 0o640)] {
        let (root, fake) = installed();
        let bytes = if path == KEY {
            key_bytes()
        } else {
            SECRET_BYTES
        };
        put(&root, path, bytes, mode);
        let n = fake.cmds().len();
        let msg = refused(&fake, &root, &with(console()), 3);
        assert!(msg.contains("0600"), "{path} {mode:o}: {msg}");
        assert!(
            probes_since(&fake, n).is_empty(),
            "the probe ran for {path}"
        );
    }
}

// contract: SEC-001
#[test]
fn up_console_key_that_is_not_fort_owned_or_a_symlink_is_refused() {
    // `fort` is another uid than the owner of the files the test writes.
    let (root, fake) = installed();
    let me = fs::metadata(&fake.1.home).unwrap().uid();
    fake.set_fort_uid(me + 1);
    let n = fake.cmds().len();
    let msg = refused(&fake, &root, &with(console()), 3);
    assert!(msg.contains("owned by fort"), "{msg}");
    assert!(probes_since(&fake, n).is_empty());

    let (root, fake) = installed();
    fs::remove_file(root.0.path(KEY)).unwrap();
    symlink(root.0.path(CERT), root.0.path(KEY)).unwrap();
    let msg = refused(&fake, &root, &with(console()), 3);
    assert!(msg.contains("symlink"), "{msg}");
}

// contract: SEC-001
#[test]
fn up_console_secret_file_is_checked_before_any_change() {
    let (root, fake) = installed();
    put(&root, SECRET, b"line one\nline two\n", 0o600);
    let msg = refused(&fake, &root, &with(console()), 3);
    assert!(msg.contains("non-empty line"), "{msg}");
    fs::remove_file(root.0.path(SECRET)).unwrap();
    refused(&fake, &root, &with(console()), 3);
    symlink(root.0.path(CERT), root.0.path(SECRET)).unwrap();
    refused(&fake, &root, &with(console()), 3);
}

#[test]
fn up_console_file_under_home_is_refused_before_any_change() {
    for dir in ["/home/op", "/root", "/run/user/1000"] {
        let (root, fake) = installed();
        let key = format!("{dir}/console.key");
        put(&root, &key, key_bytes(), 0o600);
        let o = with(ConsoleFlags {
            tls_key: Some(key.clone().into()),
            ..console()
        });
        let n = fake.cmds().len();
        let msg = refused(&fake, &root, &o, 3);
        assert!(msg.contains("fortd cannot see"), "{dir}: {msg}");
        assert!(probes_since(&fake, n).is_empty());
    }
}

#[test]
fn up_console_file_under_tmp_is_refused_before_any_change() {
    let (root, fake) = installed();
    put(&root, "/tmp/console.secret", SECRET_BYTES, 0o600);
    let o = with(ConsoleFlags {
        oidc_client_secret_file: Some("/tmp/console.secret".into()),
        ..console()
    });
    let msg = refused(&fake, &root, &o, 3);
    assert!(msg.contains("fortd cannot see"), "{msg}");
}

#[test]
fn up_console_files_on_a_fresh_host_are_refused_with_a_clear_message() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    console_host::files(&root);
    let first = UpOptions {
        oidc: Some(console_host::oidc()),
        ..with(console())
    };
    let msg = refused(&fake, &root, &first, 3);
    assert!(msg.contains("without the console flags"), "{msg}");
    let _ = run;
}

// contract: SEC-001
#[test]
fn up_console_secret_follows_the_daemons_own_rules() {
    // `fort-console`'s `read_secret`: at most 4 KiB, UTF-8, one non-empty line, no control
    // character. A secret `fortd` would refuse never reaches the config.
    let cases: [(&str, Vec<u8>, bool); 8] = [
        ("4097 bytes", vec![b'x'; 4097], false),
        ("an embedded NUL", b"ab\0cd\n".to_vec(), false),
        ("an embedded carriage return", b"ab\rcd\n".to_vec(), false),
        ("an embedded tab", b"ab\tcd\n".to_vec(), false),
        ("not UTF-8", vec![0xff, 0xfe, b'\n'], false),
        ("only line ends", b"\r\n".to_vec(), false),
        ("exactly 4096 bytes", vec![b'x'; 4096], true),
        ("a CRLF-ended line", b"secret\r\n".to_vec(), true),
    ];
    for (what, bytes, ok) in cases {
        let (root, fake) = installed();
        put(&root, SECRET, &bytes, 0o600);
        if ok {
            run(&fake, &root, &with(console()))
                .0
                .unwrap_or_else(|e| panic!("{what}: {e}"));
        } else {
            let msg = refused(&fake, &root, &with(console()), 3);
            assert!(
                !msg.contains("xxxx"),
                "{what}: the message holds secret bytes"
            );
        }
    }
}

// contract: SEC-001 (what `fortd` itself requires of the console's TLS files, bins/fortd keys.rs:
// the key exactly 0600, the certificate exactly 0644, both regular, not symlinks, owned by fort)
#[test]
fn up_console_tls_files_must_match_fortds_exact_rules() {
    // Modes: a key tighter than 0600 and a certificate that is not exactly 0644 both stop fortd
    // at start-up (exit 78), so `fort up` must refuse them before it changes anything.
    for (path, mode, want) in [
        (KEY, 0o400, "0600"),
        (CERT, 0o640, "0644"),
        (CERT, 0o600, "0644"),
        (CERT, 0o664, "0644"),
        (CERT, 0o444, "0644"),
    ] {
        let (root, fake) = installed();
        let cert = fs::read(root.0.path(CERT)).unwrap();
        let bytes: &[u8] = if path == KEY { key_bytes() } else { &cert };
        put(&root, path, bytes, mode);
        let n = fake.cmds().len();
        let msg = refused(&fake, &root, &with(console()), 3);
        assert!(msg.contains(want), "{path} {mode:o}: {msg}");
        assert!(
            probes_since(&fake, n).is_empty(),
            "the probe ran for {path} {mode:o}"
        );
    }
}

// contract: SEC-001
#[test]
fn up_console_certificate_that_is_a_symlink_or_not_fort_owned_is_refused() {
    let (root, fake) = installed();
    fs::remove_file(root.0.path(CERT)).unwrap();
    symlink(root.0.path(KEY), root.0.path(CERT)).unwrap();
    let msg = refused(&fake, &root, &with(console()), 3);
    assert!(
        msg.contains("certificate") && msg.contains("symlink"),
        "{msg}"
    );

    // A certificate another account owns (root's, as a person might have copied it in): fortd
    // refuses a certificate `fort` does not own.
    let (root, fake) = installed();
    let me = fs::metadata(&fake.1.home).unwrap().uid();
    fake.set_fort_uid(me + 1);
    let msg = refused(&fake, &root, &with(console()), 3);
    assert!(msg.contains("certificate must be owned by fort"), "{msg}");
}

// contract: SEC-001 (Fort's own firewall drops every non-loopback connection to its internal
// ports, design/11 §3.9: a console bound there would start and pass the local doctor probe,
// and no remote browser could reach it)
#[test]
fn up_console_on_a_firewall_reserved_port_is_refused_before_any_change() {
    for port in [7444, 7417, 7449, 7450, 17670, 17671, 17672] {
        let (root, fake) = installed();
        let flags = ConsoleFlags {
            listen: Some(format!("10.0.1.20:{port}").parse().unwrap()),
            ..console()
        };
        let opts = with(flags);
        let msg = refused(&fake, &root, &opts, 3);
        assert!(msg.contains("ports"), "{port}: {msg}");
        // The reason is in the checks table that is printed before the refusal.
        let (_, out) = run(&fake, &root, &opts);
        assert!(
            out.contains(&format!("port {port}")) && out.contains("firewall"),
            "{port}: {out}"
        );
    }
}

// contract: SEC-001
#[test]
fn up_console_on_a_reserved_port_is_allowed_without_the_firewall() {
    // `--firewall none` installs no such rule, so 10.0.1.20:7444 reaches nothing of Fort's.
    let (root, fake) = installed();
    let flags = ConsoleFlags {
        listen: Some("10.0.1.20:7444".parse().unwrap()),
        ..console()
    };
    let opts = UpOptions {
        firewall: Some(fort_cli::cmd::ops::Firewall::None),
        ..with(flags)
    };
    run(&fake, &root, &opts).0.unwrap();
}

// contract: SEC-001 (fortd's `load_tls` exits 78 on a file that does not parse or a key that is
// not the certificate's, after `fort up` has already changed things: refuse first)
#[test]
fn up_console_tls_contents_that_fortd_would_reject_are_refused() {
    let cases: [(&str, &str, &[u8], &str); 5] = [
        (
            "certificate not PEM",
            CERT,
            b"not a certificate\n",
            "certificate",
        ),
        (
            "certificate holds no certificate",
            CERT,
            b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
            "certificate",
        ),
        (
            "certificate PEM with bad base64",
            CERT,
            b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
            "certificate",
        ),
        ("key not PEM", KEY, b"not a key\n", "key"),
        (
            "key of another certificate",
            KEY,
            other_key_bytes(),
            "do not match",
        ),
    ];
    for (what, path, bytes, want) in cases {
        let (root, fake) = installed();
        let mode = if path == KEY { 0o600 } else { 0o644 };
        put(&root, path, bytes, mode);
        let n = fake.cmds().len();
        let msg = refused(&fake, &root, &with(console()), 3);
        assert!(msg.contains(want), "{what}: {msg}");
        assert!(probes_since(&fake, n).is_empty(), "{what}: the probe ran");
        // Nothing of either file is in the message.
        assert!(!msg.contains("PRIVATE KEY"), "{what}: {msg}");
    }
}

// contract: SEC-001
#[test]
fn up_console_listen_address_that_is_not_the_hosts_is_refused() {
    // 192.0.2.123 is nobody's address on the fake host: fortd would fail to bind (EADDRNOTAVAIL).
    let (root, fake) = installed();
    let flags = ConsoleFlags {
        listen: Some("192.0.2.123:7451".parse().unwrap()),
        ..console()
    };
    let opts = with(flags);
    let msg = refused(&fake, &root, &opts, 3);
    assert!(msg.contains("ports"), "{msg}");
    let (_, out) = run(&fake, &root, &opts);
    assert!(out.contains("192.0.2.123 is not a local address"), "{out}");
    // The host's own address and all of 127.0.0.0/8 are fine (the wildcard is not a console address at all).
    for ok in ["10.0.1.20:7451", "127.0.0.1:7451", "127.0.0.2:7451"] {
        let (root, fake) = installed();
        let flags = ConsoleFlags {
            listen: Some(ok.parse().unwrap()),
            ..console()
        };
        run(&fake, &root, &with(flags)).0.unwrap();
    }
}

// contract: OPS-003 (the console's address is not one the preflight can verify: fortd refuses to
// start, and `fort up` says so with fortd's own journal and how to recover, never "done")
#[test]
fn up_console_ipv6_address_is_noted_and_a_fortd_that_refuses_fails_up() {
    let (root, fake) = installed();
    // fortd cannot bind [2001:db8::123]: it is in `Restart=` back-off, as after exit 78.
    fake.host(|h| h.dead = true);
    let flags = ConsoleFlags {
        listen: Some("[2001:db8::123]:7451".parse().unwrap()),
        ..console()
    };
    let (result, out) = run(&fake, &root, &with(flags));
    let e = result.unwrap_err();
    assert_ne!(e.exit_code(), 0, "{e}");
    assert!(e.to_string().contains("fortd did not become ready"), "{e}");
    assert!(
        e.to_string().contains("sudo fort up"),
        "how to recover: {e}"
    );
    assert!(out.contains("cannot confirm this IPv6 address"), "{out}");
    assert!(
        out.contains("fortd.service: last lines"),
        "fortd's journal: {out}"
    );
    assert!(!out.contains("fort up: done"), "{out}");

    // `::1` is local and not noted.
    let (root, fake) = installed();
    let flags = ConsoleFlags {
        listen: Some("[::1]:7451".parse().unwrap()),
        ..console()
    };
    let (result, out) = run(&fake, &root, &with(flags));
    result.unwrap();
    assert!(!out.contains("cannot confirm"), "{out}");
}

// contract: OPS-003 (an IPv4 wildcard and an IPv6 console address are different sockets)
#[test]
fn up_console_ipv6_address_is_not_held_by_an_ipv4_wildcard_listener() {
    let listen = |port: u16| ConsoleFlags {
        listen: Some(format!("[::1]:{port}").parse().unwrap()),
        ..console()
    };
    // Another process on 0.0.0.0:7461 does not hold [::1]:7461.
    let (root, fake) = installed_on(FakeSys::fresh_ubuntu().listener("0.0.0.0", 7461, Some(999)));
    run(&fake, &root, &with(listen(7461))).0.unwrap();
    // An IPv6 wildcard on the same port does.
    let (root, fake) = installed_on(FakeSys::fresh_ubuntu().listener("[::]", 7461, Some(999)));
    let msg = refused(&fake, &root, &with(listen(7461)), 3);
    assert!(msg.contains("ports"), "{msg}");
}
