//! Only answers to allowed names widen the guard (contract: ARC-006, SPA-643).

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};

use super::{Admit, answer_addrs};
use crate::dns::{Allow, Config, Log, answer, parse_query};
use crate::fixed::{Fixed, reply};

fn packet(name: &str) -> Vec<u8> {
    let mut p = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.').filter(|l| !l.is_empty()) {
        p.push(u8::try_from(label.len()).unwrap());
        p.extend(label.as_bytes());
    }
    p.push(0);
    p.extend([0, 1, 0, 1]);
    p
}

const ROTATED: Ipv4Addr = Ipv4Addr::new(140, 82, 121, 34);

#[test]
fn the_addresses_of_a_successful_answer_are_read_and_nothing_else() {
    let q = packet("ghcr.io");
    let one = reply(&q, &parse_query(&q).unwrap(), ROTATED);
    assert_eq!(answer_addrs(&one), [ROTATED]);
    // Two answers, the second behind a CNAME-like record of another type.
    let mut two = one.clone();
    two[7] = 3;
    two.extend([0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 5, 0, 2, 0xC0, 0x0C]);
    two.extend([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 140, 82, 121, 33]);
    assert_eq!(
        answer_addrs(&two),
        [ROTATED, Ipv4Addr::new(140, 82, 121, 33)]
    );
    // Not NOERROR, not a response, cut short, or claiming more answers than it holds: none.
    let mut nx = one.clone();
    nx[3] |= 3;
    assert!(answer_addrs(&nx).is_empty());
    assert!(answer_addrs(&q).is_empty());
    assert!(answer_addrs(&one[..one.len() - 1]).is_empty());
    let mut short = one;
    short[7] = 2;
    assert!(answer_addrs(&short).is_empty());
    assert!(answer_addrs(&[]).is_empty());
}

/// An upstream that answers every query with [`ROTATED`], after `tamper` has had the reply.
fn upstream_with(tamper: fn(&mut Vec<u8>)) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let q = &buf[..n];
            if let Some(query) = parse_query(q) {
                let mut r = reply(q, &query, ROTATED);
                tamper(&mut r);
                let _ = socket.send_to(&r, from);
            }
        }
    });
    addr
}

fn upstream() -> SocketAddr {
    upstream_with(|_| {})
}

#[tokio::test]
async fn only_an_allowed_names_answer_widens_the_guard() {
    // contract: ARC-006
    let dir = std::env::temp_dir().join(format!("fort-e2e-admit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let allow = Allow::parse("ghcr.io\n");
    let cfg = Config {
        listen: "127.0.0.2:53".parse().unwrap(),
        fixed: Fixed::parse("api.example 198.19.0.10\n", &allow).unwrap(),
        allow,
        log: Log::new(&dir),
        upstream: upstream(),
        search: vec!["home".to_owned()],
        admit: Admit::Record(seen.clone()),
    };
    let client: SocketAddr = "198.18.0.9:4000".parse().unwrap();
    // An unlisted name, a search expansion of the allowed one and a fixed answer: none widen it.
    for name in ["evil.example", "ghcr.io.home", "api.example"] {
        answer(&cfg, &client, &packet(name)).await;
        assert!(seen.lock().unwrap().is_empty(), "{name} widened the guard");
    }
    // The allowed name: its answer's address is let through, before the client gets it.
    let got = answer(&cfg, &client, &packet("ghcr.io")).await;
    assert_eq!(answer_addrs(&got), [ROTATED]);
    assert_eq!(*seen.lock().unwrap(), [ROTATED]);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn a_reply_to_another_query_widens_nothing() {
    // contract: ARC-006
    let dir = std::env::temp_dir().join(format!("fort-e2e-admit-id-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let client: SocketAddr = "198.18.0.9:4000".parse().unwrap();
    // Another transaction id, then another question (one letter of the name changed).
    let tampered: [fn(&mut Vec<u8>); 2] = [|r| r[1] ^= 0xFF, |r| r[13] ^= 0x01];
    for tamper in tampered {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let cfg = Config {
            listen: "127.0.0.2:53".parse().unwrap(),
            allow: Allow::parse("ghcr.io\n"),
            fixed: Fixed::default(),
            log: Log::new(&dir),
            upstream: upstream_with(tamper),
            search: Vec::new(),
            admit: Admit::Record(seen.clone()),
        };
        // The mismatched reply did come back (so only the check kept it out) and widened nothing.
        let got = answer(&cfg, &client, &packet("ghcr.io")).await;
        assert_eq!(answer_addrs(&got), [ROTATED], "the reply was not forwarded");
        assert!(
            seen.lock().unwrap().is_empty(),
            "a mismatched reply widened the guard"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

static ADDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// An `nft` stand-in that takes a while and counts its finished calls; it refuses the
/// unspecified address, as `nft` refuses one inside a range already in the set.
fn slow_add(addr: Ipv4Addr) -> Result<(), String> {
    if addr.is_unspecified() {
        return Err("interval overlaps with an existing one".to_owned());
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    ADDS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

#[test]
fn a_second_answer_for_an_address_waits_until_it_is_let_through() {
    // contract: ARC-006
    let admit = Admit::Nft {
        done: Arc::default(),
        add: slow_add,
    };
    // Two answers for the same new address at once: whichever returns, the address is already
    // let through by then (so neither client can connect early), and it is added only once. The
    // barrier starts both together, well inside the stand-in's 200 ms.
    let start = Arc::new(std::sync::Barrier::new(2));
    let callers: Vec<_> = (0..2)
        .map(|_| {
            let (admit, start) = (admit.clone(), start.clone());
            std::thread::spawn(move || {
                start.wait();
                admit.admit(&[ROTATED]);
                ADDS.load(std::sync::atomic::Ordering::SeqCst)
            })
        })
        .collect();
    for caller in callers {
        assert_eq!(
            caller.join().unwrap(),
            1,
            "an admit returned before the add finished"
        );
    }
    assert_eq!(ADDS.load(std::sync::atomic::Ordering::SeqCst), 1);
    // A refused add is not remembered as let through, and does not stop the next address.
    let Admit::Nft { done, .. } = &admit else {
        unreachable!()
    };
    admit.admit(&[Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(140, 82, 121, 33)]);
    let done = done.lock().unwrap();
    assert!(!done.contains(&Ipv4Addr::UNSPECIFIED));
    assert!(done.contains(&Ipv4Addr::new(140, 82, 121, 33)) && done.contains(&ROTATED));
}
