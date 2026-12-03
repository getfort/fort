//! pcap reassembly over a capture built here in the layout tcpdump writes (`-i lo`: Ethernet
//! link type), with a request split across two segments delivered out of order and resent.

use crate::pcap::{parse, split_http};

fn frame(seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 12];
    f.extend([0x08, 0x00]); // IPv4
    let total = u16::try_from(20 + 20 + payload.len()).unwrap();
    let mut ip = vec![
        0x45, 0, 0, 0, 0, 0, 0, 0, 64, 6, 0, 0, 127, 0, 0, 1, 172, 17, 0, 1,
    ];
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    f.extend(ip);
    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&40_000u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&7450u16.to_be_bytes());
    tcp[4..8].copy_from_slice(&seq.to_be_bytes());
    tcp[12] = 5 << 4;
    f.extend(tcp);
    f.extend_from_slice(payload);
    f
}

fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(0xa1b2_c3d4u32.to_le_bytes());
    out.extend(2u16.to_le_bytes());
    out.extend(4u16.to_le_bytes());
    out.extend([0u8; 8]);
    out.extend(65535u32.to_le_bytes());
    out.extend(1u32.to_le_bytes());
    for f in frames {
        out.extend([0u8; 8]);
        let len = u32::try_from(f.len()).unwrap().to_le_bytes();
        out.extend(len);
        out.extend(len);
        out.extend(f);
    }
    out
}

const REQ: &[u8] = b"POST /tools/echo/mcp HTTP/1.1\r\nHost: 172.17.0.1:7450\r\nx-fort-attest: v1.abc\r\nContent-Length: 14\r\n\r\n{\"id\":1,\"x\":1}";

#[test]
fn a_flow_is_reassembled_by_sequence_number() {
    let (a, b) = REQ.split_at(40);
    let base = 1_000u32;
    let second = base + u32::try_from(a.len()).unwrap();
    // Out of order, and the second segment resent.
    let file = pcap(&[frame(second, b), frame(base, a), frame(second, b)]);
    let got = parse(&file).unwrap();
    assert_eq!(got.len(), 1);
    let r = &got[0];
    assert_eq!(
        (r.method.as_str(), r.path.as_str()),
        ("POST", "/tools/echo/mcp")
    );
    assert_eq!(r.header("X-Fort-Attest"), Some("v1.abc"));
    assert_eq!(r.body, b"{\"id\":1,\"x\":1}");
}

#[test]
fn keep_alive_requests_are_split_and_junk_is_refused() {
    let mut two = REQ.to_vec();
    two.extend_from_slice(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    let got = split_http(&two).unwrap();
    assert_eq!(
        got.iter().map(|r| r.method.as_str()).collect::<Vec<_>>(),
        ["POST", "GET"]
    );
    assert!(split_http(b"POST / HTTP/1.1\r\nContent-Length: 99\r\n\r\nshort").is_err());
    assert!(parse(b"not a pcap file at all, no magic").is_err());
}
