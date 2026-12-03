//! Recorded `fort-e2e-deny` lines and `violations.jsonl` records.

use super::{dns_violations, kernel_violations, parse};

#[test]
fn guardlog_parses_kernel_lines() {
    // A host process (output hook): a uid, no input interface.
    let out = "Nov  9 12:00:01 vm kernel: fort-e2e-deny IN= OUT=ens4 SRC=10.0.0.5 DST=192.0.2.1 LEN=60 \
               TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=TCP SPT=41234 DPT=9 WINDOW=64240 RES=0x00 SYN URGP=0 UID=65534 GID=65534";
    let v = parse(out).unwrap();
    assert_eq!((v.src.as_str(), v.dst.as_str()), ("10.0.0.5", "192.0.2.1"));
    assert_eq!(
        (v.proto.as_str(), v.dport, v.uid, v.iif),
        ("TCP", Some(9), Some(65534), None)
    );
    // A container (forward hook): an input interface, no uid.
    let fwd = "kernel: fort-e2e-deny IN=docker0 OUT=ens4 SRC=172.17.0.2 DST=192.0.2.1 LEN=60 PROTO=UDP SPT=5353 DPT=53";
    let v = parse(fwd).unwrap();
    assert_eq!(
        (v.iif.as_deref(), v.uid, v.dport),
        (Some("docker0"), None, Some(53))
    );
    // ICMP has no port. A line without the prefix, or without addresses, is not a violation.
    let icmp = "fort-e2e-deny IN= OUT=ens4 SRC=10.0.0.5 DST=192.0.2.1 PROTO=ICMP TYPE=8 CODE=0";
    assert_eq!(parse(icmp).unwrap().dport, None);
    assert!(parse("kernel: IN= OUT=ens4 SRC=10.0.0.5 DST=192.0.2.1 PROTO=TCP").is_none());
    assert!(parse("fort-e2e-deny IN= OUT=").is_none());
    let text = format!("noise\n{out}\nmore noise\n{fwd}\n");
    assert_eq!(kernel_violations(&text).len(), 2);
}

#[test]
fn dns_violations_never_hide_a_damaged_record() {
    let text = "{\"ts\":1700,\"name\":\"a.probe.fort-e2e.invalid\",\"client\":\"127.0.0.1:5000\"}\n\n\
                not json\n{\"ts\":2}\n";
    let got = dns_violations(text);
    assert_eq!(got.len(), 3);
    assert_eq!(
        (got[0].ts, got[0].name.as_str()),
        (1700, "a.probe.fort-e2e.invalid")
    );
    assert_eq!(got[1].name, "<unreadable>");
    assert_eq!(got[2].name, "<unreadable>");
    assert!(dns_violations("").is_empty());
}
