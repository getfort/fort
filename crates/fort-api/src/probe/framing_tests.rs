use std::time::Duration;

use super::*;

const MAX: usize = 16 * 1024;

fn http(head: &str, body: &[u8]) -> Vec<u8> {
    let mut v = format!("{head}\r\n\r\n").into_bytes();
    v.extend_from_slice(body);
    v
}

#[test]
fn a_content_length_body_is_complete_only_when_read_whole() {
    let body = br#"{"error":"relay_attest_missing"}"#;
    let whole = parse(&http("HTTP/1.1 401 X\r\nContent-Length: 32", body), MAX).unwrap();
    assert!(whole.complete);
    assert_eq!(whole.body, body);
    let short = parse(&http("HTTP/1.1 401 X\r\nContent-Length: 999", body), MAX).unwrap();
    assert!(
        !short.complete,
        "the connection closed before the advertised length"
    );
    let long = parse(&http("HTTP/1.1 401 X\r\nContent-Length: 4", body), MAX).unwrap();
    assert!(
        !long.complete,
        "more than the advertised length is not a clean answer"
    );
}

#[test]
fn a_chunked_body_is_complete_only_with_its_terminator() {
    let ended = http(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked",
        b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
    );
    let got = parse(&ended, MAX).unwrap();
    assert_eq!(
        (got.body.as_slice(), got.complete),
        (&b"hello world"[..], true)
    );
    let cut = parse(
        &http(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked",
            b"5\r\nhello\r\n6\r\n wo",
        ),
        MAX,
    )
    .unwrap();
    assert_eq!(
        (cut.body.as_slice(), cut.complete),
        (&b"hello wo"[..], false),
        "what was read is kept"
    );
    let garbled = parse(
        &http("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked", b"zz\r\nx"),
        MAX,
    )
    .unwrap();
    assert!(!garbled.complete);
}

#[test]
fn no_framing_or_no_end_of_headers_is_incomplete() {
    assert!(
        !parse(&http("HTTP/1.1 200 OK", b"{}"), MAX)
            .unwrap()
            .complete
    );
    assert!(
        !parse(b"HTTP/1.1 401 X\r\nContent-Le", MAX)
            .unwrap()
            .complete
    );
    assert!(
        parse(&http("HTTP/1.1 204 No Content", b""), MAX)
            .unwrap()
            .complete
    );
    let over = http("HTTP/1.1 200 OK\r\nContent-Length: 40", &[b'x'; 40]);
    assert!(
        !parse(&over, 30).unwrap().complete,
        "an answer over the read limit was cut"
    );
    assert!(parse(b"nonsense", MAX).is_none());
}

#[tokio::test]
async fn the_reader_keeps_what_arrived_before_a_timeout() {
    let (mut client, mut server) = tokio::io::duplex(64);
    tokio::io::AsyncWriteExt::write_all(
        &mut server,
        b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\npart",
    )
    .await
    .unwrap();
    // The server never finishes nor closes: the deadline ends the read, the bytes stay.
    let got = read(&mut client, Instant::now() + Duration::from_millis(50), MAX).await;
    let http = parse(&got, MAX).unwrap();
    assert_eq!(
        (http.status, http.body.as_slice(), http.complete),
        (200, &b"part"[..], false)
    );
    drop(server);
}
