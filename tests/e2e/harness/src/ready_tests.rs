use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use super::{READYZ_URL, code_of, curl_args, readyz, wait_until};

const TICK: Duration = Duration::from_millis(1);

#[test]
fn curl_prints_only_the_status_of_the_url() {
    let args = curl_args(READYZ_URL);
    assert_eq!(args.last().map(String::as_str), Some(READYZ_URL));
    assert!(args.windows(2).any(|w| w == ["-w", "%{http_code}"]));
    assert!(args.windows(2).any(|w| w == ["-o", "/dev/null"]));
    assert!(args[0].contains('k'), "the API's certificate is Fort's own");
}

#[test]
fn what_curl_printed_gives_the_code() {
    assert_eq!(code_of("200"), Ok(200));
    assert_eq!(code_of("503\n"), Ok(503));
    assert_eq!(code_of("404"), Ok(404));
    assert!(code_of("000").is_err_and(|e| e.contains("no HTTP answer")));
    assert!(code_of("").is_err());
    assert!(code_of("ok").is_err_and(|e| e.contains("not an HTTP status")));
}

/// A one-shot plain-HTTP server answering `reply` to whatever request arrives.
fn serve(reply: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/readyz", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            let _ = s.write_all(reply.as_bytes());
        }
    });
    url
}

#[test]
fn readyz_reads_the_status_of_the_real_answer() {
    assert_eq!(
        readyz(&serve(
            "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n"
        )),
        Ok(503)
    );
    assert_eq!(
        readyz(&serve("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")),
        Ok(200)
    );
    // Nothing listening: the error names the URL.
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/readyz", free.local_addr().unwrap());
    drop(free);
    assert!(readyz(&url).is_err_and(|e| e.contains(&url)));
}

#[test]
fn a_daemon_that_gets_ready_after_a_while_passes() {
    let mut answers = vec![
        Err("connect: refused".to_owned()),
        Ok(503),
        Ok(503),
        Ok(200),
    ]
    .into_iter();
    let got = wait_until(
        Duration::from_secs(5),
        TICK,
        || answers.next().unwrap(),
        || panic!("the journal is only read on failure"),
    );
    assert_eq!(got, Ok(()));
}

#[test]
fn a_daemon_that_never_gets_ready_fails_with_its_journal() {
    let got = wait_until(
        Duration::from_millis(20),
        TICK,
        || Ok(503),
        || "fortd[1]: tool host unavailable".to_owned(),
    );
    let why = got.unwrap_err();
    assert!(why.contains("not ready within"), "{why}");
    assert!(
        why.contains("/readyz answered 503"),
        "the last answer: {why}"
    );
    assert!(
        why.contains("tool host unavailable"),
        "the journal tail: {why}"
    );
    // A daemon that never answers at all is named the same way.
    let silent = wait_until(
        Duration::from_millis(20),
        TICK,
        || Err("https://127.0.0.1:7443/readyz: no HTTP answer".to_owned()),
        String::new,
    );
    assert!(silent.is_err_and(|e| e.contains("no HTTP answer")));
}
