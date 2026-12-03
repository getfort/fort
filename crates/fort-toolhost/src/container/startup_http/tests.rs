use super::*;
use crate::container::startup_test_io::{Observations, ObservedIo};
use std::fmt::Write as _;
use std::sync::{Arc, atomic::Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Duration, Instant};
const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
fn mux(tag: u8, data: &[u8]) -> Vec<u8> {
    let mut v = vec![tag, 0, 0, 0];
    v.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
    v.extend_from_slice(data);
    v
}
async fn exchange(response: Vec<u8>, keep_open: bool) -> Result<StartupOutput, DockerError> {
    let (io, mut peer) = tokio::io::duplex(64);
    let seen = Arc::new(Observations::default());
    let observed = ObservedIo {
        inner: io,
        seen: seen.clone(),
    };
    let capture = capture_http(observed, ID, Instant::now() + Duration::from_secs(2));
    let server = async {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            let b = peer.read_u8().await.unwrap();
            request.push(b);
            assert!(request.len() <= 1024);
        }
        assert!(String::from_utf8_lossy(&request).contains("tail=all"));
        for bytes in response.chunks(3) {
            if peer.write_all(bytes).await.is_err() {
                return;
            }
        }
        if keep_open {
            let mut b = [0];
            assert_eq!(peer.read(&mut b).await.unwrap(), 0);
        }
    };
    let (result, ()) = tokio::join!(capture, server);
    assert!(seen.dropped.load(Ordering::SeqCst));
    assert!(seen.max_read.load(Ordering::SeqCst) <= 8192);
    assert!(seen.read.load(Ordering::SeqCst) + seen.written.load(Ordering::SeqCst) <= 256 * 1024);
    result
}
fn header(framing: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\n{framing}\r\n").into_bytes()
}
#[tokio::test(start_paused = true)]
async fn startup_http_completion_while_keepalive_open() {
    let data = mux(2, b"synthetic startup output\n");
    let mut bytes = header("Transfer-Encoding: chunked\r\n");
    bytes.extend(format!("{:x}\r\n", data.len()).bytes());
    bytes.extend(&data);
    bytes.extend(b"\r\n0\r\nX-End: yes\r\n\r\n");
    assert_eq!(
        exchange(bytes, true).await.unwrap().parts().1,
        b"synthetic startup output\n"
    );
    let mut bytes = header(&format!("Content-Length: {}\r\n", data.len()));
    bytes.extend(&data);
    assert_eq!(
        exchange(bytes, true).await.unwrap().parts().1,
        b"synthetic startup output\n"
    );
    assert!(
        exchange(header("Content-Length: 0\r\n"), true)
            .await
            .unwrap()
            .parts()
            .0
            .is_empty()
    );
}
#[tokio::test(start_paused = true)]
async fn startup_http_policy_and_incomplete_frames_refuse() {
    for framing in [
        "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: gzip, chunked\r\n",
        "Content-Length: 0\r\nContent-Encoding: gzip\r\n",
        "Content-Length: 999999999999\r\n",
        "",
    ] {
        assert!(exchange(header(framing), false).await.is_err());
    }
    for kind in ["application/vnd.docker.raw-stream", "text/plain"] {
        let bytes = format!("HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: 0\r\n\r\n")
            .into_bytes();
        assert!(exchange(bytes, false).await.is_err());
    }
    for tag in [0, 3, 9] {
        let data = mux(tag, b"daemon text must not escape");
        let mut b = header(&format!("Content-Length: {}\r\n", data.len()));
        b.extend(data);
        assert!(exchange(b, false).await.is_err());
    }
    let mut b = header("Content-Length: 9\r\n");
    b.extend([2, 0, 0, 0, 0, 0, 0, 9, 1]);
    assert!(exchange(b, false).await.is_err());
    let huge = format!("X-Large: {}\r\nContent-Length: 0\r\n", "x".repeat(9000));
    assert!(exchange(header(&huge), false).await.is_err());
    let mut trailers = header("Transfer-Encoding: chunked\r\n");
    trailers.extend(format!("0\r\nX-Huge: {}\r\n\r\n", "x".repeat(9000)).bytes());
    assert!(exchange(trailers, false).await.is_err());
}
#[tokio::test(start_paused = true)]
async fn startup_http_cancel_drops_owned_connection() {
    let (io, mut peer) = tokio::io::duplex(64);
    let seen = Arc::new(Observations::default());
    let mut capture = Box::pin(capture_http(
        ObservedIo {
            inner: io,
            seen: seen.clone(),
        },
        ID,
        Instant::now() + Duration::from_secs(2),
    ));
    let barrier = async {
        let mut b = Vec::new();
        while !b.ends_with(b"\r\n\r\n") {
            b.push(peer.read_u8().await.unwrap());
        }
    };
    tokio::select! {r=&mut capture=>panic!("finished before response: {}",r.is_ok()),()=barrier=>{}}
    drop(capture);
    assert!(seen.dropped.load(Ordering::SeqCst));
    let mut b = [0];
    assert_eq!(peer.read(&mut b).await.unwrap(), 0);
}

#[tokio::test(start_paused = true)]
async fn startup_http_deadline_and_peer_close_drop_driver() {
    for close in [false, true] {
        let (io, mut peer) = tokio::io::duplex(64);
        let seen = Arc::new(Observations::default());
        let mut capture = Box::pin(capture_http(
            ObservedIo {
                inner: io,
                seen: seen.clone(),
            },
            ID,
            Instant::now() + Duration::from_secs(2),
        ));
        let request_received = async {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(peer.read_u8().await.unwrap());
                assert!(request.len() <= 1024);
            }
        };
        tokio::select! {r=&mut capture=>panic!("early completion: {}",r.is_ok()),()=request_received=>{}}
        let before = seen.read.load(Ordering::SeqCst);
        if close {
            drop(peer);
            assert!(capture.await.is_err());
        } else {
            tokio::time::advance(Duration::from_secs(3)).await;
            assert!(matches!(capture.await, Err(DockerError::Timeout)));
            assert_eq!(
                peer.read_u8().await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        }
        assert!(seen.dropped.load(Ordering::SeqCst));
        tokio::task::yield_now().await;
        assert_eq!(seen.read.load(Ordering::SeqCst), before);
    }
}

#[tokio::test(start_paused = true)]
async fn startup_http_wire_budget_after_complete_mux_frame() {
    let mut bytes = header("Transfer-Encoding: chunked\r\n");
    bytes.extend(b"8\r\n\x01\x00\x00\x00\x00\x00\x00\x00\r\n");
    // Leading zeros in the NEXT HTTP chunk size leave the mux decoder at a valid boundary.
    // Exhaustion cannot be represented as successful end-of-body/empty startup output.
    bytes.extend(vec![b'0'; 256 * 1024]);
    bytes.extend(b"1\r\nx\r\n0\r\n\r\n");
    assert!(exchange(bytes, false).await.is_err());
    for size in ["ffffffffffffffff", "fffffffffffffffff"] {
        let mut b = header("Transfer-Encoding: chunked\r\n");
        b.extend(format!("{size}\r\n").bytes());
        assert!(exchange(b, false).await.is_err());
    }
}
#[tokio::test(start_paused = true)]
async fn startup_http_header_and_trailer_count_limits() {
    let mut many = String::new();
    for number in 0..64 {
        write!(many, "X-{number}: yes\r\n").unwrap();
    }
    assert!(
        exchange(header(&format!("Content-Length: 0\r\n{many}")), false)
            .await
            .is_err()
    );
    let mut b = header("Transfer-Encoding: chunked\r\n");
    b.extend(format!("0\r\n{many}\r\n").bytes());
    assert!(exchange(b, false).await.is_err());
    assert!(
        exchange(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            false
        )
        .await
        .is_err()
    );
    assert!(
        exchange(
            b"HTTP/1.1 500 Failed\r\nContent-Length: 0\r\n\r\n".to_vec(),
            false
        )
        .await
        .is_err()
    );
}
