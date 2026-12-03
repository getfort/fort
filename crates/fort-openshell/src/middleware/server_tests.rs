use std::pin::Pin;

use futures_core::Stream;
use tokio::net::{TcpListener, TcpStream};

use super::incoming;

#[tokio::test]
async fn accepted_connections_have_nodelay() {
    // contract: ENF-009
    // Nagle's algorithm on the gate's side holds each answer for the supervisor's delayed ACK,
    // about 40 ms on Linux, twice the p99 budget (SPA-672).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut accepted = incoming(listener);
    let client = tokio::spawn(TcpStream::connect(addr));
    let stream = std::future::poll_fn(|cx| Pin::new(&mut accepted).poll_next(cx))
        .await
        .unwrap()
        .unwrap();
    assert!(stream.nodelay().unwrap());
    drop(client.await.unwrap().unwrap());
}
