//! Finite startup capture: owned Hyper HTTP/1 driver and bounded pre-parser I/O.
use super::{DockerError, StartupOutput, startup_frames::MuxDecoder, startup_io::BudgetIo};
use http_body_util::{BodyExt, Empty};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    client::conn::http1,
    header,
};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::{Instant, timeout_at},
};

pub(crate) async fn capture_http<T>(
    io: T,
    id: &str,
    deadline: Instant,
) -> Result<StartupOutput, DockerError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send,
{
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DockerError::Failed);
    }
    timeout_at(deadline, exchange(io, id, deadline))
        .await
        .map_err(|_| DockerError::Timeout)?
}
async fn exchange<T>(io: T, id: &str, deadline: Instant) -> Result<StartupOutput, DockerError>
where
    T: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut builder = http1::Builder::new();
    builder
        .max_buf_size(8192)
        .max_header_size(8192)
        .max_headers(32);
    let (mut sender, connection) = builder
        .handshake(TokioIo::new(BudgetIo::new(io)))
        .await
        .map_err(|_| DockerError::Failed)?;
    let request=Request::builder().uri(format!("/v1.48/containers/{id}/logs?stdout=true&stderr=true&follow=false&timestamps=false&details=false&tail=all"))
        .header(header::HOST,"localhost").header(header::ACCEPT_ENCODING,"identity").body(Empty::<Bytes>::new()).map_err(|_|DockerError::Failed)?;
    let work = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| DockerError::Failed)?;
        policy(&response)?;
        consume(response.into_body(), deadline).await
    };
    tokio::pin!(connection);
    tokio::pin!(work);
    let mut driving = true;
    loop {
        tokio::select! {
            biased;
            r=&mut connection,if driving=>{r.map_err(|_|DockerError::Failed)?;driving=false;},
            r=&mut work=>return r,
        }
    }
}
fn one(headers: &hyper::HeaderMap, name: header::HeaderName) -> Option<&str> {
    if headers.get_all(&name).iter().count() != 1 {
        return None;
    }
    headers.get(name)?.to_str().ok().map(str::trim)
}

fn policy(response: &Response<Incoming>) -> Result<(), DockerError> {
    let h = response.headers();
    let content = one(h, header::CONTENT_TYPE)
        .is_some_and(|s| s.eq_ignore_ascii_case("application/vnd.docker.multiplexed-stream"));
    let encoding = !h.contains_key(header::CONTENT_ENCODING)
        || one(h, header::CONTENT_ENCODING).is_some_and(|s| s.eq_ignore_ascii_case("identity"));
    let cl = h.contains_key(header::CONTENT_LENGTH);
    let te = h.contains_key(header::TRANSFER_ENCODING);
    let framing = match (cl, te) {
        (true, false) => one(h, header::CONTENT_LENGTH)
            .and_then(|s| s.parse::<u64>().ok())
            .is_some_and(|n| n <= 256 * 1024),
        (false, true) => {
            one(h, header::TRANSFER_ENCODING).is_some_and(|s| s.eq_ignore_ascii_case("chunked"))
        }
        _ => false,
    };
    if response.status() != hyper::StatusCode::OK || !content || !encoding || !framing {
        return Err(DockerError::Failed);
    }
    Ok(())
}
async fn consume(mut body: Incoming, deadline: Instant) -> Result<StartupOutput, DockerError> {
    let mut mux = MuxDecoder::new();
    while let Some(frame) = body.frame().await {
        if Instant::now() >= deadline {
            return Err(DockerError::Timeout);
        }
        let frame = frame.map_err(|_| DockerError::Failed)?;
        match frame.into_data() {
            Ok(bytes) => mux.push(&bytes)?,
            Err(frame) => {
                let h = frame.into_trailers().map_err(|_| DockerError::Failed)?;
                if [
                    header::CONTENT_LENGTH,
                    header::TRANSFER_ENCODING,
                    header::CONTENT_ENCODING,
                ]
                .iter()
                .any(|name| h.contains_key(name))
                {
                    return Err(DockerError::Failed);
                }
            }
        }
    }
    mux.finish()
}
#[cfg(test)]
#[path = "startup_http/tests.rs"]
mod tests;
