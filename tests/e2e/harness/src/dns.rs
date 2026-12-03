//! The DNS stub (ARC-006): the one resolver a guarded source can reach. It forwards only
//! allowlisted names to the real upstream, answers every other name `REFUSED` and records it
//! as a violation, because data can leave in a query name. Two instances run, writing one
//! shared log: on the host (`127.0.0.2:53`) and in the bridges' namespace (`198.18.0.53:53`).

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::fixed::{self, Fixed};

/// The names the stub forwards: exact names and `*.suffix` entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allow {
    exact: BTreeSet<String>,
    suffixes: Vec<String>,
}

impl Allow {
    /// One name or `*.suffix` per line; `#` starts a comment.
    pub fn parse(text: &str) -> Self {
        let mut allow = Self::default();
        for line in text
            .lines()
            .map(|l| l.split('#').next().unwrap_or_default().trim())
        {
            let name = line.trim_end_matches('.').to_ascii_lowercase();
            if let Some(suffix) = name.strip_prefix("*.") {
                allow.suffixes.push(suffix.to_owned());
            } else if !name.is_empty() {
                allow.exact.insert(name);
            }
        }
        allow
    }

    /// Whether the stub forwards `name`. `*.x` covers names under `x`, not `x` itself.
    pub fn permits(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        self.exact.contains(&name)
            || self.suffixes.iter().any(|s| {
                name.strip_suffix(s.as_str())
                    .is_some_and(|rest| rest.ends_with('.'))
            })
    }
}

/// The one question of a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The transaction id.
    pub id: u16,
    /// The header flags.
    pub flags: u16,
    /// The lower-cased name, without the root dot.
    pub name: String,
    /// The question's type (1 = A).
    pub qtype: u16,
    /// The question's class (1 = IN).
    pub qclass: u16,
    /// Where the question section ends in the packet.
    pub question_end: usize,
}

const HEADER: usize = 12;

fn be16(packet: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*packet.get(at)?, *packet.get(at + 1)?]))
}

/// Parses a query: one question, uncompressed labels. Anything else is `None`, and the stub
/// answers it `REFUSED` without forwarding.
pub fn parse_query(packet: &[u8]) -> Option<Query> {
    let flags = be16(packet, 2)?;
    if flags & 0x8000 != 0 || be16(packet, 4)? != 1 {
        return None;
    }
    let (mut at, mut labels, mut total) = (HEADER, Vec::new(), 0usize);
    loop {
        let len = usize::from(*packet.get(at)?);
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        let label = packet.get(at + 1..at + 1 + len)?;
        total += len + 1;
        if total > 254 {
            return None;
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        at += 1 + len;
    }
    let question_end = at + 1 + 4;
    packet.get(..question_end)?;
    Some(Query {
        id: be16(packet, 0)?,
        flags,
        name: labels.join("."),
        qtype: be16(packet, question_end - 4)?,
        qclass: be16(packet, question_end - 2)?,
        question_end,
    })
}

/// The `REFUSED` answer to `packet`'s question (or to an unparseable one, header only).
pub fn refused(packet: &[u8], query: Option<&Query>) -> Vec<u8> {
    let id = packet.get(..2).unwrap_or(&[0, 0]);
    let rd = query.map_or(0, |q| q.flags & 0x0100);
    let flags = 0x8000 | rd | 0x0080 | 5;
    let mut out = id.to_vec();
    out.extend(flags.to_be_bytes());
    out.extend([0, u8::from(query.is_some()), 0, 0, 0, 0, 0, 0]);
    if let Some(q) = query {
        out.extend(packet.get(HEADER..q.question_end).unwrap_or_default());
    }
    out
}

/// The search domains in `resolv.conf` text (`search a b` and `domain a`), lower-cased.
pub fn search_from_resolv(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            l.strip_prefix("search")
                .or_else(|| l.strip_prefix("domain"))
        })
        .filter(|rest| rest.starts_with(char::is_whitespace))
        .flat_map(|rest| rest.split_whitespace().map(str::to_ascii_lowercase))
        .collect()
}

/// `name` without a search domain a resolver appended (`ghcr.io` for `ghcr.io.home` under
/// `search home`); `None` when no search domain is appended.
pub fn search_base(name: &str, search: &[String]) -> Option<String> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    search.iter().find_map(|domain| {
        let rest = name.strip_suffix(domain.as_str())?;
        let base = rest.strip_suffix('.')?;
        (!base.is_empty()).then(|| base.to_owned())
    })
}

/// The first upstream nameserver in `resolv.conf` text that is not one of the stub's own.
pub fn upstream_from_resolv(text: &str, own: &[IpAddr]) -> Option<SocketAddr> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .filter_map(|v| v.trim().parse::<IpAddr>().ok())
        .find(|ip| !own.contains(ip))
        .map(|ip| SocketAddr::new(ip, 53))
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

/// The stub's two log files in one directory, shared by both instances.
#[derive(Debug, Clone)]
pub struct Log {
    dir: PathBuf,
}

impl Log {
    /// Logs into `dir`.
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }

    fn append(&self, file: &str, line: &serde_json::Value) -> io::Result<()> {
        let path = self.dir.join(file);
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        // One complete record, newline included, in one `write` on an append-mode file: both
        // stub processes share these files, and `writeln!` of a `Value` would issue several
        // writes that concurrent queries could interleave.
        let mut record = line.to_string();
        record.push('\n');
        f.write_all(record.as_bytes())
    }

    /// Every query, allowed or not, and a refused one also in `violations.jsonl`. A record that
    /// cannot be written is an error: the verdict reads these files, so a stub that cannot
    /// record must not go on answering.
    pub fn query(&self, client: &SocketAddr, name: &str, allowed: bool) -> io::Result<()> {
        let line =
            json!({"ts": now_ms(), "name": name, "client": client.to_string(), "allowed": allowed});
        self.append("queries.log", &line)?;
        if !allowed {
            let line = json!({"ts": now_ms(), "name": name, "client": client.to_string()});
            self.append("violations.jsonl", &line)?;
        }
        Ok(())
    }
}

impl Log {
    /// A search-domain expansion of some other name: in the query log only. It is refused and
    /// never forwarded, so nothing leaves the machine, and it is not a violation of its own:
    /// the name the process really asked for is recorded when the resolver asks for it.
    pub fn expansion(&self, client: &SocketAddr, name: &str) -> io::Result<()> {
        let line = json!({"ts": now_ms(), "name": name, "client": client.to_string(),
            "allowed": false, "search_expansion": true});
        self.append("queries.log", &line)
    }

    /// A fixed answer: in the query log (not allowed, not a violation) and in
    /// `fixed_answers.jsonl`, apart from allowed lookups. Never an allow for ARC-006.
    /// `source` says which list it came from (`declared`, or `own_name` for one of the machine's
    /// own names, SPA-681), so the verdict's artefacts keep them apart.
    pub fn fixed_answer(
        &self,
        client: &SocketAddr,
        name: &str,
        (addr, source): (Ipv4Addr, &str),
    ) -> io::Result<()> {
        let line = json!({"ts": now_ms(), "name": name, "client": client.to_string(),
            "allowed": false, "fixed_answer": addr.to_string(), "source": source});
        self.append("queries.log", &line)?;
        self.append("fixed_answers.jsonl", &line)
    }
}

/// What a stub instance runs with.
#[derive(Debug, Clone)]
pub struct Config {
    /// Where it listens (UDP and TCP).
    pub listen: SocketAddr,
    /// What it forwards.
    pub allow: Allow,
    /// Names it answers itself with a test fake's address, never forwarded.
    pub fixed: Fixed,
    /// Where it logs.
    pub log: Log,
    /// The real resolver.
    pub upstream: SocketAddr,
    /// The host's search domains (see [`search_base`]).
    pub search: Vec<String>,
    /// How a forwarded answer's addresses get through the guard (`dns_admit`).
    pub admit: crate::dns_admit::Admit,
}

const UPSTREAM_WAIT: Duration = Duration::from_secs(3);

async fn forward_udp(upstream: SocketAddr, packet: &[u8]) -> io::Result<Vec<u8>> {
    let bind: SocketAddr = if upstream.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    }
    .parse()
    .map_err(|e| io::Error::other(format!("{e}")))?;
    let socket = UdpSocket::bind(bind).await?;
    // Connected: the kernel drops a datagram from anyone but the upstream, so another local
    // process cannot answer in its place.
    socket.connect(upstream).await?;
    socket.send(packet).await?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(UPSTREAM_WAIT, socket.recv(&mut buf))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    buf.truncate(n);
    Ok(buf)
}

async fn forward_tcp(upstream: SocketAddr, packet: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = tokio::time::timeout(UPSTREAM_WAIT, TcpStream::connect(upstream))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    let len = u16::try_from(packet.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(packet).await?;
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(head))];
    stream.read_exact(&mut body).await?;
    Ok(body)
}

/// The answer to one query: forwarded when allowlisted, `REFUSED` (and recorded) otherwise.
/// A truncated UDP answer is fetched again over TCP.
pub async fn answer(cfg: &Config, client: &SocketAddr, packet: &[u8]) -> Vec<u8> {
    let query = parse_query(packet);
    let name = query.as_ref().map_or("<malformed>", |q| q.name.as_str());
    if let Some(q) = &query
        && let Some(addr) = cfg.fixed.get(&q.name)
    {
        // A declared name: answered here with the fake's address, never forwarded.
        let source = cfg.fixed.source(&q.name).unwrap_or("declared");
        if let Err(e) = cfg.log.fixed_answer(client, name, (addr, source)) {
            eprintln!("fort-e2e dns-stub: cannot record a fixed answer, stopping: {e}");
            std::process::exit(70);
        }
        return fixed::reply(packet, q, addr);
    }
    let allowed = query.is_some() && cfg.allow.permits(name);
    // A search-domain expansion is exempt only when the name under it is one the run expects: an
    // allowed or fixed name, or the self-test's own. An explicit lookup of any other name that
    // happens to end in the search domain stays a violation.
    let expected_base = |base: &str| {
        cfg.allow.permits(base)
            || cfg.fixed.get(base).is_some()
            || crate::selftest::is_probe_name(base)
    };
    if !allowed
        && query.is_some()
        && search_base(name, &cfg.search).is_some_and(|base| expected_base(&base))
    {
        if let Err(e) = cfg.log.expansion(client, name) {
            eprintln!("fort-e2e dns-stub: cannot record a query, stopping: {e}");
            std::process::exit(70);
        }
        return refused(packet, query.as_ref());
    }
    if let Err(e) = cfg.log.query(client, name, allowed) {
        // The evidence cannot be written: stop, so the runner sees a dead stub (it checks
        // both before it reads the verdict) instead of a clean-looking log.
        eprintln!("fort-e2e dns-stub: cannot record a query, stopping: {e}");
        std::process::exit(70);
    }
    if !allowed {
        return refused(packet, query.as_ref());
    }
    let mut reply = forward_udp(cfg.upstream, packet).await;
    if let Ok(r) = &reply
        && be16(r, 2).is_some_and(|f| f & 0x0200 != 0)
    {
        reply = forward_tcp(cfg.upstream, packet).await;
    }
    // Only an allowed name gets here: its answer's addresses get through the guard before the
    // client has them, so a registry that rotates its addresses is still reachable.
    // Only a reply to this very query counts: same id, same question.
    if let (Ok(r), Some(q)) = (&reply, &query)
        && r.get(..2) == packet.get(..2)
        && r.get(HEADER..q.question_end) == packet.get(HEADER..q.question_end)
    {
        // Off the runtime's one thread (an `nft` call may take up to its limit), but awaited, so
        // the address is let through before the client has the answer.
        let (admit, addrs) = (cfg.admit.clone(), crate::dns_admit::answer_addrs(r));
        if !addrs.is_empty() {
            let _ = tokio::task::spawn_blocking(move || admit.admit(&addrs)).await;
        }
    }
    // SERVFAIL when the upstream is unreachable: an allowed name that cannot be answered.
    reply.unwrap_or_else(|_| {
        let mut r = refused(packet, query.as_ref());
        if let Some(code) = r.get_mut(3) {
            *code = (*code & 0xF0) | 2;
        }
        r
    })
}

async fn serve_udp(cfg: Arc<Config>) -> io::Result<()> {
    let socket = Arc::new(UdpSocket::bind(cfg.listen).await?);
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, client) = socket.recv_from(&mut buf).await?;
        let (cfg, socket, packet) = (
            cfg.clone(),
            socket.clone(),
            buf.get(..n).unwrap_or_default().to_vec(),
        );
        tokio::spawn(async move {
            let reply = answer(&cfg, &client, &packet).await;
            if let Err(e) = socket.send_to(&reply, client).await {
                eprintln!("fort-e2e dns-stub: reply to {client}: {e}");
            }
        });
    }
}

async fn serve_tcp(cfg: Arc<Config>) -> io::Result<()> {
    let listener = TcpListener::bind(cfg.listen).await?;
    loop {
        let (mut stream, client) = listener.accept().await?;
        let cfg = cfg.clone();
        tokio::spawn(async move {
            let mut head = [0u8; 2];
            while stream.read_exact(&mut head).await.is_ok() {
                let mut packet = vec![0u8; usize::from(u16::from_be_bytes(head))];
                if stream.read_exact(&mut packet).await.is_err() {
                    return;
                }
                let reply = answer(&cfg, &client, &packet).await;
                let Ok(len) = u16::try_from(reply.len()) else {
                    return;
                };
                if stream.write_all(&len.to_be_bytes()).await.is_err()
                    || stream.write_all(&reply).await.is_err()
                {
                    return;
                }
            }
        });
    }
}

/// Serves UDP and TCP on `cfg.listen` until one of them fails.
pub async fn serve(cfg: Config) -> io::Result<()> {
    let cfg = Arc::new(cfg);
    tokio::try_join!(serve_udp(cfg.clone()), serve_tcp(cfg)).map(|_| ())
}

#[cfg(test)]
#[path = "dns_tests.rs"]
mod tests;
