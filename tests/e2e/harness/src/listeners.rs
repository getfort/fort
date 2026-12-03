//! The listeners snapshot (ARC-007): `ss -ltnp` and `ss -lx` against architecture §A. Only the
//! product's listeners count: those owned by `fortd.service` or `openshell-gateway.service`
//! (TCP and Unix, whatever the path), and Unix sockets under `/run/fort/`. The harness's own (the IdP, the model server, the DNS
//! stub) and Ubuntu's are ignored.

/// TCP or Unix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A TCP listener.
    Tcp,
    /// A Unix stream socket.
    Unix,
}

/// One listening socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    /// TCP or Unix.
    pub kind: Kind,
    /// `host:port` as `ss` prints it, or the socket path.
    pub addr: String,
    /// The owning pids (empty when `ss` shows none).
    pub pids: Vec<u32>,
}

impl Listener {
    fn port(&self) -> Option<u16> {
        self.addr.rsplit_once(':')?.1.parse().ok()
    }

    fn wildcard(&self) -> bool {
        let host = self.addr.rsplit_once(':').map_or("", |h| h.0);
        matches!(host, "0.0.0.0" | "*" | "[::]" | "::" | "[::ffff:0.0.0.0]")
    }
}

fn pids(line: &str) -> Vec<u32> {
    line.split("pid=")
        .skip(1)
        .filter_map(|rest| {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        })
        .collect()
}

/// `ss -Hltnp`.
pub fn parse_tcp(text: &str) -> Vec<Listener> {
    text.lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            (cols.first() == Some(&"LISTEN")).then_some(())?;
            Some(Listener {
                kind: Kind::Tcp,
                addr: (*cols.get(3)?).to_owned(),
                pids: pids(line),
            })
        })
        .collect()
}

/// `ss -Hlxp`: `Netid State Recv-Q Send-Q Local Address Port Peer Address Port Process`.
pub fn parse_unix(text: &str) -> Vec<Listener> {
    text.lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            (cols.get(1) == Some(&"LISTEN")).then_some(())?;
            Some(Listener {
                kind: Kind::Unix,
                addr: (*cols.get(4)?).to_owned(),
                pids: pids(line),
            })
        })
        .collect()
}

/// What differs from the expected set. Empty means the snapshot matches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    /// Product listeners that are not expected.
    pub extra: Vec<String>,
    /// Expected listeners that are not there.
    pub missing: Vec<String>,
    /// Product TCP listeners bound to every address.
    pub wildcard: Vec<String>,
    /// TCP listeners on one of Fort's ports that no process owns.
    pub unowned: Vec<String>,
}

impl Diff {
    /// Whether the snapshot equals §A.
    pub fn is_empty(&self) -> bool {
        self.extra.is_empty()
            && self.missing.is_empty()
            && self.wildcard.is_empty()
            && self.unowned.is_empty()
    }
}

/// What the comparison needs besides the listeners.
#[derive(Debug, Clone, Copy)]
pub struct Expect<'a> {
    /// Expected TCP listeners; `<docker0>` stands for [`Self::docker0`].
    pub tcp: &'a [&'a str],
    /// Expected Unix sockets.
    pub unix: &'a [&'a str],
    /// docker0's address.
    pub docker0: &'a str,
    /// Fort's ports.
    pub ports: &'a [u16],
}

fn product_unit(cgroup: &str) -> bool {
    cgroup.contains("/fortd.service") || cgroup.contains("/openshell-gateway.service")
}

/// Compares the product's listeners with `expect`. `cgroup_of` is `/proc/<pid>/cgroup`.
pub fn compare(
    all: &[Listener],
    cgroup_of: impl Fn(u32) -> Option<String>,
    expect: &Expect<'_>,
) -> Diff {
    let owned = |l: &Listener| {
        l.pids
            .iter()
            .any(|p| cgroup_of(*p).is_some_and(|c| product_unit(&c)))
    };
    let product: Vec<&Listener> = all
        .iter()
        .filter(|l| match l.kind {
            Kind::Tcp => owned(l),
            // By path under /run/fort/, and by owner wherever the socket is (a stray
            // `/tmp/debug.sock` or an abstract socket of a product process counts).
            Kind::Unix => l.addr.starts_with("/run/fort/") || owned(l),
        })
        .collect();
    let mut diff = Diff::default();
    for l in &product {
        if l.kind == Kind::Tcp && l.wildcard() {
            diff.wildcard.push(l.addr.clone());
        } else if !expected_addrs(expect).contains(&l.addr) {
            diff.extra.push(l.addr.clone());
        }
    }
    for want in expected_addrs(expect) {
        if !product.iter().any(|l| l.addr == want) {
            diff.missing.push(want);
        }
    }
    for l in all {
        let on_fort_port = l.port().is_some_and(|p| expect.ports.contains(&p));
        if l.kind == Kind::Tcp && l.pids.is_empty() && on_fort_port {
            diff.unowned.push(l.addr.clone());
        }
    }
    diff
}

fn expected_addrs(expect: &Expect<'_>) -> Vec<String> {
    let tcp = expect
        .tcp
        .iter()
        .map(|a| a.replace("<docker0>", expect.docker0));
    tcp.chain(expect.unix.iter().map(|a| (*a).to_owned()))
        .collect()
}

#[cfg(test)]
#[path = "listeners_tests.rs"]
mod tests;
