//! `[console]`, owned by design/17 §5: the operator console's listener, public URL, sign-in
//! client and session limits. The keys past the ranges are checked only when enabled.

use std::net::{Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::auth::{AuthConfig, OidcIssuer};
use crate::check::Checker;
use crate::duration::ConfigDuration as D;

/// `[console]` (design/17 §5).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ConsoleConfig {
    /// Serve the console.
    pub enabled: bool,
    /// Listen address; must differ from every other fortd listener; a non-loopback address
    /// needs both TLS files (CON-006).
    pub listen: SocketAddr,
    /// The URL browsers use: `https://host[:port]`, or `http` only for `localhost` /
    /// `127.0.0.1` on a loopback listener without TLS. No path, query or fragment.
    pub public_url: String,
    /// Console TLS certificate; both or neither.
    pub tls_cert: Option<PathBuf>,
    /// Console TLS key; both or neither.
    pub tls_key: Option<PathBuf>,
    /// Shown in the header, ≤ 64 characters; unset means the host name.
    pub environment_name: Option<String>,
    /// `[console.oidc]`.
    pub oidc: ConsoleOidc,
    /// Idle session lifetime, 5m..=2h.
    pub session_idle: D,
    /// Absolute session lifetime, 1h..=24h, at least `session_idle`.
    pub session_max: D,
    /// Concurrent sessions, 10..=10000; the least recently used is evicted.
    pub max_sessions: u32,
    /// Concurrent sessions of one principal, 1..=1000 and at most `max_sessions`; past it the
    /// principal's own least recently used session is ended, never anyone else's.
    pub max_sessions_per_principal: u32,
    /// Sign-ins in flight, 10..=10000; the oldest is evicted.
    pub max_pending_logins: u32,
    /// `/auth/login` requests per minute from one peer address (IPv6: one /64), 5..=1000.
    pub login_rate_limit: u32,
}

/// `[console.oidc]`: the console's sign-in client.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ConsoleOidc {
    /// An `auth.oidc.issuers[]` name; unset means the default issuer.
    pub issuer: Option<String>,
    /// The console's IdP client; unset means the issuer's `client_id`.
    pub client_id: Option<String>,
    /// Client secret file (one line, mode 0600, owner root or fort); only with a separate client.
    pub client_secret_file: Option<PathBuf>,
    /// IdP call timeout, 1s..=30s.
    pub http_timeout: D,
}

impl Default for ConsoleConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: SocketAddr::from(([127, 0, 0, 1], 7451)),
            public_url: "http://127.0.0.1:7451".into(),
            tls_cert: None,
            tls_key: None,
            environment_name: None,
            oidc: ConsoleOidc::default(),
            session_idle: D::from_mins(30),
            session_max: D::from_hours(12),
            max_sessions: 1000,
            max_sessions_per_principal: 5,
            max_pending_logins: 1000,
            login_rate_limit: 60,
        }
    }
}

impl Default for ConsoleOidc {
    fn default() -> Self {
        Self {
            issuer: None,
            client_id: None,
            client_secret_file: None,
            http_timeout: D::from_secs(10),
        }
    }
}

/// `public_url` split into its parts, scheme and host lowercased.
struct Url {
    https: bool,
    host: String,
    port: Option<u16>,
}

impl Url {
    /// `scheme://host[:port]` with an optional single trailing `/` and nothing else.
    fn parse(s: &str) -> Option<Self> {
        let (scheme, rest) = s.split_once("://")?;
        let https = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        let (host, port) = split_authority(authority)?;
        Some(Self {
            https,
            host: host.to_ascii_lowercase(),
            port,
        })
    }

    fn origin(&self) -> String {
        let (scheme, default) = if self.https {
            ("https", 443)
        } else {
            ("http", 80)
        };
        match self.port.filter(|p| *p != default) {
            Some(p) => format!("{scheme}://{}:{p}", self.host),
            None => format!("{scheme}://{}", self.host),
        }
    }
}

/// `host[:port]`: a DNS name or IPv4 address of `[A-Za-z0-9.-]`, or a bracketed IPv6 address.
/// Anything else (a path, query, fragment, user info, space) does not parse. IP literals come
/// back as browsers serialise them in `Origin` (IPv6 compressed, RFC 5952); a host the URL
/// standard would read as an IPv4 number in another spelling (`127.1`, `0x7f.0.0.1`,
/// `127.000.0.1`) does not parse, so the configured origin always equals the browser's.
fn split_authority(a: &str) -> Option<(String, Option<u16>)> {
    let (host, port) = if a.starts_with('[') {
        let end = a.find(']')?;
        let ip = a.get(1..end)?.parse::<Ipv6Addr>().ok()?;
        (format!("[{}]", url_ipv6(ip)), a.get(end + 1..)?)
    } else {
        let (host, port) = match a.split_once(':') {
            Some((h, p)) => (h, a.get(h.len()..).filter(|_| !p.is_empty())?),
            None => (a, ""),
        };
        let ok = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'.';
        if host.is_empty() || !host.bytes().all(ok) || !canonical_ipv4(host) {
            return None;
        }
        (host.to_owned(), port)
    };
    if port.is_empty() {
        return Some((host, None));
    }
    let digits = port.strip_prefix(':')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let p = digits.parse::<u16>().ok().filter(|p| *p != 0)?;
    Some((host, Some(p)))
}

/// An IPv6 address as the URL standard serialises it (and browsers write it in `Origin`):
/// lowercase hex pieces, the first longest run of two or more zero pieces as `::`, and never a
/// dotted IPv4 tail (`::ffff:127.0.0.1` is `::ffff:7f00:1`), unlike `Ipv6Addr`'s `Display`.
fn url_ipv6(ip: Ipv6Addr) -> String {
    use std::fmt::Write as _;
    let pieces = ip.segments();
    // The first longest run of zero pieces, if at least two long.
    let (mut best, mut run) = ((0, 0), (0, 0));
    for (i, p) in pieces.iter().enumerate() {
        if *p == 0 {
            run = if run.1 == 0 {
                (i, 1)
            } else {
                (run.0, run.1 + 1)
            };
            if run.1 > best.1 {
                best = run;
            }
        } else {
            run = (0, 0);
        }
    }
    let mut out = String::new();
    let mut i = 0;
    while i < pieces.len() {
        if best.1 >= 2 && i == best.0 {
            out.push_str(if i == 0 { "::" } else { ":" });
            i += best.1;
            continue;
        }
        let _ = write!(out, "{:x}", pieces.get(i).copied().unwrap_or_default());
        if i + 1 < pieces.len() {
            out.push(':');
        }
        i += 1;
    }
    out
}

/// A host whose last label is numeric (the URL standard then reads it as IPv4) must be a
/// dotted-quad IPv4 address already in its canonical spelling. A host with an empty label (a leading, trailing or doubled dot) is refused outright: browsers
/// rewrite some of those spellings, so the configured origin could differ from theirs.
fn canonical_ipv4(host: &str) -> bool {
    if host.split('.').any(str::is_empty) {
        return false;
    }
    let last = host
        .rsplit('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let numeric =
        !last.is_empty() && (last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x"));
    !numeric
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.to_string() == host)
}

/// Two listeners clash on the same port and the same IP, or the same port with either IP
/// unspecified (it binds every address).
fn clash(a: SocketAddr, b: SocketAddr) -> bool {
    let (x, y) = (a.ip().to_canonical(), b.ip().to_canonical());
    a.port() == b.port() && (x == y || x.is_unspecified() || y.is_unspecified())
}

impl ConsoleConfig {
    /// Both TLS files set.
    pub fn tls(&self) -> bool {
        self.tls_cert.is_some() && self.tls_key.is_some()
    }

    /// `public_url`'s origin as a browser writes `Origin`: lowercase scheme and host, no
    /// trailing `/`, default port (:443 https, :80 http) dropped. None if `public_url` does not
    /// parse as `scheme://host[:port]` with an optional single trailing `/`.
    pub fn public_origin(&self) -> Option<String> {
        Url::parse(&self.public_url).map(|u| u.origin())
    }

    /// `public_url` is plain `http`.
    pub fn plain_http(&self) -> bool {
        self.public_url
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
    }

    /// The selected `[[auth.oidc.issuers]]` entry: `oidc.issuer` by name, else the
    /// `default = true` one.
    pub fn selected_issuer<'a>(&self, auth: &'a AuthConfig) -> Option<&'a OidcIssuer> {
        let mut issuers = auth.oidc.issuers.iter();
        match &self.oidc.issuer {
            Some(name) => issuers.find(|i| i.name == *name),
            None => issuers.find(|i| i.default),
        }
    }

    /// The console's IdP client: `oidc.client_id`, else the selected issuer's `client_id`.
    pub fn client_id(&self, auth: &AuthConfig) -> Option<String> {
        self.oidc
            .client_id
            .clone()
            .or_else(|| self.selected_issuer(auth).map(|i| i.client_id.clone()))
    }

    pub(crate) fn validate(
        &self,
        c: &mut Checker,
        auth: &AuthConfig,
        listeners: &[(&str, SocketAddr)],
    ) {
        self.validate_always(c);
        // Local people sign in only at the console, so enabling them without it is incomplete
        // (design/18 §6).
        c.require(
            self.enabled || !auth.local.enabled,
            "auth.local.enabled",
            "needs console.enabled: local people sign in only at the console",
        );
        if !self.enabled {
            return;
        }
        self.validate_listen(c, listeners);
        self.validate_public_url(c);
        self.validate_issuer(c, auth);
    }

    fn validate_always(&self, c: &mut Checker) {
        let o = &self.oidc;
        c.dur(
            "console.oidc.http_timeout",
            o.http_timeout,
            D::from_secs(1),
            D::from_secs(30),
        );
        c.dur(
            "console.session_idle",
            self.session_idle,
            D::from_mins(5),
            D::from_hours(2),
        );
        c.dur(
            "console.session_max",
            self.session_max,
            D::from_hours(1),
            D::from_hours(24),
        );
        c.require(
            self.session_max >= self.session_idle,
            "console.session_max",
            "must be at least console.session_idle",
        );
        c.range("console.max_sessions", self.max_sessions, 10, 10_000);
        let per = "console.max_sessions_per_principal";
        c.range(per, self.max_sessions_per_principal, 1, 1_000);
        // One principal must never be able to fill the store (SPA-414): then the global
        // eviction would end other people's sessions.
        c.require(
            self.max_sessions_per_principal <= self.max_sessions,
            per,
            "must be at most console.max_sessions",
        );
        c.range("console.login_rate_limit", self.login_rate_limit, 5, 1_000);
        let pending = "console.max_pending_logins";
        c.range(pending, self.max_pending_logins, 10, 10_000);
        if let Some(n) = &self.environment_name {
            c.require(
                n.chars().count() <= 64 && !n.chars().any(char::is_control),
                "console.environment_name",
                "must be at most 64 characters with no control character",
            );
        }
        if let Some(id) = &o.client_id {
            c.non_empty("console.oidc.client_id", id);
        }
        if let Some(p) = &o.client_secret_file {
            c.absolute("console.oidc.client_secret_file", p);
        }
        if let Some(p) = &self.tls_cert {
            c.absolute("console.tls_cert", p);
        }
        if let Some(p) = &self.tls_key {
            c.absolute("console.tls_key", p);
        }
        c.require(
            self.tls_cert.is_some() == self.tls_key.is_some(),
            "console.tls_cert",
            "console.tls_cert and console.tls_key are set together or not at all",
        );
    }

    fn validate_listen(&self, c: &mut Checker, listeners: &[(&str, SocketAddr)]) {
        let l = self.listen;
        c.specified("console.listen", l.ip());
        c.require(
            l.ip().to_canonical().is_loopback() || self.tls(),
            "console.listen",
            format!("{l} is not loopback and no console TLS certificate is configured (CON-006)"),
        );
        for (key, other) in listeners {
            c.require(
                !clash(l, *other),
                "console.listen",
                format!("{l} clashes with {key} ({other})"),
            );
        }
    }

    fn validate_public_url(&self, c: &mut Checker) {
        let key = "console.public_url";
        let Some(url) = Url::parse(&self.public_url) else {
            c.fail(
                key,
                "must be https://host[:port] with no path, query, fragment or user info",
            );
            return;
        };
        let any_tls = self.tls_cert.is_some() || self.tls_key.is_some();
        if url.https {
            return;
        }
        if any_tls {
            c.fail(key, "must be https when console TLS is configured");
            return;
        }
        let local_host = url.host == "localhost" || url.host == "127.0.0.1";
        c.require(
            local_host && self.listen.ip().to_canonical().is_loopback(),
            key,
            "http is allowed only for localhost or 127.0.0.1 on a loopback console.listen",
        );
    }

    fn validate_issuer(&self, c: &mut Checker, auth: &AuthConfig) {
        let key = "console.oidc.issuer";
        let selected = self.selected_issuer(auth);
        if auth.oidc.issuers.is_empty() {
            // A local-only console needs no issuer, but one it names must exist.
            match &self.oidc.issuer {
                Some(n) => c.fail(key, format!("{n} names no auth.oidc.issuers entry")),
                None if auth.local.enabled => {}
                None => c.fail(
                    key,
                    "no OIDC issuer configured; the console needs one, or auth.local.enabled",
                ),
            }
        } else if selected.is_none() {
            match &self.oidc.issuer {
                Some(n) => c.fail(key, format!("{n} names no auth.oidc.issuers entry")),
                None => c.fail(
                    key,
                    "unset and no auth.oidc.issuers entry has default = true",
                ),
            }
        }
        if self.oidc.client_secret_file.is_some() {
            let separate = match (&self.oidc.client_id, selected) {
                (Some(id), Some(i)) => *id != i.client_id,
                (Some(_), None) => true,
                (None, _) => false,
            };
            c.require(
                separate,
                "console.oidc.client_secret_file",
                "only allowed with a separate console client \
                 (console.oidc.client_id set and different from the issuer's client_id)",
            );
        }
    }
}

#[cfg(test)]
#[path = "console_tests.rs"]
mod tests;
