//! Health, readiness and metrics (design/06 §3.16). `/healthz` and `/readyz` are on the API
//! listener with no authentication and reveal nothing sensitive; `/metrics` is on
//! `metrics.listen` (loopback only, R23, ARC-007). Metric values never contain secrets, tool
//! arguments or principal names.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::routing::get;
use fort_core::TimestampMs;
use fort_core::identity::Permission;
use tokio::sync::watch;

use crate::authz::rule_for;

/// fortd's readiness (`/readyz`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Readiness {
    /// Start-up has not reached step 13.
    Starting,
    /// Serving, with the store write probe and ledger writer healthy.
    Ready,
    /// Not serving; a fixed reason.
    NotReady(&'static str),
}

/// Another crate's metrics, appended to `/metrics`.
pub trait MetricsSource: Send + Sync {
    /// Prometheus text exposition lines.
    fn render(&self) -> String;
}

/// Histogram bucket bounds, seconds.
const BUCKETS: [f64; 14] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 240.0,
];

#[derive(Default)]
struct Hist {
    buckets: [u64; BUCKETS.len()],
    sum: f64,
    count: u64,
}

#[derive(Default)]
struct Inner {
    requests: BTreeMap<(String, String, String), u64>,
    durations: BTreeMap<(String, String), Hist>,
    streams: BTreeMap<String, i64>,
    denied: BTreeMap<&'static str, u64>,
}

/// The API's own metrics (design/06 §3.16).
pub struct ApiMetrics {
    version: String,
    openshell_version: String,
    start: TimestampMs,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for ApiMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiMetrics").finish_non_exhaustive()
    }
}

/// `service` and `method` labels of a path; unknown paths share one label set, so a client
/// cannot grow the label space.
fn labels(path: &str) -> (String, String) {
    match rule_for(path).and_then(|r| r.path.trim_start_matches('/').split_once('/')) {
        Some((s, m)) => (s.to_owned(), m.to_owned()),
        None => ("unknown".to_owned(), "unknown".to_owned()),
    }
}

/// A label value with `\`, `"` and newlines escaped.
fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

impl ApiMetrics {
    /// Metrics of a daemon at `version` over OpenShell `openshell_version`, started at `start`.
    pub fn new(version: &str, openshell_version: &str, start: TimestampMs) -> Self {
        Self {
            version: version.to_owned(),
            openshell_version: openshell_version.to_owned(),
            start,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// One finished call of `path` with `code`, taking `secs`.
    pub fn request(&self, path: &str, code: tonic::Code, secs: f64) {
        let (service, method) = labels(path);
        if let Ok(mut i) = self.inner.lock() {
            let key = (service.clone(), method.clone(), format!("{code:?}"));
            *i.requests.entry(key).or_default() += 1;
            let h = i.durations.entry((service, method)).or_default();
            for (b, bound) in h.buckets.iter_mut().zip(BUCKETS) {
                if secs <= bound {
                    *b += 1;
                }
            }
            h.sum += secs;
            h.count += 1;
        }
    }

    /// One denial of `perm`.
    pub fn denied(&self, perm: Permission) {
        if let Ok(mut i) = self.inner.lock() {
            *i.denied.entry(perm.as_str()).or_default() += 1;
        }
    }

    /// An open (`+1`) or closed (`-1`) stream of `method`.
    pub fn streams(&self, method: &str, delta: i64) {
        if let Ok(mut i) = self.inner.lock() {
            *i.streams.entry(method.to_owned()).or_default() += delta;
        }
    }

    /// The denial count of `perm` (tests, `fort doctor`).
    pub fn denied_count(&self, perm: Permission) -> u64 {
        self.inner
            .lock()
            .ok()
            .and_then(|i| i.denied.get(perm.as_str()).copied())
            .unwrap_or(0)
    }

    /// Prometheus text exposition.
    pub fn render(&self) -> String {
        let mut o = String::new();
        let _ = writeln!(o, "# TYPE fort_build_info gauge");
        let _ = writeln!(
            o,
            "fort_build_info{{version=\"{}\",openshell_version=\"{}\"}} 1",
            esc(&self.version),
            esc(&self.openshell_version)
        );
        let _ = writeln!(o, "# TYPE fort_start_time_seconds gauge");
        let _ = writeln!(
            o,
            "fort_start_time_seconds {}",
            self.start.as_millis() / 1000
        );
        let Ok(i) = self.inner.lock() else {
            return o;
        };
        let _ = writeln!(o, "# TYPE fort_api_requests_total counter");
        for ((s, m, c), n) in &i.requests {
            let _ = writeln!(
                o,
                "fort_api_requests_total{{service=\"{}\",method=\"{}\",code=\"{}\"}} {n}",
                esc(s),
                esc(m),
                esc(c)
            );
        }
        render_durations(&mut o, &i.durations);
        let _ = writeln!(o, "# TYPE fort_api_streams_active gauge");
        for (m, n) in &i.streams {
            let _ = writeln!(o, "fort_api_streams_active{{method=\"{}\"}} {n}", esc(m));
        }
        let _ = writeln!(o, "# TYPE fort_authz_denied_total counter");
        for (p, n) in &i.denied {
            let _ = writeln!(
                o,
                "fort_authz_denied_total{{permission=\"{}\"}} {n}",
                esc(p)
            );
        }
        o
    }
}

/// The request-duration histograms.
fn render_durations(o: &mut String, durations: &BTreeMap<(String, String), Hist>) {
    let _ = writeln!(o, "# TYPE fort_api_request_duration_seconds histogram");
    for ((s, m), h) in durations {
        let l = format!("service=\"{}\",method=\"{}\"", esc(s), esc(m));
        for (b, bound) in h.buckets.iter().zip(BUCKETS) {
            let _ = writeln!(
                o,
                "fort_api_request_duration_seconds_bucket{{{l},le=\"{bound}\"}} {b}"
            );
        }
        let _ = writeln!(
            o,
            "fort_api_request_duration_seconds_bucket{{{l},le=\"+Inf\"}} {}",
            h.count
        );
        let _ = writeln!(o, "fort_api_request_duration_seconds_sum{{{l}}} {}", h.sum);
        let _ = writeln!(
            o,
            "fort_api_request_duration_seconds_count{{{l}}} {}",
            h.count
        );
    }
}

/// What `/readyz` also reports (M08i3): how long the watchdog lets a reconciler lease go without
/// a completed step, so an operator can see the potentially lengthy recovery window. It
/// reveals a configuration-derived number and nothing sensitive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadyDetails {
    /// The reconciler's step allowance (design/06 §3.2 step 15).
    pub reconciler_lease_allowance: Option<Duration>,
}

/// The header carrying [`ReadyDetails::reconciler_lease_allowance`], in whole seconds, on both the
/// 200 and the 503 answer.
pub const LEASE_ALLOWANCE_HEADER: &str = "x-fort-reconciler-lease-allowance-seconds";

/// `/healthz` and `/readyz` (API listener, no authentication).
pub fn health_routes(readiness: watch::Receiver<Readiness>, details: ReadyDetails) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route(
            "/readyz",
            get(move || {
                let state = *readiness.borrow();
                async move {
                    let (code, body) = match state {
                        Readiness::Ready => (StatusCode::OK, "ok".to_owned()),
                        Readiness::Starting => not_ready("starting"),
                        Readiness::NotReady(r) => not_ready(r),
                    };
                    let mut headers = HeaderMap::new();
                    if let Some(d) = details.reconciler_lease_allowance
                        && let Ok(v) = HeaderValue::from_str(&d.as_secs().to_string())
                    {
                        headers.insert(HeaderName::from_static(LEASE_ALLOWANCE_HEADER), v);
                    }
                    (code, headers, body)
                }
            }),
        )
}

fn not_ready(reason: &str) -> (StatusCode, String) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        format!(
            "{{\"status\":\"not_ready\",\"reason\":\"{}\"}}",
            esc(reason)
        ),
    )
}

/// `/metrics` (`metrics.listen`): the API's metrics, then every extra source's.
pub fn metrics_routes(metrics: Arc<ApiMetrics>, extra: Vec<Arc<dyn MetricsSource>>) -> Router {
    Router::new().route(
        "/metrics",
        get(move || {
            let mut text = metrics.render();
            for s in &extra {
                text.push_str(&s.render());
            }
            async move { ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], text) }
        }),
    )
}

#[cfg(test)]
#[path = "http_tests.rs"]
mod tests;
