//! Prometheus metrics on a listener of their own (`listen.metrics`, off by default).
//!
//! The endpoint has no authentication, so it carries only what the audit log's result columns
//! carry, summed over all callers: operation names, stable result codes, coarse duration
//! buckets, permits in use and backend health. No label names a tenant, a subject, a
//! collection, an id or a revision. Counts still tell how much the service is used: bind the
//! listener to a loopback or monitoring-only address.
//!
//! Text exposition format 0.0.4, written by hand (no metrics dependency). Requests are counted
//! where they are audited ([`crate::audit::AuditLog::record`]), so the two agree.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;
use tokio::net::TcpListener;

use crate::app::AppState;

/// Distinct operation and result pairs kept. Both come from fixed sets far below this; it only
/// bounds memory if one ever does not.
const MAX_SERIES: usize = 4096;

/// Upper bounds of [`crate::audit::duration_bucket`] in seconds, in order.
const BUCKETS: [(&str, &str); 5] = [
    ("lt_10ms", "0.01"),
    ("lt_100ms", "0.1"),
    ("lt_1s", "1"),
    ("lt_10s", "10"),
    ("ge_10s", "+Inf"),
];

#[derive(Default)]
struct Requests {
    by_result: BTreeMap<(String, String), u64>,
    by_duration: BTreeMap<String, [u64; BUCKETS.len()]>,
}

/// Counters since the process started.
#[derive(Default)]
pub struct Metrics {
    requests: Mutex<Requests>,
    refused_global: AtomicU64,
    refused_tenant: AtomicU64,
}

impl Metrics {
    /// Count one audited request.
    pub fn observe(&self, operation: &str, result: &str, duration: &str) {
        let Ok(mut r) = self.requests.lock() else {
            return;
        };
        let key = (operation.to_owned(), result.to_owned());
        if r.by_result.len() >= MAX_SERIES && !r.by_result.contains_key(&key) {
            return;
        }
        *r.by_result.entry(key).or_default() += 1;
        if let Some(i) = BUCKETS.iter().position(|(name, _)| *name == duration) {
            r.by_duration.entry(operation.to_owned()).or_default()[i] += 1;
        }
    }

    /// Count a request refused at the global concurrency limit.
    pub fn refused_global(&self) {
        self.refused_global.fetch_add(1, Ordering::Relaxed);
    }

    /// Count a request refused at its tenant's concurrency limit.
    pub fn refused_tenant(&self) {
        self.refused_tenant.fetch_add(1, Ordering::Relaxed);
    }

    fn render(&self, out: &mut String) {
        family(
            out,
            "qdrant_sec_admission_refusals_total",
            "counter",
            "Requests refused before authentication or decoding because a concurrency limit was reached.",
        );
        for (limit, n) in [
            ("global", &self.refused_global),
            ("tenant", &self.refused_tenant),
        ] {
            let _ = writeln!(
                out,
                "qdrant_sec_admission_refusals_total{{limit=\"{limit}\"}} {}",
                n.load(Ordering::Relaxed)
            );
        }
        let Ok(r) = self.requests.lock() else {
            return;
        };
        family(
            out,
            "qdrant_sec_requests_total",
            "counter",
            "Requests by operation and result (OK or the stable error code), as in the audit log.",
        );
        for ((operation, result), n) in &r.by_result {
            let _ = writeln!(
                out,
                "qdrant_sec_requests_total{{operation=\"{}\",result=\"{}\"}} {n}",
                label(operation),
                label(result)
            );
        }
        family(
            out,
            "qdrant_sec_request_duration_seconds",
            "histogram",
            "Request duration in the audit log's coarse buckets (no sum: exact times are not recorded).",
        );
        for (operation, counts) in &r.by_duration {
            let operation = label(operation);
            let mut total = 0u64;
            for ((_, le), n) in BUCKETS.iter().zip(counts) {
                total += n;
                let _ = writeln!(
                    out,
                    "qdrant_sec_request_duration_seconds_bucket{{operation=\"{operation}\",le=\"{le}\"}} {total}"
                );
            }
            let _ = writeln!(
                out,
                "qdrant_sec_request_duration_seconds_count{{operation=\"{operation}\"}} {total}"
            );
        }
    }
}

fn family(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
}

/// A label value escaped for the text format.
fn label(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn gauge(out: &mut String, name: &str, help: &str, value: u64) {
    family(out, name, "gauge", help);
    let _ = writeln!(out, "{name} {value}");
}

/// The whole exposition of `state`. Backend health is the cached `/readyz` answer.
pub async fn render(state: &AppState) -> String {
    let ready = state.readiness_cached().await;
    let mut out = String::with_capacity(8 << 10);
    family(
        &mut out,
        "qdrant_sec_build_info",
        "gauge",
        "Version of the running service.",
    );
    let _ = writeln!(
        out,
        "qdrant_sec_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );
    gauge(
        &mut out,
        "qdrant_sec_ready",
        "1 when GET /readyz answers 200.",
        ready.ready.into(),
    );
    family(
        &mut out,
        "qdrant_sec_component_up",
        "gauge",
        "Components as reported by GET /readyz; managed_writes is 0 while the nonce floor suspends managed writes.",
    );
    for (component, up) in [
        ("database", Some(ready.database)),
        ("qdrant", ready.qdrant),
        ("ckks", ready.ckks),
        ("managed_writes", ready.managed_writes),
        ("audit", ready.audit),
    ] {
        if let Some(up) = up {
            let _ = writeln!(
                out,
                "qdrant_sec_component_up{{component=\"{component}\"}} {}",
                u8::from(up)
            );
        }
    }
    let limit = state.config.limits.global_concurrency as u64;
    gauge(
        &mut out,
        "qdrant_sec_requests_limit",
        "Requests served at once (limits.global_concurrency).",
        limit,
    );
    gauge(
        &mut out,
        "qdrant_sec_requests_in_flight",
        "Requests being served now.",
        limit.saturating_sub(state.concurrency.available_permits() as u64),
    );
    family(
        &mut out,
        "qdrant_sec_audit_events_lost_total",
        "counter",
        "Audit events (or batches) that could not be written to the audit file.",
    );
    let _ = writeln!(
        out,
        "qdrant_sec_audit_events_lost_total {}",
        state.audit.lost()
    );
    state.metrics.render(&mut out);
    out
}

/// `GET /metrics`; everything else on this listener is 404.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/metrics", get(handler))
        .with_state(state)
}

async fn handler(State(s): State<Arc<AppState>>) -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        render(&s).await,
    )
}

/// Serve the metrics listener until `shutdown` resolves (graceful).
pub async fn serve(
    state: Arc<AppState>,
    addr: SocketAddr,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("metrics listener started");
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_counters_and_cumulative_buckets() {
        let m = Metrics::default();
        m.observe("search", "OK", "lt_10ms");
        m.observe("search", "OK", "lt_1s");
        m.observe("search", "NOT_FOUND", "ge_10s");
        m.observe("od\"d\\", "OK", "unknown");
        m.refused_global();
        m.refused_tenant();
        m.refused_tenant();
        let mut out = String::new();
        m.render(&mut out);
        for line in [
            "qdrant_sec_admission_refusals_total{limit=\"global\"} 1",
            "qdrant_sec_admission_refusals_total{limit=\"tenant\"} 2",
            "qdrant_sec_requests_total{operation=\"search\",result=\"OK\"} 2",
            "qdrant_sec_requests_total{operation=\"search\",result=\"NOT_FOUND\"} 1",
            "qdrant_sec_requests_total{operation=\"od\\\"d\\\\\",result=\"OK\"} 1",
            "qdrant_sec_request_duration_seconds_bucket{operation=\"search\",le=\"0.01\"} 1",
            "qdrant_sec_request_duration_seconds_bucket{operation=\"search\",le=\"0.1\"} 1",
            "qdrant_sec_request_duration_seconds_bucket{operation=\"search\",le=\"1\"} 2",
            "qdrant_sec_request_duration_seconds_bucket{operation=\"search\",le=\"+Inf\"} 3",
            "qdrant_sec_request_duration_seconds_count{operation=\"search\"} 3",
        ] {
            assert!(
                out.lines().any(|l| l == line),
                "missing {line:?} in:\n{out}"
            );
        }
        assert!(!out.contains("_count{operation=\"od"));
    }

    #[test]
    fn series_are_bounded() {
        let m = Metrics::default();
        for i in 0..MAX_SERIES + 10 {
            m.observe(&format!("op{i}"), "OK", "lt_10ms");
        }
        m.observe("op0", "OK", "lt_10ms");
        let r = m.requests.lock().unwrap();
        assert_eq!(r.by_result.len(), MAX_SERIES);
        assert_eq!(r.by_duration.len(), MAX_SERIES);
        assert_eq!(r.by_result[&("op0".to_owned(), "OK".to_owned())], 2);
    }

    /// Every bucket the audit log can write has its place in the histogram.
    #[test]
    fn buckets_match_the_audit_log() {
        for ms in [0u64, 10, 100, 1000, 10_000] {
            let b = crate::audit::duration_bucket(std::time::Duration::from_millis(ms));
            assert!(BUCKETS.iter().any(|(name, _)| *name == b), "{b}");
        }
    }
}
