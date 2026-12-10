//! Middleware that counts and times every HTTP request into the Prometheus
//! families, labelled by raw path, method and status. Wrap it outermost
//! (`App::wrap(metrics::layer)` last), as `bvault server` does.
use std::{
    sync::{Arc, RwLock},
    time::Instant,
};

use axum::{extract::Request, middleware::Next, response::Response};

use crate::transport::{http::Method, web::Data, SharedAppData};
use bv_metrics::http_metrics::HttpLabel;
use bv_metrics::{http_metrics::MetricsMethod, manager::MetricsManager};

/// Wrap a router in the request metrics.
pub fn layer(router: axum::Router) -> axum::Router {
    router.layer(axum::middleware::from_fn(metrics_midleware))
}

pub async fn metrics_midleware(req: Request, next: Next) -> Response {
    let start_time = Instant::now();
    let path = req.uri().path().to_string();
    let method = match *req.method() {
        Method::GET => MetricsMethod::GET,
        _ if *req.method() == "LIST" => MetricsMethod::LIST,
        Method::POST => MetricsMethod::POST,
        Method::PUT => MetricsMethod::PUT,
        Method::DELETE => MetricsMethod::DELETE,
        _ => MetricsMethod::OTHER,
    };
    let manager =
        req.extensions().get::<SharedAppData>().and_then(|d| d.0.get::<Data<Arc<RwLock<MetricsManager>>>>().cloned());

    let res = next.run(req).await;

    let status = res.status().as_u16();
    let label = HttpLabel { path, method, status };
    if let Some(m) = manager {
        let metrics_manager = m.read().unwrap();
        metrics_manager.http_metrics.increment_request_count(&label);
        let duration = start_time.elapsed().as_secs_f64();
        metrics_manager.http_metrics.observe_duration(&label, duration);
    }

    res
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use crate::{
        metrics::{cache_metrics::*, http_metrics::*, system_metrics::*},
        test_utils::TestHttpServer,
    };

    static SYS_METRICS_MAP: &[(&str, &str)] = &[
        (CPU_USAGE_PERCENT, CPU_USAGE_PERCENT_HELP),
        (TOTAL_MEMORY, TOTAL_MEMORY_HELP),
        (USED_MEMORY, USED_MEMORY_HELP),
        (FREE_MEMORY, FREE_MEMORY_HELP),
        (TOTAL_DISK_SPACE, TOTAL_DISK_SPACE_HELP),
        (TOTAL_DISK_AVAILABLE, TOTAL_DISK_AVAILABLE_HELP),
        // (NETWORK_IN, NETWORK_IN_HELP),
        // (NETWORK_OUT, NETWORK_OUT_HELP),
        (LOAD_AVERAGE, LOAD_AVERAGE_HELP),
    ];

    static HTTP_METRICS_MAP: &[(&str, &str)] = &[
        (HTTP_REQUEST_COUNT, HTTP_REQUEST_COUNT_HELP),
        (HTTP_REQUEST_DURATION_SECONDS, HTTP_REQUEST_DURATION_SECONDS_HELP),
    ];

    // Cache-subsystem metrics. Only appear in the scrape after at least
    // one record-call per family; order-independent of test execution
    // because the `CacheMetrics` singleton is shared across the process.
    static CACHE_METRICS_MAP: &[(&str, &str)] = &[
        (CACHE_HITS_TOTAL, CACHE_HITS_TOTAL_HELP),
        (CACHE_MISSES_TOTAL, CACHE_MISSES_TOTAL_HELP),
        (CACHE_EVICTIONS_TOTAL, CACHE_EVICTIONS_TOTAL_HELP),
        (CACHE_SIZE, CACHE_SIZE_HELP),
    ];

    fn parse_metrics_name_help(raw: &str) -> HashMap<String, String> {
        let mut metrics_map = HashMap::new();
        for line in raw.split('\n') {
            if line.starts_with("# HELP") {
                let line = line.trim_end_matches(".");
                // # PROPERTY METRIC_NAME METRIC_HELP
                // # HELP cpu_usage_percent CPU usage percent.
                let parts: Vec<&str> = line.split(" ").collect();
                let metric_name = parts[2].to_string();
                let metric_help = parts[3..].join(" ");
                metrics_map.insert(metric_name, metric_help);
            }
        }
        metrics_map
    }

    #[maybe_async::test(feature = "sync_handler", async(all(not(feature = "sync_handler")), tokio::test))]
    async fn test_metrics_name_and_help_info() {
        let sys_metrics_map: HashMap<&str, &str> = SYS_METRICS_MAP.iter().cloned().collect();
        let http_metrics_map: HashMap<&str, &str> = HTTP_METRICS_MAP.iter().cloned().collect();
        let cache_metrics_map: HashMap<&str, &str> = CACHE_METRICS_MAP.iter().cloned().collect();

        let server = TestHttpServer::new_with_prometheus("test_metrics_name_and_help_info", false).await;
        let root_token = &server.root_token;
        let (status, resp) = server.request_prometheus("GET", "metrics", None, Some(root_token), None).unwrap();
        assert_eq!(status, 200);

        let metrics_map = parse_metrics_name_help(resp["metrics"].as_str().unwrap());
        // Some system metrics may not be available on all platforms (e.g., disk metrics on macOS CI)
        assert!(
            metrics_map.len() >= http_metrics_map.len(),
            "Expected at least {} metrics (HTTP), got {}",
            http_metrics_map.len(),
            metrics_map.len()
        );
        // Cache metrics only surface once recorded; upper bound allows them all.
        assert!(
            metrics_map.len() <= sys_metrics_map.len() + http_metrics_map.len() + cache_metrics_map.len(),
            "Got more metrics ({}) than expected ({})",
            metrics_map.len(),
            sys_metrics_map.len() + http_metrics_map.len() + cache_metrics_map.len()
        );

        for (metric_name, metric_help) in &metrics_map {
            let name = metric_name.as_str();
            let help = metric_help.as_str();
            if sys_metrics_map.contains_key(name) {
                assert_eq!(sys_metrics_map.get(name), Some(&help));
            } else if http_metrics_map.contains_key(name) {
                assert_eq!(http_metrics_map.get(name), Some(&help));
            } else if cache_metrics_map.contains_key(name) {
                assert_eq!(cache_metrics_map.get(name), Some(&help));
            }
        }
    }
}
