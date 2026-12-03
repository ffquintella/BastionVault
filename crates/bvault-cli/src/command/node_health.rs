//! Classification of a `sys/health` body, shared by `bvault health` and
//! `bvault cluster health` so both name a node's state the same way.

use serde_json::Value;

/// What one node reported on `sys/health`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeHealth {
    /// `active`, `standby`, `degraded`, `sealed`, `uninitialized` or `unknown`.
    pub status: &'static str,
    /// Active or standby: the node can serve (standby forwards to the leader).
    pub healthy: bool,
    pub initialized: Option<bool>,
    pub sealed: Option<bool>,
    pub standby: Option<bool>,
    pub cluster_healthy: Option<bool>,
}

/// Classify a `sys/health` body in the order the server answers:
/// uninitialized, then sealed, then an unhealthy cluster, then standby.
///
/// `initialized` and `sealed` must be booleans: a body without them (a proxy's
/// error page, a different service) is `unknown` and not healthy, never
/// defaulted. `cluster_healthy` is absent on servers that predate it, and
/// absent means healthy.
pub fn from_body(body: &Value) -> NodeHealth {
    let flag = |name: &str| body.get(name).and_then(Value::as_bool);
    let (initialized, sealed, standby, cluster_healthy) =
        (flag("initialized"), flag("sealed"), flag("standby"), flag("cluster_healthy"));
    let status = match (initialized, sealed) {
        (None, _) | (_, None) => "unknown",
        (Some(false), _) => "uninitialized",
        (_, Some(true)) => "sealed",
        _ if cluster_healthy == Some(false) => "degraded",
        _ if standby == Some(true) => "standby",
        _ => "active",
    };
    NodeHealth {
        status,
        healthy: matches!(status, "active" | "standby"),
        initialized,
        sealed,
        standby,
        cluster_healthy,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::from_body;

    fn status_of(body: Value) -> (&'static str, bool) {
        let h = from_body(&body);
        (h.status, h.healthy)
    }

    #[test]
    fn active_node_is_healthy() {
        let body = json!({"initialized": true, "sealed": false, "standby": false, "cluster_healthy": true});
        assert_eq!(status_of(body), ("active", true));
    }

    #[test]
    fn standby_node_is_healthy() {
        let body = json!({"initialized": true, "sealed": false, "standby": true, "cluster_healthy": true});
        assert_eq!(status_of(body), ("standby", true));
    }

    #[test]
    fn unhealthy_cluster_is_degraded_even_when_standby() {
        for standby in [false, true] {
            let body = json!({"initialized": true, "sealed": false, "standby": standby, "cluster_healthy": false});
            assert_eq!(status_of(body), ("degraded", false));
        }
    }

    #[test]
    fn sealed_beats_degraded() {
        let body = json!({"initialized": true, "sealed": true, "standby": false, "cluster_healthy": false});
        assert_eq!(status_of(body), ("sealed", false));
    }

    #[test]
    fn uninitialized_beats_sealed() {
        let body = json!({"initialized": false, "sealed": true, "standby": false, "cluster_healthy": true});
        assert_eq!(status_of(body), ("uninitialized", false));
    }

    #[test]
    fn missing_cluster_healthy_counts_as_healthy() {
        let body = json!({"initialized": true, "sealed": false, "standby": false});
        let h = from_body(&body);
        assert_eq!((h.status, h.healthy, h.cluster_healthy), ("active", true, None));
        assert_eq!(status_of(json!({"initialized": true, "sealed": false})), ("active", true));
    }

    #[test]
    fn missing_or_non_boolean_initialized_or_sealed_is_unknown() {
        for body in [
            json!({}),
            json!({"sealed": false}),
            json!({"initialized": true}),
            json!({"initialized": "true", "sealed": false}),
            json!({"initialized": true, "sealed": 0}),
            json!(null),
            json!("<html>502 Bad Gateway</html>"),
        ] {
            assert_eq!(status_of(body.clone()), ("unknown", false), "{body}");
        }
    }

    #[test]
    fn fields_are_carried_through() {
        let h = from_body(&json!({"initialized": true, "sealed": false, "standby": true, "cluster_healthy": false}));
        assert_eq!(
            (h.initialized, h.sealed, h.standby, h.cluster_healthy),
            (Some(true), Some(false), Some(true), Some(false))
        );
    }
}
