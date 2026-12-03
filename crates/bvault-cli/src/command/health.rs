//! `bvault health` — one-node health check built on the unauthenticated
//! `sys/health`, with an exit code a container or load-balancer probe can use.

use clap::Parser;
use derive_more::Deref;
use serde_json::{json, Value};

use crate::{
    command::{self, node_health, raft_check, CommandExecutor},
    errors::RvError,
};

#[derive(Parser, Deref)]
#[command(
    author,
    version,
    about = "Check whether the node at --address is initialized, unsealed and able to serve",
    long_about = r#"Asks the node at --address for /sys/health, which needs no token, prints
what it reported and exits non-zero unless the node is healthy.

The status is one of:

  active         initialized, unsealed, the leader (or not clustered)
  standby        initialized, unsealed, a follower; healthy, it serves by forwarding
  degraded       unsealed, but the cluster reports it is not healthy
  sealed         the node is sealed
  uninitialized  the node has not been initialized
  unknown        the answer was not a BastionVault health body

It then verifies the node's Raft state from /sys/cluster-status, which is
asked with your token (--token, VAULT_TOKEN or `bvault login`) unless the
request comes from a cluster node. The raft field is:

  ok             the node's Raft view is consistent (a leader is known, the
                 node is a member and agrees with its own is_leader)
  failed         the Raft view is inconsistent; the problems are listed on
                 stderr and the command exits non-zero
  not clustered  the node does not run a Raft cluster
  unverified     the Raft view could not be read (HTTP 403 without a token, a
                 transport error, no raft_metrics); the reason is on stderr and
                 the command does NOT fail on it, so a check without a token
                 still works off /sys/health alone

Only active and standby with a Raft view that is not failed exit 0, so the
command can be used as a health check:

  $ bvault health --address https://127.0.0.1:8200

When --address is a bare cluster name, cluster discovery picks the node first
and that node is checked. To check every node of a cluster, use
`bvault cluster health`."#
)]
pub struct Health {
    #[deref]
    #[command(flatten, next_help_heading = "HTTP Options")]
    http_options: command::HttpOptions,

    #[command(flatten, next_help_heading = "Output Options")]
    output: command::OutputOptions,
}

/// The printed report for one `sys/health` answer.
fn report(
    address: &str,
    http_status: u16,
    body: &Value,
    raft: &raft_check::RaftOutcome,
) -> (Value, node_health::NodeHealth) {
    let health = node_health::from_body(body);
    let mut value = json!({
        "address": address,
        "status": health.status,
        "healthy": health.healthy,
        "initialized": health.initialized,
        "sealed": health.sealed,
        "standby": health.standby,
        "cluster_healthy": health.cluster_healthy,
        "http_status": http_status,
    });
    if let Some(fields) = value.as_object_mut() {
        fields.extend(raft.health_fields());
    }
    (value, health)
}

impl CommandExecutor for Health {
    #[inline]
    fn main(&self) -> Result<(), RvError> {
        let address = self.resolved_address()?;
        // `sys/health` is unauthenticated: send no token.
        let client = self.anonymous_client_at(&address)?;

        let ret = match client.sys().health() {
            Ok(ret) => ret,
            Err(e) => {
                eprintln!("BastionVault node is not reachable at {address}: {e}");
                return Err(e);
            }
        };

        // Raft verification asks the same node, with the token: unlike
        // `sys/health` it is not an anonymous endpoint.
        let raft = match self.client_at(&address) {
            Ok(authenticated) => raft_check::assess(raft_check::fetch(&authenticated)),
            Err(e) => raft_check::RaftOutcome::unverified(format!("no client for cluster status: {e}")),
        };

        let (value, health) =
            report(&address, ret.response_status, ret.response_data.as_ref().unwrap_or(&Value::Null), &raft);
        self.output.print_value(&value, true)?;
        for problem in &raft.problems {
            eprintln!("Raft: {problem}");
        }
        if let Some(reason) = &raft.reason {
            eprintln!("Raft: unverified: {reason}");
        }

        if !health.healthy {
            Err(RvError::ErrString(format!("node is not healthy: {}", health.status)))
        } else if raft.failed() {
            Err(RvError::ErrString("node is not healthy: Raft verification failed".to_string()))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::report;
    use crate::command::raft_check::{assess, RaftFetch};

    fn no_raft() -> crate::command::raft_check::RaftOutcome {
        assess(RaftFetch::NotClustered)
    }

    #[test]
    fn report_carries_the_address_status_and_flags() {
        let body = json!({"initialized": true, "sealed": false, "standby": true, "cluster_healthy": true});
        let (value, health) = report("https://n1:8200", 429, &body, &no_raft());
        assert!(health.healthy);
        assert_eq!(
            value,
            json!({
                "address": "https://n1:8200",
                "status": "standby",
                "healthy": true,
                "initialized": true,
                "sealed": false,
                "standby": true,
                "cluster_healthy": true,
                "http_status": 429,
                "raft": "not clustered",
                "raft_state": null,
                "raft_term": null,
                "raft_leader": null,
                "raft_last_log_index": null,
                "raft_last_applied": null,
            })
        );
    }

    #[test]
    fn a_sealed_node_is_reported_unhealthy_with_its_http_status() {
        let body = json!({"initialized": true, "sealed": true, "standby": false});
        let (value, health) = report("https://n1:8200", 503, &body, &no_raft());
        assert!(!health.healthy);
        assert_eq!(value["status"], "sealed");
        assert_eq!(value["http_status"], 503);
        assert_eq!(value["cluster_healthy"], json!(null));
    }

    #[test]
    fn the_report_carries_the_raft_fields_and_an_unverified_reason_is_not_a_field() {
        let body = json!({"initialized": true, "sealed": false, "standby": false, "cluster_healthy": true});
        let raft = assess(RaftFetch::Unverified("cluster status answered HTTP 403: it needs a token".to_string()));
        let (value, health) = report("https://n1:8200", 200, &body, &raft);
        assert!(health.healthy);
        assert_eq!(value["raft"], "unverified");
        assert_eq!(value["raft_term"], json!(null));
    }
}
