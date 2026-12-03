use std::collections::{BTreeMap, BTreeSet};

use clap::Parser;
use derive_more::Deref;
use serde_json::{json, Map, Value};

use crate::{
    command::{self, format::table_data_add_header, CommandExecutor},
    errors::RvError,
};

#[derive(Parser, Deref)]
#[command(
    author,
    version,
    about = "Display the cluster status including Raft health and leader information",
    long_about = r#"Prints the current cluster status for a BastionVault server running with
the hiqlite storage backend. Shows whether the cluster is healthy, which
node is the leader, and the Raft members with their role and state.

The table format prints a summary followed by one row per member:

  Node ID, API Address, Raft Address, Role (voter or learner),
  State (leader, follower or learner) and This Node (* for the node
  that answered).

The API Address column is the storage engine's internal port, not the port
the vault's HTTP API listens on.

With --format json, yaml or raw the server's payload is printed unchanged.

For non-clustered backends (file, mysql), reports that clustering is not active.
The command exits non-zero when the server cannot be reached or answers with
an error. To probe the health of every node, use `bvault cluster health`.

Display cluster status:

  $ bvault cluster status"#
)]
pub struct ClusterStatus {
    #[deref]
    #[command(flatten, next_help_heading = "HTTP Options")]
    http_options: command::HttpOptions,

    #[command(flatten, next_help_heading = "Output Options")]
    output: command::OutputOptions,
}

/// One Raft member as listed by `raft_metrics.membership_config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub id: u64,
    /// The storage engine's internal API address (`host:port`), `-` if unknown.
    pub api_addr: String,
    pub raft_addr: String,
    /// `voter` if the id is in any voter configuration, else `learner`.
    pub role: &'static str,
    /// `leader`, `follower` (a voter) or `learner`.
    pub state: &'static str,
    /// The node that answered the request.
    pub this_node: bool,
}

/// `raft_metrics.current_leader`: `None` when the cluster has no leader.
pub fn current_leader(metrics: &Value) -> Result<Option<u64>, String> {
    match metrics.get("current_leader") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| format!("the Raft current_leader {v} is not a node id")),
    }
}

/// The members in hiqlite's metrics (openraft `RaftMetrics`:
/// `membership_config.membership.{configs,nodes}`), sorted by node id. Any
/// other shape is an error, never an empty cluster.
pub fn members_from_metrics(metrics: &Value, this_node: Option<u64>) -> Result<Vec<Member>, String> {
    let membership = metrics
        .get("membership_config")
        .and_then(|m| m.get("membership"))
        .ok_or_else(|| "the Raft metrics carry no membership".to_string())?;
    let Some(Value::Object(nodes)) = membership.get("nodes") else {
        return Err("the Raft membership has no node map".to_string());
    };
    let Some(Value::Array(configs)) = membership.get("configs") else {
        return Err("the Raft membership has no voter configuration".to_string());
    };

    let mut voters = BTreeSet::new();
    for config in configs {
        let Value::Array(ids) = config else {
            return Err("a Raft voter configuration is not a list".to_string());
        };
        for id in ids {
            voters.insert(id.as_u64().ok_or_else(|| format!("the Raft voter {id} is not a node id"))?);
        }
    }

    // The address pair per id; a voter missing from the node map is still listed.
    let mut addrs: BTreeMap<u64, (String, String)> = BTreeMap::new();
    for (key, node) in nodes {
        let id =
            key.parse::<u64>().map_err(|_| format!("the Raft membership names {key:?}, which is not a node id"))?;
        let field = |name: &str| node.get(name).and_then(Value::as_str).unwrap_or("-").to_string();
        addrs.insert(id, (field("addr_api"), field("addr_raft")));
    }
    for id in &voters {
        addrs.entry(*id).or_insert_with(|| ("-".to_string(), "-".to_string()));
    }
    if addrs.is_empty() {
        return Err("the Raft membership is empty".to_string());
    }

    let leader = current_leader(metrics)?;
    Ok(addrs
        .into_iter()
        .map(|(id, (api_addr, raft_addr))| {
            let voter = voters.contains(&id);
            let state = if leader == Some(id) {
                "leader"
            } else if voter {
                "follower"
            } else {
                "learner"
            };
            Member {
                id,
                api_addr,
                raft_addr,
                role: if voter { "voter" } else { "learner" },
                state,
                this_node: this_node == Some(id),
            }
        })
        .collect())
}

/// The members table with its header rows, ready for the table formatter.
fn member_table(members: &[Member]) -> Result<Value, RvError> {
    let rows: Vec<Value> = members
        .iter()
        .map(|m| {
            json!([m.id.to_string(), m.api_addr, m.raft_addr, m.role, m.state, if m.this_node { "*" } else { "-" }])
        })
        .collect();
    table_data_add_header(
        &Value::Array(rows),
        &["Node ID", "API Address", "Raft Address", "Role", "State", "This Node"],
    )
}

/// The key/value summary: the payload without the `raft_metrics` blob, plus
/// the leader id when the metrics were readable (`none` for a leaderless
/// cluster).
fn summary(data: &Value, leader: Option<Option<u64>>) -> Value {
    let mut out = Map::new();
    if let Some(obj) = data.as_object() {
        for (key, value) in obj {
            if key != "raft_metrics" {
                out.insert(key.clone(), value.clone());
            }
        }
    }
    if let Some(leader) = leader {
        out.insert("leader_id".to_string(), leader.map_or_else(|| json!("none"), |id| json!(id)));
    }
    Value::Object(out)
}

impl ClusterStatus {
    fn print_table(&self, data: &Value) -> Result<(), RvError> {
        let clustered = data.get("cluster").and_then(Value::as_bool).unwrap_or(false);
        if !clustered {
            self.output.print_value(&summary(data, None), true)?;
            println!("\nClustering is not active.");
            return Ok(());
        }

        let metrics = data.get("raft_metrics").ok_or_else(|| "the response carries no raft_metrics".to_string());
        let this_node = data.get("node_id").and_then(Value::as_u64);
        let parsed = metrics.and_then(|m| {
            let leader = current_leader(m)?;
            Ok((leader, members_from_metrics(m, this_node)?))
        });

        match parsed {
            Ok((leader, members)) => {
                self.output.print_value(&summary(data, Some(leader)), true)?;
                println!();
                self.output.print_value(&member_table(&members)?, false)?;
            }
            Err(why) => {
                self.output.print_value(&summary(data, None), true)?;
                eprintln!("Note: the member table is not shown: {why}");
            }
        }
        Ok(())
    }
}

impl CommandExecutor for ClusterStatus {
    #[inline]
    fn main(&self) -> Result<(), RvError> {
        let address = self.resolved_address()?;
        let client = self.client_at(&address)?;
        let sys = client.sys();

        match sys.cluster_status() {
            Ok(ret) if ret.response_status == 200 => {
                let Some(data) = ret.response_data.as_ref() else {
                    return Err(RvError::ErrResponse("cluster status answered 200 with no body".to_string()));
                };
                if self.output.is_format_table() {
                    self.print_table(data)
                } else {
                    // json, yaml and raw are the server's payload, unchanged:
                    // scripts depend on it.
                    self.output.print_value(data, true)
                }
            }
            Ok(ret) => {
                ret.print_debug_info();
                Err(RvError::ErrResponse(format!("cluster status failed: HTTP {}", ret.response_status)))
            }
            Err(e) => Err(RvError::ErrString(format!("cluster status request to {address} failed: {e}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::{member_table, members_from_metrics, summary, Member};

    /// Three voters (one in a joint configuration), a learner and a leader,
    /// in the shape openraft 0.9 serializes `RaftMetrics` to.
    fn metrics(leader: Value) -> Value {
        json!({
            "id": 2,
            "current_leader": leader,
            "membership_config": {
                "log_id": null,
                "membership": {
                    "configs": [[1, 2], [1, 2, 3]],
                    "nodes": {
                        "4": {"id": 4, "addr_raft": "h4:8210", "addr_api": "h4:8220"},
                        "1": {"id": 1, "addr_raft": "h1:8210", "addr_api": "h1:8220"},
                        "3": {"id": 3, "addr_raft": "h3:8210", "addr_api": "h3:8220"},
                        "2": {"id": 2, "addr_raft": "h2:8210", "addr_api": "h2:8220"}
                    }
                }
            }
        })
    }

    fn row(members: &[Member], id: u64) -> (&str, &str, bool) {
        let m = members.iter().find(|m| m.id == id).unwrap();
        (m.role, m.state, m.this_node)
    }

    #[test]
    fn members_are_sorted_with_role_state_and_this_node() {
        let members = members_from_metrics(&metrics(json!(3)), Some(2)).unwrap();
        assert_eq!(members.iter().map(|m| m.id).collect::<Vec<_>>(), [1, 2, 3, 4]);
        assert_eq!(row(&members, 1), ("voter", "follower", false));
        assert_eq!(row(&members, 2), ("voter", "follower", true));
        assert_eq!(row(&members, 3), ("voter", "leader", false));
        assert_eq!(row(&members, 4), ("learner", "learner", false));
        assert_eq!((members[0].api_addr.as_str(), members[0].raft_addr.as_str()), ("h1:8220", "h1:8210"));
    }

    #[test]
    fn without_a_leader_voters_are_followers() {
        for leader in [json!(null), json!(null)] {
            let members = members_from_metrics(&metrics(leader), None).unwrap();
            assert!(members.iter().all(|m| m.state != "leader" && !m.this_node));
            assert_eq!(row(&members, 1), ("voter", "follower", false));
            assert_eq!(row(&members, 4), ("learner", "learner", false));
        }
        let mut no_key = metrics(json!(null));
        no_key.as_object_mut().unwrap().remove("current_leader");
        assert!(members_from_metrics(&no_key, None).unwrap().iter().all(|m| m.state != "leader"));
    }

    #[test]
    fn a_voter_missing_from_the_node_map_is_listed_without_addresses() {
        let m = json!({"membership_config": {"membership": {"configs": [[1, 2]], "nodes": {
            "1": {"addr_raft": "h1:1", "addr_api": "h1:2"}
        }}}});
        let members = members_from_metrics(&m, Some(1)).unwrap();
        assert_eq!(members.len(), 2);
        assert_eq!((members[1].id, members[1].api_addr.as_str()), (2, "-"));
    }

    #[test]
    fn malformed_membership_is_an_error() {
        for bad in [
            json!({}),
            json!({"membership_config": {}}),
            json!({"membership_config": {"membership": {"configs": [[1]]}}}),
            json!({"membership_config": {"membership": {"nodes": {"1": {}}}}}),
            json!({"membership_config": {"membership": {"configs": [[1]], "nodes": {"x": {}}}}}),
            json!({"membership_config": {"membership": {"configs": [["1"]], "nodes": {"1": {}}}}}),
            json!({"membership_config": {"membership": {"configs": [1], "nodes": {"1": {}}}}}),
            json!({"membership_config": {"membership": {"configs": [], "nodes": {}}}}),
            json!({"current_leader": "one", "membership_config": {"membership": {"configs": [[1]], "nodes": {"1": {}}}}}),
        ] {
            assert!(members_from_metrics(&bad, None).is_err(), "{bad}");
        }
    }

    #[test]
    fn member_table_has_the_documented_header_and_this_node_marker() {
        let members = members_from_metrics(&metrics(json!(3)), Some(2)).unwrap();
        let table = member_table(&members).unwrap();
        let rows = table.as_array().unwrap();
        assert_eq!(rows[0], json!(["Node ID", "API Address", "Raft Address", "Role", "State", "This Node"]));
        assert_eq!(rows.len(), 2 + 4);
        assert_eq!(rows[3], json!(["2", "h2:8220", "h2:8210", "voter", "follower", "*"]));
        assert_eq!(rows[4], json!(["3", "h3:8220", "h3:8210", "voter", "leader", "-"]));
    }

    #[test]
    fn summary_drops_the_raft_metrics_blob_and_adds_the_leader() {
        let data = json!({
            "storage_type": "hiqlite", "cluster": true, "node_id": 2, "is_leader": false,
            "cluster_healthy": true, "raft_metrics": metrics(json!(3))
        });
        let s = summary(&data, Some(Some(3)));
        assert!(s.get("raft_metrics").is_none());
        assert_eq!(s["leader_id"], json!(3));
        assert_eq!(s["storage_type"], "hiqlite");
        assert_eq!(summary(&data, Some(None))["leader_id"], "none");
        assert!(summary(&data, None).get("leader_id").is_none());
    }
}
