//! `bvault cluster health` — probe `sys/health` on every node of a cluster and
//! print one row per node. The `sys/health` probes carry no token. The Raft
//! check is a second, authenticated request per node (`--no-raft` skips it).

use std::time::Instant;

use clap::Parser;
use derive_more::Deref;
use serde_json::{json, Value};

use crate::{
    command::{
        self,
        cluster_status::{members_from_metrics, Member},
        node_health,
        raft_check::{self, RaftOutcome},
        CommandExecutor,
    },
    errors::RvError,
};

#[derive(Parser, Deref)]
#[command(
    author,
    version,
    about = "Probe /sys/health on every node of the cluster and print one row per node",
    long_about = r#"Asks every node of the cluster for /sys/health (no token is sent) and prints
one row per node: its status (active, standby, degraded, sealed, uninitialized,
unknown or unreachable), the flags it reported and the round-trip time. The
last line counts the healthy nodes (active or standby). The command exits
non-zero when any node is unhealthy or unreachable. Nodes are probed one after
another; an unreachable node costs up to its connect timeout.

Raft verification. Each node is then asked for /sys/cluster-status and its Raft
state is checked and cross-checked (columns Raft, State, Term, Leader, Applied):
a node must know a leader, be a member, not be a Candidate or Shut down and
agree with its own is_leader; across the nodes exactly one reports Leader, all
name the same leader, term and voter set, every member of the membership was
reached, and no node's last applied log index is more than --max-raft-lag
entries (default 100) behind the highest. Problems print as `Raft: <problem>`
lines under the table and make the command exit non-zero. A node whose Raft view
cannot be read (HTTP 403 without a token, a transport error) is shown as
unverified with the reason on stderr and is left out of the cross-checks; that
alone does not fail the command, and the output says so when no node could be
verified. THE RAFT REQUEST SENDS YOUR TOKEN to every node checked, including
the hosts derived from the membership in mode 3: use --no-raft to send the
token nowhere (the Raft columns and checks are then omitted).

The nodes to probe are, in this order:

  1. each --node URL, when any is given (the list is used as given);
  2. when --address is a bare cluster name and discovery is on, the nodes of
     its _bvault._tcp SRV records;
  3. when --address is a URL, the members of the Raft cluster that node
     reports in /sys/cluster-status (which needs a token, unless the request
     comes from a cluster node). Each member's URL is the host of the
     member's storage API address with the scheme and port of --address:
     every node is assumed to serve the vault API on the same port. Where
     that does not hold, list the nodes with --node. If that node is not
     clustered, only --address is checked; if the membership cannot be read,
     a warning on stderr names the reason and only --address is checked.

Check every node behind a URL:

  $ bvault cluster health --address https://vault-1.example:8200

Check an explicit list:

  $ bvault cluster health --node https://vault-1.example:8200 --node https://vault-2.example:8443

With --format json or yaml the output is an array of objects with the same
fields as the table, plus the error of an unreachable node."#
)]
pub struct ClusterHealth {
    #[deref]
    #[command(flatten, next_help_heading = "HTTP Options")]
    http_options: command::HttpOptions,

    #[command(flatten, next_help_heading = "Output Options")]
    output: command::OutputOptions,

    /// A node to probe, as a URL (https://host:port). Repeat for each node;
    /// when given, this list replaces discovery and the membership lookup.
    #[arg(long = "node", value_name = "url", action = clap::ArgAction::Append)]
    nodes: Vec<String>,

    /// Skip the Raft verification: only the anonymous /sys/health probes are
    /// made and the token is sent to no node.
    #[arg(long = "no-raft")]
    no_raft: bool,

    /// The most log entries a node's last applied index may trail the highest
    /// one before it is reported as a Raft problem.
    #[arg(long = "max-raft-lag", value_name = "entries", default_value_t = 100)]
    max_raft_lag: u64,
}

/// A node to probe. `error` is set when no address could be derived for it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Target {
    node_id: Option<u64>,
    address: String,
    error: Option<String>,
}

impl Target {
    fn at(node_id: Option<u64>, address: String) -> Self {
        Self { node_id, address, error: None }
    }
}

/// One row of the report.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NodeRow {
    node_id: Option<u64>,
    address: String,
    /// A `node_health` status, or `unreachable`.
    status: String,
    healthy: bool,
    initialized: Option<bool>,
    sealed: Option<bool>,
    standby: Option<bool>,
    cluster_healthy: Option<bool>,
    http_status: Option<u16>,
    rtt_ms: Option<u128>,
    error: Option<String>,
    /// `None` when the Raft check was skipped (`--no-raft`).
    raft: Option<RaftOutcome>,
}

fn is_url(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://")
}

/// `scheme` and the explicit port text (if any) of `base`, an `http(s)://`
/// URL whose authority may be a name, an IPv4 address or `[v6]`.
fn scheme_and_port(base: &str) -> Result<(&str, Option<&str>), String> {
    let (scheme, rest) = base
        .split_once("://")
        .filter(|(s, _)| matches!(*s, "http" | "https"))
        .ok_or_else(|| format!("{base:?} is not an http(s):// URL"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let port = match host_port.strip_prefix('[') {
        Some(v6) => v6.split_once(']').and_then(|(_, tail)| tail.strip_prefix(':')),
        None => host_port.rsplit_once(':').map(|(_, p)| p),
    };
    match port {
        Some(p) if p.is_empty() || p.parse::<u16>().is_err() => Err(format!("{base:?} has an invalid port")),
        _ => Ok((scheme, port)),
    }
}

/// The host of a `host:port` member address, brackets kept for IPv6: `h:1` ->
/// `h`, `10.0.0.1:1` -> `10.0.0.1`, `[fd00::1]:1` -> `[fd00::1]`, a bare `h`
/// -> `h`, a bare IPv6 literal `fd00::1` -> `[fd00::1]`.
fn host_of(addr: &str) -> Result<String, String> {
    let addr = addr.trim();
    let host = if let Some(v6) = addr.strip_prefix('[') {
        let (inner, tail) = v6.split_once(']').ok_or_else(|| format!("{addr:?} has an unclosed `[`"))?;
        if !(tail.is_empty() || tail.strip_prefix(':').is_some_and(|p| p.parse::<u16>().is_ok())) {
            return Err(format!("{addr:?} has an invalid port"));
        }
        format!("[{inner}]")
    } else if addr.matches(':').count() > 1 {
        // An unbracketed IPv6 literal carries no port.
        format!("[{addr}]")
    } else {
        addr.split(':').next().unwrap_or_default().to_string()
    };
    if host.is_empty() || host == "[]" {
        return Err(format!("{addr:?} names no host"));
    }
    Ok(host)
}

/// The vault URL for a member: the host of its storage API address with the
/// scheme and port of `base` (the `--address` URL). The assumption that every
/// node serves the vault API on `base`'s port is the caller's to state.
fn member_url(base: &str, api_addr: &str) -> Result<String, String> {
    let (scheme, port) = scheme_and_port(base)?;
    let host = host_of(api_addr)?;
    Ok(match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

/// One target per member, in node-id order. A member whose address cannot be
/// turned into a URL stays in the list with its reason, never dropped.
fn targets_from_members(base: &str, members: &[Member]) -> Vec<Target> {
    members
        .iter()
        .map(|m| {
            match member_url(base, &m.api_addr).and_then(|url| {
                // `-` is how the member list marks an address the membership did not carry.
                if m.api_addr == "-" {
                    Err("the cluster membership lists no API address for it".to_string())
                } else {
                    Ok(url)
                }
            }) {
                Ok(url) => Target::at(Some(m.id), url),
                Err(why) => Target {
                    node_id: Some(m.id),
                    address: m.api_addr.clone(),
                    error: Some(format!("no vault URL for node {}: {why}", m.id)),
                },
            }
        })
        .collect()
}

/// Build the row for one target from the outcome of its probe: the HTTP
/// status and `sys/health` body, or the transport error.
fn row_from_probe(target: &Target, outcome: Result<(u16, Value), String>, rtt_ms: u128) -> NodeRow {
    let unreachable = |error: String| NodeRow {
        node_id: target.node_id,
        address: target.address.clone(),
        status: "unreachable".to_string(),
        healthy: false,
        initialized: None,
        sealed: None,
        standby: None,
        cluster_healthy: None,
        http_status: None,
        rtt_ms: None,
        error: Some(error),
        raft: None,
    };
    if let Some(error) = &target.error {
        return unreachable(error.clone());
    }
    match outcome {
        Err(error) => unreachable(error),
        Ok((http_status, body)) => {
            let health = node_health::from_body(&body);
            NodeRow {
                node_id: target.node_id,
                address: target.address.clone(),
                status: health.status.to_string(),
                healthy: health.healthy,
                initialized: health.initialized,
                sealed: health.sealed,
                standby: health.standby,
                cluster_healthy: health.cluster_healthy,
                http_status: Some(http_status),
                rtt_ms: Some(rtt_ms),
                error: None,
                raft: None,
            }
        }
    }
}

fn flag_cell(flag: Option<bool>) -> Value {
    Value::String(flag.map_or("-".to_string(), |f| f.to_string()))
}

/// The table, header rows included, for the table formatter.
fn table_rows(rows: &[NodeRow], with_raft: bool) -> Value {
    let body: Vec<Value> = rows
        .iter()
        .map(|r| {
            let mut cells = vec![
                json!(r.node_id.map_or("-".to_string(), |id| id.to_string())),
                json!(r.address),
                json!(r.status),
                flag_cell(r.initialized),
                flag_cell(r.sealed),
                flag_cell(r.standby),
                flag_cell(r.cluster_healthy),
                json!(r.rtt_ms.map_or("-".to_string(), |ms| ms.to_string())),
            ];
            if with_raft {
                let view = r.raft.as_ref().and_then(|o| o.view.as_ref());
                let cell = |v: Option<String>| json!(v.unwrap_or_else(|| "-".to_string()));
                cells.extend([
                    json!(r.raft.as_ref().map_or("-", |o| if o.status == "not clustered" { "n/a" } else { o.status })),
                    cell(view.map(|v| v.state.to_lowercase())),
                    cell(view.map(|v| v.term.to_string())),
                    cell(view.and_then(|v| v.current_leader).map(|l| l.to_string())),
                    cell(view.and_then(|v| v.last_applied).map(|a| a.to_string())),
                ]);
            }
            Value::Array(cells)
        })
        .collect();
    // Not `format::table_data_add_header`: its separator table stops at 14
    // characters and "Cluster Healthy" is 15.
    let mut headers =
        vec!["Node ID", "Address", "Status", "Initialized", "Sealed", "Standby", "Cluster Healthy", "RTT(ms)"];
    if with_raft {
        headers.extend(["Raft", "State", "Term", "Leader", "Applied"]);
    }
    let mut table =
        vec![json!(headers), Value::Array(headers.iter().map(|h| Value::String("-".repeat(h.len()))).collect())];
    table.extend(body);
    Value::Array(table)
}

/// The same fields as the table, plus `healthy`, `http_status`, `error` and,
/// unless skipped, the `raft*` fields.
fn json_rows(rows: &[NodeRow]) -> Value {
    Value::Array(
        rows.iter()
            .map(|r| {
                let mut object = json!({
                    "node_id": r.node_id,
                    "address": r.address,
                    "status": r.status,
                    "healthy": r.healthy,
                    "initialized": r.initialized,
                    "sealed": r.sealed,
                    "standby": r.standby,
                    "cluster_healthy": r.cluster_healthy,
                    "http_status": r.http_status,
                    "rtt_ms": r.rtt_ms,
                    "error": r.error,
                });
                if let (Some(raft), Some(fields)) = (&r.raft, object.as_object_mut()) {
                    fields.extend(raft.health_fields());
                    fields.insert("raft_problems".to_string(), json!(raft.problems));
                    fields.insert("raft_reason".to_string(), json!(raft.reason));
                }
                object
            })
            .collect(),
    )
}

/// The cross-node Raft verdict printed under the table.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RaftReport {
    lines: Vec<String>,
    failed: bool,
}

/// Judge the rows' Raft outcomes, singly and against each other. Nodes whose
/// view is unverified are left out of the cross-checks.
fn raft_report(rows: &[NodeRow], max_lag: u64) -> RaftReport {
    let outcomes: Vec<(&NodeRow, &RaftOutcome)> = rows.iter().filter_map(|r| r.raft.as_ref().map(|o| (r, o))).collect();
    let views: Vec<(String, raft_check::RaftView)> =
        outcomes.iter().filter_map(|(r, o)| o.view.clone().map(|v| (r.address.clone(), v))).collect();
    let unverified: Vec<&(&NodeRow, &RaftOutcome)> =
        outcomes.iter().filter(|(_, o)| o.status == "unverified").collect();
    let other_reached = unverified.iter().filter_map(|(r, _)| r.node_id).collect();
    let unidentified = unverified.iter().filter(|(r, _)| r.node_id.is_none()).count();

    let mut problems: Vec<String> = outcomes.iter().flat_map(|(_, o)| o.problems.clone()).collect();
    problems.extend(raft_check::verify_cluster(&views, max_lag, &other_reached, unidentified));
    let standalone: Vec<&str> =
        outcomes.iter().filter(|(_, o)| o.status == "not clustered").map(|(r, _)| r.address.as_str()).collect();
    if !views.is_empty() && !standalone.is_empty() {
        problems.push(format!("{} report(s) it is not clustered while other nodes are", standalone.join(", ")));
    }

    let mut lines: Vec<String> = problems.iter().map(|p| format!("Raft: {p}")).collect();
    if problems.is_empty() {
        let skipped = if unverified.is_empty() {
            String::new()
        } else {
            format!("; {} node(s) unverified and left out", unverified.len())
        };
        lines.push(match views.first() {
            Some((_, v)) => format!(
                "Raft: verified (leader {}, term {}, {} voters{skipped})",
                v.current_leader.map_or("none".to_string(), |l| l.to_string()),
                v.term,
                v.voters.len()
            ),
            None if !standalone.is_empty() && unverified.is_empty() => "Raft: not clustered".to_string(),
            None => "Raft: not verified: no node's Raft view could be read".to_string(),
        });
    }
    RaftReport { lines, failed: !problems.is_empty() }
}

impl ClusterHealth {
    /// The nodes to probe; see `long_about` for the order.
    fn targets(&self) -> Result<Vec<Target>, RvError> {
        if !self.nodes.is_empty() {
            if let Some(bad) = self.nodes.iter().find(|n| !is_url(n)) {
                return Err(RvError::ErrString(format!("--node {bad:?} is not an http(s):// URL")));
            }
            return Ok(self.nodes.iter().map(|n| Target::at(None, n.clone())).collect());
        }

        let address = self.address_raw();
        if !is_url(address) {
            if self.no_cluster_discovery {
                return Err(RvError::ErrString(format!(
                    "--address {address:?} is not a URL and cluster discovery is off; give a URL or --node"
                )));
            }
            let probes = self.probe_cluster().map_err(RvError::ErrString)?;
            return Ok(probes.iter().map(|p| Target::at(None, p.candidate.url())).collect());
        }

        let only_address = || vec![Target::at(None, address.to_string())];
        match self.membership_targets(address) {
            Ok(Some(targets)) => Ok(targets),
            Ok(None) => Ok(only_address()),
            Err(why) => {
                eprintln!("Warning: could not list the cluster's nodes from {address}: {why}; checking only {address}");
                Ok(only_address())
            }
        }
    }

    /// The members `address` reports: `Ok(None)` when it is not clustered, `Err`
    /// with the reason when the membership cannot be read.
    fn membership_targets(&self, address: &str) -> Result<Option<Vec<Target>>, String> {
        let client = self.client_at(address).map_err(|e| e.to_string())?;
        let ret = client.sys().cluster_status().map_err(|e| e.to_string())?;
        if ret.response_status != 200 {
            return Err(format!("cluster status answered HTTP {}", ret.response_status));
        }
        let data = ret.response_data.ok_or_else(|| "cluster status answered with no body".to_string())?;
        if !data.get("cluster").and_then(Value::as_bool).unwrap_or(false) {
            return Ok(None);
        }
        let metrics = data.get("raft_metrics").ok_or_else(|| "the response carries no raft_metrics".to_string())?;
        let members = members_from_metrics(metrics, data.get("node_id").and_then(Value::as_u64))?;
        Ok(Some(targets_from_members(address, &members)))
    }

    /// Probe one node with a client that carries no token.
    fn probe(&self, target: &Target) -> NodeRow {
        if target.error.is_some() {
            let mut row = row_from_probe(target, Err(String::new()), 0);
            if !self.no_raft {
                row.raft = Some(RaftOutcome::unverified("the node has no address to ask"));
            }
            return row;
        }
        let start = Instant::now();
        let outcome = self
            .anonymous_client_at(&target.address)
            .and_then(|client| client.sys().health())
            .map(|ret| (ret.response_status, ret.response_data.unwrap_or(Value::Null)))
            .map_err(|e| e.to_string());
        let mut row = row_from_probe(target, outcome, start.elapsed().as_millis());
        if !self.no_raft {
            row.raft = Some(self.raft_of(&row));
        }
        row
    }

    /// The Raft view of one node, asked with the token: `cluster-status` is
    /// not anonymous. An unreachable node is not asked a second time.
    fn raft_of(&self, row: &NodeRow) -> RaftOutcome {
        if row.status == "unreachable" {
            return RaftOutcome::unverified("the node is unreachable");
        }
        match self.client_at(&row.address) {
            Ok(client) => raft_check::assess(raft_check::fetch(&client)),
            Err(e) => RaftOutcome::unverified(format!("no client for cluster status: {e}")),
        }
    }
}

impl CommandExecutor for ClusterHealth {
    fn main(&self) -> Result<(), RvError> {
        let targets = self.targets()?;
        if targets.is_empty() {
            return Err(RvError::ErrString("no nodes to check".to_string()));
        }
        let rows: Vec<NodeRow> = targets.iter().map(|t| self.probe(t)).collect();
        let healthy = rows.iter().filter(|r| r.healthy).count();
        let raft = (!self.no_raft).then(|| raft_report(&rows, self.max_raft_lag));
        let table = self.output.is_format_table();

        if table {
            self.output.print_value(&table_rows(&rows, !self.no_raft), false)?;
        } else {
            self.output.print_value(&json_rows(&rows), false)?;
        }
        for row in &rows {
            if let Some(error) = &row.error {
                eprintln!("{}: {error}", row.address);
            }
            if let Some(reason) = row.raft.as_ref().and_then(|o| o.reason.as_deref()) {
                eprintln!("{}: Raft unverified: {reason}", row.address);
            }
        }
        if let Some(raft) = &raft {
            // Table output keeps stdout for the report; json and yaml stay parseable.
            for line in &raft.lines {
                if table {
                    println!("{line}");
                } else {
                    eprintln!("{line}");
                }
            }
        }
        if table {
            println!("\n{healthy}/{} nodes healthy", rows.len());
        }

        if healthy != rows.len() {
            Err(RvError::ErrString(format!("{} of {} nodes are not healthy", rows.len() - healthy, rows.len())))
        } else if raft.is_some_and(|r| r.failed) {
            Err(RvError::ErrString("Raft verification failed".to_string()))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        host_of, json_rows, member_url, row_from_probe, table_rows, targets_from_members, RaftOutcome, Target,
    };
    use crate::command::cluster_status::Member;

    fn member(id: u64, api_addr: &str) -> Member {
        Member {
            id,
            api_addr: api_addr.to_string(),
            raft_addr: "-".to_string(),
            role: "voter",
            state: "follower",
            this_node: false,
        }
    }

    #[test]
    fn host_of_handles_names_ipv4_ipv6_and_missing_ports() {
        assert_eq!(host_of("vault-2.example:8220").unwrap(), "vault-2.example");
        assert_eq!(host_of("10.0.0.2:8220").unwrap(), "10.0.0.2");
        assert_eq!(host_of("[fd00::2]:8220").unwrap(), "[fd00::2]");
        assert_eq!(host_of("[fd00::2]").unwrap(), "[fd00::2]");
        assert_eq!(host_of("vault-2.example").unwrap(), "vault-2.example");
        assert_eq!(host_of("fd00::2").unwrap(), "[fd00::2]");
        for bad in ["", ":8220", "[]:1", "[fd00::2", "[fd00::2]:x"] {
            assert!(host_of(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn member_url_takes_the_host_of_the_member_and_the_scheme_and_port_of_the_address() {
        let base = "https://vault-1.example:8200";
        assert_eq!(member_url(base, "vault-2.example:8220").unwrap(), "https://vault-2.example:8200");
        assert_eq!(member_url(base, "10.0.0.3:8220").unwrap(), "https://10.0.0.3:8200");
        assert_eq!(member_url(base, "[fd00::4]:8220").unwrap(), "https://[fd00::4]:8200");
        assert_eq!(member_url("http://[::1]:8300/x", "n2:1").unwrap(), "http://n2:8300");
    }

    #[test]
    fn an_address_without_an_explicit_port_gives_urls_without_one() {
        assert_eq!(member_url("https://vault.example", "n2:8220").unwrap(), "https://n2");
        assert_eq!(member_url("http://[::1]", "n2:8220").unwrap(), "http://n2");
        assert_eq!(member_url("https://user@vault.example/", "n2").unwrap(), "https://n2");
    }

    #[test]
    fn member_url_rejects_a_base_that_is_not_a_url_or_has_a_bad_port() {
        assert!(member_url("vault.example:8200", "n2:1").is_err());
        assert!(member_url("ftp://vault.example", "n2:1").is_err());
        assert!(member_url("https://vault.example:abc", "n2:1").is_err());
        assert!(member_url("https://vault.example:", "n2:1").is_err());
        assert!(member_url("https://[::1]:99999", "n2:1").is_err());
    }

    #[test]
    fn a_member_without_a_usable_address_stays_in_the_list_with_its_reason() {
        let targets = targets_from_members("https://v1:8200", &[member(1, "v1:8220"), member(2, "-"), member(3, ":1")]);
        assert_eq!(targets[0], Target::at(Some(1), "https://v1:8200".to_string()));
        assert_eq!((targets[1].node_id, targets[1].address.as_str()), (Some(2), "-"));
        assert!(targets[1].error.as_deref().unwrap().contains("node 2"));
        assert!(targets[2].error.is_some());
        let row = row_from_probe(&targets[1], Ok((200, json!({}))), 5);
        assert_eq!((row.status.as_str(), row.healthy, row.rtt_ms), ("unreachable", false, None));
    }

    #[test]
    fn rows_cover_active_standby_sealed_and_unreachable() {
        let t = |id, url: &str| Target::at(id, url.to_string());
        let active = json!({"initialized": true, "sealed": false, "standby": false, "cluster_healthy": true});
        let standby = json!({"initialized": true, "sealed": false, "standby": true, "cluster_healthy": true});
        let sealed = json!({"initialized": true, "sealed": true, "standby": false, "cluster_healthy": true});
        let rows = [
            row_from_probe(&t(Some(1), "https://n1:8200"), Ok((200, active)), 12),
            row_from_probe(&t(Some(2), "https://n2:8200"), Ok((429, standby)), 7),
            row_from_probe(&t(None, "https://n3:8200"), Ok((503, sealed)), 3),
            row_from_probe(&t(None, "https://n4:8200"), Err("connection refused".to_string()), 100),
        ];
        assert_eq!(rows.iter().map(|r| r.healthy).collect::<Vec<_>>(), [true, true, false, false]);
        assert_eq!(
            rows.iter().map(|r| r.status.as_str()).collect::<Vec<_>>(),
            ["active", "standby", "sealed", "unreachable"]
        );
        assert_eq!(rows[1].http_status, Some(429));
        assert_eq!(rows[3].error.as_deref(), Some("connection refused"));

        let table = table_rows(&rows, false);
        let cells = table.as_array().unwrap();
        assert_eq!(
            cells[0],
            json!(["Node ID", "Address", "Status", "Initialized", "Sealed", "Standby", "Cluster Healthy", "RTT(ms)"])
        );
        assert_eq!(cells[2], json!(["1", "https://n1:8200", "active", "true", "false", "false", "true", "12"]));
        assert_eq!(cells[5], json!(["-", "https://n4:8200", "unreachable", "-", "-", "-", "-", "-"]));

        let objects = json_rows(&rows);
        assert_eq!(objects[0]["node_id"], 1);
        assert_eq!(objects[2]["node_id"], json!(null));
        assert_eq!(objects[2]["status"], "sealed");
        assert_eq!(objects[3]["error"], "connection refused");
        assert_eq!(objects[0]["error"], json!(null));
    }

    fn raft_status(id: u64, state: &str, leader: u64, applied: u64) -> serde_json::Value {
        json!({
            "cluster": true, "node_id": id, "is_leader": state == "Leader",
            "raft_metrics": {
                "state": state, "current_term": 4, "current_leader": leader,
                "last_log_index": applied,
                "last_applied": {"leader_id": {"term": 4, "node_id": 1}, "index": applied},
                "membership_config": {"membership": {"configs": [[1, 2, 3]], "nodes": {
                    "1": {"addr_api": "h1:2"}, "2": {"addr_api": "h2:2"}, "3": {"addr_api": "h3:2"}
                }}}
            }
        })
    }

    fn row_with_raft(id: u64, raft: RaftOutcome) -> super::NodeRow {
        let target = Target::at(Some(id), format!("https://n{id}:8200"));
        let body = json!({"initialized": true, "sealed": false, "standby": id != 1, "cluster_healthy": true});
        let mut row = row_from_probe(&target, Ok((200, body)), 5);
        row.raft = Some(raft);
        row
    }

    fn verified(id: u64, state: &str, leader: u64, applied: u64) -> RaftOutcome {
        use crate::command::raft_check::{assess, classify_status};
        assess(classify_status(200, Some(&raft_status(id, state, leader, applied))))
    }

    fn unverified(id: u64) -> super::NodeRow {
        row_with_raft(id, RaftOutcome::unverified("cluster status answered HTTP 403: it needs a token"))
    }

    #[test]
    fn raft_report_is_clean_for_a_healthy_cluster() {
        let rows = [
            row_with_raft(1, verified(1, "Leader", 1, 100)),
            row_with_raft(2, verified(2, "Follower", 1, 100)),
            row_with_raft(3, verified(3, "Follower", 1, 99)),
        ];
        let report = super::raft_report(&rows, 100);
        assert!(!report.failed);
        assert_eq!(report.lines, ["Raft: verified (leader 1, term 4, 3 voters)"]);
    }

    #[test]
    fn raft_report_lists_node_and_cluster_problems() {
        let rows = [
            row_with_raft(1, verified(1, "Leader", 1, 500)),
            row_with_raft(2, verified(2, "Leader", 2, 500)),
            row_with_raft(3, verified(3, "Follower", 1, 1)),
        ];
        let report = super::raft_report(&rows, 100);
        assert!(report.failed);
        assert!(report.lines.iter().all(|l| l.starts_with("Raft: ")));
        assert!(report.lines.iter().any(|l| l.contains("2 nodes report Raft state Leader")), "{:?}", report.lines);
        assert!(report.lines.iter().any(|l| l.contains("entries behind")), "{:?}", report.lines);
    }

    #[test]
    fn unverified_nodes_are_left_out_and_do_not_fail_the_check() {
        let rows = [
            row_with_raft(1, verified(1, "Leader", 1, 100)),
            row_with_raft(2, verified(2, "Follower", 1, 100)),
            unverified(3),
        ];
        let report = super::raft_report(&rows, 100);
        assert!(!report.failed, "{:?}", report.lines);
        assert_eq!(report.lines, ["Raft: verified (leader 1, term 4, 3 voters; 1 node(s) unverified and left out)"]);
    }

    #[test]
    fn no_verifiable_node_is_said_plainly_and_is_not_a_failure() {
        let rows = [unverified(1), unverified(2)];
        let report = super::raft_report(&rows, 100);
        assert!(!report.failed);
        assert_eq!(report.lines, ["Raft: not verified: no node's Raft view could be read"]);
    }

    #[test]
    fn a_missing_member_fails_the_report() {
        let rows = [row_with_raft(1, verified(1, "Leader", 1, 100)), row_with_raft(2, verified(2, "Follower", 1, 100))];
        let report = super::raft_report(&rows, 100);
        assert!(report.failed);
        assert!(report.lines.iter().any(|l| l.contains("node(s) 3")), "{:?}", report.lines);
    }

    #[test]
    fn the_table_gains_the_raft_columns_unless_skipped() {
        let rows = [row_with_raft(1, verified(1, "Leader", 1, 100)), unverified(2)];
        let table = table_rows(&rows, true);
        let cells = table.as_array().unwrap();
        assert_eq!(
            cells[0].as_array().unwrap()[8..],
            [json!("Raft"), json!("State"), json!("Term"), json!("Leader"), json!("Applied")]
        );
        assert_eq!(
            cells[2].as_array().unwrap()[8..],
            [json!("ok"), json!("leader"), json!("4"), json!("1"), json!("100")]
        );
        assert_eq!(
            cells[3].as_array().unwrap()[8..],
            [json!("unverified"), json!("-"), json!("-"), json!("-"), json!("-")]
        );
        assert_eq!(table_rows(&rows, false).as_array().unwrap()[0].as_array().unwrap().len(), 8);
        let objects = json_rows(&rows);
        assert_eq!(objects[0]["raft"], "ok");
        assert_eq!(objects[1]["raft"], "unverified");
        assert!(objects[1]["raft_reason"].as_str().unwrap().contains("403"));
    }
}
