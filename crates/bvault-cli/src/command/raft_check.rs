//! Raft verification from `sys/cluster-status`, shared by `bvault health` and
//! `bvault cluster health`. Pure except [`fetch`].

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::{
    api::Client,
    command::cluster_status::{current_leader, members_from_metrics},
};

/// One node's Raft state as it reported it: the payload's `node_id` and
/// `is_leader`, and from `raft_metrics` (openraft 0.9 `RaftMetrics` as JSON)
/// `state`, `current_term`, `current_leader`, `last_log_index`,
/// `last_applied.index` and `membership_config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaftView {
    pub node_id: u64,
    pub is_leader: Option<bool>,
    /// openraft `ServerState`: `Leader`, `Follower`, `Learner`, `Candidate` or `Shutdown`.
    pub state: String,
    pub term: u64,
    pub current_leader: Option<u64>,
    pub last_log_index: Option<u64>,
    pub last_applied: Option<u64>,
    pub voters: BTreeSet<u64>,
    /// Voters and learners.
    pub members: BTreeSet<u64>,
}

fn opt_u64(value: Option<&Value>, what: &str) -> Result<Option<u64>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| format!("the Raft {what} {v} is not a number")),
    }
}

impl RaftView {
    /// Parse a clustered `sys/cluster-status` payload. A payload that lacks
    /// what a clustered node always reports is an error, never defaulted.
    pub fn from_status(status: &Value) -> Result<RaftView, String> {
        let node_id =
            status.get("node_id").and_then(Value::as_u64).ok_or_else(|| "the response names no node_id".to_string())?;
        let metrics = status.get("raft_metrics").ok_or_else(|| "the response carries no raft_metrics".to_string())?;
        let state = metrics
            .get("state")
            .and_then(Value::as_str)
            .ok_or_else(|| "the Raft metrics carry no state".to_string())?
            .to_string();
        let term = metrics
            .get("current_term")
            .and_then(Value::as_u64)
            .ok_or_else(|| "the Raft metrics carry no current_term".to_string())?;
        let last_applied = match metrics.get("last_applied") {
            None | Some(Value::Null) => None,
            Some(id) => Some(
                opt_u64(id.get("index"), "last_applied index")?
                    .ok_or_else(|| "the Raft last_applied has no index".to_string())?,
            ),
        };
        let members = members_from_metrics(metrics, None)?;
        Ok(RaftView {
            node_id,
            is_leader: status.get("is_leader").and_then(Value::as_bool),
            state,
            term,
            current_leader: current_leader(metrics)?,
            last_log_index: opt_u64(metrics.get("last_log_index"), "last_log_index")?,
            last_applied,
            voters: members.iter().filter(|m| m.role == "voter").map(|m| m.id).collect(),
            members: members.iter().map(|m| m.id).collect(),
        })
    }
}

/// What one node's own view says is wrong with it.
pub fn verify_node(view: &RaftView) -> Vec<String> {
    let id = view.node_id;
    let mut problems = Vec::new();
    if view.current_leader.is_none() {
        problems.push(format!("node {id} knows of no leader"));
    }
    if matches!(view.state.as_str(), "Candidate" | "Shutdown") {
        problems.push(format!("node {id} is in Raft state {}", view.state));
    }
    if !view.members.contains(&id) {
        problems.push(format!("node {id} is not in the Raft membership it reports"));
    }
    let leads = view.state == "Leader";
    match view.is_leader {
        Some(true) if !leads || view.current_leader != Some(id) => problems.push(format!(
            "node {id} reports is_leader but its Raft state is {} and its leader is {}",
            view.state,
            view.current_leader.map_or("none".to_string(), |l| l.to_string())
        )),
        Some(false) if leads => {
            problems.push(format!("node {id} reports is_leader false but its Raft state is Leader"))
        }
        _ => {}
    }
    problems
}

/// What the Raft request of one node came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RaftFetch {
    NotClustered,
    /// The Raft view could not be read; the reason is shown, and it does not fail the check.
    Unverified(String),
    View(Box<RaftView>),
}

/// Classify the answer to `sys/cluster-status`.
pub fn classify_status(http_status: u16, body: Option<&Value>) -> RaftFetch {
    match http_status {
        200 => {}
        403 => return RaftFetch::Unverified("cluster status answered HTTP 403: it needs a token".to_string()),
        other => return RaftFetch::Unverified(format!("cluster status answered HTTP {other}")),
    }
    let Some(body) = body else {
        return RaftFetch::Unverified("cluster status answered with no body".to_string());
    };
    match body.get("cluster").and_then(Value::as_bool) {
        Some(false) => RaftFetch::NotClustered,
        Some(true) => match RaftView::from_status(body) {
            Ok(view) => RaftFetch::View(Box::new(view)),
            Err(why) => RaftFetch::Unverified(why),
        },
        None => RaftFetch::Unverified("the response does not say whether the node is clustered".to_string()),
    }
}

/// Ask `client`'s node for its Raft view.
pub fn fetch(client: &Client) -> RaftFetch {
    match client.sys().cluster_status() {
        Ok(ret) => classify_status(ret.response_status, ret.response_data.as_ref()),
        Err(e) => RaftFetch::Unverified(format!("cluster status request failed: {e}")),
    }
}

/// One node's Raft verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaftOutcome {
    /// `ok`, `failed`, `not clustered` or `unverified`.
    pub status: &'static str,
    pub view: Option<RaftView>,
    /// What `verify_node` found.
    pub problems: Vec<String>,
    /// Why the view is unverified.
    pub reason: Option<String>,
}

impl RaftOutcome {
    pub fn failed(&self) -> bool {
        self.status == "failed"
    }

    /// The node could not be verified: no Raft view to cross-check.
    pub fn unverified(reason: impl Into<String>) -> Self {
        Self { status: "unverified", view: None, problems: Vec::new(), reason: Some(reason.into()) }
    }

    /// The `raft*` fields of the `bvault health` report.
    pub fn health_fields(&self) -> Map<String, Value> {
        let v = self.view.as_ref();
        let mut out = Map::new();
        out.insert("raft".into(), json!(self.status));
        out.insert("raft_state".into(), json!(v.map(|v| v.state.to_lowercase())));
        out.insert("raft_term".into(), json!(v.map(|v| v.term)));
        out.insert("raft_leader".into(), json!(v.and_then(|v| v.current_leader)));
        out.insert("raft_last_log_index".into(), json!(v.and_then(|v| v.last_log_index)));
        out.insert("raft_last_applied".into(), json!(v.and_then(|v| v.last_applied)));
        out
    }
}

pub fn assess(fetch: RaftFetch) -> RaftOutcome {
    match fetch {
        RaftFetch::NotClustered => {
            RaftOutcome { status: "not clustered", view: None, problems: Vec::new(), reason: None }
        }
        RaftFetch::Unverified(reason) => RaftOutcome::unverified(reason),
        RaftFetch::View(view) => {
            let problems = verify_node(&view);
            let status = if problems.is_empty() { "ok" } else { "failed" };
            RaftOutcome { status, view: Some(*view), problems, reason: None }
        }
    }
}

/// Cross-check the verified nodes of one cluster; `views` is `(address, view)`.
/// `other_reached` holds the ids of probed nodes that could not be verified,
/// and `unidentified` counts those with no known id. They keep a member from
/// being called unreached and a missing leader from being called absent.
pub fn verify_cluster(
    views: &[(String, RaftView)],
    max_lag: u64,
    other_reached: &BTreeSet<u64>,
    unidentified: usize,
) -> Vec<String> {
    let mut problems = Vec::new();
    if views.is_empty() {
        return problems;
    }
    let name = |addr: &str, view: &RaftView| format!("node {} ({addr})", view.node_id);
    let unverified = other_reached.len() + unidentified;

    let leaders: Vec<String> = views.iter().filter(|(_, v)| v.state == "Leader").map(|(a, v)| name(a, v)).collect();
    match leaders.len() {
        0 if unverified == 0 => problems.push("no node reports Raft state Leader".to_string()),
        0 | 1 => {}
        n => problems.push(format!("{n} nodes report Raft state Leader: {}", leaders.join(", "))),
    }

    let mut named: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for (a, v) in views {
        if let Some(leader) = v.current_leader {
            named.entry(leader).or_default().push(name(a, v));
        }
    }
    if named.len() > 1 {
        let parts: Vec<String> =
            named.iter().map(|(leader, nodes)| format!("{} name leader {leader}", nodes.join(", "))).collect();
        problems.push(format!("the nodes disagree on the leader: {}", parts.join("; ")));
    }

    let mut terms: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for (a, v) in views {
        terms.entry(v.term).or_default().push(name(a, v));
    }
    if terms.len() > 1 {
        let parts: Vec<String> = terms.iter().map(|(t, n)| format!("term {t}: {}", n.join(", "))).collect();
        problems.push(format!("the nodes disagree on the Raft term ({})", parts.join("; ")));
    }

    let mut voter_sets: BTreeMap<&BTreeSet<u64>, Vec<String>> = BTreeMap::new();
    for (a, v) in views {
        voter_sets.entry(&v.voters).or_default().push(name(a, v));
    }
    if voter_sets.len() > 1 {
        let parts: Vec<String> = voter_sets.iter().map(|(set, n)| format!("{set:?} per {}", n.join(", "))).collect();
        problems.push(format!("the nodes disagree on the voter set ({})", parts.join("; ")));
    }

    let reached: BTreeSet<u64> = views.iter().map(|(_, v)| v.node_id).chain(other_reached.iter().copied()).collect();
    let members: BTreeSet<u64> = views.iter().flat_map(|(_, v)| v.members.iter().copied()).collect();
    let missing: Vec<u64> = members.difference(&reached).copied().collect();
    if missing.len() > unidentified {
        let ids: Vec<String> = missing.iter().map(u64::to_string).collect();
        problems.push(format!("the Raft membership lists node(s) {} that no probe reached", ids.join(", ")));
    }

    if let Some(max_applied) = views.iter().filter_map(|(_, v)| v.last_applied).max() {
        for (a, v) in views {
            if let Some(applied) = v.last_applied {
                let gap = max_applied - applied;
                if gap > max_lag {
                    problems.push(format!(
                        "{} applied index {applied} is {gap} entries behind {max_applied} (limit {max_lag})",
                        name(a, v)
                    ));
                }
            }
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::{json, Value};

    use super::{assess, classify_status, verify_cluster, verify_node, RaftFetch, RaftView};

    fn metrics(id: u64, state: &str, term: u64, leader: Value, applied: u64) -> Value {
        json!({
            "id": id, "state": state, "current_term": term, "current_leader": leader,
            "last_log_index": applied + 1,
            "last_applied": {"leader_id": {"term": term, "node_id": 1}, "index": applied},
            "millis_since_quorum_ack": 12,
            "membership_config": {"log_id": null, "membership": {
                "configs": [[1, 2, 3]],
                "nodes": {
                    "1": {"id": 1, "addr_raft": "h1:1", "addr_api": "h1:2"},
                    "2": {"id": 2, "addr_raft": "h2:1", "addr_api": "h2:2"},
                    "3": {"id": 3, "addr_raft": "h3:1", "addr_api": "h3:2"}
                }
            }}
        })
    }

    fn status(id: u64, state: &str, term: u64, leader: Value, applied: u64) -> Value {
        json!({
            "storage_type": "hiqlite", "cluster": true, "node_id": id,
            "is_leader": state == "Leader", "cluster_healthy": true,
            "raft_metrics": metrics(id, state, term, leader, applied)
        })
    }

    fn view(id: u64, state: &str, term: u64, leader: Value, applied: u64) -> RaftView {
        RaftView::from_status(&status(id, state, term, leader, applied)).unwrap()
    }

    fn healthy_three() -> Vec<(String, RaftView)> {
        vec![
            ("https://n1".to_string(), view(1, "Leader", 4, json!(1), 100)),
            ("https://n2".to_string(), view(2, "Follower", 4, json!(1), 100)),
            ("https://n3".to_string(), view(3, "Follower", 4, json!(1), 98)),
        ]
    }

    fn none() -> BTreeSet<u64> {
        BTreeSet::new()
    }

    #[test]
    fn view_is_parsed_from_the_payload() {
        let v = view(2, "Follower", 4, json!(1), 100);
        assert_eq!((v.node_id, v.state.as_str(), v.term, v.current_leader), (2, "Follower", 4, Some(1)));
        assert_eq!((v.last_log_index, v.last_applied), (Some(101), Some(100)));
        assert_eq!(v.voters, [1, 2, 3].into_iter().collect());
        assert_eq!(v.is_leader, Some(false));
    }

    #[test]
    fn a_null_last_applied_and_leader_parse_as_none() {
        let mut s = status(2, "Follower", 4, json!(null), 0);
        s["raft_metrics"]["last_applied"] = json!(null);
        s["raft_metrics"]["last_log_index"] = json!(null);
        let v = RaftView::from_status(&s).unwrap();
        assert_eq!((v.current_leader, v.last_applied, v.last_log_index), (None, None, None));
    }

    #[test]
    fn a_payload_missing_what_a_cluster_node_reports_is_an_error() {
        for pointer in ["/node_id", "/raft_metrics", "/raft_metrics/state", "/raft_metrics/current_term"] {
            let mut s = status(1, "Leader", 4, json!(1), 10);
            let (parent, key) = pointer.rsplit_once('/').unwrap();
            let target = if parent.is_empty() { &mut s } else { s.pointer_mut(parent).unwrap() };
            target.as_object_mut().unwrap().remove(key);
            assert!(RaftView::from_status(&s).is_err(), "{pointer}");
        }
        let mut s = status(1, "Leader", 4, json!(1), 10);
        s["raft_metrics"]["last_applied"] = json!({"leader_id": {}});
        assert!(RaftView::from_status(&s).is_err());
    }

    #[test]
    fn a_consistent_node_has_no_problems() {
        assert!(verify_node(&view(1, "Leader", 4, json!(1), 10)).is_empty());
        assert!(verify_node(&view(2, "Follower", 4, json!(1), 10)).is_empty());
    }

    #[test]
    fn a_node_with_no_known_leader_is_a_problem() {
        let p = verify_node(&view(2, "Follower", 4, json!(null), 10));
        assert!(p.iter().any(|m| m.contains("no leader")), "{p:?}");
    }

    #[test]
    fn candidate_and_shutdown_states_are_problems() {
        for state in ["Candidate", "Shutdown"] {
            let p = verify_node(&view(2, state, 4, json!(1), 10));
            assert!(p.iter().any(|m| m.contains(state)), "{state}: {p:?}");
        }
    }

    #[test]
    fn a_node_outside_its_own_membership_is_a_problem() {
        let p = verify_node(&view(9, "Follower", 4, json!(1), 10));
        assert!(p.iter().any(|m| m.contains("not in the Raft membership")), "{p:?}");
    }

    #[test]
    fn is_leader_disagreeing_with_the_raft_state_is_a_problem() {
        let mut v = view(2, "Follower", 4, json!(1), 10);
        v.is_leader = Some(true);
        assert!(verify_node(&v).iter().any(|m| m.contains("is_leader")));
        let mut v = view(1, "Leader", 4, json!(1), 10);
        v.is_leader = Some(false);
        assert!(verify_node(&v).iter().any(|m| m.contains("is_leader false")));
        let mut v = view(1, "Leader", 4, json!(2), 10);
        v.is_leader = Some(true);
        assert!(verify_node(&v).iter().any(|m| m.contains("is_leader")));
    }

    #[test]
    fn classify_covers_not_clustered_unverified_and_view() {
        let body = status(1, "Leader", 4, json!(1), 10);
        assert!(matches!(classify_status(200, Some(&body)), RaftFetch::View(_)));
        assert_eq!(
            classify_status(200, Some(&json!({"storage_type": "file", "cluster": false}))),
            RaftFetch::NotClustered
        );
        for (code, body) in [
            (403, Some(json!({"error": "no"}))),
            (500, None),
            (200, None),
            (200, Some(json!({}))),
            (200, Some(json!({"cluster": true}))),
        ] {
            assert!(matches!(classify_status(code, body.as_ref()), RaftFetch::Unverified(_)), "{code} {body:?}");
        }
        assert!(matches!(classify_status(403, None), RaftFetch::Unverified(r) if r.contains("token")));
    }

    #[test]
    fn assess_maps_to_ok_failed_not_clustered_and_unverified() {
        let ok = assess(classify_status(200, Some(&status(1, "Leader", 4, json!(1), 10))));
        assert_eq!(ok.status, "ok");
        let failed = assess(classify_status(200, Some(&status(2, "Candidate", 4, json!(1), 10))));
        assert!(failed.failed() && !failed.problems.is_empty());
        assert_eq!(assess(RaftFetch::NotClustered).status, "not clustered");
        let un = assess(RaftFetch::Unverified("why".into()));
        assert_eq!((un.status, un.reason.as_deref(), un.failed()), ("unverified", Some("why"), false));
        let fields = ok.health_fields();
        assert_eq!(fields["raft"], "ok");
        assert_eq!(fields["raft_state"], "leader");
        assert_eq!(fields["raft_last_applied"], 10);
        assert_eq!(un.health_fields()["raft_term"], json!(null));
    }

    #[test]
    fn a_healthy_three_node_cluster_has_no_problems() {
        assert!(verify_cluster(&healthy_three(), 100, &none(), 0).is_empty());
    }

    #[test]
    fn two_leaders_are_a_problem() {
        let mut v = healthy_three();
        v[1].1 = view(2, "Leader", 4, json!(2), 100);
        let p = verify_cluster(&v, 100, &none(), 0);
        assert!(p.iter().any(|m| m.contains("2 nodes report Raft state Leader")), "{p:?}");
        assert!(p.iter().any(|m| m.contains("disagree on the leader")), "{p:?}");
    }

    #[test]
    fn no_leader_is_a_problem_only_when_every_node_was_verified() {
        let mut v = healthy_three();
        v[0].1 = view(1, "Follower", 4, json!(1), 100);
        assert!(verify_cluster(&v, 100, &none(), 0).iter().any(|m| m.contains("no node reports")));
        // The leader may be the node that could not be verified.
        let rest = v[1..].to_vec();
        let reached: BTreeSet<u64> = [1].into_iter().collect();
        assert!(verify_cluster(&rest, 100, &reached, 0).is_empty());
    }

    #[test]
    fn disagreeing_terms_are_a_problem() {
        let mut v = healthy_three();
        v[2].1 = view(3, "Follower", 5, json!(1), 98);
        let p = verify_cluster(&v, 100, &none(), 0);
        assert!(p.iter().any(|m| m.contains("disagree on the Raft term")), "{p:?}");
    }

    #[test]
    fn disagreeing_voter_sets_are_a_problem() {
        let mut v = healthy_three();
        v[2].1.voters = [1, 2].into_iter().collect();
        let p = verify_cluster(&v, 100, &none(), 0);
        assert!(p.iter().any(|m| m.contains("voter set")), "{p:?}");
    }

    #[test]
    fn a_follower_lagging_beyond_the_threshold_is_named_with_its_gap() {
        let mut v = healthy_three();
        v[0].1 = view(1, "Leader", 4, json!(1), 400);
        v[1].1 = view(2, "Follower", 4, json!(1), 395);
        v[2].1 = view(3, "Follower", 4, json!(1), 99);
        let p = verify_cluster(&v, 100, &none(), 0);
        let lag: Vec<_> = p.iter().filter(|m| m.contains("entries behind")).collect();
        assert_eq!(lag.len(), 1, "{p:?}");
        assert!(lag[0].contains("node 3") && lag[0].contains("is 301 entries behind 400"), "{lag:?}");
        // Within the limit it is fine, and the limit is the caller's.
        assert!(verify_cluster(&v, 400, &none(), 0).is_empty());
    }

    #[test]
    fn a_member_nobody_reached_is_a_problem() {
        let v = healthy_three()[..2].to_vec();
        let p = verify_cluster(&v, 100, &none(), 0);
        assert!(p.iter().any(|m| m.contains("node(s) 3 ")), "{p:?}");
    }

    #[test]
    fn unverified_nodes_are_excluded_but_still_count_as_reached() {
        let v = healthy_three()[..2].to_vec();
        // Node 3 was probed and its id is known, so it is not "unreached".
        let known: BTreeSet<u64> = [3].into_iter().collect();
        assert!(verify_cluster(&v, 100, &known, 0).is_empty());
        // Node 3 was probed but its id is unknown (no Raft view to say which).
        assert!(verify_cluster(&v, 100, &none(), 1).is_empty());
        // Two members missing, one unidentified probe: one member is unreached.
        let one = healthy_three()[..1].to_vec();
        assert!(!verify_cluster(&one, 100, &none(), 1).is_empty());
    }

    #[test]
    fn no_views_means_no_cross_check() {
        assert!(verify_cluster(&[], 100, &none(), 3).is_empty());
    }
}
