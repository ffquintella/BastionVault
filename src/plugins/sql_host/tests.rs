//! ABI 1.4 host calls: refusal order, grants, release rules and the release
//! audit (features/sql-browser.md Testing Plan, "Kernel and host").

use std::sync::Arc;

use serde_json::{json, Value};

use super::*;
use crate::{
    logical::Auth,
    modules::system::denial_audit_store::{DenialAuditStore, SQL_PRIVILEGE_REASON},
    plugins::sql_grants::tests_support::sql_manifest,
    test_utils::{new_unseal_test_bastion_vault, test_write_api},
};

const PASSWORD: &str = "S3cr3t-db-password-never-logged";

fn caller_req(policies: &[&str], entity: &str) -> Request {
    let mut auth = Auth { policies: policies.iter().map(|p| p.to_string()).collect(), ..Default::default() };
    auth.display_name = "userpass-ana".into();
    auth.metadata.insert("entity_id".into(), entity.into());
    let mut req = Request::new("dbms/v2/sessions");
    req.auth = Some(auth);
    req.client_token = "caller-token".into();
    req
}

fn caller(policies: &[&str]) -> InvocationCaller {
    InvocationCaller::from_request(&caller_req(policies, "ent-ana")).unwrap()
}

fn params_for(method: &str) -> Value {
    match method {
        "resource_sql_target" => json!({"resource": "netrisk-db"}),
        "resource_sql_authorize" => {
            json!({"resource": "netrisk-db", "checks": [{"capability": "sql_select", "target": "server"}]})
        }
        "resource_sql_credential" => json!({"resource": "netrisk-db", "profile": "ro", "session_ref": "s-1"}),
        "connect_ticket_redeem" => json!({"resource": "netrisk-db", "profile": "ro", "ticket": "t-1"}),
        other => panic!("{other}"),
    }
}

struct FakeSource {
    protocol: &'static str,
    engine: &'static str,
    transport: &'static str,
    sql_endpoint: Option<Value>,
    require_mfa: bool,
}

impl FakeSource {
    fn bound() -> Self {
        Self {
            protocol: "sql",
            engine: "postgresql",
            transport: "direct",
            sql_endpoint: Some(json!("db1.example.net:5432")),
            require_mfa: false,
        }
    }
}

impl SqlResourceSource for FakeSource {
    fn sql_target<'a>(&'a self, _: &'a dyn VaultCtx, ns: &'a str, resource: &'a str) -> SqlFuture<'a, Value> {
        Box::pin(async move { Ok(json!({"engine": "postgresql", "ns": ns, "resource": resource})) })
    }
    fn sql_release_material<'a>(
        &'a self,
        _: &'a dyn VaultCtx,
        _: &'a str,
        _: &'a str,
        _: &'a str,
    ) -> SqlFuture<'a, SqlReleaseMaterial> {
        Box::pin(async move {
            Ok(SqlReleaseMaterial {
                protocol: self.protocol.into(),
                engine: self.engine.into(),
                endpoint: SqlEndpoint::parse("DB1.example.net:5432").unwrap(),
                transport: self.transport.into(),
                transport_source: "resource tier".into(),
                secret_id: "svc_netrisk_ro".into(),
                sql_endpoint: self.sql_endpoint.clone(),
                username: "svc_netrisk_ro".into(),
                password: Zeroizing::new(PASSWORD.to_string()),
                require_mfa: self.require_mfa,
                relay: relay_upstream(),
            })
        })
    }
}

fn code(e: &str) -> &str {
    e.split(':').next().unwrap_or(e)
}

// ── pure rules ──────────────────────────────────────────────────────────

#[test]
fn endpoints_parse_strictly() {
    let ok = |s: &str| SqlEndpoint::parse(s).unwrap_or_else(|| panic!("{s}"));
    assert_eq!(ok("DB.example:5432"), SqlEndpoint { host: "db.example".into(), port: 5432 });
    assert_eq!(ok("[::1]:1433").host, "::1");
    assert_eq!(ok("[::1]:1433").to_string(), "[::1]:1433");
    assert_eq!(ok("10.0.0.1:3306").to_string(), "10.0.0.1:3306");
    for bad in ["", "db", "db:", "db:0", "db:65536", ":5432", "db :1", "::1:5432", "[::1]5432", "a/b:1", "db:x"] {
        assert!(SqlEndpoint::parse(bad).is_none(), "{bad:?}");
    }
}

fn relay_upstream() -> SqlRelayUpstream {
    SqlRelayUpstream {
        resource_name: "netrisk-db".into(),
        resource_type: "database".into(),
        database: Some("netrisk".into()),
        tls_mode: "verify-full".into(),
        ..Default::default()
    }
}

fn material(protocol: &str, transport: &str, bound: Option<Value>) -> SqlReleaseMaterial {
    SqlReleaseMaterial {
        protocol: protocol.into(),
        engine: "postgresql".into(),
        endpoint: SqlEndpoint::parse("db1.example.net:5432").unwrap(),
        transport: transport.into(),
        transport_source: "asset group prod".into(),
        secret_id: "s".into(),
        sql_endpoint: bound,
        username: "u".into(),
        password: Zeroizing::new("p".into()),
        require_mfa: false,
        relay: relay_upstream(),
    }
}

/// §5.4 rules 3–5, each refusal named.
#[test]
fn release_rules_refuse_each_violation() {
    use ReleaseRefusal::*;
    const DIRECT: Result<ReleaseRoute, ReleaseRefusal> = Ok(ReleaseRoute::Direct);
    let ep = Some(json!("db1.example.net:5432"));
    assert_eq!(check_release(&material("sql", "direct", ep.clone()), false), DIRECT);
    assert_eq!(check_release(&material("sql", "rustion-preferred", ep.clone()), false), DIRECT);
    assert_eq!(check_release(&material("SQL", "direct", ep.clone()), false), Err(ProfileNotSql));
    assert_eq!(check_release(&material("ssh", "direct", ep.clone()), false), Err(ProfileNotSql));
    assert_eq!(
        check_release(&material("sql", "rustion-required", ep.clone()), false),
        Err(RustionRequired { source: "asset group prod".into() })
    );
    assert_eq!(check_release(&material("sql", "rustion", ep.clone()), false), Err(TransportUnknown));
    assert_eq!(check_release(&material("sql", "", ep), false), Err(TransportUnknown));
    for unbound in [None, Some(Value::Null), Some(json!([]))] {
        assert_eq!(
            check_release(&material("sql", "direct", unbound.clone()), false),
            Err(EndpointUnbound),
            "{unbound:?}"
        );
    }
    for invalid in [json!(5432), json!({"host": "db1"}), json!(["db1.example.net:5432", "nope"]), json!("db1")] {
        assert_eq!(
            check_release(&material("sql", "direct", Some(invalid.clone())), false),
            Err(EndpointInvalid),
            "{invalid}"
        );
    }
    for other in [json!("db1.example.net:5433"), json!("db2.example.net:5432"), json!(["evil.example:5432"])] {
        assert_eq!(
            check_release(&material("sql", "direct", Some(other.clone())), false),
            Err(EndpointMismatch),
            "{other}"
        );
    }
    let list = json!(["db0.example.net:5432", "DB1.EXAMPLE.NET:5432"]);
    assert_eq!(check_release(&material("sql", "direct", Some(list)), false), DIRECT);
}

#[test]
fn checks_parse_strictly() {
    assert_eq!(
        parse_check(&json!({"capability": "sql_update", "target": {"catalog": "c", "schema": "s", "object": "o"}}))
            .unwrap(),
        SqlCheck {
            capability: SqlCapability::Update,
            target: SqlTarget::Object { catalog: "c".into(), schema: "s".into(), object: "o".into() }
        }
    );
    for bad in [
        json!({"capability": "sql_select"}),
        json!({"capability": "select", "target": "server"}),
        json!({"capability": "sql_select", "target": "objects"}),
        json!({"capability": "sql_select", "target": "server", "plugin": "x"}),
        json!({"capability": "sql_select", "target": {"catalog": "c", "schema": "s"}}),
        json!({"capability": "sql_select", "target": {"catalog": "c", "schema": "s", "object": 1}}),
        json!({"capability": "sql_select", "target": {"catalog": "c", "schema": "s", "object": "o", "x": "y"}}),
        json!("sql_select"),
    ] {
        assert_eq!(code(&parse_check(&bad).unwrap_err()), codes::BAD_REQUEST, "{bad}");
    }
}

// ── refusal order, no core needed ───────────────────────────────────────

/// Outside an invocation every call is refused, before any grant or core
/// is consulted.
#[tokio::test]
async fn every_call_is_refused_outside_an_invocation() {
    let m = sql_manifest();
    for method in METHODS {
        let e = handle(&m, None, method, &params_for(method), None).await.unwrap_err();
        assert_eq!(e, codes::NO_INVOCATION, "{method}");
    }
}

#[tokio::test]
async fn every_call_is_forbidden_without_its_manifest_capability() {
    let mut m = sql_manifest();
    m.capabilities.sql_gate = false;
    m.capabilities.resource_credentials.clear();
    let c = caller(&["default"]);
    for method in METHODS {
        let e = handle(&m, None, method, &params_for(method), Some(&c)).await.unwrap_err();
        assert_eq!(e, codes::FORBIDDEN, "{method}");
    }
}

// ── with a vault ────────────────────────────────────────────────────────

async fn grant_all(core: &Arc<dyn VaultCtx>, m: &PluginManifest) {
    for k in SqlGrantKind::ALL {
        sql_grants::put(core.barrier().as_storage(), k, m, "admin", "t".into()).await.unwrap();
    }
}

async fn reader_policy(core: &Arc<crate::core::Core>, root: &str) {
    test_write_api(
        core.as_ref(),
        root,
        "sys/policy/sql-reader",
        true,
        json!({"policy": "path \"resources/resources/netrisk-db/sql/*\" {\n  capabilities = [\"sql_select\"]\n}\n"})
            .as_object()
            .cloned(),
    )
    .await
    .unwrap();
}

/// No grant → `not_granted`; a grant pinned to another capability block
/// is void, the same as no grant.
#[tokio::test]
async fn calls_need_a_live_grant_and_a_changed_manifest_voids_it() {
    let (_bv, core, root) = new_unseal_test_bastion_vault("sql_host_grants").await;
    reader_policy(&core, &root).await;
    let core: Arc<dyn VaultCtx> = core;
    let m = sql_manifest();
    let c = caller(&["sql-reader"]);
    for method in METHODS {
        let e = handle(&m, Some(&core), method, &params_for(method), Some(&c)).await.unwrap_err();
        assert_eq!(code(&e), codes::NOT_GRANTED, "{method}: {e}");
    }

    grant_all(&core, &m).await;
    let v = handle(&m, Some(&core), "resource_sql_authorize", &params_for("resource_sql_authorize"), Some(&c))
        .await
        .unwrap();
    assert_eq!(v["verdicts"][0]["allowed"], true);

    let mut changed = m.clone();
    changed.capabilities.storage_prefix = Some("dbms/".into());
    for method in METHODS {
        let e = handle(&changed, Some(&core), method, &params_for(method), Some(&c)).await.unwrap_err();
        assert_eq!(code(&e), codes::NOT_GRANTED, "{method} after a manifest change: {e}");
    }
}

/// `resource_sql_authorize` decides with `Enforce { plugin }`: refusals land
/// in the denial store naming the plugin.
#[tokio::test]
async fn authorize_records_refusals_for_the_plugin() {
    let (_bv, core, root) = new_unseal_test_bastion_vault("sql_host_authorize").await;
    reader_policy(&core, &root).await;
    let vault: Arc<dyn VaultCtx> = core.clone();
    let m = sql_manifest();
    grant_all(&vault, &m).await;
    let p = json!({"resource": "NetRisk-DB", "checks": [
        {"capability": "sql_select", "target": {"catalog": "netrisk", "schema": "public", "object": "users"}},
        {"capability": "sql_drop", "target": "server"},
    ]});
    let v = handle(&m, Some(&vault), "resource_sql_authorize", &p, Some(&caller(&["sql-reader"]))).await.unwrap();
    assert_eq!(v["resource"], "netrisk-db");
    assert_eq!(v["verdicts"][0]["allowed"], true);
    assert_eq!(v["verdicts"][1]["allowed"], false);
    assert_eq!(v["verdicts"][1]["path"], "resources/resources/netrisk-db/sql/server");

    let store = DenialAuditStore::from_core(core.as_ref()).unwrap();
    let denials: Vec<_> =
        store.list_all().await.unwrap().into_iter().filter(|e| e.reason == SQL_PRIVILEGE_REASON).collect();
    assert_eq!(denials.len(), 1, "{denials:?}");
    assert_eq!(denials[0].capability, "sql_drop");
    assert_eq!(denials[0].plugin, "dbms-management");

    let bad = json!({"resource": "netrisk-db", "checks": [{"capability": "sql_nope", "target": "server"}]});
    let e = handle(&m, Some(&vault), "resource_sql_authorize", &bad, Some(&caller(&["sql-reader"]))).await;
    assert_eq!(code(&e.unwrap_err()), codes::BAD_REQUEST);
}

/// A host without the resource engine's seam refuses explicitly; the vault
/// installs the real one at assembly, which answers `not_found` for a
/// resource that does not exist.
#[tokio::test]
async fn the_seam_is_explicit_and_the_vault_installs_the_engine() {
    let (_bv, core, root) = new_unseal_test_bastion_vault("sql_host_unavailable").await;
    reader_policy(&core, &root).await;
    let core: Arc<dyn VaultCtx> = core;
    let m = sql_manifest();
    grant_all(&core, &m).await;
    let c = caller(&["sql-reader"]);
    let p = params_for("resource_sql_target");
    let e = sql_target(&m, Some(&core), &p, Some(&c), &UnavailableSqlSource).await.unwrap_err();
    assert_eq!(code(&e), codes::NOT_AVAILABLE, "{e}");
    let p = params_for("resource_sql_credential");
    let e =
        sql_credential(&m, Some(&core), &p, Some(&c), &UnavailableSqlSource, &UnavailableSqlRelay).await.unwrap_err();
    assert_eq!(code(&e), codes::NOT_AVAILABLE, "{e}");
    for method in ["resource_sql_target", "resource_sql_credential"] {
        let e = handle(&m, Some(&core), method, &params_for(method), Some(&c)).await.unwrap_err();
        assert_eq!(code(&e), codes::NOT_FOUND, "{method}: {e}");
        assert!(e.contains("resource_not_found"), "{e}");
    }
}

/// `sql.require_mfa`: the release needs a ticket redeemed for that profile by
/// the same invocation, spent once; a refusal the operator can fix does not
/// spend it.
#[tokio::test]
async fn an_mfa_gated_profile_releases_only_after_a_redemption_in_the_invocation() {
    let (_bv, core, root) = new_unseal_test_bastion_vault("sql_host_release_mfa").await;
    reader_policy(&core, &root).await;
    let vault: Arc<dyn VaultCtx> = core.clone();
    let m = sql_manifest();
    grant_all(&vault, &m).await;
    let p = params_for("resource_sql_credential");
    let gated = FakeSource { require_mfa: true, ..FakeSource::bound() };
    let c = caller(&["sql-reader"]);

    let e = sql_credential(&m, Some(&vault), &p, Some(&c), &gated, &UnavailableSqlRelay).await.unwrap_err();
    assert_eq!(e.split(": ").nth(1), Some("mfa_required"), "{e}");

    c.record_mfa_redemption("", "netrisk-db", "other-profile");
    let e = sql_credential(&m, Some(&vault), &p, Some(&c), &gated, &UnavailableSqlRelay).await.unwrap_err();
    assert!(e.contains("mfa_required"), "a ticket for another profile does not count: {e}");

    c.record_mfa_redemption("", "netrisk-db", "ro");
    let unbound = FakeSource { sql_endpoint: None, ..FakeSource { require_mfa: true, ..FakeSource::bound() } };
    let e = sql_credential(&m, Some(&vault), &p, Some(&c), &unbound, &UnavailableSqlRelay).await.unwrap_err();
    assert!(e.contains("endpoint_unbound"), "{e}");
    let ok = sql_credential(&m, Some(&vault), &p, Some(&c), &gated, &UnavailableSqlRelay).await.unwrap();
    assert_eq!(ok["password"], PASSWORD, "the binding refusal did not spend the redemption");
    let e = sql_credential(&m, Some(&vault), &p, Some(&c), &gated, &UnavailableSqlRelay).await.unwrap_err();
    assert!(e.contains("mfa_required"), "one redemption, one release: {e}");

    let other = caller(&["sql-reader"]);
    other.record_mfa_redemption("", "netrisk-db", "ro");
    let e = sql_credential(&m, Some(&vault), &p, Some(&c), &gated, &UnavailableSqlRelay).await.unwrap_err();
    assert!(e.contains("mfa_required"), "another invocation's redemption does not count: {e}");
}

/// §5.4: every refusal case of a credential release, and the one success.
/// The released password never reaches an error or the audit log.
#[tokio::test]
async fn credential_release_refusals_and_the_release_audit() {
    let (_bv, core, root) = new_unseal_test_bastion_vault("sql_host_release").await;
    reader_policy(&core, &root).await;
    let log_path = std::env::temp_dir().join(format!(
        "bv-sql-release-{}.log",
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    test_write_api(
        core.as_ref(),
        &root,
        "sys/audit/primary",
        true,
        json!({"type": "file", "options": {"file_path": log_path.display().to_string()}}).as_object().cloned(),
    )
    .await
    .unwrap();
    let vault: Arc<dyn VaultCtx> = core.clone();
    let m = sql_manifest();
    grant_all(&vault, &m).await;
    let p = params_for("resource_sql_credential");
    let reader = caller(&["sql-reader"]);

    let refusals: [(FakeSource, &str); 5] = [
        (FakeSource { sql_endpoint: None, ..FakeSource::bound() }, "endpoint_unbound"),
        (FakeSource { sql_endpoint: Some(json!("attacker.example:5432")), ..FakeSource::bound() }, "endpoint_mismatch"),
        (FakeSource { sql_endpoint: Some(json!(["db1.example.net"])), ..FakeSource::bound() }, "endpoint_invalid"),
        (FakeSource { protocol: "ssh", ..FakeSource::bound() }, "profile_not_sql"),
        (FakeSource { transport: "rustion-required", ..FakeSource::bound() }, "rustion_required"),
    ];
    for (source, reason) in refusals {
        let e = sql_credential(&m, Some(&vault), &p, Some(&reader), &source, &UnavailableSqlRelay).await.unwrap_err();
        assert_eq!(code(&e), codes::REFUSED, "{reason}: {e}");
        assert!(e.contains(reason), "{reason}: {e}");
        assert!(!e.contains(PASSWORD));
    }

    // A caller holding no SQL capability is refused before the material is read.
    let nobody = caller(&["default"]);
    let e = sql_credential(&m, Some(&vault), &p, Some(&nobody), &FakeSource::bound(), &UnavailableSqlRelay)
        .await
        .unwrap_err();
    assert_eq!(code(&e), codes::NO_SQL_PRIVILEGE, "{e}");

    // Malformed parameters.
    for bad in [
        json!({"resource": "netrisk-db", "profile": "ro"}),
        json!({"resource": "netrisk-db", "profile": "ro", "session_ref": "s", "secret_id": "x"}),
        json!({"resource": "a/b", "profile": "ro", "session_ref": "s"}),
        json!({"resource": "netrisk-db", "profile": "", "session_ref": "s"}),
        json!({"resource": "netrisk-db", "profile": "ro", "session_ref": "s\n"}),
    ] {
        let e = sql_credential(&m, Some(&vault), &bad, Some(&reader), &FakeSource::bound(), &UnavailableSqlRelay)
            .await
            .unwrap_err();
        assert_eq!(code(&e), codes::BAD_REQUEST, "{bad}: {e}");
    }

    let ok =
        sql_credential(&m, Some(&vault), &p, Some(&reader), &FakeSource::bound(), &UnavailableSqlRelay).await.unwrap();
    assert_eq!(ok["username"], "svc_netrisk_ro");
    assert_eq!(ok["password"], PASSWORD);
    assert_eq!(ok["endpoint"], "db1.example.net:5432");
    assert_eq!(ok["secret_id"], "svc_netrisk_ro");

    let log = tokio::fs::read_to_string(&log_path).await.unwrap();
    assert!(!log.contains(PASSWORD), "a released credential reached the audit log");
    let releases: Vec<Value> = log
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|e| e["request"]["path"] == RELEASE_EVENT)
        .collect();
    let outcomes: Vec<(&str, &str)> = releases
        .iter()
        .map(|e| {
            (e["request"]["data"]["outcome"].as_str().unwrap(), e["request"]["data"]["reason"].as_str().unwrap_or(""))
        })
        .collect();
    assert!(outcomes.contains(&("released", "")), "{outcomes:?}");
    for reason in ["endpoint_unbound", "endpoint_mismatch", "profile_not_sql", "rustion_required", "no_sql_privilege"] {
        assert!(outcomes.contains(&("refused", reason)), "{reason} missing from {outcomes:?}");
    }
    let released = releases.iter().find(|e| e["request"]["data"]["outcome"] == "released").unwrap();
    assert_eq!(released["request"]["data"]["plugin"], "dbms-management");
    assert_eq!(released["request"]["data"]["session_ref"], "s-1");
    assert_eq!(released["request"]["data"]["secret_id"], "svc_netrisk_ro");
    assert_eq!(released["auth"]["metadata"]["entity_id"], "ent-ana");
    assert!(released["auth"]["client_token"].as_str().unwrap().starts_with("hmac:"));
    let _ = std::fs::remove_file(&log_path);
}

#[tokio::test]
async fn target_returns_the_seam_view_with_the_held_privileges() {
    let (_bv, core, root) = new_unseal_test_bastion_vault("sql_host_target").await;
    reader_policy(&core, &root).await;
    let vault: Arc<dyn VaultCtx> = core;
    let m = sql_manifest();
    grant_all(&vault, &m).await;
    let p = json!({"resource": " NetRisk-DB "});
    let v = sql_target(&m, Some(&vault), &p, Some(&caller(&["sql-reader"])), &FakeSource::bound()).await.unwrap();
    assert_eq!(v["resource"], "netrisk-db");
    assert_eq!(v["privileges"], json!(["sql_select"]));
    assert_eq!(v["target"]["engine"], "postgresql");
    let e = sql_target(&m, Some(&vault), &p, Some(&caller(&["default"])), &FakeSource::bound()).await.unwrap_err();
    assert_eq!(code(&e), codes::NO_SQL_PRIVILEGE);
}

/// T126: a malformed step-up action is refused as `bad_request` before any
/// privilege is read; a well-formed one goes to the action redemption,
/// which refuses a ticket it cannot bind (here: no userpass principal).
/// The end-to-end binding cases are in `engine_tests/resource_sql.rs`.
#[tokio::test]
async fn ticket_redeem_parses_the_action_strictly() {
    let (_bv, core, root) = new_unseal_test_bastion_vault("sql_host_ticket").await;
    reader_policy(&core, &root).await;
    let vault: Arc<dyn VaultCtx> = core;
    let m = sql_manifest();
    grant_all(&vault, &m).await;
    let c = caller(&["sql-reader"]);
    for bad in
        [json!(""), json!("drop"), json!("sql_drop,sql_drop"), json!("sql_drop, sql_script"), json!(["sql_drop"])]
    {
        let p = json!({"resource": "netrisk-db", "profile": "ro", "ticket": "t-1", "action": bad});
        let e = handle(&m, Some(&vault), "connect_ticket_redeem", &p, Some(&c)).await.unwrap_err();
        assert_eq!(code(&e), codes::BAD_REQUEST, "{bad}: {e}");
    }
    let nobody = caller(&["default"]);
    let p = json!({"resource": "netrisk-db", "profile": "ro", "ticket": "t-1", "action": "sql_drop"});
    let e = handle(&m, Some(&vault), "connect_ticket_redeem", &p, Some(&nobody)).await.unwrap_err();
    assert_eq!(code(&e), codes::NO_SQL_PRIVILEGE, "{e}");
    let e = handle(&m, Some(&vault), "connect_ticket_redeem", &p, Some(&c)).await.unwrap_err();
    assert_eq!(code(&e), codes::REFUSED, "{e}");
    assert!(!c.take_mfa_redemption("", "netrisk-db", "ro"), "a refused action records nothing");
}

/// features/mcp-sql.md §6 step 3: an MCP SQL call's invocation redeems only
/// its own nonce, once, for its own profile; never a human ticket, never a
/// step-up action. What it records is what `resource_sql_credential` reads.
#[tokio::test]
async fn an_agent_invocation_redeems_only_its_own_nonce_once() {
    let (_bv, core, root) = new_unseal_test_bastion_vault("sql_host_agent_nonce").await;
    reader_policy(&core, &root).await;
    let vault: Arc<dyn VaultCtx> = core;
    let m = sql_manifest();
    grant_all(&vault, &m).await;
    let agent = || {
        let nonce = Some(("".to_string(), "netrisk-db".to_string(), "ro".to_string(), Zeroizing::new("n-1".into())));
        InvocationCaller::for_agent_call(&caller_req(&["sql-reader"], "ent-ana"), nonce).unwrap()
    };

    let c = agent();
    let p = json!({"resource": "netrisk-db", "profile": "ro", "ticket": "n-1"});
    let ok = handle(&m, Some(&vault), "connect_ticket_redeem", &p, Some(&c)).await.unwrap();
    assert_eq!(ok["redeemed"], json!(true));
    assert!(c.take_mfa_redemption("", "netrisk-db", "ro"), "the release rule sees the redemption");
    let e = handle(&m, Some(&vault), "connect_ticket_redeem", &p, Some(&c)).await.unwrap_err();
    assert_eq!(code(&e), codes::REFUSED, "spent: {e}");

    // Another value, another profile, or a step-up action: refused, and the
    // nonce is burnt by the try.
    for bad in [
        json!({"resource": "netrisk-db", "profile": "ro", "ticket": "a-human-ticket"}),
        json!({"resource": "netrisk-db", "profile": "rw", "ticket": "n-1"}),
        json!({"resource": "netrisk-db", "profile": "ro", "ticket": "n-1", "action": "sql_drop"}),
    ] {
        let c = agent();
        let e = handle(&m, Some(&vault), "connect_ticket_redeem", &bad, Some(&c)).await.unwrap_err();
        assert_eq!(code(&e), codes::REFUSED, "{bad}: {e}");
        assert!(!c.take_mfa_redemption("", "netrisk-db", "ro"));
        let e = handle(&m, Some(&vault), "connect_ticket_redeem", &p, Some(&c)).await.unwrap_err();
        assert_eq!(code(&e), codes::REFUSED, "burnt by the wrong try: {e}");
    }

    // An ungated agent call holds no nonce and redeems nothing.
    let ungated = InvocationCaller::for_agent_call(&caller_req(&["sql-reader"], "ent-ana"), None).unwrap();
    let e = handle(&m, Some(&vault), "connect_ticket_redeem", &p, Some(&ungated)).await.unwrap_err();
    assert_eq!(code(&e), codes::REFUSED, "{e}");
}

// ── the Rustion SQL relay (T598) ────────────────────────────────────────

const RELAY_TICKET: &str = "tkt_0123456789abcdef0123456789abcdef";

/// A relay opener that records what it was handed and answers as told.
struct FakeRelay {
    calls: std::sync::atomic::AtomicUsize,
    /// (username, password, catalog) of the last open: the sealing side is
    /// the only one that may see the login.
    saw: std::sync::Mutex<Option<(String, String, Option<String>)>>,
    refuse: Option<(&'static str, &'static str)>,
}

impl FakeRelay {
    fn granting() -> Self {
        Self { calls: Default::default(), saw: Default::default(), refuse: None }
    }
    fn refusing(code: &'static str, detail: &'static str) -> Self {
        Self { refuse: Some((code, detail)), ..Self::granting() }
    }
    fn calls(&self) -> usize {
        self.calls.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl SqlRelayOpener for FakeRelay {
    fn open_relay<'a>(
        &'a self,
        _: &'a dyn VaultCtx,
        _: &'a Request,
        m: &'a SqlReleaseMaterial,
        catalog: Option<&'a str>,
    ) -> RelayFuture<'a> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.saw.lock().unwrap() = Some((m.username.clone(), m.password.to_string(), catalog.map(str::to_string)));
        Box::pin(async move {
            if let Some((code, detail)) = self.refuse {
                return Err(ReleaseRefusal::RustionRelay { code, detail: detail.into() });
            }
            Ok(SqlRelayTicket {
                session_id: "rs-1".into(),
                bastion_id: "rt_1".into(),
                bastion_name: "bastion-1".into(),
                recording_id: "rec_1".into(),
                expires_at: "2026-12-14T20:00:00Z".into(),
                host: "db-relay.internal".into(),
                port: 15432,
                tls: json!({"mode": "verify-full", "server_name": "db-relay.internal"}),
                ticket: Zeroizing::new(RELAY_TICKET.into()),
            })
        })
    }
}

fn relay_manifest() -> PluginManifest {
    let mut m = sql_manifest();
    m.abi_version = "1.6".into();
    m
}

#[test]
fn only_an_abi_1_6_plugin_speaks_the_relay() {
    let mut m = sql_manifest();
    for (abi, speaks) in [("1.4", false), ("1.5", false), ("1.6", true), ("1.9", true), ("x", false), ("2", false)] {
        m.abi_version = abi.into();
        assert_eq!(speaks_sql_relay(&m), speaks, "{abi}");
    }
}

/// Rule 4 after T598: `rustion-required` routes to the relay only for a
/// plugin that speaks it and an engine the relay serves; the binding still
/// holds on the relay route, and nothing else changes for the other routes.
#[test]
fn rustion_required_routes_to_the_relay_only_when_it_can_and_never_direct() {
    use ReleaseRefusal::*;
    let ep = Some(json!("db1.example.net:5432"));
    let required = material("sql", "rustion-required", ep.clone());
    assert_eq!(check_release(&required, true), Ok(ReleaseRoute::RustionRelay));
    // Regression: a pre-1.6 plugin is still refused exactly as before.
    assert_eq!(check_release(&required, false), Err(RustionRequired { source: "asset group prod".into() }));
    for engine in ["oracle", "sqlite", ""] {
        let m = SqlReleaseMaterial { engine: engine.into(), ..material("sql", "rustion-required", ep.clone()) };
        match check_release(&m, true) {
            Err(RustionRelay { code, detail }) => {
                assert_eq!(code, "rustion_sql_unavailable", "{engine}");
                assert!(detail.contains("does not support"), "{detail}");
            }
            other => panic!("{engine}: expected the relay refusal, got {other:?}"),
        }
    }
    assert_eq!(check_release(&material("sql", "rustion-required", None), true), Err(EndpointUnbound));
    let elsewhere = material("sql", "rustion-required", Some(json!("evil.example:5432")));
    assert_eq!(check_release(&elsewhere, true), Err(EndpointMismatch));
    for direct in ["direct", "rustion-preferred"] {
        assert_eq!(check_release(&material("sql", direct, ep.clone()), true), Ok(ReleaseRoute::Direct), "{direct}");
    }
    assert_eq!(check_release(&material("sql", "rustion", ep), true), Err(TransportUnknown));
}

/// The relayed release: the plugin gets the relay listener and the ticket
/// under the fixed login, never the database password; the opener (the
/// sealing side) is the only one handed the login; the audit names the
/// route and the bastion session, never the ticket or the password.
#[tokio::test]
async fn a_relayed_release_hands_the_plugin_a_ticket_and_never_the_password() {
    let (_bv, core, root) = new_unseal_test_bastion_vault("sql_host_relay").await;
    reader_policy(&core, &root).await;
    let log_path = std::env::temp_dir().join(format!(
        "bv-sql-relay-{}.log",
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    test_write_api(
        core.as_ref(),
        &root,
        "sys/audit/primary",
        true,
        json!({"type": "file", "options": {"file_path": log_path.display().to_string()}}).as_object().cloned(),
    )
    .await
    .unwrap();
    let vault: Arc<dyn VaultCtx> = core.clone();
    let m = relay_manifest();
    grant_all(&vault, &m).await;
    let reader = caller(&["sql-reader"]);
    let required = FakeSource { transport: "rustion-required", ..FakeSource::bound() };
    let p = json!({"resource": "netrisk-db", "profile": "ro", "session_ref": "s-1", "catalog": "reports"});

    let relay = FakeRelay::granting();
    let ok = sql_credential(&m, Some(&vault), &p, Some(&reader), &required, &relay).await.unwrap();
    assert_eq!(relay.calls(), 1);
    let saw = relay.saw.lock().unwrap().clone().unwrap();
    assert_eq!(saw, ("svc_netrisk_ro".into(), PASSWORD.into(), Some("reports".into())));
    assert_eq!(ok["transport"], "rustion");
    assert_eq!(ok["username"], SQL_RELAY_TICKET_USER);
    assert_eq!(ok["password"], RELAY_TICKET);
    assert_eq!(ok["endpoint"], "db1.example.net:5432", "the endpoint the credential was released for");
    assert_eq!(ok["relay"]["host"], "db-relay.internal");
    assert_eq!(ok["relay"]["port"], 15432);
    assert_eq!(ok["relay"]["tls"]["mode"], "verify-full");
    assert_eq!(ok["relay"]["session_id"], "rs-1");
    assert_eq!(ok["relay"]["recording_id"], "rec_1");
    let shown = ok.to_string();
    assert!(!shown.contains(PASSWORD), "the database password reached the plugin: {shown}");

    // A 1.6 plugin on a direct profile is told the route.
    let direct = sql_credential(&m, Some(&vault), &p, Some(&reader), &FakeSource::bound(), &relay).await.unwrap();
    assert_eq!((direct["transport"].as_str(), direct["password"].as_str()), (Some("direct"), Some(PASSWORD)));
    assert_eq!(relay.calls(), 1, "a direct profile never opens a relay session");

    let log = tokio::fs::read_to_string(&log_path).await.unwrap();
    assert!(!log.contains(PASSWORD) && !log.contains(RELAY_TICKET), "a secret reached the audit log");
    let relayed = log
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|e| e["request"]["path"] == RELEASE_EVENT && e["request"]["data"]["transport"] == "rustion")
        .expect("a relayed release entry");
    let d = &relayed["request"]["data"];
    assert_eq!(d["outcome"], "released");
    assert_eq!((d["bastion_id"].as_str(), d["rustion_session_id"].as_str()), (Some("rt_1"), Some("rs-1")));
    assert_eq!(d["recording_id"], "rec_1");
    let _ = std::fs::remove_file(&log_path);
}

/// No capable relay, a bastion that refuses, an unsupported engine, or a
/// plugin that predates the relay: refused with an explicit code, nothing in
/// the reply, and never the password (no silent fallback to direct).
#[tokio::test]
async fn a_relay_that_cannot_take_the_session_refuses_and_never_falls_back() {
    let (_bv, core, root) = new_unseal_test_bastion_vault("sql_host_relay_refusals").await;
    reader_policy(&core, &root).await;
    let vault: Arc<dyn VaultCtx> = core.clone();
    let reader = caller(&["sql-reader"]);
    let p = params_for("resource_sql_credential");
    let required = FakeSource { transport: "rustion-required", ..FakeSource::bound() };

    let m = relay_manifest();
    grant_all(&vault, &m).await;
    let e = sql_credential(&m, Some(&vault), &p, Some(&reader), &required, &UnavailableSqlRelay).await.unwrap_err();
    assert_eq!(e.split(": ").nth(1), Some("rustion_sql_unavailable"), "{e}");
    assert!(!e.contains(PASSWORD), "{e}");
    let rejecting = FakeRelay::refusing("rustion_sql_rejected", "bastion_rejected: b: http 400");
    let e = sql_credential(&m, Some(&vault), &p, Some(&reader), &required, &rejecting).await.unwrap_err();
    assert_eq!(e.split(": ").nth(1), Some("rustion_sql_rejected"), "{e}");

    let oracle = FakeSource { engine: "oracle", ..FakeSource { transport: "rustion-required", ..FakeSource::bound() } };
    let relay = FakeRelay::granting();
    let e = sql_credential(&m, Some(&vault), &p, Some(&reader), &oracle, &relay).await.unwrap_err();
    assert_eq!(e.split(": ").nth(1), Some("rustion_sql_unavailable"), "{e}");
    assert_eq!(relay.calls(), 0, "an unsupported engine never reaches the bastion");

    // Regression: an ABI 1.4 plugin is refused `rustion_required` even when
    // a relay would take the session; it never sees a ticket.
    let old = sql_manifest();
    grant_all(&vault, &old).await;
    let e = sql_credential(&old, Some(&vault), &p, Some(&reader), &required, &relay).await.unwrap_err();
    assert_eq!(e.split(": ").nth(1), Some("rustion_required"), "{e}");
    assert_eq!(relay.calls(), 0);
    let direct = sql_credential(&old, Some(&vault), &p, Some(&reader), &FakeSource::bound(), &relay).await.unwrap();
    assert!(direct.get("transport").is_none() && direct.get("relay").is_none(), "the 1.4 reply is unchanged");
}
