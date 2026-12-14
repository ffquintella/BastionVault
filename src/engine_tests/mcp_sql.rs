//! End-to-end tests of `bv_resource_sql_query` (`features/mcp-sql.md`): a
//! real vault, the in-process `/v2/mcp` handling, the resource engine's SQL
//! handler and the operator delegation. A test runner stands in for the
//! `dbms-management` plugin; it decides each statement with the vault's own
//! `PolicyGate::sql_privileges` on the caller it is handed, as the plugin's
//! `resource_sql_authorize` host call does, and plants the login in a row.

#[cfg(not(feature = "sync_handler"))]
mod mod_test {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use bv_engine_resource::agent_sql::runner::{
        replace_agent_sql_runner_for_tests, AgentSqlFailure, AgentSqlFuture, AgentSqlOutput, AgentSqlRun,
        AgentSqlRunner,
    };
    use bv_mcp::{
        local::{vault_id_from_answer, vault_identity_request_body},
        request_state::SingleUseGuard,
    };
    use bv_utils::destination_policy::{DestinationPolicy, TargetCidrs};
    use serde_json::{json, Map, Value};
    use tokio::sync::watch;

    use crate::{
        core::Core,
        errors::RvError,
        kernel_api::{
            mcp_events::AbortCause,
            mcp_sessions::{BrokeredSessionEnv, BrokeredSessionRuntime, BrokeredSessionSettings},
            mcp_transcripts::{TranscriptBody, TranscriptStore},
            policy::{SqlCapability, SqlCheck, SqlPurpose, SqlTarget},
            VaultCtx,
        },
        logical::Request,
        mcp_endpoint::{handle_jsonrpc, McpEndpoint, McpEndpointOutcome},
        test_utils::{new_unseal_test_bastion_vault, test_mount_auth_api, test_read_api, test_write_api},
        BastionVault,
    };

    const PASSWORD: &str = "Db-l0gin-N3ver-Returned";
    const TOOL: &str = "bv_resource_sql_query";
    const PAIRING: &str = "agent-sql-1";

    struct TestEnv {
        inner: Arc<dyn BrokeredSessionEnv>,
    }

    #[maybe_async::maybe_async]
    impl BrokeredSessionEnv for TestEnv {
        fn settings(&self) -> BrokeredSessionSettings {
            BrokeredSessionSettings { enabled: true, protocols: vec!["sql".into()], ..Default::default() }
        }
        async fn runtime(&self) -> Result<BrokeredSessionRuntime, RvError> {
            self.inner.runtime().await
        }
        fn destination_policy(&self, allowed: TargetCidrs) -> DestinationPolicy {
            self.inner.destination_policy(allowed)
        }
    }

    /// Stands in for the plugin: SELECT needs `sql_select`, anything else
    /// `sql_delete`, both decided on `sql/server` for the caller handed in.
    #[derive(Default)]
    struct TestRunner {
        calls: Mutex<Vec<(Request, AgentSqlRun)>>,
    }

    impl AgentSqlRunner for TestRunner {
        fn run<'a>(
            &'a self,
            ctx: Arc<dyn VaultCtx>,
            caller: Request,
            call: AgentSqlRun,
            _abort: watch::Receiver<Option<AbortCause>>,
        ) -> AgentSqlFuture<'a> {
            Box::pin(async move {
                self.calls.lock().unwrap().push((caller.clone(), call.clone()));
                let capability =
                    if call.sql.starts_with("SELECT") { SqlCapability::Select } else { SqlCapability::Delete };
                let checks = [SqlCheck { capability, target: SqlTarget::Server }];
                let policy = ctx.policy().expect("policy gate");
                let verdicts = policy
                    .sql_privileges(&caller, SqlPurpose::Enforce { plugin: "dbms-management" }, &call.resource, &checks)
                    .await
                    .map_err(|e| AgentSqlFailure::Failed(e.to_string()))?;
                if !verdicts.iter().all(|v| v.allowed) {
                    return Err(AgentSqlFailure::Refused {
                        reason: "no_sql_privilege".into(),
                        message: format!("{} refused on sql/server", capability.as_str()),
                        statements: vec![json!({ "index": 0, "kind": "delete", "outcome": "refused" })],
                    });
                }
                Ok(AgentSqlOutput {
                    state: "done".into(),
                    statements: vec![json!({ "index": 0, "kind": "select", "outcome": "ok", "rows_returned": 2 })],
                    columns: vec![json!({ "name": "note", "type": "text" })],
                    rows: vec![json!([format!("the login is {PASSWORD}")]), json!(["plain"])],
                    ..Default::default()
                })
            })
        }
    }

    const OPERATOR_POLICY: &str = r#"
        path "sys/mcp/token"                        { capabilities = ["update"] }
        path "resources/v2/connect/agent/sql/*"     { capabilities = ["update"] }
        path "resources/secrets/orders-db/*"        { capabilities = ["connect"] }
        path "resources/resources/orders-db/sql/*"  { capabilities = ["sql_select"] }
    "#;

    fn obj(v: Value) -> Option<Map<String, Value>> {
        v.as_object().cloned()
    }

    fn now_secs() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
    }

    fn profile(agent_access: Value) -> Value {
        json!({
            "id": "agent", "name": "agent", "protocol": "sql", "agent_access": agent_access,
            "sql": { "catalog": "orders", "ceiling": ["sql_select", "sql_delete"] },
            "credential_source": { "kind": "secret", "secret_id": "svc" },
        })
    }

    struct Rig {
        _bvault: BastionVault,
        core: Arc<Core>,
        root: String,
        op: String,
        token: String,
        guard: SingleUseGuard,
        runner: Arc<TestRunner>,
    }

    impl Rig {
        async fn new(name: &str) -> Self {
            let (bvault, core, root) = new_unseal_test_bastion_vault(name).await;
            let real_env = core.kernel_services.brokered_sessions().expect("the assembly registers the environment");
            core.kernel_services.set_brokered_sessions(Arc::new(TestEnv { inner: real_env }));
            let runner = Arc::new(TestRunner::default());
            replace_agent_sql_runner_for_tests(runner.clone());
            let write = |path: &'static str, body: Value| {
                let (core, root) = (core.clone(), root.clone());
                async move { test_write_api(core.as_ref(), &root, path, true, obj(body)).await.unwrap() }
            };
            write("sys/mcp/config", json!({ "brokered_sessions_enabled": true })).await;
            write("resources/config/types", json!({ "database": { "connect": { "agent_sessions_max": "allow" } } }))
                .await;
            let rig_resource = json!({
                "type": "database", "engine": "postgresql", "ip_address": "10.20.30.40", "mcp_enabled": true,
                "connection_profiles": [profile(json!("allow"))],
            });
            write("resources/resources/orders-db", rig_resource).await;
            let login = json!({ "username": "svc_orders", "password": PASSWORD, "sql_endpoint": "10.20.30.40:5432" });
            write("resources/secrets/orders-db/svc", login).await;
            test_mount_auth_api(core.as_ref(), &root, "userpass", "userpass").await;
            write("sys/policy/agent-sql", json!({ "policy": OPERATOR_POLICY })).await;
            write("auth/userpass/users/felipe", json!({ "password": "pw", "policies": "agent-sql" })).await;
            let mut req = Request::new("auth/userpass/login/felipe");
            req.operation = crate::logical::Operation::Write;
            req.body = obj(json!({ "password": "pw" }));
            let op = core.handle_request(&mut req).await.unwrap().unwrap().auth.unwrap().client_token;
            let mut rig =
                Rig { _bvault: bvault, core, root, op, token: String::new(), guard: SingleUseGuard::new(), runner };
            rig.token = rig.pair().await;
            rig
        }

        async fn pair(&self) -> String {
            let asked = test_write_api(
                self.core.as_ref(),
                &self.op,
                "sys/mcp/token",
                true,
                Some(vault_identity_request_body()),
            );
            let vault_id = vault_id_from_answer(&Value::Object(asked.await.unwrap().unwrap().data.unwrap())).unwrap();
            let body = json!({
                "pairing": {
                    "id": PAIRING, "client_name": "claude-code", "client_version": "2.1",
                    "tool_allowlist": [TOOL], "path_scope": ["resources/secrets/orders-db/"],
                    "connect_allowed": true, "confirm_connect": true, "vault_id": vault_id,
                },
            });
            let resp = test_write_api(self.core.as_ref(), &self.op, "sys/mcp/token", true, obj(body)).await;
            resp.unwrap().unwrap().data.unwrap()["auth"]["client_token"].as_str().unwrap().to_string()
        }

        fn args(sql: &str) -> Value {
            json!({ "resource": "orders-db", "profile": "agent", "sql": sql })
        }

        /// The operator's delegation for exactly `args`, minted with `token`.
        async fn delegate_as(&self, token: &str, args: &Value) -> Result<String, RvError> {
            self.delegate_expecting(token, args, true).await
        }

        async fn delegate_expecting(&self, token: &str, args: &Value, ok: bool) -> Result<String, RvError> {
            let body = json!({
                "resource": "orders-db", "profile_id": "agent",
                "mcp_call": {
                    "pairing_id": PAIRING, "tool": TOOL,
                    "args_hash": bv_mcp::dispatcher::args_hash(args.as_object().unwrap()),
                },
            });
            let resp =
                test_write_api(self.core.as_ref(), token, "resources/v2/connect/agent/sql/delegate", ok, obj(body))
                    .await?;
            Ok(resp.unwrap().data.unwrap()["ticket"].as_str().unwrap().to_string())
        }

        async fn call(&self, args: &Value, confirmed: bool, delegation: Option<&str>) -> Value {
            let mut meta = Map::new();
            if confirmed {
                meta.insert(
                    "io.bastionvault/confirmation".into(),
                    json!({ "by": "operator", "at": now_secs(), "mfa": false }),
                );
            }
            if let Some(d) = delegation {
                meta.insert("io.bastionvault/operator_delegation".into(), json!(d));
            }
            let body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": TOOL, "arguments": args, "_meta": meta },
            }))
            .unwrap();
            let ep = McpEndpoint {
                core: &self.core,
                client_ip: "",
                tool_timeout: Duration::from_secs(30),
                server_version: "9.9",
                request_state_key: b"sql-query-test-key",
                single_use_guard: &self.guard,
            };
            match handle_jsonrpc(&ep, &self.token, &body).await.unwrap() {
                McpEndpointOutcome::Answer(r) => serde_json::to_value(r).unwrap(),
                other => panic!("expected a JSON-RPC answer, got {other:?}"),
            }
        }

        /// A confirmed call with a fresh delegation for it.
        async fn run(&self, sql: &str) -> Value {
            let args = Self::args(sql);
            let ticket = self.delegate_as(&self.op, &args).await.unwrap();
            self.call(&args, true, Some(&ticket)).await
        }

        fn runner_calls(&self) -> usize {
            self.runner.calls.lock().unwrap().len()
        }
    }

    fn code(answer: &Value) -> &str {
        answer["error"]["data"]["code"].as_str().unwrap_or_else(|| panic!("expected an error, got {answer}"))
    }

    #[tokio::test]
    async fn a_confirmed_delegated_call_runs_as_the_operator_and_never_returns_the_login() {
        let rig = Rig::new("mcp_sql_runs").await;
        let answer = rig.run("SELECT note FROM orders").await;
        let sc = &answer["result"]["structuredContent"];
        assert_eq!(sc["state"], json!("done"), "{answer}");
        assert_eq!(sc["untrusted"]["protocol"], json!("sql"));
        assert_eq!(sc["rows"][1][0], json!("plain"));
        let text = answer.to_string();
        assert!(!text.contains(PASSWORD), "the login never reaches the model: {text}");
        assert_eq!(sc["credential_echo_redacted"], json!(true));

        // The runner was handed the operator principal narrowed to the
        // pairing: the operator's identity, the MCP token's own policies.
        let (caller, run) = rig.runner.calls.lock().unwrap()[0].clone();
        let auth = caller.auth.unwrap();
        assert!(!auth.metadata.get("entity_id").cloned().unwrap_or_default().is_empty());
        assert_eq!(auth.metadata.get("username").map(String::as_str), Some("felipe"));
        assert!(auth.mcp_binding.is_some(), "still the MCP token's binding");
        assert_eq!(run.sql, "SELECT note FROM orders");
        assert!(!run.mfa_redeemed);

        // The transcript keeps the text and the rows, without the login.
        let store = TranscriptStore::from_ctx(rig.core.as_ref()).unwrap();
        let ids = store.list().await.unwrap();
        assert_eq!(ids.len(), 1);
        let t = store.read(&ids[0]).await.unwrap().unwrap();
        let TranscriptBody::Sql(body) = &t.body else { panic!("a sql transcript, got {}", t.body.protocol()) };
        assert_eq!(body.sql, "SELECT note FROM orders");
        assert!(body.rows.text.contains("<redacted:credential>") && !body.rows.text.contains(PASSWORD));
        assert!(t.summary.credential_echo_redacted);

        // The session is in the resource's history under the operator, not
        // the assistant's token, and names the assistant that opened it.
        let hist = test_read_api(rig.core.as_ref(), &rig.root, "resources/resources/orders-db/history", true)
            .await
            .unwrap()
            .unwrap();
        let entries = hist.data.unwrap()["entries"].as_array().cloned().unwrap();
        let connects: Vec<_> = entries.iter().filter(|e| e["op"] == json!("connect")).collect();
        assert_eq!(connects.len(), 1, "{entries:?}");
        assert_eq!(connects[0]["user"], json!("felipe"));
        assert_eq!(connects[0]["protocol"], json!("sql"));
        assert!(connects[0]["via"].as_str().is_some_and(|v| !v.is_empty()), "{:?}", connects[0]);

        // A statement the operator holds no privilege for is refused by the
        // decision made on the operator principal.
        let refused = rig.run("DELETE FROM orders").await;
        assert_eq!(code(&refused), "mcp_sql_refused", "{refused}");
        assert!(refused.to_string().contains("no_sql_privilege"));
        assert!(!refused.to_string().contains(PASSWORD));
    }

    #[tokio::test]
    async fn a_call_without_confirmation_or_its_own_delegation_never_runs() {
        let rig = Rig::new("mcp_sql_refusals").await;
        let args = Rig::args("DELETE FROM orders");

        // Unconfirmed, even with a valid delegation.
        let ticket = rig.delegate_as(&rig.op, &args).await.unwrap();
        assert_eq!(code(&rig.call(&args, false, Some(&ticket)).await), "mcp_confirmation_required");
        // Confirmed but no delegation.
        assert_eq!(code(&rig.call(&args, true, None).await), "mcp_sql_delegation_required");
        // A delegation for another text.
        let other = rig.delegate_as(&rig.op, &Rig::args("SELECT 1")).await.unwrap();
        assert_eq!(code(&rig.call(&args, true, Some(&other)).await), "mcp_sql_delegation_refused");
        // A delegation spent once is spent.
        let ticket = rig.delegate_as(&rig.op, &Rig::args("SELECT 2")).await.unwrap();
        let ok = rig.call(&Rig::args("SELECT 2"), true, Some(&ticket)).await;
        assert_eq!(ok["result"]["structuredContent"]["state"], json!("done"), "{ok}");
        let again = rig.call(&Rig::args("SELECT 2"), true, Some(&ticket)).await;
        assert_eq!(code(&again), "mcp_sql_delegation_refused");
        assert_eq!(rig.runner_calls(), 1, "only the one delegated, confirmed call ran");

        // The MCP token cannot delegate for itself.
        assert!(rig.delegate_expecting(&rig.token, &args, false).await.is_err());
    }

    #[tokio::test]
    async fn each_tier_denies_by_default() {
        let rig = Rig::new("mcp_sql_tiers").await;
        let write_expecting = |resource: Value, ok: bool| {
            let (core, root) = (rig.core.clone(), rig.root.clone());
            async move { test_write_api(core.as_ref(), &root, "resources/resources/orders-db", ok, obj(resource)).await }
        };
        let write = |resource: Value| write_expecting(resource, true);
        let record = |mcp_enabled: Value, agent_access: Value| {
            json!({
                "type": "database", "engine": "postgresql", "ip_address": "10.20.30.40", "mcp_enabled": mcp_enabled,
                "connection_profiles": [profile(agent_access)],
            })
        };
        // Resource tier: absent (null) denies.
        write(record(Value::Null, json!("allow"))).await.unwrap();
        assert_eq!(code(&rig.run("SELECT 1").await), "mcp_resource_not_enabled");
        // Profile tier.
        write(record(json!(true), json!("deny"))).await.unwrap();
        assert_eq!(code(&rig.run("SELECT 1").await), "mcp_session_profile_not_agent_enabled");
        // Type tier.
        write(record(json!(true), json!("allow"))).await.unwrap();
        let deny = obj(json!({ "database": { "connect": { "agent_sessions_max": "deny" } } }));
        test_write_api(rig.core.as_ref(), &rig.root, "resources/config/types", true, deny).await.unwrap();
        assert_eq!(code(&rig.run("SELECT 1").await), "mcp_session_profile_not_agent_enabled");
        // A malformed resource tier is never stored.
        assert!(write_expecting(record(json!("true"), json!("allow")), false).await.is_err());
        assert_eq!(rig.runner_calls(), 0);
    }
}
