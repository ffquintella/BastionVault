//! End-to-end tests of `bv_resource_rdp_act` (`features/mcp-brokered-sessions.md`
//! Phase 3, T138, vault side): a real vault, the in-process `/v2/mcp`
//! handling, the resource engine's RDP handler, and a mock worker in place of
//! the IronRDP plugin, which redeems the call's credential grant the way the
//! host call does and answers with raw pixels.

// Names resolve through a fixed table: `win.test` is a private address the
// default allow-list admits; nothing is dialed, the mock worker only sees
// the address the destination policy checked.

#[cfg(not(feature = "sync_handler"))]
mod rig {
    use std::{
        collections::HashMap,
        net::{IpAddr, SocketAddr},
        path::{Path, PathBuf},
        sync::Arc,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    use bv_mcp::request_state::SingleUseGuard;
    use bv_utils::destination_policy::{DestinationPolicy, Resolver, TargetCidrs};
    use serde_json::{json, Map, Value};

    use crate::{
        core::Core,
        errors::RvError,
        kernel_api::mcp_sessions::{BrokeredSessionEnv, BrokeredSessionRuntime, BrokeredSessionSettings},
        mcp_endpoint::{handle_jsonrpc, McpEndpoint, McpEndpointOutcome},
        test_utils::{new_unseal_test_bastion_vault, test_mount_auth_api, test_write_api},
        BastionVault,
    };

    pub const PASSWORD: &str = "Rdp-P@ss w0rd<never>";
    pub const TOOL: &str = "bv_resource_rdp_act";

    struct Names(HashMap<String, Vec<IpAddr>>);

    impl Resolver for Names {
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
            self.0
                .get(host)
                .map(|ips| ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
                .ok_or_else(|| std::io::Error::other("NXDOMAIN"))
        }
    }

    /// The vault's own environment with the server switch on and names from
    /// a fixed table. No loopback seam: every check is the vault's.
    struct TestEnv {
        inner: Arc<dyn BrokeredSessionEnv>,
        settings: BrokeredSessionSettings,
    }

    #[maybe_async::maybe_async]
    impl BrokeredSessionEnv for TestEnv {
        fn settings(&self) -> BrokeredSessionSettings {
            self.settings.clone()
        }

        async fn runtime(&self) -> Result<BrokeredSessionRuntime, RvError> {
            self.inner.runtime().await
        }

        fn destination_policy(&self, allowed: TargetCidrs) -> DestinationPolicy {
            self.inner.destination_policy(allowed)
        }

        fn resolver(&self) -> Arc<dyn Resolver> {
            let mut names: HashMap<String, Vec<IpAddr>> = HashMap::new();
            for (name, ip) in [("win.test", "10.0.0.20"), ("public.test", "8.8.8.8"), ("meta.test", "169.254.169.254")]
            {
                names.insert(name.into(), vec![ip.parse().unwrap()]);
            }
            Arc::new(Names(names))
        }
    }

    pub fn enabled_settings() -> BrokeredSessionSettings {
        BrokeredSessionSettings {
            enabled: true,
            protocols: vec!["rdp".into()],
            rate_per_binding_per_min: 60,
            rdp_call_timeout_secs: 10,
            ..Default::default()
        }
    }

    pub fn obj(v: Value) -> Option<Map<String, Value>> {
        v.as_object().cloned()
    }

    pub fn now_secs() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
    }

    pub struct Rig {
        _bvault: BastionVault,
        pub core: Arc<Core>,
        pub root: String,
        pub op: String,
        pub token: String,
        pub audit_dir: PathBuf,
        pub audit_log: PathBuf,
        guard: SingleUseGuard,
        real_env: Arc<dyn BrokeredSessionEnv>,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.audit_dir);
        }
    }

    pub fn audit_lines(log: &Path) -> Vec<Value> {
        std::fs::read_to_string(log).unwrap_or_default().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
    }

    pub fn events(log: &Path, name: &str) -> Vec<Value> {
        audit_lines(log)
            .into_iter()
            .filter(|e| e["type"] == "event" && e["request"]["path"] == name)
            .map(|e| e["request"]["data"].clone())
            .collect()
    }

    pub fn code(answer: &Value) -> &str {
        answer["error"]["data"]["code"].as_str().unwrap_or_else(|| panic!("expected an error, got {answer}"))
    }

    pub fn rdp_args(actions: Value) -> Value {
        json!({ "resource": "win-01", "profile": "p_rdp", "actions": actions })
    }

    impl Rig {
        pub async fn new(name: &str) -> Self {
            let (bvault, core, root) = new_unseal_test_bastion_vault(name).await;
            let audit_dir = std::env::temp_dir().join(format!(
                "bv-mcp-rdp-{name}-{}",
                SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
            ));
            std::fs::create_dir_all(&audit_dir).unwrap();
            let audit_log = audit_dir.join("audit.log");
            let broker = core.audit_broker.load().as_ref().cloned().expect("broker installed at unseal");
            let mut options = HashMap::new();
            options.insert("file_path".to_string(), audit_log.display().to_string());
            broker
                .enable_device(crate::audit::AuditDeviceConfig {
                    path: format!("rdp-{name}"),
                    device_type: "file".into(),
                    description: String::new(),
                    options,
                    namespace: String::new(),
                    mirror: false,
                })
                .await
                .unwrap();
            let real_env = core.kernel_services.brokered_sessions().expect("the assembly registers the environment");

            let w = |path: &'static str, body: Value| {
                let (core, root) = (core.clone(), root.clone());
                async move { test_write_api(core.as_ref(), &root, path, true, obj(body)).await }
            };
            let _ = w("sys/mcp/config", json!({ "brokered_sessions_enabled": true })).await;
            let _ = w("resources/config/types", json!({ "server": { "connect": { "agent_sessions_max": "allow" } } }))
                .await;
            let _ = w("resources/secrets/win-01/login", json!({ "username": "CORP\\svc", "password": PASSWORD })).await;
            test_mount_auth_api(core.as_ref(), &root, "userpass", "userpass").await;
            let policy = r#"
                path "sys/mcp/token"                       { capabilities = ["update"] }
                path "resources/v2/connect/agent/rdp/act"  { capabilities = ["update"] }
                path "resources/v2/connect/mfa/begin"      { capabilities = ["update"] }
                path "resources/v2/connect/mfa/verify"     { capabilities = ["update"] }
                path "resources/secrets/win-01/*"          { capabilities = ["connect"] }
            "#;
            let _ = w("sys/policy/agent-operator", json!({ "policy": policy })).await;
            let _ = w("auth/userpass/users/felipe", json!({ "password": "pw", "policies": "agent-operator" })).await;
            let mut req = crate::logical::Request::new("auth/userpass/login/felipe");
            req.operation = crate::logical::Operation::Write;
            req.body = obj(json!({ "password": "pw" }));
            let op = core.handle_request(&mut req).await.unwrap().unwrap().auth.unwrap().client_token;

            let mut rig = Rig {
                _bvault: bvault,
                core,
                root,
                op,
                token: String::new(),
                audit_dir,
                audit_log,
                guard: SingleUseGuard::new(),
                real_env,
            };
            rig.install_env(enabled_settings());
            rig.write_profile(Self::default_profile(), "win.test").await.unwrap();
            rig.token = rig.pair("agent-1").await;
            rig
        }

        pub fn install_env(&self, settings: BrokeredSessionSettings) {
            self.core
                .kernel_services
                .set_brokered_sessions(Arc::new(TestEnv { inner: self.real_env.clone(), settings }));
        }

        pub async fn pair(&self, id: &str) -> String {
            let asked = test_write_api(
                self.core.as_ref(),
                &self.op,
                "sys/mcp/token",
                true,
                Some(bv_mcp::local::vault_identity_request_body()),
            );
            let vault_id =
                bv_mcp::local::vault_id_from_answer(&Value::Object(asked.await.unwrap().unwrap().data.unwrap()))
                    .unwrap();
            let body = json!({
                "pairing": {
                    "id": id,
                    "client_name": "claude-code",
                    "client_version": "2.1",
                    "tool_allowlist": [TOOL],
                    "path_scope": ["resources/secrets/win-01/"],
                    "connect_allowed": true,
                    "confirm_connect": true,
                    "vault_id": vault_id,
                },
            });
            let resp = test_write_api(self.core.as_ref(), &self.op, "sys/mcp/token", true, obj(body)).await;
            resp.unwrap().unwrap().data.unwrap()["auth"]["client_token"].as_str().unwrap().to_string()
        }

        pub fn default_profile() -> Value {
            json!({
                "id": "p_rdp",
                "name": "agent rdp",
                "protocol": "rdp",
                "agent_access": "allow",
                "credential_source": { "kind": "secret", "secret_id": "login" },
            })
        }

        pub async fn write_profile(
            &self,
            profile: Value,
            host: &str,
        ) -> Result<Option<crate::logical::Response>, RvError> {
            let resource =
                json!({ "type": "server", "hostname": host, "mcp_enabled": true, "connection_profiles": [profile] });
            test_write_api(self.core.as_ref(), &self.root, "resources/resources/win-01", true, obj(resource)).await
        }

        pub async fn call_with(&self, token: &str, arguments: Value, meta: Value) -> Value {
            let body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": TOOL, "arguments": arguments, "_meta": meta },
            }))
            .unwrap();
            let ep = McpEndpoint {
                core: &self.core,
                client_ip: "",
                tool_timeout: Duration::from_secs(30),
                server_version: "9.9",
                request_state_key: b"rdp-act-test-key",
                single_use_guard: &self.guard,
            };
            match handle_jsonrpc(&ep, token, &body).await.unwrap() {
                McpEndpointOutcome::Answer(r) => serde_json::to_value(r).unwrap(),
                other => panic!("expected a JSON-RPC answer, got {other:?}"),
            }
        }

        pub fn confirmed() -> Value {
            json!({ "io.bastionvault/confirmation": { "by": "operator", "at": now_secs(), "mfa": false } })
        }

        pub async fn call(&self, arguments: Value) -> Value {
            self.call_with(&self.token, arguments, Self::confirmed()).await
        }
    }
}

/// A build without the executor lists the tool and refuses every call,
/// after every gate the vault can still apply.
#[cfg(all(not(feature = "mcp_sessions_rdp"), not(feature = "sync_handler")))]
mod feature_off {
    use serde_json::json;

    use super::rig::{code, events, rdp_args, Rig, TOOL};

    #[tokio::test(flavor = "multi_thread")]
    async fn test_rdp_act_is_listed_and_refused_without_the_executor() {
        let rig = Rig::new("rdp_feature_off").await;
        let listed = bv_mcp::catalogue::tools_list_json();
        assert!(listed["tools"].as_array().unwrap().iter().any(|t| t["name"] == json!(TOOL)));
        let answer = rig.call(rdp_args(json!([]))).await;
        assert_eq!(code(&answer), "mcp_session_protocol_disabled", "{answer}");
        let refused = events(&rig.audit_log, "connect.agent.refused");
        assert_eq!(refused.last().unwrap()["reason"], json!("mcp_session_protocol_disabled"));
    }
}

#[cfg(all(feature = "mcp_sessions_rdp", not(feature = "sync_handler")))]
mod mod_test {
    use std::{
        sync::{Arc, Mutex},
        time::{Duration, Instant},
    };

    use base64::Engine as _;
    use bv_engine_resource::agent_rdp::{
        credential::RdpReleaseRequest,
        frame::png_chunk_types,
        runner::{
            replace_agent_rdp_runner_for_tests, AgentRdpCheck, AgentRdpFailure, AgentRdpFrame, AgentRdpFuture,
            AgentRdpRun, AgentRdpRunner, RdpLeg,
        },
        RDP_DESKTOP_HEIGHT, RDP_DESKTOP_WIDTH,
    };
    use serde_json::{json, Value};
    use tokio::sync::watch;
    use zeroize::Zeroizing;

    use super::rig::{code, enabled_settings, events, rdp_args, Rig, PASSWORD, TOOL};
    use crate::kernel_api::{
        mcp_events::AbortCause,
        mcp_sessions::BrokeredSessionSettings,
        mcp_transcripts::{TranscriptBody, TranscriptStore},
        VaultCtx,
    };

    /// How the mock worker answers.
    #[derive(Clone, Copy, PartialEq)]
    enum Mode {
        /// A plain desktop, after every action, over NLA.
        Desktop,
        /// Incompressible pixels: the PNG must be downscaled to fit.
        Noise,
        /// The worker refuses (`nla_required`).
        RefuseNla,
        /// The worker reports a security other than NLA.
        NotNla,
        /// The worker never answers.
        Hang,
    }

    /// What the worker was handed, and what it redeemed.
    #[derive(Default)]
    struct Seen {
        calls: usize,
        endpoint: String,
        server_name: String,
        actions: Value,
        released: Option<(String, String, String)>,
        /// `direct` or `bastion`.
        route: String,
        /// The bastion leg's ticket and listener pin, as handed over.
        ticket: Option<String>,
        pin: Option<String>,
    }

    struct MockWorker {
        mode: Mutex<Mode>,
        seen: Mutex<Seen>,
        /// What the preflight answers: `false` is "no worker registered".
        available: Mutex<bool>,
    }

    fn desktop() -> Vec<u8> {
        (0..RDP_DESKTOP_WIDTH * RDP_DESKTOP_HEIGHT)
            .flat_map(|i| [(i % RDP_DESKTOP_WIDTH / 5) as u8, (i / RDP_DESKTOP_WIDTH / 4) as u8, 0x40])
            .collect()
    }

    fn noise() -> Vec<u8> {
        let mut x: u32 = 0x1234_5678;
        (0..RDP_DESKTOP_WIDTH * RDP_DESKTOP_HEIGHT * 3)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x >> 24) as u8
            })
            .collect()
    }

    impl AgentRdpRunner for MockWorker {
        fn preflight<'a>(&'a self, _ctx: Arc<dyn VaultCtx>) -> AgentRdpCheck<'a> {
            let available = *self.available.lock().unwrap();
            Box::pin(async move {
                if available {
                    Ok(())
                } else {
                    Err(AgentRdpFailure::Unavailable("no RDP worker plugin is registered".into()))
                }
            })
        }

        fn run<'a>(
            &'a self,
            _ctx: Arc<dyn VaultCtx>,
            _caller: crate::logical::Request,
            mut call: AgentRdpRun,
            _abort: watch::Receiver<Option<AbortCause>>,
        ) -> AgentRdpFuture<'a> {
            Box::pin(async move {
                let mode = *self.mode.lock().unwrap();
                let endpoint = call.target.endpoint.to_string();
                let route = call.leg.route();
                // The worker's half of `resource_rdp_credential` on the direct
                // leg; on the bastion leg it holds a ticket and nothing else.
                let (reply, ticket) = match &mut call.leg {
                    RdpLeg::Direct { credential } => {
                        let handle = credential.handle().to_string();
                        let request = RdpReleaseRequest {
                            resource: &call.resource,
                            profile: &call.profile_id,
                            handle: &handle,
                            endpoint: &endpoint,
                        };
                        (credential.release(&request, Instant::now()).map(|r| r.into_reply()).ok(), None)
                    }
                    RdpLeg::Bastion { ticket } => (None, Some(ticket.to_string())),
                };
                {
                    let mut seen = self.seen.lock().unwrap();
                    seen.calls += 1;
                    seen.endpoint = endpoint.clone();
                    seen.server_name = call.target.server_name.clone();
                    seen.actions = serde_json::to_value(&call.actions).unwrap();
                    seen.released = reply.map(|r| {
                        let s = |k: &str| r[k].as_str().unwrap_or_default().to_string();
                        (s("username"), s("password"), s("security"))
                    });
                    seen.route = route.to_string();
                    seen.ticket = ticket;
                    seen.pin = call.target.tls_pin_sha256.clone();
                }
                let security = if route == "bastion" { "rustion-tls" } else { "nla" };
                let frame = |rgb: Vec<u8>, security: &str| AgentRdpFrame {
                    width: RDP_DESKTOP_WIDTH,
                    height: RDP_DESKTOP_HEIGHT,
                    rgb: Zeroizing::new(rgb),
                    actions_applied: call.actions.len() as u32,
                    security: security.into(),
                };
                match mode {
                    Mode::Desktop => Ok(frame(desktop(), security)),
                    Mode::Noise => Ok(frame(noise(), security)),
                    Mode::NotNla => Ok(frame(desktop(), "tls")),
                    Mode::RefuseNla => Err(AgentRdpFailure::Refused {
                        reason: "nla_required".into(),
                        message: format!("the target offered no CredSSP; {PASSWORD} was not sent"),
                    }),
                    Mode::Hang => {
                        tokio::time::sleep(Duration::from_secs(600)).await;
                        Err(AgentRdpFailure::Failed("unreachable".into()))
                    }
                }
            })
        }
    }

    fn install(mode: Mode) -> Arc<MockWorker> {
        let worker = Arc::new(MockWorker {
            mode: Mutex::new(mode),
            seen: Mutex::new(Seen::default()),
            available: Mutex::new(true),
        });
        replace_agent_rdp_runner_for_tests(worker.clone());
        worker
    }

    fn png_of(answer: &Value) -> Vec<u8> {
        let image = &answer["result"]["content"][1];
        assert_eq!(image["type"], json!("image"), "{answer}");
        assert_eq!(image["mimeType"], json!("image/png"));
        base64::engine::general_purpose::STANDARD.decode(image["data"].as_str().unwrap()).unwrap()
    }

    const TYPED: &str = "Get-Service W3SVC";

    /// The whole call: actions validated and confirmed, the credential
    /// released to the worker once for the checked endpoint over NLA, a PNG
    /// with no ancillary chunk after the preamble, one transcript with the
    /// actions and the exact image, one `connect.agent.rdp.act` event --
    /// and neither the typed text, the image nor the password in the audit
    /// log.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_rdp_act_returns_a_png_and_records_it() {
        let worker = install(Mode::Desktop);
        let rig = Rig::new("rdp_act_happy").await;
        let actions = json!([
            { "type": "click", "x": 412, "y": 220 },
            { "type": "type", "text": TYPED },
            { "type": "key", "keys": "enter" },
            { "type": "wait", "ms": 10 },
        ]);
        let answer = rig.call(rdp_args(actions)).await;
        assert!(answer["error"].is_null(), "{answer}");
        let text = answer["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.starts_with(bv_mcp::untrusted::UNTRUSTED_PREAMBLE), "{text}");
        let png = png_of(&answer);
        let chunks = png_chunk_types(&png).expect("a well-formed PNG");
        assert!(chunks.iter().all(|t| t == b"IHDR" || t == b"IDAT" || t == b"IEND"), "{chunks:?}");
        let sc = &answer["result"]["structuredContent"];
        assert_eq!(sc["untrusted"]["protocol"], json!("rdp"));
        assert_eq!((sc["width"].clone(), sc["height"].clone()), (json!(1280), json!(800)));
        assert_eq!((sc["action_count"].clone(), sc["actions_applied"].clone()), (json!(4), json!(4)));
        assert_eq!(sc["png_bytes"], json!(png.len()));
        assert!(sc.get("png_base64").is_none(), "the image is not in structuredContent");
        let session_id = sc["session_id"].as_str().unwrap().to_string();
        assert!(session_id.starts_with("ar_"));

        {
            let seen = worker.seen.lock().unwrap();
            assert_eq!(seen.calls, 1);
            assert_eq!(seen.endpoint, "10.0.0.20:3389", "the checked address, never a name");
            assert_eq!(seen.server_name, "win.test");
            assert_eq!(
                seen.actions[0],
                json!({ "type": "click", "x": 412, "y": 220, "button": "left", "double": false })
            );
            assert_eq!(seen.released, Some(("CORP\\svc".into(), PASSWORD.into(), "nla".into())));
        }

        let store = TranscriptStore::from_ctx(rig.core.as_ref()).unwrap();
        let ids = store.list().await.unwrap();
        assert_eq!(ids.len(), 1);
        let t = store.read(&ids[0]).await.unwrap().unwrap();
        assert_eq!(t.summary.tool, TOOL);
        let TranscriptBody::Rdp(rdp) = &t.body else { panic!("an rdp transcript") };
        assert_eq!(rdp.actions[1], json!({ "type": "type", "text": TYPED }));
        assert_eq!(rdp.png_base64, base64::engine::general_purpose::STANDARD.encode(&png), "the image as sent");
        assert_eq!((rdp.security.as_deref(), rdp.route.as_str()), (Some("nla"), "direct"));

        let acts = events(&rig.audit_log, "connect.agent.rdp.act");
        assert_eq!(acts.len(), 1, "{acts:?}");
        let e = &acts[0];
        assert_eq!(e["session_id"], json!(session_id));
        assert_eq!((e["action_count"].clone(), e["typed_chars"].clone()), (json!(4), json!(TYPED.chars().count())));
        assert_eq!(e["png_bytes"], json!(png.len()));
        assert!(e["actions_hmac"].as_str().unwrap().starts_with("hmac:"));
        assert!(e["transcript_id"].as_str().unwrap().ends_with(&session_id));
        let raw = std::fs::read_to_string(&rig.audit_log).unwrap();
        assert!(!raw.contains(TYPED), "typed text reaches the audit log only as an HMAC");
        assert!(!raw.contains(PASSWORD), "the credential is never in the audit log");
        let b64 = base64::engine::general_purpose::STANDARD.encode(&png);
        let middle = &b64[b64.len() / 2..b64.len() / 2 + 64];
        assert!(!raw.contains(middle), "the screenshot is never in the audit log");
        assert!(!raw.contains(&rig.token), "the MCP token is never in the audit log");
    }

    /// A screenshot over `rdp_max_png_bytes` is downscaled until it fits;
    /// the coordinates stay in the 1280x800 desktop.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_rdp_screenshot_is_downscaled_under_the_cap() {
        install(Mode::Noise);
        let rig = Rig::new("rdp_act_cap").await;
        rig.install_env(BrokeredSessionSettings { rdp_max_png_bytes: 1 << 20, ..enabled_settings() });
        let answer = rig.call(rdp_args(json!([]))).await;
        let png = png_of(&answer);
        assert!(png.len() <= 1 << 20, "{}", png.len());
        let sc = &answer["result"]["structuredContent"];
        assert!(sc["width"].as_u64().unwrap() < 1280);
        assert_eq!((sc["desktop_width"].clone(), sc["desktop_height"].clone()), (json!(1280), json!(800)));
        assert!(answer["result"]["content"][0]["text"].as_str().unwrap().contains("downscaled"));
    }

    /// Each refusal before anything is dialed: nothing reaches the worker,
    /// and each leaves `connect.agent.refused`.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_rdp_act_refusals() {
        let worker = install(Mode::Desktop);
        let rig = Rig::new("rdp_act_refusals").await;

        // Validation: refused before routing, nothing reaches the worker.
        for actions in [
            json!(vec![json!({ "type": "wait", "ms": 1 }); 17]),
            json!([{ "type": "key", "keys": "ctrl+alt+delete" }]),
            json!([{ "type": "click", "x": 1280, "y": 0 }]),
            json!([{ "type": "type", "text": "a".repeat(257) }]),
        ] {
            assert_eq!(code(&rig.call(rdp_args(actions)).await), "mcp_invalid_argument");
        }
        // No confirmation from the gatekeeper.
        assert_eq!(code(&rig.call_with(&rig.token, rdp_args(json!([])), json!({})).await), "mcp_confirmation_required");
        // MFA required: the profile is gated and the call carries no ticket.
        let mut gated = Rig::default_profile();
        gated["require_mfa"] = json!(true);
        rig.write_profile(gated, "win.test").await.unwrap();
        assert_eq!(code(&rig.call(rdp_args(json!([]))).await), "mcp_session_mfa_required");
        // Destination: a public address and the metadata address.
        for host in ["public.test", "meta.test"] {
            rig.write_profile(Rig::default_profile(), host).await.unwrap();
            assert_eq!(code(&rig.call(rdp_args(json!([]))).await), "mcp_session_destination_refused", "{host}");
        }
        rig.write_profile(Rig::default_profile(), "win.test").await.unwrap();
        // A non-secret credential source cannot be agent-enabled at all.
        let mut ldap = Rig::default_profile();
        ldap["credential_source"] = json!({ "kind": "ldap" });
        let resource =
            json!({ "type": "server", "hostname": "win.test", "mcp_enabled": true, "connection_profiles": [ldap] });
        assert!(crate::test_utils::test_write_api(
            rig.core.as_ref(),
            &rig.root,
            "resources/resources/win-01",
            false,
            super::rig::obj(resource),
        )
        .await
        .is_err());
        // The type stops offering `rdp`.
        let types = json!({ "server": { "connect": { "agent_sessions_max": "allow", "protocols": ["ssh"] } } });
        let _ = crate::test_utils::test_write_api(
            rig.core.as_ref(),
            &rig.root,
            "resources/config/types",
            true,
            super::rig::obj(types),
        )
        .await;
        assert_eq!(code(&rig.call(rdp_args(json!([]))).await), "mcp_session_profile_not_agent_enabled");
        let types = json!({ "server": { "connect": { "agent_sessions_max": "allow" } } });
        let _ = crate::test_utils::test_write_api(
            rig.core.as_ref(),
            &rig.root,
            "resources/config/types",
            true,
            super::rig::obj(types),
        )
        .await;
        // The runtime kill switch.
        let _ = crate::test_utils::test_write_api(
            rig.core.as_ref(),
            &rig.root,
            "sys/mcp/config",
            true,
            super::rig::obj(json!({ "brokered_sessions_enabled": false })),
        )
        .await;
        assert_eq!(code(&rig.call(rdp_args(json!([]))).await), "mcp_brokered_sessions_disabled");
        let _ = crate::test_utils::test_write_api(
            rig.core.as_ref(),
            &rig.root,
            "sys/mcp/config",
            true,
            super::rig::obj(json!({ "brokered_sessions_enabled": true })),
        )
        .await;
        // `rdp` not among the server's protocols.
        rig.install_env(BrokeredSessionSettings { protocols: vec!["ssh".into()], ..enabled_settings() });
        assert_eq!(code(&rig.call(rdp_args(json!([]))).await), "mcp_session_protocol_disabled");
        rig.install_env(enabled_settings());
        // No worker registered: refused before the credential is read.
        *worker.available.lock().unwrap() = false;
        assert_eq!(code(&rig.call(rdp_args(json!([]))).await), "mcp_rdp_unavailable");
        *worker.available.lock().unwrap() = true;
        // A pairing that lists the tool without connect_allowed is not minted.
        let body = json!({ "pairing": {
            "id": "agent-2", "client_name": "claude-code", "client_version": "2.1",
            "tool_allowlist": [TOOL], "path_scope": ["resources/secrets/win-01/"],
        }});
        let asked = crate::test_utils::test_write_api(
            rig.core.as_ref(),
            &rig.op,
            "sys/mcp/token",
            true,
            Some(bv_mcp::local::vault_identity_request_body()),
        );
        let vault_id =
            bv_mcp::local::vault_id_from_answer(&Value::Object(asked.await.unwrap().unwrap().data.unwrap())).unwrap();
        let mut body = body;
        body["pairing"]["vault_id"] = json!(vault_id);
        let minted = crate::test_utils::test_write_api(
            rig.core.as_ref(),
            &rig.op,
            "sys/mcp/token",
            false,
            super::rig::obj(body),
        )
        .await;
        assert!(minted.is_err(), "a session tool without connect_allowed is refused at exchange");

        assert_eq!(worker.seen.lock().unwrap().calls, 0, "no refused call reached the worker");
        let reasons: Vec<Value> =
            events(&rig.audit_log, "connect.agent.refused").into_iter().map(|e| e["reason"].clone()).collect();
        for reason in [
            "mcp_invalid_argument",
            "mcp_session_mfa_required",
            "mcp_session_destination_refused",
            "mcp_brokered_sessions_disabled",
            "mcp_session_protocol_disabled",
            "mcp_rdp_unavailable",
        ] {
            assert!(reasons.contains(&json!(reason)), "{reason} in {reasons:?}");
        }
        assert!(events(&rig.audit_log, "connect.agent.rdp.act").is_empty());
        let raw = std::fs::read_to_string(&rig.audit_log).unwrap();
        assert!(!raw.contains(PASSWORD));
    }

    /// The worker's own refusals and a broken contract: no image reaches the
    /// model, the password never appears in the answer, and each is
    /// transcribed and audited.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_rdp_worker_refusals_return_no_image() {
        let worker = install(Mode::RefuseNla);
        let rig = Rig::new("rdp_act_worker_refusal").await;
        let answer = rig.call(rdp_args(json!([]))).await;
        assert_eq!(code(&answer), "mcp_rdp_refused", "{answer}");
        assert!(!answer.to_string().contains(PASSWORD), "the worker's echo of the password is scrubbed");
        assert!(answer.to_string().contains("<redacted:credential>"));

        *worker.mode.lock().unwrap() = Mode::NotNla;
        let answer = rig.call(rdp_args(json!([]))).await;
        assert_eq!(code(&answer), "mcp_rdp_refused", "{answer}");
        assert!(answer.to_string().contains("NLA is required"));
        assert!(answer["result"].is_null());
        let refused = events(&rig.audit_log, "connect.agent.refused");
        assert_eq!(refused.iter().filter(|e| e["reason"] == json!("mcp_rdp_refused")).count(), 2, "{refused:?}");
        let store = TranscriptStore::from_ctx(rig.core.as_ref()).unwrap();
        assert_eq!(store.list().await.unwrap().len(), 2, "both calls reached the worker and are transcribed");
    }

    // The local gatekeeper, as the desktop app and `bvault mcp serve` run it.

    struct InProcessLink {
        core: Arc<crate::core::Core>,
        operator: String,
        guard: Arc<bv_mcp::request_state::SingleUseGuard>,
        rt: tokio::runtime::Handle,
    }

    impl InProcessLink {
        fn write(&self, path: &str, body: serde_json::Map<String, Value>) -> Result<Value, String> {
            let mut req = crate::logical::Request::new(path);
            req.operation = crate::logical::Operation::Write;
            req.client_token = self.operator.clone();
            req.body = Some(body);
            let resp = self.rt.block_on(self.core.handle_request(&mut req)).map_err(|e| e.to_string())?;
            Ok(Value::Object(resp.and_then(|r| r.data).unwrap_or_default()))
        }
    }

    impl bv_mcp::local::VaultLink for InProcessLink {
        fn exchange_pairing(
            &self,
            record: &bv_mcp::pairing::PairingRecord,
            ttl_secs: u64,
            namespace: Option<&str>,
        ) -> Result<bv_mcp::local::MintedToken, String> {
            let data =
                self.write("sys/mcp/token", bv_mcp::local::exchange_request_body(record, ttl_secs, namespace))?;
            bv_mcp::local::minted_token_from_exchange(&data, ttl_secs, super::rig::now_secs())
        }

        fn vault_id(&self) -> Result<String, String> {
            bv_mcp::local::vault_id_from_answer(
                &self.write("sys/mcp/token", bv_mcp::local::vault_identity_request_body())?,
            )
        }

        fn forward(&self, token: &str, message: &Value) -> Result<Value, bv_mcp::local::ForwardError> {
            use crate::mcp_endpoint::{handle_jsonrpc, McpEndpoint, McpEndpointOutcome};
            let body = serde_json::to_vec(message).unwrap();
            let ep = McpEndpoint {
                core: &self.core,
                client_ip: "",
                tool_timeout: Duration::from_secs(30),
                server_version: "9.9",
                request_state_key: b"gatekeeper-rdp-key",
                single_use_guard: &self.guard,
            };
            match self.rt.block_on(handle_jsonrpc(&ep, token, &body)) {
                Ok(McpEndpointOutcome::Answer(r)) => Ok(serde_json::to_value(r).unwrap()),
                Ok(other) => Err(bv_mcp::local::ForwardError::Other(format!("{other:?}"))),
                Err(e) => Err(bv_mcp::local::ForwardError::Other(e.to_string())),
            }
        }

        fn connect_mfa_begin(
            &self,
            _namespace: Option<&str>,
            resource: &str,
            profile_id: &str,
        ) -> Result<bv_mcp::local::MfaPreflight, bv_mcp::local::MfaBeginError> {
            let data =
                self.write(bv_mcp::local::CONNECT_MFA_BEGIN_PATH, bv_mcp::local::mfa_begin_body(resource, profile_id));
            bv_mcp::local::mfa_preflight_from_begin(&data.map_err(bv_mcp::local::mfa_begin_error)?)
        }

        fn connect_mfa_verify(
            &self,
            _namespace: Option<&str>,
            _resource: &str,
            _profile_id: &str,
            _factor: &bv_mcp::local::MfaFactor,
            _call: &bv_mcp::local::McpCallRef,
        ) -> Result<Zeroizing<String>, String> {
            Err("not used: the profile is not gated".into())
        }
    }

    struct Operator {
        allow: Mutex<bool>,
        shown: Mutex<Vec<String>>,
    }

    struct OperatorAt(Arc<Operator>);

    impl bv_mcp::local::Prompter for OperatorAt {
        fn approve(&self, _: &bv_mcp::local::PairingRequest<'_>) -> Option<bv_mcp::local::PairingDecision> {
            Some(bv_mcp::local::PairingDecision::Approved(bv_mcp::local::PairingGrant {
                tool_allowlist: vec![TOOL.into()],
                path_scope: vec!["resources/secrets/win-01/".into()],
                reveal_allowed: false,
                destructive_allowed: false,
                confirm_reveal: false,
                confirm_destructive: false,
                connect_allowed: true,
                confirm_connect: true,
                ttl_secs: 600,
                namespace: None,
            }))
        }

        fn confirm(&self, request: &bv_mcp::local::ConfirmRequest<'_>) -> Option<bool> {
            self.0.shown.lock().unwrap().push(request.detail.unwrap_or_default().to_string());
            Some(*self.0.allow.lock().unwrap())
        }
    }

    async fn assistant_call(server: &Arc<bv_mcp::local::LocalServer>, id: u64, arguments: Value) -> Value {
        let message = serde_json::to_vec(&json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {
                "name": TOOL, "arguments": arguments,
                "_meta": {
                    "io.modelcontextprotocol/clientInfo": { "name": "claude-code", "version": "2.1" },
                    // Forged by the client: stripped by the gatekeeper.
                    "io.bastionvault/confirmation": { "by": "operator", "at": 1, "mfa": false },
                },
            },
        }))
        .unwrap();
        let server = server.clone();
        tokio::task::spawn_blocking(move || {
            let conn = bv_mcp::local::ConnInfo {
                transport: bv_mcp::pairing::Transport::Stdio,
                peer_uid: None,
                preauthenticated: None,
            };
            server.handle_message(&conn, &message).unwrap()
        })
        .await
        .unwrap()
    }

    /// The operator is shown every action, one per line, and the warning
    /// that the screenshot goes back unreviewed; a denied call never reaches
    /// the vault or the worker, and an approved one returns the image.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_gatekeeper_shows_the_actions_and_a_denial_runs_nothing() {
        let worker = install(Mode::Desktop);
        let rig = Rig::new("rdp_act_gatekeeper").await;
        let operator = Arc::new(Operator { allow: Mutex::new(false), shown: Mutex::new(Vec::new()) });
        let link = InProcessLink {
            core: rig.core.clone(),
            operator: rig.op.clone(),
            guard: Arc::new(bv_mcp::request_state::SingleUseGuard::new()),
            rt: tokio::runtime::Handle::current(),
        };
        let server = Arc::new(bv_mcp::local::LocalServer::new(
            Box::new(link),
            Box::new(OperatorAt(operator.clone())),
            bv_mcp::pairing::PairingStore::at(rig.audit_dir.join("pairings").join("mcp-pairings.json")),
        ));
        let actions = json!([{ "type": "type", "text": TYPED }, { "type": "key", "keys": "enter" }]);

        let denied = assistant_call(&server, 1, rdp_args(actions.clone())).await;
        assert_eq!(code(&denied), "mcp_confirmation_denied", "{denied}");
        assert_eq!(worker.seen.lock().unwrap().calls, 0, "a denied call never reaches the worker");
        let detail = operator.shown.lock().unwrap()[0].clone();
        assert!(detail.contains("Protocol:  rdp") && detail.contains("Actions:   2"), "{detail}");
        assert!(
            detail.contains(&format!("1. type (17 chars): {TYPED}")) && detail.contains("2. key enter"),
            "{detail}"
        );
        assert!(detail.contains("without further review"), "{detail}");

        *operator.allow.lock().unwrap() = true;
        let answer = assistant_call(&server, 2, rdp_args(actions)).await;
        assert_eq!(answer["result"]["content"][1]["type"], json!("image"), "{answer}");
        assert_eq!(worker.seen.lock().unwrap().calls, 1);
    }

    /// A worker that never answers is ended at the RDP call timeout.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_rdp_act_times_out() {
        install(Mode::Hang);
        let rig = Rig::new("rdp_act_timeout").await;
        rig.install_env(BrokeredSessionSettings { rdp_call_timeout_secs: 1, ..enabled_settings() });
        let answer = rig.call(rdp_args(json!([]))).await;
        assert_eq!(code(&answer), "mcp_session_timeout", "{answer}");
        let aborted = events(&rig.audit_log, "connect.agent.aborted");
        assert_eq!(aborted.last().unwrap()["cause"], json!("timeout"));
    }

    // ── the bastion leg (§7.7) ──────────────────────────────────────────
    //
    // What is simulated: the Rustion engine's logical surface. `rustion/` is
    // remounted with `SimRustion`, which answers `policy/effective`,
    // `v2/session/open` and `session/kill` from a script and records every
    // body. The real engine's open (envelope, `rdp_agent` capability, echo
    // and kill) is tested against an HTTPS stand-in in bv-engine-rustion.

    const LISTENER_PIN: &str = "abababababababababababababababababababababababababababababababab";
    const TICKET: &str = "tkt_0123456789abcdef0123456789abcdef";

    #[derive(Default)]
    struct SimState {
        /// What `policy/effective` answers.
        policy: Value,
        /// What `v2/session/open` answers: data, or an error text.
        open: Option<Result<Value, String>>,
        opens: Vec<serde_json::Map<String, Value>>,
        kills: Vec<serde_json::Map<String, Value>>,
    }

    #[derive(Clone, Default)]
    struct SimRustion(Arc<Mutex<SimState>>);

    #[maybe_async::maybe_async]
    impl crate::logical::Backend for SimRustion {
        fn init(&mut self) -> Result<(), crate::errors::RvError> {
            Ok(())
        }

        fn setup(&self, _key: &str) -> Result<(), crate::errors::RvError> {
            Ok(())
        }

        fn cleanup(&self) -> Result<(), crate::errors::RvError> {
            Ok(())
        }

        fn get_unauth_paths(&self) -> Option<Arc<Vec<String>>> {
            None
        }

        fn get_root_paths(&self) -> Option<Arc<Vec<String>>> {
            None
        }

        fn get_ctx(&self) -> Option<Arc<crate::context::Context>> {
            None
        }

        fn secret(&self, _key: &str) -> Option<&Arc<crate::logical::secret::Secret>> {
            None
        }

        async fn handle_request(
            &self,
            req: &mut crate::logical::Request,
        ) -> Result<Option<crate::logical::Response>, crate::errors::RvError> {
            let body = req.body.clone().unwrap_or_default();
            let mut state = self.0.lock().unwrap();
            let data = |v: &Value| -> Result<Option<crate::logical::Response>, crate::errors::RvError> {
                Ok(Some(crate::logical::Response::data_response(v.as_object().cloned())))
            };
            match req.path.trim_matches('/') {
                "policy/effective" => data(&state.policy.clone()),
                "v2/session/open" => {
                    state.opens.push(body);
                    match state.open.clone() {
                        Some(Ok(answer)) => data(&answer),
                        Some(Err(text)) => Err(crate::errors::RvError::ErrResponseStatus(409, text)),
                        None => Err(crate::errors::RvError::ErrResponseStatus(503, "bastion_unavailable: none".into())),
                    }
                }
                "session/kill" => {
                    state.kills.push(body);
                    Ok(None)
                }
                other => Err(crate::errors::RvError::ErrResponseStatus(404, format!("sim: no route {other}"))),
            }
        }
    }

    fn granted() -> Value {
        json!({
            "kind": "rdp-agent", "ticket": TICKET, "session_id": "s-1", "correlation_id": "c-1",
            "bastion_id": "rt_1", "bastion_name": "bastion-1", "recording_id": "rec_1",
            "rdp_dial_host": "127.0.0.1", "rdp_dial_port": 3390, "rdp_tls_pin_sha256": LISTENER_PIN,
            "credential_kind": "rdp-password",
        })
    }

    /// Replace the Rustion engine with the simulation; `rustion-required`.
    async fn simulate_rustion(rig: &Rig, name: &str) -> SimRustion {
        let sim = SimRustion::default();
        sim.0.lock().unwrap().policy = json!({ "transport": "rustion-required", "bastions": ["rt_1"] });
        sim.0.lock().unwrap().open = Some(Ok(granted()));
        let factory = sim.clone();
        let logical_type = format!("rustion-sim-{name}");
        let new_backend = move |_ctx: Arc<dyn VaultCtx>| {
            Ok::<_, crate::errors::RvError>(Arc::new(factory.clone()) as Arc<dyn crate::logical::Backend>)
        };
        rig.core.add_logical_backend(&logical_type, Arc::new(new_backend)).unwrap();
        crate::test_utils::test_delete_api(rig.core.as_ref(), &rig.root, "sys/mounts/rustion", true, None)
            .await
            .unwrap();
        crate::test_utils::test_mount_api(rig.core.as_ref(), &rig.root, &logical_type, "rustion").await;
        sim
    }

    /// The bastion leg end to end: the transport is checked, the password
    /// is sealed for the bastion (never released to the worker), the worker
    /// gets the bastion listener, its pin and the ticket -- never the
    /// target's address -- and the records say `bastion` and name the
    /// recording. The ticket and the password are in no answer or log line.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_rdp_act_through_a_bastion() {
        let worker = install(Mode::Desktop);
        let rig = Rig::new("rdp_act_bastion").await;
        let sim = simulate_rustion(&rig, "happy").await;
        let answer = rig.call(rdp_args(json!([{ "type": "type", "text": TYPED }]))).await;
        assert!(answer["error"].is_null(), "{answer}");
        let session_id = answer["result"]["structuredContent"]["session_id"].as_str().unwrap().to_string();

        {
            let seen = worker.seen.lock().unwrap();
            assert_eq!((seen.calls, seen.route.as_str()), (1, "bastion"));
            assert_eq!(seen.endpoint, "127.0.0.1:3390", "the bastion's listener, never the target's address");
            assert_eq!(seen.server_name, "127.0.0.1");
            assert_eq!(seen.pin.as_deref(), Some(LISTENER_PIN));
            assert_eq!(seen.ticket.as_deref(), Some(TICKET));
            assert_eq!(seen.released, None, "no credential is released on the bastion leg");
        }
        {
            let state = sim.0.lock().unwrap();
            assert_eq!(state.opens.len(), 1);
            let open = &state.opens[0];
            assert_eq!(open["kind"], json!("rdp-agent"));
            assert_eq!(open["agent_session_id"], json!(session_id));
            assert_eq!((open["resource_name"].clone(), open["profile_id"].clone()), (json!("win-01"), json!("p_rdp")));
            assert_eq!((open["target_host"].clone(), open["target_port"].clone()), (json!("win.test"), json!(3389)));
            assert_eq!(open["credential_kind"], json!("rdp-password"));
            assert_eq!(open["credential_username"], json!("CORP\\svc"));
            assert!(
                !Value::Object(open.clone()).to_string().contains(TYPED),
                "the typed text is never sealed for the bastion"
            );
            assert!(state.kills.is_empty(), "a completed call leaves the bastion to close its session");
        }

        let store = TranscriptStore::from_ctx(rig.core.as_ref()).unwrap();
        let ids = store.list().await.unwrap();
        let t = store.read(&ids[0]).await.unwrap().unwrap();
        let TranscriptBody::Rdp(rdp) = &t.body else { panic!("an rdp transcript") };
        assert_eq!((rdp.route.as_str(), rdp.login.as_str()), ("bastion", "rustion-ticket"));
        assert_eq!((rdp.target.as_str(), rdp.security.as_deref()), ("127.0.0.1:3390", Some("rustion-tls")));

        let acts = events(&rig.audit_log, "connect.agent.rdp.act");
        assert_eq!(acts.len(), 1, "{acts:?}");
        let e = &acts[0];
        assert_eq!((e["route"].clone(), e["login"].clone()), (json!("bastion"), json!("rustion-ticket")));
        let b = &e["bastion"];
        assert_eq!((b["bastion_id"].clone(), b["session_id"].clone()), (json!("rt_1"), json!("s-1")));
        assert_eq!((b["recording_id"].clone(), b["route"].clone()), (json!("rec_1"), json!("rustion-required")));
        assert_eq!(b["listener_tls_pin_sha256"], json!(format!("sha256:{LISTENER_PIN}")));
        assert_eq!(b["outcome"], json!("completed"));
        let raw = std::fs::read_to_string(&rig.audit_log).unwrap();
        for secret in [TICKET, PASSWORD, TYPED] {
            assert!(!raw.contains(secret), "the audit log never holds {secret}");
        }
        for secret in [TICKET, PASSWORD] {
            assert!(!answer.to_string().contains(secret), "the answer never holds {secret}");
        }
    }

    /// The bastion leg's refusals: an answer without a TLS pin or a listener
    /// is `mcp_session_bastion_pin_missing`, one without the kind echo is
    /// refused; each opened session is killed, and the worker -- which would
    /// otherwise dial something -- is never asked. A bastion that cannot run
    /// the call refuses too. Nothing is ever dialed direct.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_rdp_bastion_refusals_never_dial_direct() {
        let worker = install(Mode::Desktop);
        let rig = Rig::new("rdp_act_bastion_refusals").await;
        let sim = simulate_rustion(&rig, "refusals").await;
        let cases: Vec<(Result<Value, String>, &str, bool)> = vec![
            (
                Ok({
                    let mut g = granted();
                    g["rdp_tls_pin_sha256"] = json!("");
                    g
                }),
                "mcp_session_bastion_pin_missing",
                true,
            ),
            (
                Ok({
                    let mut g = granted();
                    g["rdp_tls_pin_sha256"] = json!("abcd");
                    g
                }),
                "mcp_session_bastion_pin_missing",
                true,
            ),
            (
                Ok({
                    let mut g = granted();
                    g["rdp_dial_port"] = json!(0);
                    g
                }),
                "mcp_session_bastion_pin_missing",
                true,
            ),
            (
                Ok({
                    let mut g = granted();
                    g.as_object_mut().unwrap().remove("kind");
                    g
                }),
                "mcp_session_requires_bastion",
                true,
            ),
            (
                Ok({
                    let mut g = granted();
                    g["kind"] = json!("interactive");
                    g
                }),
                "mcp_session_requires_bastion",
                true,
            ),
            (Err("rdp_agent_unsupported: no candidate bastion".into()), "mcp_session_requires_bastion", false),
            (Err("rdp_agent_listener_unpinned: no candidate bastion".into()), "mcp_session_bastion_pin_missing", false),
        ];
        for (answer, expected, killed) in cases {
            let kills_before = sim.0.lock().unwrap().kills.len();
            sim.0.lock().unwrap().open = Some(answer.clone());
            let got = rig.call(rdp_args(json!([]))).await;
            assert_eq!(code(&got), expected, "{answer:?}: {got}");
            assert!(!got.to_string().contains(TICKET), "the ticket is never in an answer");
            let kills = sim.0.lock().unwrap().kills.clone();
            assert_eq!(kills.len() - kills_before, usize::from(killed), "{answer:?}");
            if killed {
                assert_eq!(kills.last().unwrap()["session_id"], json!("s-1"));
            }
        }
        assert_eq!(worker.seen.lock().unwrap().calls, 0, "no refused bastion call reached the worker");
        let reasons: Vec<Value> =
            events(&rig.audit_log, "connect.agent.refused").into_iter().map(|e| e["reason"].clone()).collect();
        assert!(reasons.contains(&json!("mcp_session_bastion_pin_missing")), "{reasons:?}");
        assert!(reasons.contains(&json!("mcp_session_requires_bastion")), "{reasons:?}");
    }

    /// A worker failure on the bastion leg ends the bastion session through
    /// the control plane, and the refusal record carries the bastion block.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_rdp_bastion_worker_refusal_kills_the_session() {
        install(Mode::RefuseNla);
        let rig = Rig::new("rdp_act_bastion_worker_refusal").await;
        let sim = simulate_rustion(&rig, "worker_refusal").await;
        let answer = rig.call(rdp_args(json!([]))).await;
        assert_eq!(code(&answer), "mcp_rdp_refused", "{answer}");
        assert_eq!(sim.0.lock().unwrap().kills.len(), 1, "the bastion session was ended");
        let refused = events(&rig.audit_log, "connect.agent.refused");
        let last = refused.last().unwrap();
        assert_eq!(last["bastion"]["session_id"], json!("s-1"), "{last}");
        assert_eq!(last["bastion"]["outcome"], json!("refused"));
    }

    /// Step 7 before step 6: on a gated profile, a transport policy the
    /// vault cannot follow is refused before the operator is asked for MFA;
    /// a bastion route without the operator's ticket is refused at MFA,
    /// before the bastion is asked for anything.
    #[tokio::test(flavor = "multi_thread")]
    async fn test_rdp_bastion_route_is_checked_before_mfa() {
        let worker = install(Mode::Desktop);
        let rig = Rig::new("rdp_act_bastion_mfa_order").await;
        let sim = simulate_rustion(&rig, "mfa_order").await;
        let mut gated = Rig::default_profile();
        gated["require_mfa"] = json!(true);
        rig.write_profile(gated, "win.test").await.unwrap();

        sim.0.lock().unwrap().policy = json!({ "transport": "via-carrier-pigeon" });
        assert_eq!(code(&rig.call(rdp_args(json!([]))).await), "mcp_session_requires_bastion");
        sim.0.lock().unwrap().policy = json!({ "transport": "rustion-required" });
        assert_eq!(code(&rig.call(rdp_args(json!([]))).await), "mcp_session_mfa_required");
        assert!(sim.0.lock().unwrap().opens.is_empty(), "the bastion was never asked");
        assert_eq!(worker.seen.lock().unwrap().calls, 0);
    }
}
