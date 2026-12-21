use chrono::TimeZone;
use serde_json::{json, Map, Value};

use super::*;

fn fields(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}

fn status(e: RvError) -> (u16, String) {
    match e {
        RvError::ErrResponseStatus(s, m) => (s, m),
        other => panic!("expected a status error, got {other:?}"),
    }
}

const RESTRICT_HCL: &str = r#"
sharing_rule "prod-restricted" {
  match {
    path = "secret/data/prod/*"
  }
  share            = "restrict"
  allowed_grantees = ["group:SRE", "entity:3f1c"]
  max_capabilities = ["read", "list"]
  max_ttl          = "72h"
  description      = "prod to SRE only"
}
"#;

#[test]
fn an_hcl_rule_parses_normalizes_and_round_trips() {
    let rule = parse_rule("prod-restricted", "", &fields(json!({ "rule": RESTRICT_HCL }))).unwrap();
    assert_eq!(rule.v, SHARING_RULE_VERSION);
    assert_eq!(rule.matcher.path, "secret/data/prod/*");
    assert_eq!(rule.share, ShareEffect::Restrict);
    assert_eq!(rule.allowed_grantees, ["entity:3f1c", "group_user:sre"]);
    assert_eq!(rule.max_capabilities, ["list", "read"]);
    assert_eq!(rule.max_ttl_secs, Some(72 * 3600));
    assert!(rule.require_expiry, "max_ttl implies require_expiry");
    // The canonical HCL parses back to the same rule.
    let again = parse_rule("prod-restricted", "", &fields(json!({ "rule": rule.to_hcl() }))).unwrap();
    assert_eq!(again, rule);
    assert_eq!(rule.to_json()["max_ttl"], "72h");
}

#[test]
fn json_text_and_api_fields_parse_to_the_same_rule() {
    let doc = json!({ "match": { "path": "secret/data/prod/*" }, "share": "deny" });
    let from_text = parse_rule("p", "", &fields(json!({ "rule": doc.to_string() }))).unwrap();
    let from_fields = parse_rule("p", "", &fields(doc)).unwrap();
    let shorthand = parse_rule("p", "", &fields(json!({ "path": "secret/data/prod/*", "share": "deny" }))).unwrap();
    assert_eq!(from_text, from_fields);
    assert_eq!(from_fields, shorthand);
}

#[test]
fn malformed_rules_are_refused_with_a_400_naming_the_problem() {
    let cases: Vec<(Value, &str)> = vec![
        (json!({ "path": "secret/*" }), "use \"deny\""),
        (json!({ "share": "deny" }), "match.path is required"),
        (json!({ "path": "secret/*", "share": "block" }), "use \"deny\""),
        (json!({ "path": "/secret/*", "share": "deny" }), "leading"),
        (json!({ "path": "secret/*/x", "share": "deny" }), "only at the end"),
        (json!({ "path": "secret/+*", "share": "deny" }), "'+*'"),
        (json!({ "path": "secret/../x", "share": "deny" }), "'..'"),
        (json!({ "path": "secret//x", "share": "deny" }), "empty"),
        (json!({ "path": "secret/*", "share": "restrict" }), "restricts nothing"),
        (json!({ "path": "secret/*", "share": "deny", "require_expiry": true }), "`restrict` only"),
        (json!({ "path": "secret/*", "share": "allow", "max_ttl": "1h" }), "`restrict` only"),
        (json!({ "path": "secret/*", "share": "restrict", "max_ttl": "soon" }), "max_ttl"),
        (json!({ "path": "secret/*", "share": "restrict", "max_ttl": "0s" }), "at least one second"),
        (json!({ "path": "secret/*", "share": "restrict", "allowed_grantees": ["sre"] }), "entity:<id>"),
        (json!({ "path": "secret/*", "share": "restrict", "allowed_grantees": ["team:x"] }), "unknown kind"),
        (json!({ "path": "secret/*", "share": "restrict", "max_capabilities": ["share"] }), "not a share capability"),
        (json!({ "path": "secret/*", "share": "deny", "tags": ["x"] }), "unknown field"),
        (json!({ "match": { "path": "secret/*", "tags": ["pci"] }, "share": "deny" }), "unknown field"),
        (json!({ "match": { "path": "a/*" }, "path": "a/*", "share": "deny" }), "not both"),
        (json!({ "name": "other", "path": "a/*", "share": "deny" }), "route names"),
        (json!({ "rule": "path \"a\" {}" }), "expected `sharing_rule`"),
        (json!({ "rule": "sharing_rule \"x\" { share = \"deny\" }" }), "route names"),
        (json!({ "rule": "sharing_rule { share = \"deny\" }" }), "exactly one label"),
        (json!({ "rule": "sharing_rule \"x\" {}\nsharing_rule \"y\" {}" }), "exactly one"),
        (
            json!({ "rule": "sharing_rule \"p\" {\n  tags {\n    a = \"b\"\n  }\n  share = \"deny\"\n}" }),
            "unexpected block",
        ),
        (json!({ "rule": "sharing_rule \"p\" {}", "share": "deny" }), "not both"),
    ];
    for (body, want) in cases {
        let err = parse_rule("p", "", &fields(body.clone())).expect_err(&body.to_string());
        let (code, msg) = status(err);
        assert_eq!(code, 400, "{body}: {msg}");
        assert!(msg.contains(want), "{body}: {msg}");
    }
    assert!(validate_name("Bad Name").is_err());
    assert!(validate_name("-x").is_err());
    assert_eq!(validate_name(" Prod.Deny_1 ").unwrap(), "prod.deny_1");
}

/// A rule written inside a namespace names that namespace's paths only, as
/// policies do (`refuse_cross_namespace_paths`).
#[test]
fn a_namespace_rule_is_confined_to_its_namespace() {
    let ok = parse_rule("r", "dti/esi", &fields(json!({ "path": "dti/esi/secret/*", "share": "deny" }))).unwrap();
    assert_eq!(ok.namespace, "dti/esi");
    for outside in ["secret/*", "dti/other/secret/*", "dti/esisecret/*", "*"] {
        let err = parse_rule("r", "dti/esi", &fields(json!({ "path": outside, "share": "deny" }))).unwrap_err();
        assert!(status(err).1.contains("must name a path under dti/esi/"), "{outside}");
    }
    // The root may write a rule over every namespace.
    assert!(parse_rule("r", "", &fields(json!({ "path": "*", "share": "deny" }))).is_ok());
}

#[test]
fn the_matcher_is_the_policy_glob() {
    assert!(pattern_matches("secret/data/prod/*", "secret/data/prod/db"));
    assert!(pattern_matches("secret/data/prod/*", "secret/data/prod/a/b"));
    assert!(!pattern_matches("secret/data/prod/*", "secret/data/production"));
    assert!(pattern_matches("secret/data/prod*", "secret/data/production"));
    assert!(pattern_matches("secret/data/prod/db", "secret/data/prod/db"));
    assert!(!pattern_matches("secret/data/prod/db", "secret/data/prod/db2"));
    assert!(pattern_matches("secret/+/prod/*", "secret/metadata/prod/db"));
    assert!(!pattern_matches("secret/+/prod/*", "secret/prod/db"));
    assert!(pattern_matches("resources/secrets/db1/", "resources/secrets/db1/"));
    assert!(pattern_matches("*", "dti/secret/data/x"));
    assert!(pattern_reaches("secret/data/prod/*", "secret/"));
    assert!(pattern_reaches("*", "secret/"));
    assert!(!pattern_reaches("kv/*", "secret/"));
    assert!(pattern_covers("secret/*", "secret/"));
    assert!(pattern_covers("*", "secret/"));
    assert!(!pattern_covers("secret/data/prod/*", "secret/"));
    assert!(!pattern_covers("secret/+/*", "secret/"));
}

fn rule(name: &str, ns: &str, path: &str, share: ShareEffect) -> SharingRule {
    SharingRule {
        v: SHARING_RULE_VERSION,
        name: name.into(),
        namespace: ns.into(),
        matcher: RuleMatch { path: path.into() },
        share,
        allowed_grantees: vec![],
        max_capabilities: vec![],
        require_expiry: false,
        max_ttl_secs: None,
        deny_external_static: false,
        max_external_uses: None,
        description: String::new(),
        updated_at: String::new(),
        updated_by: String::new(),
    }
}

/// The paths a kv-v2 secret `prod/db` on `secret/` is matched with.
fn kv_forms(prefix: &str) -> Vec<String> {
    vec![
        format!("{prefix}secret/prod/db"),
        format!("{prefix}secret/data/prod/db"),
        format!("{prefix}secret/metadata/prod/db"),
    ]
}

/// Every kv-v2 alias form a rule may be written with reaches the secret.
#[test]
fn every_kv_v2_alias_form_matches_the_secret() {
    for path in ["secret/prod/*", "secret/data/prod/*", "secret/metadata/prod/*", "secret/+/prod/db"] {
        let v = evaluate(&[rule("d", "", path, ShareEffect::Deny)], &kv_forms(""), None);
        assert_eq!(v.shareable(), "no", "{path}");
    }
    let v = evaluate(&[rule("d", "", "secret/other/*", ShareEffect::Deny)], &kv_forms(""), None);
    assert_eq!(v.shareable(), "yes");
    // Namespace-qualified forms: only a namespace-qualified rule matches.
    let ns_forms = kv_forms("dti/");
    assert_eq!(evaluate(&[rule("d", "", "secret/prod/*", ShareEffect::Deny)], &ns_forms, None).shareable(), "yes");
    assert_eq!(evaluate(&[rule("d", "dti", "dti/secret/*", ShareEffect::Deny)], &ns_forms, None).shareable(), "no");
}

/// Deny always wins: over `allow`, wherever either sits.
#[test]
fn deny_wins_over_allow_and_restrict() {
    let rules = [
        rule("open", "", "secret/data/prod/db", ShareEffect::Allow),
        rule("closed", "", "secret/*", ShareEffect::Deny),
        SharingRule { max_capabilities: vec!["read".into()], ..rule("r", "", "secret/*", ShareEffect::Restrict) },
    ];
    let v = evaluate(&rules, &kv_forms(""), None);
    assert_eq!(v.shareable(), "no");
    assert_eq!(v.denied_by.as_ref().map(|r| r.name.as_str()), Some("closed"));
    assert_eq!(v.matched.len(), 3);
    let (code, msg) = status(v.refuse_grant("secret/prod/db").unwrap_err());
    assert_eq!(code, 403);
    assert!(msg.contains("sharing rule closed") && msg.contains("root and owners included"), "{msg}");
    // `allow` alone is neutral.
    let v = evaluate(&rules[..1], &kv_forms(""), None);
    assert_eq!((v.shareable(), v.ceiling.is_none()), ("yes", true));
    assert!(v.refuse_grant("x").is_ok());
}

#[test]
fn a_lock_refuses_before_any_rule() {
    let lock = SharingLock {
        v: SHARING_LOCK_VERSION,
        target_kind: "kv-secret".into(),
        target_path: "secret/prod/db".into(),
        locked_by: "e1".into(),
        locked_at: "2026-12-09T00:00:00Z".into(),
        reason: "audit hold".into(),
    };
    let v = evaluate(&[rule("open", "", "secret/*", ShareEffect::Allow)], &kv_forms(""), Some(lock));
    assert_eq!(v.shareable(), "no");
    let msg = status(v.refuse_grant("secret/prod/db").unwrap_err()).1;
    assert!(msg.contains("locked") && msg.contains("audit hold") && msg.contains("unlock"), "{msg}");
    let json = v.to_json();
    assert_eq!(json["locked"], true);
    assert_eq!(json["refused_by"]["kind"], "lock");
}

/// `restrict` rules accumulate: lists intersect, the smallest `max_ttl` and
/// any `require_expiry` win, from every namespace of the chain.
#[test]
fn restrict_ceilings_accumulate() {
    let parent = SharingRule {
        allowed_grantees: vec!["group_user:sre".into(), "group_user:ops".into()],
        max_capabilities: vec!["read".into(), "list".into(), "update".into()],
        max_ttl_secs: Some(7 * 24 * 3600),
        require_expiry: true,
        ..rule("parent", "", "*", ShareEffect::Restrict)
    };
    let child = SharingRule {
        allowed_grantees: vec!["group_user:sre".into()],
        max_capabilities: vec!["read".into(), "delete".into()],
        max_ttl_secs: Some(72 * 3600),
        require_expiry: true,
        ..rule("child", "dti", "dti/secret/*", ShareEffect::Restrict)
    };
    let caps_only =
        SharingRule { max_capabilities: vec!["read".into()], ..rule("caps", "dti", "dti/*", ShareEffect::Restrict) };
    let v = evaluate(&[parent, child, caps_only], &kv_forms("dti/"), None);
    assert_eq!(v.shareable(), "restricted");
    let c = v.ceiling.clone().unwrap();
    assert_eq!(c.rules, ["parent", "dti/child", "dti/caps"]);
    assert_eq!(c.allowed_grantees.unwrap().into_iter().collect::<Vec<_>>(), ["group_user:sre"]);
    assert_eq!(c.max_capabilities.unwrap().into_iter().collect::<Vec<_>>(), ["read"]);
    assert_eq!((c.require_expiry, c.max_ttl_secs), (true, Some(72 * 3600)));
}

#[test]
fn the_ceiling_checks_grantee_capabilities_and_expiry() {
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
    let ceiling = Ceiling {
        rules: vec!["prod".into()],
        allowed_grantees: Some(["group_user:sre".to_string()].into_iter().collect()),
        max_capabilities: Some(["read".to_string(), "list".to_string()].into_iter().collect()),
        require_expiry: true,
        max_ttl_secs: Some(72 * 3600),
        ..Default::default()
    };
    let sre = vec!["group_user:sre".to_string()];
    let read = vec!["read".to_string()];
    assert!(ceiling.check(&sre, &read, "2026-12-11T12:00:00Z", now).is_ok());
    let refused = |r: Result<(), RvError>| status(r.unwrap_err());
    let (code, msg) = refused(ceiling.check(&["entity:bob".into()], &read, "2026-12-10T00:00:00Z", now));
    assert_eq!(code, 403);
    assert!(msg.contains("group_user:sre only") && msg.contains("entity:bob"), "{msg}");
    // Either the requested or the re-pointed grantee may be the listed one.
    assert!(ceiling.check(&["entity:x".into(), "group_user:sre".into()], &read, "2026-12-10T00:00:00Z", now).is_ok());
    let msg = refused(ceiling.check(&sre, &["read".into(), "update".into()], "2026-12-10T00:00:00Z", now)).1;
    assert!(msg.contains("refused: update"), "{msg}");
    let msg = refused(ceiling.check(&sre, &read, "", now)).1;
    assert!(msg.contains("require an expiry"), "{msg}");
    let msg = refused(ceiling.check(&sre, &read, "2026-12-13T12:00:01Z", now)).1;
    assert!(msg.contains("72h"), "{msg}");
    assert_eq!(refused(ceiling.check(&sre, &read, "tomorrow", now)).0, 400);
    // An empty intersection admits nobody, with the reason said.
    let nobody = Ceiling { allowed_grantees: Some(Default::default()), ..Default::default() };
    assert!(refused(nobody.check(&sre, &read, "", now)).1.contains("do not intersect"));
}

/// An asset group's verdict carries its members' locks, denies and ceilings.
#[test]
fn a_member_refusal_or_ceiling_reaches_its_asset_group() {
    let mut group = evaluate(&[], &["resource-group/groups/g".into()], None);
    assert_eq!(group.shareable(), "yes");
    let restricted =
        SharingRule { max_capabilities: vec!["read".into()], ..rule("r", "", "secret/*", ShareEffect::Restrict) };
    group.absorb_member("secret/prod/db", evaluate(&[restricted], &kv_forms(""), None));
    assert_eq!(group.shareable(), "restricted");
    group.absorb_member(
        "secret/prod/db",
        evaluate(&[rule("d", "", "secret/*", ShareEffect::Deny)], &kv_forms(""), None),
    );
    assert_eq!(group.shareable(), "no");
    let msg = status(group.refuse_grant("asset group g").unwrap_err()).1;
    assert!(msg.contains("through its member secret/prod/db"), "{msg}");
    assert_eq!(group.to_json()["refused_by"]["member"], "secret/prod/db");
    assert_eq!(group.to_json()["locked"], false);
}

#[test]
fn the_namespace_chain_runs_root_first() {
    assert_eq!(namespace_chain(""), [""]);
    assert_eq!(namespace_chain("dti/esi/"), ["", "dti", "dti/esi"]);
    assert_eq!(ns_key_prefix(""), "root/");
    assert!(ns_key_prefix("dti").starts_with("ns/"));
    assert_ne!(ns_key_prefix("dti"), ns_key_prefix("dti/esi"));
}

#[test]
fn a_stored_rule_of_another_version_is_an_error_not_a_skip() {
    let mut r = rule("x", "", "a/*", ShareEffect::Deny);
    assert_eq!(decode_rule("k", &serde_json::to_vec(&r).unwrap()).unwrap(), r);
    r.v = SHARING_RULE_VERSION_EXTERNAL;
    assert_eq!(decode_rule("k", &serde_json::to_vec(&r).unwrap()).unwrap(), r);
    r.v = 3;
    let err = decode_rule("k", &serde_json::to_vec(&r).unwrap()).unwrap_err().to_string();
    assert!(err.contains("version 3"), "{err}");
    assert!(decode_rule("k", b"{not json").is_err());
}

/// A version-1 record written before T613 still reads, with no third-party
/// constraint; a rule without one is still written as version 1.
#[test]
fn an_old_rule_record_reads_and_plain_rules_stay_version_1() {
    let old = br#"{"v":1,"name":"p","namespace":"","match":{"path":"secret/*"},"share":"restrict",
        "allowed_grantees":[],"max_capabilities":["read"],"require_expiry":false,"max_ttl_secs":null,
        "description":"","updated_at":"","updated_by":""}"#;
    let r = decode_rule("k", old).unwrap();
    assert!(!r.deny_external_static && r.max_external_uses.is_none());
    let plain = parse_rule("p", "", &fields(json!({ "path": "a/*", "share": "restrict", "require_expiry": true })));
    let plain = plain.unwrap();
    assert_eq!(plain.v, SHARING_RULE_VERSION);
    let stored = serde_json::to_value(&plain).unwrap();
    assert!(stored.get("deny_external_static").is_none() && stored.get("max_external_uses").is_none());
}

/// T613: a rule can forbid static third-party shares and cap their reveals;
/// it is written as version 2 and the ceiling keeps the tightest values.
#[test]
fn third_party_constraints_parse_accumulate_and_round_trip() {
    let hcl = "sharing_rule \"ext\" {\n  match {\n    path = \"secret/*\"\n  }\n  share = \"restrict\"\n  \
               deny_external_static = true\n  max_external_uses = 5\n}\n";
    let r = parse_rule("ext", "", &fields(json!({ "rule": hcl }))).unwrap();
    assert_eq!(r.v, SHARING_RULE_VERSION_EXTERNAL);
    assert!(r.deny_external_static && r.max_external_uses == Some(5));
    assert_eq!(parse_rule("ext", "", &fields(json!({ "rule": r.to_hcl() }))).unwrap(), r);
    assert_eq!(r.to_json()["max_external_uses"], 5);
    let tighter = SharingRule { max_external_uses: Some(2), ..rule("cap", "", "secret/*", ShareEffect::Restrict) };
    let verdict = evaluate(&[r, tighter], &["secret/db".into()], None);
    let ceiling = verdict.ceiling.unwrap();
    assert_eq!(ceiling.deny_external_static_by, ["ext"]);
    assert_eq!(ceiling.max_external_uses, Some(2));
    // An in-vault share is not bound by the third-party constraints.
    let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
    assert!(ceiling.check(&["entity:x".into()], &["read".into()], "", now).is_ok());
    let cases: Vec<(Value, &str)> = vec![
        (json!({ "path": "a/*", "share": "restrict", "max_external_uses": 0 }), "between 1 and 100"),
        (json!({ "path": "a/*", "share": "restrict", "max_external_uses": 101 }), "between 1 and 100"),
        (json!({ "path": "a/*", "share": "restrict", "max_external_uses": "3" }), "invalid type"),
        (json!({ "path": "a/*", "share": "deny", "deny_external_static": true }), "`restrict` only"),
        (json!({ "path": "a/*", "share": "allow", "max_external_uses": 3 }), "`restrict` only"),
    ];
    for (body, want) in cases {
        let (code, msg) = status(parse_rule("p", "", &fields(body.clone())).expect_err(&body.to_string()));
        assert_eq!(code, 400, "{body}: {msg}");
        assert!(msg.contains(want), "{body}: {msg}");
    }
}

#[test]
fn hcl_rendering_escapes_templates() {
    let r = SharingRule { description: "costs ${x} and %{y}".into(), ..rule("x", "", "a/*", ShareEffect::Deny) };
    let back = parse_rule("x", "", &fields(json!({ "rule": r.to_hcl() }))).unwrap();
    assert_eq!(back.description, "costs ${x} and %{y}");
    assert_eq!(format_ttl(90 * 60), "90m");
    assert_eq!(format_ttl(45), "45s");
    assert_eq!(grantee_key("group_user", "SRE"), "group_user:sre");
    assert_eq!(grantee_key("", "abc"), "entity:abc");
}
