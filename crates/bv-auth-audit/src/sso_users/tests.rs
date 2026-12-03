use std::{
    any::Any,
    collections::BTreeMap,
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    task::{Context, Poll, Waker},
};

use super::*;

/// In-memory `Storage`; `fail_puts` makes every write fail.
#[derive(Default)]
struct MemStorage {
    map: Mutex<BTreeMap<String, Vec<u8>>>,
    fail_puts: AtomicBool,
}

#[async_trait::async_trait]
impl Storage for MemStorage {
    async fn list(&self, prefix: &str) -> Result<Vec<String>, RvError> {
        let map = self.map.lock().unwrap();
        let mut out: Vec<String> = Vec::new();
        for key in map.keys().filter(|k| k.starts_with(prefix)) {
            let rest = &key[prefix.len()..];
            let child = match rest.find('/') {
                Some(i) => rest[..=i].to_string(),
                None => rest.to_string(),
            };
            if !out.contains(&child) {
                out.push(child);
            }
        }
        Ok(out)
    }
    async fn get(&self, key: &str) -> Result<Option<StorageEntry>, RvError> {
        Ok(self.map.lock().unwrap().get(key).map(|v| StorageEntry { key: key.to_string(), value: v.clone() }))
    }
    async fn put(&self, entry: &StorageEntry) -> Result<(), RvError> {
        if self.fail_puts.load(Ordering::SeqCst) {
            return Err(RvError::ErrString("injected storage failure".into()));
        }
        self.map.lock().unwrap().insert(entry.key.clone(), entry.value.clone());
        Ok(())
    }
    async fn delete(&self, key: &str) -> Result<(), RvError> {
        self.map.lock().unwrap().remove(key);
        Ok(())
    }
    async fn lock(&self, _lock_name: &str) -> Result<Box<dyn Any + Send>, RvError> {
        Ok(Box::new(true))
    }
}

/// The in-memory storage never pends, so a no-op waker suffices.
fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn store() -> (Arc<MemStorage>, SsoUserStore) {
    let mem = Arc::new(MemStorage::default());
    (mem.clone(), SsoUserStore::from_storage(mem))
}

fn login(username: &str, email: Option<&str>) -> SsoLogin {
    SsoLogin::new("oidc/", "oidc", username, "default", "sub-123", email).unwrap()
}

#[test]
fn first_login_creates_the_record() {
    let (_, store) = store();
    let rec = block_on(store.record_login(&login("felipe.quintella@fgv.br", Some("felipe.quintella@fgv.br")))).unwrap();
    assert_eq!(rec.version, SSO_USER_RECORD_VERSION);
    assert_eq!(rec.username, "felipe.quintella@fgv.br");
    assert_eq!(rec.mount, "oidc/");
    assert_eq!(rec.auth_method, "oidc");
    assert_eq!(rec.role, "default");
    assert_eq!(rec.subject, "sub-123");
    assert_eq!(rec.email, "felipe.quintella@fgv.br");
    assert_eq!(rec.email_source, EmailSource::Idp);
    assert_eq!(rec.login_count, 1);
    assert_eq!(rec.first_login, rec.last_login);
    let read = block_on(store.get("oidc", "felipe.quintella@fgv.br")).unwrap().unwrap();
    assert_eq!(read, rec);
}

#[test]
fn a_second_login_updates_last_login_and_count_and_keeps_first_login() {
    let (_, store) = store();
    let first = block_on(store.record_login(&login("alice", None))).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(5));
    let again = SsoLogin::new("oidc/", "oidc", "alice", "admins", "sub-123", Some("alice@example.com")).unwrap();
    let second = block_on(store.record_login(&again)).unwrap();
    assert_eq!(second.first_login, first.first_login);
    assert!(second.last_login > first.last_login, "{} !> {}", second.last_login, first.last_login);
    assert_eq!(second.login_count, 2);
    assert_eq!(second.role, "admins");
    assert_eq!(second.email, "alice@example.com");
}

#[test]
fn an_admin_set_email_survives_later_logins_and_clearing_hands_it_back_to_the_idp() {
    let (_, store) = store();
    block_on(store.record_login(&login("bob", Some("bob@idp.example")))).unwrap();
    let set = block_on(store.set_email("oidc/", "bob", "bob@corp.example")).unwrap().unwrap();
    assert_eq!((set.email.as_str(), set.email_source), ("bob@corp.example", EmailSource::Admin));

    let after = block_on(store.record_login(&login("bob", Some("bob@idp.example")))).unwrap();
    assert_eq!((after.email.as_str(), after.email_source), ("bob@corp.example", EmailSource::Admin));

    block_on(store.set_email("oidc", "bob", "")).unwrap().unwrap();
    let refreshed = block_on(store.record_login(&login("bob", Some("bob@idp.example")))).unwrap();
    assert_eq!((refreshed.email.as_str(), refreshed.email_source), ("bob@idp.example", EmailSource::Idp));
}

#[test]
fn set_email_refuses_garbage_and_unknown_principals() {
    let (_, store) = store();
    block_on(store.record_login(&login("carol", None))).unwrap();
    assert!(block_on(store.set_email("oidc/", "carol", "not-an-address")).is_err());
    assert!(block_on(store.set_email("oidc/", "nobody", "n@example.com")).unwrap().is_none());
}

#[test]
fn listing_is_sorted_and_spans_mounts() {
    let (_, store) = store();
    block_on(store.record_login(&login("zed", None))).unwrap();
    block_on(store.record_login(&login("amy", None))).unwrap();
    let saml = SsoLogin::new("saml", "saml", "amy", "r", "nameid", None).unwrap();
    block_on(store.record_login(&saml)).unwrap();
    let all = block_on(store.list()).unwrap();
    let keys: Vec<(&str, &str)> = all.iter().map(|r| (r.mount.as_str(), r.username.as_str())).collect();
    assert_eq!(keys, vec![("oidc/", "amy"), ("oidc/", "zed"), ("saml/", "amy")]);
}

#[test]
fn delete_removes_only_the_named_record() {
    let (_, store) = store();
    block_on(store.record_login(&login("dave", None))).unwrap();
    block_on(store.record_login(&login("erin", None))).unwrap();
    assert!(block_on(store.delete("oidc/", "dave")).unwrap());
    assert!(!block_on(store.delete("oidc/", "dave")).unwrap(), "second delete reports absence");
    let names: Vec<String> = block_on(store.list()).unwrap().into_iter().map(|r| r.username).collect();
    assert_eq!(names, vec!["erin".to_string()]);
}

#[test]
fn an_empty_or_placeholder_principal_never_becomes_a_record() {
    assert!(SsoLogin::new("oidc/", "oidc", "", "r", "s", None).is_none());
    assert!(SsoLogin::new("oidc/", "oidc", "(unknown)", "r", "s", None).is_none());
    assert!(SsoLogin::new("oidc/", "oidc", " padded ", "r", "s", None).is_none());
    assert!(SsoLogin::new("oidc/", "oidc", "a\nb", "r", "s", None).is_none());
    assert!(SsoLogin::new("oidc/", "oidc", &"x".repeat(MAX_SSO_USERNAME_LEN + 1), "r", "s", None).is_none());
    assert!(SsoLogin::new("", "oidc", "alice", "r", "s", None).is_none());
    assert!(SsoLogin::new("a/b", "oidc", "alice", "r", "s", None).is_none());
    let (mem, store) = store();
    assert!(block_on(store.get("oidc/", "")).unwrap().is_none());
    assert!(!block_on(store.delete("oidc/", "")).unwrap());
    assert!(mem.map.lock().unwrap().is_empty());
}

#[test]
fn an_unusable_email_is_dropped_not_fatal() {
    let l = SsoLogin::new("oidc", "oidc", "alice", "r", "s", Some("nope")).unwrap();
    assert_eq!(l.email(), None);
    assert_eq!(l.mount(), "oidc/");
    assert_eq!(l.username(), "alice");
}

#[test]
fn names_that_are_not_path_safe_get_distinct_flat_keys() {
    let (mem, store) = store();
    block_on(store.record_login(&login("a/b", None))).unwrap();
    block_on(store.record_login(&login("a", None))).unwrap();
    block_on(store.record_login(&login("../etc", None))).unwrap();
    let keys: Vec<String> = mem.map.lock().unwrap().keys().cloned().collect();
    assert_eq!(keys.len(), 3);
    assert!(keys.iter().all(|k| k.chars().all(|c| c.is_ascii_hexdigit() || c == '-')), "{keys:?}");
    assert_eq!(block_on(store.list()).unwrap().len(), 3);
}

#[test]
fn a_storage_failure_is_reported_not_swallowed() {
    let (mem, store) = store();
    mem.fail_puts.store(true, Ordering::SeqCst);
    assert!(block_on(store.record_login(&login("frank", None))).is_err());
    assert!(!block_on(store.record_login_best_effort(&login("frank", None))));
    mem.fail_puts.store(false, Ordering::SeqCst);
    assert!(block_on(store.record_login_best_effort(&login("frank", None))));
}

#[test]
fn a_record_from_a_newer_version_is_not_overwritten() {
    let (mem, store) = store();
    let future = SsoUserRecord {
        version: SSO_USER_RECORD_VERSION + 1,
        username: "gina".into(),
        mount: "oidc/".into(),
        login_count: 7,
        ..Default::default()
    };
    let key = record_key("oidc/", "gina");
    mem.map.lock().unwrap().insert(key.clone(), serde_json::to_vec(&future).unwrap());
    assert!(block_on(store.record_login(&login("gina", None))).is_err());
    assert!(block_on(store.set_email("oidc/", "gina", "g@example.com")).is_err());
    let stored: SsoUserRecord = serde_json::from_slice(&mem.map.lock().unwrap()[&key]).unwrap();
    assert_eq!(stored.login_count, 7, "untouched");
}

#[test]
fn a_minimal_record_deserializes_with_defaults() {
    // Every field after `username`/`mount` is `#[serde(default)]`.
    let rec: SsoUserRecord = serde_json::from_str(r#"{"username":"h","mount":"saml/"}"#).unwrap();
    assert_eq!(rec.version, 0);
    assert_eq!(rec.email_source, EmailSource::None);
    assert_eq!(rec.login_count, 0);
}

#[test]
fn an_undecodable_record_is_skipped_by_the_listing() {
    let (mem, store) = store();
    block_on(store.record_login(&login("ivan", None))).unwrap();
    mem.map.lock().unwrap().insert("ff-ff".into(), b"not json".to_vec());
    let names: Vec<String> = block_on(store.list()).unwrap().into_iter().map(|r| r.username).collect();
    assert_eq!(names, vec!["ivan".to_string()]);
}

/// A record exactly as the T555 build (version 1) wrote it: every field but
/// `policies`. Read-old/write-new: it reads with no policies, a login keeps
/// every field, and the rewrite is version 2.
const V1_RECORD: &str = r#"{"version":1,"username":"olga","mount":"oidc/","auth_method":"oidc","role":"default",
    "subject":"sub-123","email":"olga@corp.example","email_source":"admin",
    "first_login":"2026-11-20T10:00:00+00:00","last_login":"2026-11-21T10:00:00+00:00","login_count":4}"#;

#[test]
fn a_version_1_record_reads_with_no_policies_and_is_rewritten_as_version_2() {
    let (mem, store) = store();
    let key = record_key("oidc/", "olga");
    mem.map.lock().unwrap().insert(key.clone(), V1_RECORD.as_bytes().to_vec());

    let old = block_on(store.get("oidc/", "olga")).unwrap().unwrap();
    assert_eq!(old.version, 1);
    assert!(old.policies.is_empty());
    assert!(block_on(store.assigned_policies("oidc/", "olga")).unwrap().is_empty());
    assert_eq!(block_on(store.token_policies("oidc/", "olga", &["default".into()])).unwrap(), vec!["default"]);

    let after = block_on(store.record_login(&login("olga", Some("olga@idp.example")))).unwrap();
    assert_eq!(after.version, SSO_USER_RECORD_VERSION);
    assert_eq!(after.login_count, 5);
    assert_eq!(after.first_login, "2026-11-20T10:00:00+00:00");
    assert_eq!((after.email.as_str(), after.email_source), ("olga@corp.example", EmailSource::Admin));
    assert!(after.policies.is_empty());

    let set = block_on(store.set_policies("oidc/", "olga", &["ops".into()])).unwrap().unwrap();
    assert_eq!(set.policies, vec!["ops"]);
    let raw: serde_json::Value = serde_json::from_slice(&mem.map.lock().unwrap()[&key]).unwrap();
    assert_eq!(raw["version"], serde_json::json!(2));
    assert_eq!(raw["policies"], serde_json::json!(["ops"]));
}

#[test]
fn assigned_policies_are_normalized_survive_logins_and_merge_after_the_roles() {
    let (_, store) = store();
    block_on(store.record_login(&login("pat", None))).unwrap();
    let raw: Vec<String> = vec![" Ops-Extra ".into(), "kv.read".into(), "ops-extra".into(), "default".into()];
    let rec = block_on(store.set_policies("oidc", "pat", &raw)).unwrap().unwrap();
    assert_eq!(rec.policies, vec!["default", "kv.read", "ops-extra"]);

    let again = block_on(store.record_login(&login("pat", None))).unwrap();
    assert_eq!(again.policies, rec.policies, "a login never changes the assignment");

    let role: Vec<String> = vec!["default".into(), "dev".into()];
    let effective = block_on(store.token_policies("oidc/", "pat", &role)).unwrap();
    assert_eq!(effective, vec!["default", "dev", "kv.read", "ops-extra"]);
    // No record, or a name that cannot have one: the role's policies alone.
    assert_eq!(block_on(store.token_policies("oidc/", "nobody", &role)).unwrap(), role);
    assert_eq!(block_on(store.token_policies("oidc/", "", &role)).unwrap(), role);
    // Another mount is another principal.
    assert_eq!(block_on(store.token_policies("saml/", "pat", &role)).unwrap(), role);

    let cleared = block_on(store.set_policies("oidc/", "pat", &[])).unwrap().unwrap();
    assert!(cleared.policies.is_empty());
    assert_eq!(block_on(store.token_policies("oidc/", "pat", &role)).unwrap(), role);
}

#[test]
fn policy_assignment_refuses_malformed_names_and_root() {
    for bad in [
        vec!["root".to_string()],
        vec![" ROOT ".to_string()],
        vec!["ok".to_string(), String::new()],
        vec!["   ".to_string()],
        vec!["has space".to_string()],
        vec!["a,b".to_string()],
        vec!["ns/child".to_string()],
        vec!["tab\tname".to_string()],
        vec!["x".repeat(MAX_SSO_POLICY_NAME_LEN + 1)],
        (0..=MAX_SSO_USER_POLICIES).map(|i| format!("p{i}")).collect(),
    ] {
        assert!(normalize_sso_policies(&bad).is_err(), "{bad:?} must be refused");
    }
    assert_eq!(normalize_sso_policies(&["x".repeat(MAX_SSO_POLICY_NAME_LEN)]).unwrap().len(), 1);
    let at_cap: Vec<String> = (0..MAX_SSO_USER_POLICIES).map(|i| format!("p{i}")).collect();
    assert_eq!(normalize_sso_policies(&at_cap).unwrap().len(), MAX_SSO_USER_POLICIES);

    // Through the store: refused before any write, the record untouched.
    let (_, store) = store();
    block_on(store.record_login(&login("quinn", None))).unwrap();
    block_on(store.set_policies("oidc/", "quinn", &["ops".into()])).unwrap();
    assert!(block_on(store.set_policies("oidc/", "quinn", &["root".into()])).is_err());
    let edit = SsoUserEdit { email: Some("q@example.com".into()), policies: Some(vec!["bad name".into()]) };
    assert!(block_on(store.apply_edit("oidc/", "quinn", &edit)).is_err());
    let rec = block_on(store.get("oidc/", "quinn")).unwrap().unwrap();
    assert_eq!(rec.policies, vec!["ops"]);
    assert_eq!(rec.email, "", "a refused edit writes no field at all");
    // An unknown principal is absent, not created.
    assert!(block_on(store.set_policies("oidc/", "nobody", &["ops".into()])).unwrap().is_none());
}

#[test]
fn one_edit_sets_email_and_policies_together() {
    let (_, store) = store();
    block_on(store.record_login(&login("rita", Some("rita@idp.example")))).unwrap();
    let edit = SsoUserEdit { email: Some("rita@corp.example".into()), policies: Some(vec!["ops".into()]) };
    let rec = block_on(store.apply_edit("oidc/", "rita", &edit)).unwrap().unwrap();
    assert_eq!((rec.email.as_str(), rec.email_source), ("rita@corp.example", EmailSource::Admin));
    assert_eq!(rec.policies, vec!["ops"]);
    // A policies-only edit leaves the e-mail alone, and vice versa.
    let rec = block_on(store.set_policies("oidc/", "rita", &["dev".into()])).unwrap().unwrap();
    assert_eq!(rec.email, "rita@corp.example");
    let rec = block_on(store.set_email("oidc/", "rita", "")).unwrap().unwrap();
    assert_eq!(rec.policies, vec!["dev"]);
}

#[test]
fn an_unreadable_or_tampered_assignment_refuses_instead_of_dropping() {
    let (mem, store) = store();
    let role: Vec<String> = vec!["default".into()];
    // Undecodable record: an error, not "no extra policies".
    mem.map.lock().unwrap().insert(record_key("oidc/", "sam"), b"not json".to_vec());
    assert!(block_on(store.token_policies("oidc/", "sam", &role)).is_err());
    // Removing the record is the way out, and works on an undecodable one.
    assert!(block_on(store.delete("oidc/", "sam")).unwrap());
    assert_eq!(block_on(store.token_policies("oidc/", "sam", &role)).unwrap(), role);

    // A stored `root` (written by no build, so tampered or corrupt) refuses.
    let tampered = SsoUserRecord {
        version: SSO_USER_RECORD_VERSION,
        username: "tess".into(),
        mount: "oidc/".into(),
        policies: vec!["root".into()],
        ..Default::default()
    };
    mem.map.lock().unwrap().insert(record_key("oidc/", "tess"), serde_json::to_vec(&tampered).unwrap());
    assert!(block_on(store.token_policies("oidc/", "tess", &role)).is_err());
}

#[test]
fn a_newer_record_still_contributes_its_policies() {
    let (mem, store) = store();
    let future = SsoUserRecord {
        version: SSO_USER_RECORD_VERSION + 1,
        username: "uma".into(),
        mount: "saml/".into(),
        policies: vec!["ops".into()],
        ..Default::default()
    };
    let mut value = serde_json::to_value(&future).unwrap();
    value["a_field_this_build_does_not_know"] = serde_json::json!(true);
    mem.map.lock().unwrap().insert(record_key("saml/", "uma"), serde_json::to_vec(&value).unwrap());
    let role: Vec<String> = vec!["default".into()];
    assert_eq!(block_on(store.token_policies("saml/", "uma", &role)).unwrap(), vec!["default", "ops"]);
    assert!(block_on(store.set_policies("saml/", "uma", &[])).is_err(), "never overwritten");
}

#[test]
fn merge_keeps_role_order_and_adds_only_new_names() {
    let role: Vec<String> = vec!["dev".into(), "default".into()];
    let assigned: Vec<String> = vec!["default".into(), "ops".into()];
    assert_eq!(merge_sso_policies(&role, &assigned), vec!["dev", "default", "ops"]);
    assert_eq!(merge_sso_policies(&role, &[]), role);
    assert_eq!(merge_sso_policies(&[], &assigned), assigned);
}

#[test]
fn email_normalization() {
    assert_eq!(normalize_email(" a@b.c ").as_deref(), Some("a@b.c"));
    assert_eq!(normalize_email("a@b@c"), None);
    assert_eq!(normalize_email("@b.c"), None);
    assert_eq!(normalize_email("a b@c.d"), None);
    assert_eq!(normalize_email(""), None);
}
