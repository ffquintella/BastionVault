//! What a grant's sender hears about (T614): activation, every reveal,
//! exhaustion and lock (`features/third-party-sharing.md`, "Audit and
//! notification"). Never the token, its nonce, the claim code, a PIN or the
//! shared value; the final reveal is one `Exhausted` notice.

//! The service queues a notice once the change stands: after the record
//! write, and for a reveal after its audit event (an unaudited reveal is
//! taken back). The backend delivers the queue through the notification sink
//! after the request, with the write lock released. Delivery is best-effort.

use std::sync::Mutex;

use serde_json::{json, Map, Value};

use crate::model::{GrantKind, GrantRecord, MAX_FAILURES};

/// The GUI route a notice links to; it opens the grant's detail.
pub const SHARES_ROUTE: &str = "/third-party-shares";

/// Longest subject (label or item path) put in a title.
const MAX_SUBJECT_CHARS: usize = 80;

/// Longest client address the viewer reports that a notice repeats.
const MAX_CLIENT_ADDR_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderEvent {
    /// The recipient set a PIN (and gave the claim code, when one is set).
    Activated,
    /// A reveal with uses left after it.
    Revealed,
    /// The reveal that used the last use.
    Exhausted,
    /// The tenth PIN or claim-code failure.
    Locked,
}

impl SenderEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Activated => "activated",
            Self::Revealed => "revealed",
            Self::Exhausted => "exhausted",
            Self::Locked => "locked",
        }
    }
}

/// One notice for a grant's sender: grant metadata only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderNotice {
    pub event: SenderEvent,
    pub grant_id: String,
    /// The grant's `created_by`: entity id, else display name, else empty.
    pub sender: String,
    pub label: String,
    pub item_path: String,
    pub viewer: String,
    pub kind: GrantKind,
    pub uses: u32,
    pub max_uses: u32,
    pub not_after: i64,
    /// The recipient's address as the viewer saw it, when it is a plain
    /// address; anything else is dropped rather than repeated.
    pub client_addr: Option<String>,
}

impl SenderNotice {
    pub fn new(event: SenderEvent, grant: &GrantRecord, client_addr: Option<&str>) -> Self {
        Self {
            event,
            grant_id: grant.id.clone(),
            sender: grant.created_by.clone(),
            label: grant.label.clone(),
            item_path: grant.item.path.clone(),
            viewer: grant.viewer.clone(),
            kind: grant.kind,
            uses: grant.uses,
            max_uses: grant.max_uses,
            not_after: grant.not_after,
            client_addr: client_addr.and_then(plain_addr),
        }
    }

    /// The label when there is one, else the item path, cut for a title.
    fn subject(&self) -> String {
        let raw = if self.label.trim().is_empty() { self.item_path.as_str() } else { self.label.as_str() };
        if raw.chars().count() <= MAX_SUBJECT_CHARS {
            return raw.to_string();
        }
        let mut cut: String = raw.chars().take(MAX_SUBJECT_CHARS - 1).collect();
        cut.push('…');
        cut
    }

    fn addr_suffix(&self) -> String {
        self.client_addr.as_deref().map(|a| format!(" from {a}")).unwrap_or_default()
    }

    /// The request body the vault's notification sink takes
    /// (`kernel_api::engines::NotificationSink`): the sender's own inbox, no
    /// external channel, a link to the grant in the GUI.
    pub fn to_notification(&self) -> Value {
        let subject = self.subject();
        let (title, body, severity) = match self.event {
            SenderEvent::Activated => (
                format!("External share opened: {subject}"),
                format!(
                    "The recipient set a PIN on viewer {}{}. Every later reveal needs it. If you did not expect \
                     this, revoke the share now.",
                    self.viewer,
                    self.addr_suffix()
                ),
                "info",
            ),
            SenderEvent::Revealed => (
                format!("External share revealed: {subject}"),
                format!(
                    "Revealed on viewer {}{}: use {} of {}.",
                    self.viewer,
                    self.addr_suffix(),
                    self.uses,
                    self.max_uses
                ),
                "info",
            ),
            SenderEvent::Exhausted => {
                let mut body = format!(
                    "Revealed on viewer {}{}: use {} of {}, the last one. The share has ended.",
                    self.viewer,
                    self.addr_suffix(),
                    self.uses,
                    self.max_uses
                );
                if self.kind == GrantKind::Static {
                    body.push_str(" The shared value is still valid: rotate it if the recipient no longer needs it.");
                }
                (format!("External share used up: {subject}"), body, "info")
            }
            SenderEvent::Locked => (
                format!("External share locked: {subject}"),
                format!(
                    "{MAX_FAILURES} wrong PIN or claim-code attempts on viewer {} locked this share for good. \
                     Nothing more can be revealed; create a new share if the recipient still needs it.",
                    self.viewer
                ),
                "warning",
            ),
        };
        let mut metadata = Map::new();
        metadata.insert("origin".into(), json!("third-party"));
        metadata.insert("event".into(), json!(self.event.as_str()));
        metadata.insert("grant_id".into(), json!(self.grant_id));
        metadata.insert("viewer".into(), json!(self.viewer));
        metadata.insert("kind".into(), json!(self.kind.as_str()));
        metadata.insert("item_path".into(), json!(self.item_path));
        metadata.insert("uses".into(), json!(self.uses));
        metadata.insert("max_uses".into(), json!(self.max_uses));
        metadata.insert("not_after".into(), json!(self.not_after));
        json!({
            "id": "",
            "title": title,
            "body": body,
            "severity": severity,
            "target": { "kind": "user", "entity_id": self.sender },
            "channels": [],
            "action_url": format!("{SHARES_ROUTE}?grant={}", self.grant_id),
            "metadata": Value::Object(metadata),
        })
    }
}

/// An address made of the characters an IPv4 or IPv6 address (with a port
/// or a zone) uses, and short; `None` for anything else. The viewer is
/// authenticated, but what it reports is repeated to a person.
fn plain_addr(addr: &str) -> Option<String> {
    let ok = !addr.is_empty()
        && addr.len() <= MAX_CLIENT_ADDR_LEN
        && addr.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '[' | ']' | '%' | '-' | '_'));
    ok.then(|| addr.to_string())
}

/// Notices queued during one request, delivered by the backend after it.
#[derive(Debug, Default)]
pub struct NoticeQueue {
    queued: Mutex<Vec<SenderNotice>>,
}

impl NoticeQueue {
    pub fn push(&self, notice: SenderNotice) {
        // A poisoned queue still holds plain metadata; keep queueing.
        match self.queued.lock() {
            Ok(mut q) => q.push(notice),
            Err(poisoned) => poisoned.into_inner().push(notice),
        }
    }

    pub fn take(&self) -> Vec<SenderNotice> {
        match self.queued.lock() {
            Ok(mut q) => std::mem::take(&mut *q),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(event: SenderEvent, kind: GrantKind) -> SenderNotice {
        SenderNotice {
            event,
            grant_id: "0b8c3f2e-6a1d-4c7e-9f00-1234567890ab".into(),
            sender: "entity-1".into(),
            label: "db password for ACME".into(),
            item_path: "secret/team/db".into(),
            viewer: "acme".into(),
            kind,
            uses: 1,
            max_uses: 1,
            not_after: 1_900_086_400,
            client_addr: Some("203.0.113.7".into()),
        }
    }

    #[test]
    fn a_notice_targets_the_sender_links_to_the_grant_and_names_no_secret() {
        let n = notice(SenderEvent::Exhausted, GrantKind::Static).to_notification();
        assert_eq!(n["target"], json!({ "kind": "user", "entity_id": "entity-1" }));
        assert_eq!(n["channels"], json!([]), "the in-app inbox only");
        assert_eq!(n["action_url"], "/third-party-shares?grant=0b8c3f2e-6a1d-4c7e-9f00-1234567890ab");
        assert_eq!(n["metadata"]["event"], "exhausted");
        assert_eq!(n["metadata"]["origin"], "third-party");
        let body = n["body"].as_str().unwrap();
        assert!(body.contains("use 1 of 1") && body.contains("from 203.0.113.7"), "{body}");
        assert!(body.contains("rotate it"), "a static share's last reveal reminds to rotate");
        let dynamic = notice(SenderEvent::Exhausted, GrantKind::Dynamic).to_notification();
        assert!(!dynamic["body"].as_str().unwrap().contains("rotate"), "a dynamic credential ends with the share");
        // Only these keys: nothing else from the record can ride along.
        let keys: Vec<&str> = n.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["action_url", "body", "channels", "id", "metadata", "severity", "target", "title"]);
    }

    #[test]
    fn each_event_has_its_own_title_and_a_lock_is_a_warning() {
        let events = [SenderEvent::Activated, SenderEvent::Revealed, SenderEvent::Exhausted, SenderEvent::Locked];
        let titles: Vec<String> = events
            .into_iter()
            .map(|e| notice(e, GrantKind::Static).to_notification()["title"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            titles,
            [
                "External share opened: db password for ACME",
                "External share revealed: db password for ACME",
                "External share used up: db password for ACME",
                "External share locked: db password for ACME",
            ]
        );
        assert_eq!(notice(SenderEvent::Locked, GrantKind::Static).to_notification()["severity"], "warning");
        assert_eq!(notice(SenderEvent::Revealed, GrantKind::Static).to_notification()["severity"], "info");
    }

    #[test]
    fn the_subject_falls_back_to_the_item_and_is_cut_for_a_title() {
        let mut n = notice(SenderEvent::Revealed, GrantKind::Static);
        n.label = String::new();
        assert_eq!(n.subject(), "secret/team/db");
        n.label = "x".repeat(MAX_SUBJECT_CHARS + 20);
        assert_eq!(n.subject().chars().count(), MAX_SUBJECT_CHARS);
        assert!(n.subject().ends_with('…'));
    }

    #[test]
    fn only_a_plain_client_address_is_repeated() {
        for ok in ["203.0.113.7", "2001:db8::1", "[2001:db8::1]:443", "fe80::1%eth0"] {
            assert_eq!(plain_addr(ok).as_deref(), Some(ok));
        }
        let long = "1".repeat(MAX_CLIENT_ADDR_LEN + 1);
        for bad in ["", "203.0.113.7 <b>", "a\nb", "https://x", long.as_str()] {
            assert_eq!(plain_addr(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_queue_hands_its_notices_over_once() {
        let q = NoticeQueue::default();
        q.push(notice(SenderEvent::Activated, GrantKind::Static));
        q.push(notice(SenderEvent::Locked, GrantKind::Static));
        let taken: Vec<SenderEvent> = q.take().into_iter().map(|n| n.event).collect();
        assert_eq!(taken, [SenderEvent::Activated, SenderEvent::Locked]);
        assert!(q.take().is_empty());
    }
}
