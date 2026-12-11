//! ssh-key 0.6.7 -> 0.7 compatibility for persisted CA keys and issued certificates.
//!
//! `testdata/ssh-key-0.6.7/` was written before the upgrade: `openssh_*` by OpenSSH
//! 10.5 `ssh-keygen`, `sshkey06_*` by the ssh-key 0.6.7 calls this engine made, and
//! `ssh-key-0.6.7-results.txt` is what 0.6.7 parsed from every file. All private keys
//! there are throwaway test keys.

use ssh_key::{
    certificate::{Builder, CertType},
    Algorithm, Certificate, HashAlg, LineEnding, PrivateKey, PublicKey,
};

macro_rules! fixtures {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/ssh-key-0.6.7/", $name)))),*]
    };
}

const FIXTURES: &[(&str, &str)] = fixtures![
    "openssh_ecdsa_p256.key",
    "openssh_ecdsa_p256.pub",
    "openssh_ecdsa_p384.key",
    "openssh_ecdsa_p384.pub",
    "openssh_ecdsa_p521.key",
    "openssh_ecdsa_p521.pub",
    "openssh_ed25519.key",
    "openssh_ed25519.pub",
    "openssh_ed25519_encrypted.key",
    "openssh_ed25519_encrypted.pub",
    "openssh_rsa3072.key",
    "openssh_rsa3072.pub",
    "openssh_signed_p256_by_generated_ca-cert.pub",
    "sshkey06_ed25519_encrypted.key",
    "sshkey06_generated_ca.key",
    "sshkey06_generated_ca.pub",
    "sshkey06_host_p384_by_generated_ca-cert.pub",
    "sshkey06_user_ed25519_by_generated_ca-cert.pub",
    "sshkey06_user_p256_by_generated_ca-cert.pub",
    "sshkey06_user_p256_by_imported_ca-cert.pub",
    "sshkey06_user_p521_by_generated_ca-cert.pub",
    "sshkey06_user_rsa3072_by_generated_ca-cert.pub",
];

const RESULTS_0_6_7: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/ssh-key-0.6.7/ssh-key-0.6.7-results.txt"));

const VALID_AFTER: u64 = 1_700_000_000;
const VALID_BEFORE: u64 = 4_102_444_800;
const CHECK_AT: u64 = 1_800_000_000;
const PASSPHRASE: &str = "fixture-passphrase";

fn fixture(name: &str) -> &'static str {
    FIXTURES.iter().find(|(n, _)| *n == name).map(|(_, text)| *text).unwrap_or_else(|| panic!("no fixture {name}"))
}

/// The line the 0.6.7 generator wrote for `name`, recomputed with the current ssh-key.
fn describe(name: &str, text: &str) -> String {
    if name.ends_with("-cert.pub") {
        let cert = Certificate::from_openssh(text.trim()).unwrap_or_else(|e| panic!("{name}: {e}"));
        let ca_fp = cert.signature_key().fingerprint(HashAlg::Sha256);
        let ok = cert.validate_at(CHECK_AT, [&ca_fp]).is_ok();
        format!(
            "{name} cert alg={} serial={} key_id={:?} principals={:?} ca_fp={} validate_at={}",
            cert.algorithm().as_str(),
            cert.serial(),
            cert.key_id(),
            cert.valid_principals(),
            ca_fp,
            ok
        )
    } else if name.ends_with(".pub") {
        let pk = PublicKey::from_openssh(text.trim()).unwrap_or_else(|e| panic!("{name}: {e}"));
        format!("{name} pub alg={} fp={}", pk.algorithm().as_str(), pk.fingerprint(HashAlg::Sha256))
    } else {
        let k = PrivateKey::from_openssh(text.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
        let public = if k.is_encrypted() {
            k.decrypt(PASSPHRASE).unwrap().public_key().to_openssh().unwrap()
        } else {
            k.public_key().to_openssh().unwrap()
        };
        let public = public.split(' ').take(2).collect::<Vec<_>>().join(" ");
        format!("{name} key alg={} encrypted={} public={public}", k.algorithm().as_str(), k.is_encrypted())
    }
}

#[test]
fn every_fixture_parses_exactly_as_ssh_key_0_6_7_did() {
    let expected: Vec<&str> = RESULTS_0_6_7.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(expected.len(), FIXTURES.len(), "results manifest and fixture list drifted apart");
    for (name, text) in FIXTURES {
        let line = expected.iter().find(|l| l.split(' ').next() == Some(*name)).expect("fixture missing from manifest");
        assert_eq!(describe(name, text), *line, "{name}");
    }
}

#[test]
fn stored_ca_keys_load_and_re_encode_byte_for_byte() {
    // What `config/ca` persisted under 0.6 (generated), and an imported `ssh-keygen` key.
    for (key, public) in
        [("sshkey06_generated_ca.key", "sshkey06_generated_ca.pub"), ("openssh_ed25519.key", "openssh_ed25519.pub")]
    {
        let stored = fixture(key);
        let ca = PrivateKey::from_openssh(stored.as_bytes()).unwrap();
        assert_eq!(ca.algorithm(), Algorithm::Ed25519, "{key}");
        assert_eq!(ca.to_openssh(LineEnding::LF).unwrap().as_str(), stored, "{key} re-encodes differently");
        let pub_line = ca.public_key().to_openssh().unwrap();
        assert_eq!(
            pub_line.split(' ').take(2).collect::<Vec<_>>(),
            fixture(public).trim().split(' ').take(2).collect::<Vec<_>>()
        );
    }
}

#[test]
fn issued_certificates_round_trip_and_validate_only_against_their_ca() {
    let generated_ca = PublicKey::from_openssh(fixture("sshkey06_generated_ca.pub").trim()).unwrap();
    let imported_ca = PublicKey::from_openssh(fixture("openssh_ed25519.pub").trim()).unwrap();
    for (name, text) in FIXTURES.iter().filter(|(n, _)| n.ends_with("-cert.pub")) {
        let cert = Certificate::from_openssh(text.trim()).unwrap();
        assert_eq!(cert.to_openssh().unwrap(), text.trim(), "{name} re-encodes differently");
        let (ca, other) =
            if name.contains("imported_ca") { (&imported_ca, &generated_ca) } else { (&generated_ca, &imported_ca) };
        let ca_fp = ca.fingerprint(HashAlg::Sha256);
        cert.validate_at(CHECK_AT, [&ca_fp]).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(
            cert.validate_at(CHECK_AT, [&other.fingerprint(HashAlg::Sha256)]).is_err(),
            "{name}: wrong CA accepted"
        );
        assert!(cert.validate_at(cert.valid_before(), [&ca_fp]).is_err(), "{name}: valid_before is exclusive");
        assert!(cert.validate_at(cert.valid_after() - 1, [&ca_fp]).is_err(), "{name}: not yet valid");
    }
}

struct Spec {
    name: &'static str,
    ca: &'static str,
    subject: &'static str,
    nonce: u8,
    serial: u64,
    host: bool,
    key_id: &'static str,
    principals: &'static [&'static str],
    critical: &'static [(&'static str, &'static str)],
    ext: &'static [(&'static str, &'static str)],
}

/// The inputs the 0.6.7 generator signed; fixed nonces make the output reproducible.
const SPECS: &[Spec] = &[
    Spec {
        name: "user_ed25519_by_generated_ca",
        ca: "sshkey06_generated_ca.key",
        subject: "openssh_ed25519.pub",
        nonce: 0x01,
        serial: 0x0123_4567_89ab_cdef,
        host: false,
        key_id: "vault-alice-ed25519",
        principals: &["alice", "bob"],
        critical: &[("force-command", "/usr/bin/true"), ("source-address", "10.0.0.0/8")],
        ext: &[("permit-agent-forwarding", ""), ("permit-pty", "")],
    },
    Spec {
        name: "user_p256_by_generated_ca",
        ca: "sshkey06_generated_ca.key",
        subject: "openssh_ecdsa_p256.pub",
        nonce: 0x02,
        serial: 2,
        host: false,
        key_id: "vault-p256",
        principals: &["alice"],
        critical: &[],
        ext: &[("permit-pty", "")],
    },
    Spec {
        name: "host_p384_by_generated_ca",
        ca: "sshkey06_generated_ca.key",
        subject: "openssh_ecdsa_p384.pub",
        nonce: 0x03,
        serial: 3,
        host: true,
        key_id: "vault-host-p384",
        principals: &["host.example.com", "10.1.2.3"],
        critical: &[],
        ext: &[],
    },
    Spec {
        name: "user_p521_by_generated_ca",
        ca: "sshkey06_generated_ca.key",
        subject: "openssh_ecdsa_p521.pub",
        nonce: 0x04,
        serial: 4,
        host: false,
        key_id: "vault-p521",
        principals: &["carol"],
        critical: &[],
        ext: &[("permit-X11-forwarding", ""), ("permit-pty", "")],
    },
    Spec {
        name: "user_rsa3072_by_generated_ca",
        ca: "sshkey06_generated_ca.key",
        subject: "openssh_rsa3072.pub",
        nonce: 0x05,
        serial: 5,
        host: false,
        key_id: "vault-rsa",
        principals: &["dave"],
        critical: &[("force-command", "internal-sftp")],
        ext: &[],
    },
    Spec {
        name: "user_p256_by_imported_ca",
        ca: "openssh_ed25519.key",
        subject: "openssh_ecdsa_p256.pub",
        nonce: 0x06,
        serial: u64::MAX,
        host: false,
        key_id: "",
        principals: &["root"],
        critical: &[],
        ext: &[],
    },
];

#[test]
fn signing_reproduces_ssh_key_0_6_7_certificates_byte_for_byte() {
    // Ed25519 signing is deterministic, so identical inputs must give identical bytes.
    for s in SPECS {
        let ca = PrivateKey::from_openssh(fixture(s.ca).as_bytes()).unwrap();
        let subject = PublicKey::from_openssh(fixture(s.subject).trim()).unwrap();
        let mut b = Builder::new(vec![s.nonce; 32], subject.key_data().clone(), VALID_AFTER, VALID_BEFORE).unwrap();
        b.serial(s.serial).unwrap();
        b.cert_type(if s.host { CertType::Host } else { CertType::User }).unwrap();
        b.key_id(s.key_id).unwrap();
        for p in s.principals {
            b.valid_principal(*p).unwrap();
        }
        for (k, v) in s.critical {
            b.critical_option(*k, *v).unwrap();
        }
        for (k, v) in s.ext {
            b.extension(*k, *v).unwrap();
        }
        let issued = b.sign(&ca).unwrap().to_openssh().unwrap();
        let stored = fixture(&format!("sshkey06_{}-cert.pub", s.name)).trim().to_string();
        assert_eq!(issued, stored, "{}: certificate bytes changed across the ssh-key upgrade", s.name);
    }
}

#[test]
fn passphrase_protected_keys_stay_detected_and_decryptable() {
    let plain = PrivateKey::from_openssh(fixture("openssh_ed25519.key").as_bytes()).unwrap();
    let enc06 = PrivateKey::from_openssh(fixture("sshkey06_ed25519_encrypted.key").as_bytes()).unwrap();
    assert!(enc06.is_encrypted());
    assert!(enc06.decrypt("wrong passphrase").is_err());
    assert_eq!(enc06.decrypt(PASSPHRASE).unwrap().key_data(), plain.key_data());

    let enc_openssh = PrivateKey::from_openssh(fixture("openssh_ed25519_encrypted.key").as_bytes()).unwrap();
    assert!(enc_openssh.is_encrypted());
    assert!(enc_openssh.decrypt("wrong passphrase").is_err());
    let dec = enc_openssh.decrypt(PASSPHRASE).unwrap();
    assert_eq!(
        dec.public_key().key_data(),
        PublicKey::from_openssh(fixture("openssh_ed25519_encrypted.pub").trim()).unwrap().key_data()
    );
}
