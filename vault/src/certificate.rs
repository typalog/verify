//! Certificate of Composition, v1: payload schema and offline verification.
//!
//! The author signs `canonical(payload)`. The server countersigns
//! `canonical(payload) ++ author_signature_bytes`. Both signatures are Ed25519, base64url without
//! padding; public keys are the raw 32 bytes, base64url. This module only **verifies** — signing
//! keys live in the browser (WebCrypto, non-extractable) and on the server, never here.

use crate::canon_json;
use crate::hash::sha256_hex;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const CERTIFICATE_SCHEMA: u16 = 1;

/// Characters of text per input origin. Every key is present in a v1 payload (0 allowed).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModalityChars {
    pub typed: u64,
    pub dictated: u64,
    pub ime: u64,
    pub autocorrect: u64,
    pub paste_small: u64,
    pub paste_legacy: u64,
    pub paste_own_draft: u64,
    pub paste_quote: u64,
    pub paste_undeclared: u64,
    pub editor_accepted: u64,
    pub system: u64,
    /// A client's manuscript brought in by a professional. Absent in payloads signed before it
    /// existed; the canonical encoding must therefore treat 0 and absent alike.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub paste_client: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl ModalityChars {
    pub fn total(&self) -> u64 {
        self.typed
            + self.dictated
            + self.ime
            + self.autocorrect
            + self.paste_small
            + self.paste_legacy
            + self.paste_own_draft
            + self.paste_quote
            + self.paste_undeclared
            + self.editor_accepted
            + self.system
            + self.paste_client
    }
}

/// What the author signs. Field names are the wire names; the canonical encoding sorts them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificatePayload {
    pub schema: u16,
    /// Server-issued UUID v4; the client puts it into the payload before signing.
    pub cert_id: String,
    /// `"document"` | `"project"` | `"export"` (the text), `"reading"` (a reader's sittings on a
    /// manuscript) | `"pass"` (an editor's sittings on an editorial pass).
    pub scope: String,
    pub subject_id: String,
    /// SHA-256 hex of the canonical text (export scope: of the exported file bytes).
    pub text_hash: String,
    pub word_count: u64,
    /// The document's chain head (`chain_hash` of the latest session summary).
    pub ledger_head: String,
    pub session_count: u64,
    /// The days of the first and last sitting, `YYYY-MM-DD` (UTC). Certificates issued from 17 Nov
    /// 2026 state these; null when no sitting was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_session_on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_session_on: Option<String>,
    /// The same to the second, as certificates issued before then were signed. Optional so both
    /// shapes parse; the signatures are checked over the JSON as it came, never this struct.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_session_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_session_at: Option<String>,
    /// Characters of text per input origin (`ModalityChars`) for every scope but a reading, whose
    /// one measure is seconds on screen: `{"screen": n}`, or `{}` when nothing was recorded. Kept
    /// as JSON and checked per scope in `validate`; see `text_modality` and `screen_seconds`.
    pub modality_chars: Value,
    /// `"public"` | `"public_hash"` | `"reviewer"` | `"forensic"`.
    pub disclosure: String,
    /// First 16 hex chars of sha256(author public key raw bytes).
    pub author_key_id: String,
    pub issued_at: String,
}

pub const SCOPES: [&str; 5] = ["document", "project", "export", "reading", "pass"];
pub const DISCLOSURES: [&str; 4] = ["public", "public_hash", "reviewer", "forensic"];

impl CertificatePayload {
    /// Structural checks that do not need any key material.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.schema != CERTIFICATE_SCHEMA {
            errors.push(format!("unsupported schema {}", self.schema));
        }
        if !SCOPES.contains(&self.scope.as_str()) {
            errors.push(format!("unknown scope {:?}", self.scope));
        }
        if self.scope == "reading" {
            if self.screen_seconds().is_none() {
                errors.push(
                    "modality_chars of a reading is not {\"screen\": seconds} (or {})".into(),
                );
            }
        } else if let Err(e) = serde_json::from_value::<ModalityChars>(self.modality_chars.clone())
        {
            errors.push(format!("modality_chars: {e}"));
        }
        if !DISCLOSURES.contains(&self.disclosure.as_str()) {
            errors.push(format!("unknown disclosure {:?}", self.disclosure));
        }
        if !is_hex(&self.text_hash, 64) {
            errors.push("text_hash is not 64 lowercase hex chars".into());
        }
        if !is_hex(&self.ledger_head, 64) {
            errors.push("ledger_head is not 64 lowercase hex chars".into());
        }
        if !is_hex(&self.author_key_id, 16) {
            errors.push("author_key_id is not 16 lowercase hex chars".into());
        }
        if self.cert_id.is_empty() {
            errors.push("cert_id is empty".into());
        }
        for (name, day) in [
            ("first_session_on", &self.first_session_on),
            ("last_session_on", &self.last_session_on),
        ] {
            if let Some(d) = day {
                if !is_day(d) {
                    errors.push(format!("{name} is not a YYYY-MM-DD date"));
                }
            }
        }
        errors
    }

    /// The text's origins, for every scope but a reading. None when they don't parse (`validate`
    /// lists why) or for a reading.
    pub fn text_modality(&self) -> Option<ModalityChars> {
        if self.scope == "reading" {
            return None;
        }
        serde_json::from_value(self.modality_chars.clone()).ok()
    }

    /// A reading's seconds on screen: `{"screen": n}`, or 0 for `{}`. None for any other shape.
    pub fn screen_seconds(&self) -> Option<u64> {
        let o = self.modality_chars.as_object()?;
        if o.keys().any(|k| k != "screen") {
            return None;
        }
        match o.get("screen") {
            None => Some(0),
            Some(v) => v.as_u64(),
        }
    }

    /// The span of sittings as days, whichever form the certificate states them in: an older
    /// certificate's timestamps are cut to their UTC day (they are written in UTC, `...Z`).
    pub fn sitting_days(&self) -> (Option<&str>, Option<&str>) {
        (
            self.first_session_on.as_deref().or_else(|| {
                self.first_session_at
                    .as_deref()
                    .map(|t| t.get(..10).unwrap_or(t))
            }),
            self.last_session_on.as_deref().or_else(|| {
                self.last_session_at
                    .as_deref()
                    .map(|t| t.get(..10).unwrap_or(t))
            }),
        )
    }
}

fn is_day(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Canonical bytes of a payload: the exact message the author signs.
pub fn payload_canonical_bytes(payload: &CertificatePayload) -> Vec<u8> {
    let v = serde_json::to_value(payload).expect("payload serialises");
    canon_json::encode_bytes(&v)
}

/// Canonical bytes of an arbitrary JSON payload (extra or unknown fields are kept, so a v2
/// certificate with additional fields still verifies against what was actually signed).
pub fn value_canonical_bytes(payload: &Value) -> Vec<u8> {
    canon_json::encode_bytes(payload)
}

/// `author_key_id` for a raw public key: first 16 hex chars of its SHA-256.
pub fn key_id(public_key_raw: &[u8]) -> String {
    sha256_hex(public_key_raw)[..16].to_string()
}

/// Outcome of an offline verification. `errors` explains every `false` above it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub author_sig_ok: bool,
    pub server_sig_ok: bool,
    /// SHA-256 hex of the canonical payload bytes (what a third party quotes).
    pub payload_hash: String,
    pub errors: Vec<String>,
}

impl VerifyReport {
    pub fn all_ok(&self) -> bool {
        self.author_sig_ok && self.server_sig_ok && self.errors.is_empty()
    }
}

pub fn decode_b64url(label: &str, s: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(s.trim())
        .map_err(|e| format!("{label}: invalid base64url: {e}"))
}

pub fn decode_public_key(label: &str, b64url: &str) -> Result<VerifyingKey, String> {
    let raw = decode_b64url(label, b64url)?;
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| format!("{label}: expected 32 bytes, got {}", raw.len()))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| format!("{label}: not a valid Ed25519 point: {e}"))
}

pub fn decode_signature(label: &str, b64url: &str) -> Result<Signature, String> {
    let raw = decode_b64url(label, b64url)?;
    let arr: [u8; 64] = raw
        .as_slice()
        .try_into()
        .map_err(|_| format!("{label}: expected 64 bytes, got {}", raw.len()))?;
    Ok(Signature::from_bytes(&arr))
}

/// Verify both signatures on a certificate.
///
/// `payload_json` is the payload as JSON text in any formatting/key order; it is canonicalised
/// here. Unknown fields are preserved for signing purposes but the v1 schema is still validated
/// (schema errors go into `errors`, they do not stop signature checks).
pub fn verify_certificate(
    payload_json: &str,
    author_sig_b64url: &str,
    author_pub_b64url: &str,
    server_sig_b64url: &str,
    server_pub_b64url: &str,
) -> VerifyReport {
    let mut report = VerifyReport::default();

    let value: Value = match serde_json::from_str(payload_json) {
        Ok(v) => v,
        Err(e) => {
            report.errors.push(format!("payload: invalid JSON: {e}"));
            return report;
        }
    };
    if !value.is_object() {
        report.errors.push("payload: not a JSON object".into());
        return report;
    }
    let canonical = value_canonical_bytes(&value);
    report.payload_hash = sha256_hex(&canonical);

    match serde_json::from_value::<CertificatePayload>(value.clone()) {
        Ok(p) => {
            report.errors.extend(p.validate());
            // The key id in the payload must be derived from the key that signed it.
            if let Ok(raw) = decode_b64url("author_public_key", author_pub_b64url) {
                if key_id(&raw) != p.author_key_id {
                    report
                        .errors
                        .push("author_key_id does not match author_public_key".into());
                }
            }
        }
        Err(e) => report.errors.push(format!(
            "payload: does not match certificate schema v1: {e}"
        )),
    }

    let author_sig_bytes = decode_b64url("author_signature", author_sig_b64url);

    match (
        decode_public_key("author_public_key", author_pub_b64url),
        decode_signature("author_signature", author_sig_b64url),
    ) {
        (Ok(pk), Ok(sig)) => match pk.verify(&canonical, &sig) {
            Ok(()) => report.author_sig_ok = true,
            Err(_) => report
                .errors
                .push("author_signature does not verify over canonical payload".into()),
        },
        (pk, sig) => {
            if let Err(e) = pk {
                report.errors.push(e);
            }
            if let Err(e) = sig {
                report.errors.push(e);
            }
        }
    }

    match (
        decode_public_key("server_public_key", server_pub_b64url),
        decode_signature("server_signature", server_sig_b64url),
        author_sig_bytes,
    ) {
        (Ok(pk), Ok(sig), Ok(author_sig)) => {
            let mut msg = canonical.clone();
            msg.extend_from_slice(&author_sig);
            match pk.verify(&msg, &sig) {
                Ok(()) => report.server_sig_ok = true,
                Err(_) => report.errors.push(
                    "server_signature does not verify over canonical payload ++ author_signature"
                        .into(),
                ),
            }
        }
        (pk, sig, _) => {
            if let Err(e) = pk {
                report.errors.push(e);
            }
            if let Err(e) = sig {
                report.errors.push(e);
            }
            // A bad author_signature encoding was already reported above.
        }
    }

    report
}

#[cfg(test)]
pub(crate) mod test_support {
    //! Signing helpers for tests and fixture generation only. Never compiled into the library.
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    pub fn keypair(seed: u64) -> SigningKey {
        // Deterministic keys so fixtures are reproducible; entropy is irrelevant in tests.
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (seed
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .rotate_left(i as u32 * 7)
                >> (i % 8)) as u8;
        }
        SigningKey::from_bytes(&bytes)
    }

    pub fn random_keypair() -> SigningKey {
        SigningKey::generate(&mut rand::rngs::OsRng)
    }

    pub fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    pub fn sample_payload(author: &SigningKey) -> CertificatePayload {
        CertificatePayload {
            schema: CERTIFICATE_SCHEMA,
            cert_id: "3f1c9d6e-8b2a-4c5e-9f0d-1a2b3c4d5e6f".into(),
            scope: "document".into(),
            subject_id: "0b8e2c1a-5d4f-4a3b-8c7d-6e5f4a3b2c1d".into(),
            text_hash: sha256_hex(b"canonical text"),
            word_count: 1842,
            ledger_head: sha256_hex(b"head"),
            session_count: 7,
            first_session_on: None,
            last_session_on: None,
            first_session_at: Some("2026-09-01T09:12:00Z".into()),
            last_session_at: Some("2026-09-20T22:41:13Z".into()),
            modality_chars: serde_json::to_value(ModalityChars {
                typed: 9800,
                autocorrect: 120,
                paste_quote: 340,
                ..Default::default()
            })
            .unwrap(),
            disclosure: "public_hash".into(),
            author_key_id: key_id(author.verifying_key().as_bytes()),
            issued_at: "2026-09-21T08:00:00Z".into(),
        }
    }

    /// Full signed bundle: (payload_json, author_sig, author_pub, server_sig, server_pub).
    pub fn sign_bundle(
        payload: &CertificatePayload,
        author: &SigningKey,
        server: &SigningKey,
    ) -> (String, String, String, String, String) {
        let canonical = payload_canonical_bytes(payload);
        let author_sig = author.sign(&canonical);
        let mut msg = canonical.clone();
        msg.extend_from_slice(&author_sig.to_bytes());
        let server_sig = server.sign(&msg);
        (
            serde_json::to_string_pretty(payload).unwrap(),
            b64(&author_sig.to_bytes()),
            b64(author.verifying_key().as_bytes()),
            b64(&server_sig.to_bytes()),
            b64(server.verifying_key().as_bytes()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    #[test]
    fn canonical_bytes_sort_fields_and_match_json_value_path() {
        let author = keypair(1);
        let p = sample_payload(&author);
        let bytes = payload_canonical_bytes(&p);
        let s = String::from_utf8(bytes.clone()).unwrap();
        assert!(s.starts_with("{\"author_key_id\":\""), "{s}");
        assert!(s.contains(
            "\"modality_chars\":{\"autocorrect\":120,\"dictated\":0,\"editor_accepted\":0,"
        ));
        assert!(!s.contains(' '));
        // Pretty JSON with shuffled keys canonicalises to the same bytes.
        let pretty = serde_json::to_string_pretty(&p).unwrap();
        let v: Value = serde_json::from_str(&pretty).unwrap();
        assert_eq!(value_canonical_bytes(&v), bytes);
    }

    #[test]
    fn valid_certificate_verifies() {
        let author = random_keypair();
        let server = random_keypair();
        let p = sample_payload(&author);
        let (json, a_sig, a_pub, s_sig, s_pub) = sign_bundle(&p, &author, &server);
        let r = verify_certificate(&json, &a_sig, &a_pub, &s_sig, &s_pub);
        assert!(r.all_ok(), "{:?}", r.errors);
        assert_eq!(r.payload_hash, sha256_hex(&payload_canonical_bytes(&p)));
    }

    #[test]
    fn tampered_payload_fails_both_signatures() {
        let author = random_keypair();
        let server = random_keypair();
        let p = sample_payload(&author);
        let (json, a_sig, a_pub, s_sig, s_pub) = sign_bundle(&p, &author, &server);
        let tampered = json.replace("1842", "1843");
        assert_ne!(tampered, json);
        let r = verify_certificate(&tampered, &a_sig, &a_pub, &s_sig, &s_pub);
        assert!(!r.author_sig_ok);
        assert!(!r.server_sig_ok);
        assert!(r
            .errors
            .iter()
            .any(|e| e.contains("author_signature does not verify")));
        assert!(r
            .errors
            .iter()
            .any(|e| e.contains("server_signature does not verify")));
    }

    #[test]
    fn wrong_author_key_fails_author_only() {
        let author = random_keypair();
        let impostor = random_keypair();
        let server = random_keypair();
        let p = sample_payload(&author);
        let (json, a_sig, _a_pub, s_sig, s_pub) = sign_bundle(&p, &author, &server);
        let r = verify_certificate(
            &json,
            &a_sig,
            &b64(impostor.verifying_key().as_bytes()),
            &s_sig,
            &s_pub,
        );
        assert!(!r.author_sig_ok);
        assert!(
            r.server_sig_ok,
            "server countersignature is independent of the claimed author key"
        );
        assert!(r
            .errors
            .iter()
            .any(|e| e.contains("author_key_id does not match")));
    }

    #[test]
    fn wrong_server_key_fails_server_only() {
        let author = random_keypair();
        let server = random_keypair();
        let other = random_keypair();
        let p = sample_payload(&author);
        let (json, a_sig, a_pub, s_sig, _s_pub) = sign_bundle(&p, &author, &server);
        let r = verify_certificate(
            &json,
            &a_sig,
            &a_pub,
            &s_sig,
            &b64(other.verifying_key().as_bytes()),
        );
        assert!(r.author_sig_ok);
        assert!(!r.server_sig_ok);
    }

    #[test]
    fn swapped_author_signature_breaks_countersignature() {
        let author = random_keypair();
        let server = random_keypair();
        let p = sample_payload(&author);
        let (json, _a_sig, a_pub, s_sig, s_pub) = sign_bundle(&p, &author, &server);
        // A second valid author signature over a different message.
        let other_sig = b64(&ed25519_dalek::Signer::sign(&author, b"something else").to_bytes());
        let r = verify_certificate(&json, &other_sig, &a_pub, &s_sig, &s_pub);
        assert!(!r.author_sig_ok);
        assert!(!r.server_sig_ok);
    }

    #[test]
    fn malformed_inputs_are_reported_not_panicked() {
        let r = verify_certificate("{not json", "x", "y", "z", "w");
        assert!(!r.author_sig_ok && !r.server_sig_ok);
        assert!(r.errors[0].contains("invalid JSON"));

        let author = random_keypair();
        let server = random_keypair();
        let (json, a_sig, a_pub, s_sig, _) =
            sign_bundle(&sample_payload(&author), &author, &server);
        let r = verify_certificate(&json, &a_sig, &a_pub, &s_sig, "AAAA");
        assert!(r.author_sig_ok);
        assert!(!r.server_sig_ok);
        assert!(r
            .errors
            .iter()
            .any(|e| e.contains("server_public_key: expected 32 bytes")));

        let r = verify_certificate("[1,2]", &a_sig, &a_pub, &s_sig, &a_pub);
        assert!(r.errors.iter().any(|e| e.contains("not a JSON object")));
    }

    #[test]
    fn schema_violations_are_listed_but_signatures_still_checked() {
        let author = random_keypair();
        let server = random_keypair();
        let mut p = sample_payload(&author);
        p.scope = "galaxy".into();
        p.disclosure = "secret".into();
        let (json, a_sig, a_pub, s_sig, s_pub) = sign_bundle(&p, &author, &server);
        let r = verify_certificate(&json, &a_sig, &a_pub, &s_sig, &s_pub);
        assert!(r.author_sig_ok && r.server_sig_ok);
        assert!(!r.all_ok());
        assert!(r.errors.iter().any(|e| e.contains("unknown scope")));
        assert!(r.errors.iter().any(|e| e.contains("unknown disclosure")));
    }

    #[test]
    fn a_certificate_stating_days_verifies_and_carries_no_hour() {
        let author = random_keypair();
        let server = random_keypair();
        let mut p = sample_payload(&author);
        p.first_session_at = None;
        p.last_session_at = None;
        p.first_session_on = Some("2026-09-01".into());
        p.last_session_on = Some("2026-09-20".into());
        let (json, a_sig, a_pub, s_sig, s_pub) = sign_bundle(&p, &author, &server);
        assert!(!json.contains("first_session_at"));
        let r = verify_certificate(&json, &a_sig, &a_pub, &s_sig, &s_pub);
        assert!(r.all_ok(), "{:?}", r.errors);
        assert_eq!(p.sitting_days(), (Some("2026-09-01"), Some("2026-09-20")));
    }

    #[test]
    fn an_older_certificate_with_times_reads_by_its_days() {
        let author = random_keypair();
        let p = sample_payload(&author);
        assert_eq!(p.sitting_days(), (Some("2026-09-01"), Some("2026-09-20")));
    }

    #[test]
    fn a_certificate_with_no_sittings_parses_with_null_days() {
        // Signed by the server with `null` for both: the JSON path keeps the nulls, so the
        // signatures hold, and the schema reads them as absent.
        let author = random_keypair();
        let server = random_keypair();
        let p = sample_payload(&author);
        let mut v = serde_json::to_value(&p).unwrap();
        let o = v.as_object_mut().unwrap();
        o.remove("first_session_at");
        o.remove("last_session_at");
        o.insert("first_session_on".into(), Value::Null);
        o.insert("last_session_on".into(), Value::Null);
        o.insert("session_count".into(), 0.into());
        let canonical = value_canonical_bytes(&v);
        use ed25519_dalek::Signer;
        let a_sig = author.sign(&canonical);
        let mut msg = canonical.clone();
        msg.extend_from_slice(&a_sig.to_bytes());
        let s_sig = server.sign(&msg);
        let r = verify_certificate(
            &v.to_string(),
            &b64(&a_sig.to_bytes()),
            &b64(author.verifying_key().as_bytes()),
            &b64(&s_sig.to_bytes()),
            &b64(server.verifying_key().as_bytes()),
        );
        assert!(r.all_ok(), "{:?}", r.errors);
    }

    #[test]
    fn a_reading_certificate_with_time_on_screen_verifies() {
        let author = random_keypair();
        let server = random_keypair();
        for screen in [serde_json::json!({"screen": 412}), serde_json::json!({})] {
            let mut p = sample_payload(&author);
            p.scope = "reading".into();
            p.modality_chars = screen;
            let (json, a_sig, a_pub, s_sig, s_pub) = sign_bundle(&p, &author, &server);
            let r = verify_certificate(&json, &a_sig, &a_pub, &s_sig, &s_pub);
            assert!(r.all_ok(), "{:?}", r.errors);
            assert!(p.text_modality().is_none());
        }
    }

    #[test]
    fn a_reading_with_text_origins_or_a_pass_with_screen_time_is_listed() {
        let author = random_keypair();
        let mut reading = sample_payload(&author);
        reading.scope = "reading".into();
        assert!(reading
            .validate()
            .iter()
            .any(|e| e.contains("modality_chars of a reading")));

        let mut pass = sample_payload(&author);
        pass.scope = "pass".into();
        assert!(pass.validate().is_empty(), "{:?}", pass.validate());
        pass.modality_chars = serde_json::json!({"screen": 5});
        assert!(pass
            .validate()
            .iter()
            .any(|e| e.starts_with("modality_chars:")));
    }

    #[test]
    fn a_day_that_is_not_a_date_is_listed() {
        let author = random_keypair();
        let mut p = sample_payload(&author);
        p.first_session_on = Some("2026-09-01T09:12:00Z".into());
        assert!(p
            .validate()
            .iter()
            .any(|e| e.contains("first_session_on is not a YYYY-MM-DD date")));
    }

    #[test]
    fn key_id_is_first_16_hex_of_sha256() {
        let pk = [7u8; 32];
        assert_eq!(key_id(&pk), &sha256_hex(&pk)[..16]);
        assert_eq!(key_id(&pk).len(), 16);
    }
}
