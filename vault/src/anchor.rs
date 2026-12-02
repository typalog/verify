//! ⚓ Offline checks of a certificate's anchors, from the verify JSON (the evidence bundle) alone.
//!
//! Each anchor in the bundle is a Merkle root sent to outside timestamp authorities. Three things
//! are checked without a network:
//!
//! 1. **Inclusion.** The certificate's leaf, `sha256(cert_id)`, folds up the anchor's audit path
//!    (`inclusion.path`) to the anchor's `merkle_root`. A certificate's own root (`anchor_kind:
//!    "certificate"`) also lists its leaves, which must be exactly `sha256(cert_id)`,
//!    `sha256(server_signature)` and the certificate's `ledger_head`, and hash to that root.
//! 2. **The RFC 3161 token names the root.** The token (`receipts.rfc3161.response_der_b64`)
//!    carries the root's 32 bytes as its message imprint. The authority's own signature on the
//!    token is for `openssl ts -verify` with the authority's certificate; it is not checked here.
//! 3. **The Rekor entry records the root.** The entry's body (`receipts.rekor.entry.body`) names
//!    `sha256(root as hex text)` as the artifact hash; its log index can be looked up on Rekor.
//! 4. **The OpenTimestamps proof is for the root.** The `.ots` file (`receipts.ots.ots_b64`) starts
//!    from the root as its digest. Its path into Bitcoin is completed and checked with
//!    `ots upgrade` and `ots verify`, which need a Bitcoin node or block explorer, not here.
//!
//! And for a reviewer's bundle, every session: its chain hash folds to its day's root, and that
//! day is never earlier than the day the session says it ended.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::Value;

use crate::hash::{merkle_fold, merkle_root_hex, sha256_hex};

/// One line of the report. `ok: None` is "present but not checkable here", never a failure.
#[derive(Debug, Clone, PartialEq)]
pub struct Check {
    pub ok: Option<bool>,
    pub line: String,
}

impl Check {
    fn pass(line: String) -> Self {
        Check {
            ok: Some(true),
            line,
        }
    }
    fn fail(line: String) -> Self {
        Check {
            ok: Some(false),
            line,
        }
    }
    fn note(line: String) -> Self {
        Check { ok: None, line }
    }
}

fn path_of(v: &Value) -> Option<Vec<(String, String)>> {
    v.as_array()?
        .iter()
        .map(|step| {
            Some((
                step.get("hash")?.as_str()?.to_string(),
                step.get("side")?.as_str()?.to_string(),
            ))
        })
        .collect()
}

/// Whether a leaf folds up an `inclusion` object (`{leaf, path}`) to `root`.
pub fn proves(inclusion: &Value, leaf: &str, root: &str) -> bool {
    let claimed = inclusion.get("leaf").and_then(Value::as_str);
    if claimed.is_some_and(|c| c != leaf) {
        return false;
    }
    match inclusion.get("path").and_then(path_of) {
        Some(path) => merkle_fold(leaf, &path).as_deref() == Some(root),
        None => false,
    }
}

/// The three leaves of a certificate's own root, sorted, as the server builds them.
pub fn certificate_leaves(cert_id: &str, server_signature: &str, ledger_head: &str) -> Vec<String> {
    let mut leaves = vec![
        sha256_hex(cert_id.as_bytes()),
        sha256_hex(server_signature.as_bytes()),
        ledger_head.to_string(),
    ];
    leaves.retain(|l| !l.is_empty());
    leaves.sort();
    leaves.dedup();
    leaves
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn rfc3161_check(receipt: &Value, root: &str, label: &str) -> Option<Check> {
    let der_b64 = receipt.get("response_der_b64").and_then(Value::as_str)?;
    let der = match STANDARD.decode(der_b64) {
        Ok(d) => d,
        Err(_) => {
            return Some(Check::fail(format!(
                "{label}: RFC 3161 token is not base64"
            )))
        }
    };
    let root_bytes = hex::decode(root).unwrap_or_default();
    Some(if find_subslice(&der, &root_bytes) {
        Check::pass(format!(
            "{label}: RFC 3161 token names this root (its signature: `openssl ts -verify`)"
        ))
    } else {
        Check::fail(format!("{label}: RFC 3161 token does not name this root"))
    })
}

/// An `.ots` file's header: magic, version 1, the sha256 file-hash op; the digest follows.
const OTS_HEADER: &[u8] =
    b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08";

fn ots_check(receipt: &Value, root: &str, label: &str) -> Option<Check> {
    let b64 = receipt.get("ots_b64").and_then(Value::as_str)?;
    let ots = match STANDARD.decode(b64) {
        Ok(b) => b,
        Err(_) => {
            return Some(Check::fail(format!(
                "{label}: OpenTimestamps proof is not base64"
            )))
        }
    };
    let root_bytes = hex::decode(root).unwrap_or_default();
    let digest = ots.get(OTS_HEADER.len()..OTS_HEADER.len() + 32);
    Some(
        if ots.starts_with(OTS_HEADER) && digest == Some(root_bytes.as_slice()) {
            Check::pass(format!(
            "{label}: OpenTimestamps proof is for this root (into Bitcoin: `ots upgrade`, `ots verify`)"
        ))
        } else {
            Check::fail(format!(
                "{label}: OpenTimestamps proof is not for this root"
            ))
        },
    )
}

fn rekor_check(receipt: &Value, root: &str, label: &str) -> Option<Check> {
    let entry = receipt.get("entry")?;
    let body_b64 = entry.get("body").and_then(Value::as_str)?;
    let body: Value = STANDARD
        .decode(body_b64)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())?;
    let hashed = body
        .pointer("/spec/data/hash/value")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let index = receipt
        .get("log_index")
        .or_else(|| entry.get("logIndex"))
        .map(|v| v.to_string())
        .unwrap_or_else(|| "?".into());
    Some(if hashed == sha256_hex(root.as_bytes()) {
        Check::pass(format!("{label}: Rekor entry {index} records this root"))
    } else {
        Check::fail(format!(
            "{label}: Rekor entry {index} records a different artifact"
        ))
    })
}

/// Every anchor in the bundle, checked. Empty when the bundle carries none.
pub fn check_anchors(
    cert_id: &str,
    server_signature: &str,
    ledger_head: &str,
    anchors: &Value,
) -> Vec<Check> {
    let Some(list) = anchors.as_array() else {
        return vec![];
    };
    let cert_leaf = sha256_hex(cert_id.as_bytes());
    let mut out = Vec::new();

    for a in list {
        let root = a.get("merkle_root").and_then(Value::as_str).unwrap_or("");
        let date = a.get("date").and_then(Value::as_str).unwrap_or("?");
        let kind = a
            .get("anchor_kind")
            .and_then(Value::as_str)
            .unwrap_or("daily");
        let label = if kind == "certificate" {
            format!("certificate's own anchor {date}")
        } else {
            format!("daily anchor {date}")
        };

        if root.is_empty() {
            out.push(Check::note(format!("{label}: no root in bundle")));
            continue;
        }

        let mut proven = false;
        if let Some(leaves) = a.get("leaves").and_then(Value::as_array) {
            let leaves: Vec<String> = leaves
                .iter()
                .filter_map(|l| l.as_str().map(String::from))
                .collect();
            let expected = certificate_leaves(cert_id, server_signature, ledger_head);
            if kind == "certificate" && leaves != expected {
                out.push(Check::fail(format!(
                    "{label}: leaves are not this certificate's id, countersignature and ledger head"
                )));
                continue;
            }
            if merkle_root_hex(&leaves) != root {
                out.push(Check::fail(format!(
                    "{label}: leaves do not hash to its root"
                )));
                continue;
            }
            proven = leaves.contains(&cert_leaf);
        }
        match a.get("inclusion") {
            Some(inc) if !inc.is_null() => {
                if proves(inc, &cert_leaf, root) {
                    proven = true;
                } else {
                    out.push(Check::fail(format!(
                        "{label}: inclusion proof does not fold to its root"
                    )));
                    continue;
                }
            }
            _ => {}
        }
        if proven {
            out.push(Check::pass(format!(
                "{label}: certificate is under root {root}"
            )));
        } else if a.get("merkle_root").and_then(Value::as_str) == Some(ledger_head) {
            out.push(Check::pass(format!(
                "{label}: root is the certificate's ledger head"
            )));
        } else {
            out.push(Check::note(format!(
                "{label}: no inclusion proof in bundle; not checked"
            )));
            continue;
        }

        let receipts = a.get("receipts").cloned().unwrap_or(Value::Null);
        let mut checked_receipt = false;
        if let Some(c) = receipts
            .get("rfc3161")
            .and_then(|r| rfc3161_check(r, root, &label))
        {
            checked_receipt = true;
            out.push(c);
        }
        if let Some(c) = receipts
            .get("rekor")
            .and_then(|r| rekor_check(r, root, &label))
        {
            checked_receipt = true;
            out.push(c);
        }
        if let Some(c) = receipts.get("ots").and_then(|r| ots_check(r, root, &label)) {
            checked_receipt = true;
            out.push(c);
        }
        if !checked_receipt {
            out.push(Check::note(format!(
                "{label}: no authority receipt in bundle (not anchored yet, or an older bundle)"
            )));
        }
    }
    out
}

/// A reviewer bundle's sessions: each proven under its day's root, and anchored no earlier than
/// the day it says it ended. Empty when the bundle has no reviewer layer.
pub fn check_sessions(reviewer: &Value) -> Vec<Check> {
    let Some(sessions) = reviewer.get("sessions").and_then(Value::as_array) else {
        return vec![];
    };
    let (mut proven, mut pending) = (0usize, 0usize);
    let mut out = Vec::new();

    for (i, s) in sessions.iter().enumerate() {
        let Some(chain_hash) = s.get("chain_hash").and_then(Value::as_str) else {
            pending += 1;
            continue;
        };
        let anchor = match s.get("anchor") {
            Some(a) if !a.is_null() => a,
            _ => {
                pending += 1;
                continue;
            }
        };
        let root = anchor
            .get("merkle_root")
            .and_then(Value::as_str)
            .unwrap_or("");
        let day = anchor.get("date").and_then(Value::as_str).unwrap_or("");
        let ok = anchor
            .get("inclusion")
            .is_some_and(|inc| proves(inc, chain_hash, root));
        if !ok {
            out.push(Check::fail(format!(
                "session {}: proof does not fold to the {day} root",
                i + 1
            )));
            continue;
        }
        let ended = s
            .get("ended_at")
            .and_then(Value::as_str)
            .map(|t| &t[..t.len().min(10)])
            .unwrap_or("");
        if !ended.is_empty() && !day.is_empty() && day < ended {
            out.push(Check::fail(format!(
                "session {}: anchored {day}, before the day it says it ended ({ended})",
                i + 1
            )));
            continue;
        }
        proven += 1;
    }

    if out.is_empty() {
        out.push(Check::pass(format!(
            "{proven} session(s) proven under their day's root, none anchored before its date{}",
            if pending > 0 {
                format!("; {pending} not anchored yet")
            } else {
                String::new()
            }
        )));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::merkle_proof;
    use serde_json::json;

    fn proof_json(leaves: &[String], i: usize) -> Value {
        json!({
            "leaf": leaves[i],
            "path": merkle_proof(leaves, i)
                .into_iter()
                .map(|(h, s)| json!({"hash": h, "side": s}))
                .collect::<Vec<_>>()
        })
    }

    #[test]
    fn a_daily_anchor_with_a_good_proof_and_receipts_passes() {
        let cert = "cert-1";
        let leaves = vec![
            sha256_hex(b"a"),
            sha256_hex(cert.as_bytes()),
            sha256_hex(b"c"),
        ];
        let root = merkle_root_hex(&leaves);
        let mut der = vec![0x30, 0x82];
        der.extend(hex::decode(&root).unwrap());
        let body = json!({"spec": {"data": {"hash": {"value": sha256_hex(root.as_bytes())}}}});
        let anchors = json!([{
            "date": "2026-12-02",
            "merkle_root": root,
            "inclusion": proof_json(&leaves, 1),
            "receipts": {
                "rfc3161": {"ok": true, "response_der_b64": STANDARD.encode(&der)},
                "rekor": {"ok": true, "log_index": 7,
                          "entry": {"body": STANDARD.encode(body.to_string())}}
            }
        }]);
        let checks = check_anchors(cert, "sig", "head", &anchors);
        assert!(checks.iter().all(|c| c.ok == Some(true)), "{checks:?}");
        assert_eq!(checks.len(), 3);
    }

    #[test]
    fn an_opentimestamps_proof_must_start_from_the_root() {
        let cert = "cert-1";
        let leaves = vec![sha256_hex(cert.as_bytes())];
        let root = merkle_root_hex(&leaves);
        let ots_for = |digest: &str| {
            let mut b = OTS_HEADER.to_vec();
            b.extend(hex::decode(digest).unwrap());
            b.extend([0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e, 0x00]);
            STANDARD.encode(b)
        };
        let anchor = |digest: &str| {
            json!([{"date": "d", "merkle_root": root, "inclusion": proof_json(&leaves, 0),
                    "receipts": {"ots": {"ok": true, "ots_b64": ots_for(digest)}}}])
        };
        let good = check_anchors(cert, "sig", "head", &anchor(&root));
        assert_eq!(good.last().unwrap().ok, Some(true), "{good:?}");
        let bad = check_anchors(cert, "sig", "head", &anchor(&sha256_hex(b"other")));
        assert_eq!(bad.last().unwrap().ok, Some(false), "{bad:?}");
    }

    #[test]
    fn a_forged_proof_or_receipt_fails() {
        let cert = "cert-1";
        let leaves = vec![sha256_hex(b"a"), sha256_hex(cert.as_bytes())];
        let root = merkle_root_hex(&leaves);
        let mut proof = proof_json(&leaves, 1);
        proof["path"][0]["hash"] = json!(sha256_hex(b"forged"));
        let checks = check_anchors(
            cert,
            "sig",
            "head",
            &json!([{"date": "d", "merkle_root": root, "inclusion": proof}]),
        );
        assert_eq!(checks[0].ok, Some(false));

        let wrong = json!([{
            "date": "d", "merkle_root": root, "inclusion": proof_json(&leaves, 1),
            "receipts": {"rfc3161": {"response_der_b64": STANDARD.encode([1u8, 2, 3])}}
        }]);
        let checks = check_anchors(cert, "sig", "head", &wrong);
        assert_eq!(checks.last().unwrap().ok, Some(false), "{checks:?}");
    }

    #[test]
    fn a_certificate_root_must_hold_exactly_its_own_leaves() {
        let head = sha256_hex(b"head");
        let leaves = certificate_leaves("c", "sig", &head);
        let root = merkle_root_hex(&leaves);
        let good = json!([{"anchor_kind": "certificate", "date": "d", "merkle_root": root,
                           "leaves": leaves}]);
        let checks = check_anchors("c", "sig", &head, &good);
        assert_eq!(checks[0].ok, Some(true), "{checks:?}");

        // The same root presented for another certificate.
        let checks = check_anchors("other", "sig", &head, &good);
        assert_eq!(checks[0].ok, Some(false), "{checks:?}");
    }

    #[test]
    fn sessions_are_proven_and_never_anchored_before_their_day() {
        let leaves = vec![sha256_hex(b"s1"), sha256_hex(b"s2")];
        let root = merkle_root_hex(&leaves);
        let session = |i: usize, ended: &str, day: &str| {
            json!({"chain_hash": leaves[i], "ended_at": ended,
                   "anchor": {"date": day, "merkle_root": root, "inclusion": proof_json(&leaves, i)}})
        };
        let ok = json!({"sessions": [
            session(0, "2026-11-30T10:00:00Z", "2026-11-30"),
            session(1, "2026-11-28T10:00:00Z", "2026-11-30"),
            {"chain_hash": sha256_hex(b"s3"), "anchor": null}
        ]});
        let checks = check_sessions(&ok);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].ok, Some(true));
        assert!(
            checks[0].line.contains("2 session(s) proven"),
            "{}",
            checks[0].line
        );
        assert!(checks[0].line.contains("1 not anchored yet"));

        let backdated = json!({"sessions": [session(0, "2026-12-01T10:00:00Z", "2026-11-30")]});
        let checks = check_sessions(&backdated);
        assert_eq!(checks[0].ok, Some(false));
        assert!(checks[0].line.contains("before the day it says it ended"));
    }
}
