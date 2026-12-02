//! 📦 The evidence bundle, checked whole: the one report the CLI prints and the offline page shows.
//!
//! The bundle is the JSON returned by `GET /api/verify/:cert_id` (or a file the author saved):
//! the certificate payload, both signatures and public keys, the chain (links, or the server's
//! summary of them), the anchors with their proofs and receipts, and for a reviewer the sessions.
//! `check_bundle` reads it with no network and no clock and returns a plain-text report and
//! whether everything verified. `typalog-verify` prints it; `checkBundle` (wasm) gives it to the
//! offline page, so both say exactly the same thing about the same file.

use serde::Deserialize;
use serde_json::Value;

use crate::anchor::{self, Check};
use crate::certificate::{self, CertificatePayload};
use crate::chain::{self, ChainLink};

#[derive(Deserialize)]
struct Bundle {
    certificate: Value,
    author_signature: String,
    author_public_key: String,
    server_signature: String,
    server_public_key: String,
    #[serde(default)]
    chain: Option<ChainField>,
    #[serde(default)]
    anchors: Value,
    #[serde(default)]
    reviewer: Value,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ChainField {
    Links(Vec<ChainLink>),
    Wrapped {
        links: Vec<ChainLink>,
    },
    /// The certificate page's download: how many links and whether the server found them whole.
    /// The links themselves aren't in it, so nothing here can re-check them.
    Summary {
        links: u64,
        #[serde(default)]
        intact: Option<bool>,
    },
}

/// The report text and whether everything verified. `Err` when the file is not a bundle at all.
pub fn check_bundle(bundle_text: &str) -> Result<(String, bool), String> {
    let bundle: Bundle = serde_json::from_str(bundle_text).map_err(|e| e.to_string())?;
    let payload_json = serde_json::to_string(&bundle.certificate).map_err(|e| e.to_string())?;
    let report = certificate::verify_certificate(
        &payload_json,
        &bundle.author_signature,
        &bundle.author_public_key,
        &bundle.server_signature,
        &bundle.server_public_key,
    );
    let payload: Option<CertificatePayload> =
        serde_json::from_value(bundle.certificate.clone()).ok();
    let mut summary: Option<(u64, Option<bool>)> = None;
    let links: Option<Vec<ChainLink>> = bundle.chain.and_then(|c| match c {
        ChainField::Links(l) | ChainField::Wrapped { links: l } => Some(l),
        ChainField::Summary { links, intact } => {
            summary = Some((links, intact));
            None
        }
    });

    let mut out = String::new();
    let mut all_ok = report.all_ok();

    out.push_str("Typalog Certificate of Composition — offline verification\n");
    out.push_str("==========================================================\n");
    if let Some(p) = &payload {
        out.push_str(&format!("certificate   {}\n", p.cert_id));
        out.push_str(&format!(
            "scope         {} · subject {}\n",
            p.scope, p.subject_id
        ));
        out.push_str(&format!("text hash     {}\n", p.text_hash));
        // Days only, whichever form the certificate was signed with.
        let (first, last) = p.sitting_days();
        let span = match (first, last) {
            (Some(a), Some(b)) if a == b => format!(", {a}"),
            (Some(a), Some(b)) => format!(", {a} → {b}"),
            _ => String::new(),
        };
        out.push_str(&format!(
            "words         {} across {} session(s){}\n",
            p.word_count, p.session_count, span
        ));
        // A reading measures time on screen; every other scope, the text's origins.
        if let Some(secs) = p
            .screen_seconds()
            .filter(|s| p.scope == "reading" && *s > 0)
        {
            out.push_str(&format!("on screen     {} min\n", (secs + 30) / 60));
        }
        let m = p.text_modality().unwrap_or_default();
        let total = m.total();
        if total > 0 {
            let pct = |n: u64| (n as f64 / total as f64 * 100.0).round() as u64;
            out.push_str(&format!(
                "origin        typed {}% · dictated {}% · ime {}% · autocorrect {}% · pasted {}% (declared {}%) · client {}% · editor {}% · system {}%\n",
                pct(m.typed),
                pct(m.dictated),
                pct(m.ime),
                pct(m.autocorrect),
                pct(m.paste_small + m.paste_legacy + m.paste_own_draft + m.paste_quote + m.paste_undeclared),
                pct(m.paste_legacy + m.paste_own_draft + m.paste_quote),
                pct(m.paste_client),
                pct(m.editor_accepted),
                pct(m.system)
            ));
        }
        out.push_str(&format!(
            "disclosure    {} · issued {}\n",
            p.disclosure, p.issued_at
        ));
        out.push_str(&format!("author key    {}\n", p.author_key_id));
        out.push_str(&format!("ledger head   {}\n", p.ledger_head));
    } else {
        out.push_str("certificate   (payload does not match schema v1 — see problems)\n");
    }
    out.push_str(&format!(
        "payload hash  {}\n",
        if report.payload_hash.is_empty() {
            "-"
        } else {
            &report.payload_hash
        }
    ));
    out.push('\n');
    out.push_str(&format!(
        "[{}] author signature\n",
        mark(report.author_sig_ok)
    ));
    out.push_str(&format!(
        "[{}] server countersignature\n",
        mark(report.server_sig_ok)
    ));

    match &links {
        None => match summary {
            Some((n, intact)) => out.push_str(&format!(
                "[ -] session chain not included: the server states {n} link(s){}; not re-checked here\n",
                match intact {
                    Some(true) => ", intact",
                    Some(false) => ", broken",
                    None => "",
                }
            )),
            None => out.push_str("[ -] session chain (not included in bundle)\n"),
        },
        Some(links) => match chain::verify_chain(links) {
            Ok(n) => {
                out.push_str(&format!(
                    "[{}] session chain intact ({n} link(s))\n",
                    mark(true)
                ));
                let head = chain::chain_head(links);
                match &payload {
                    Some(p) if p.ledger_head == head => {
                        out.push_str(&format!(
                            "[{}] ledger head matches chain head\n",
                            mark(true)
                        ));
                    }
                    Some(p) => {
                        all_ok = false;
                        out.push_str(&format!(
                            "[{}] ledger head {} does not match chain head {}\n",
                            mark(false),
                            p.ledger_head,
                            head
                        ));
                    }
                    None => {}
                }
            }
            Err(e) => {
                all_ok = false;
                out.push_str(&format!(
                    "[{}] session chain broken at link {}: {}\n",
                    mark(false),
                    e.index,
                    e.reason
                ));
            }
        },
    }

    // ⚓ Anchors and, for a reviewer's file, every session's proof.
    let mut anchor_checks: Vec<Check> = Vec::new();
    if let Some(p) = &payload {
        anchor_checks.extend(anchor::check_anchors(
            &p.cert_id,
            &bundle.server_signature,
            &p.ledger_head,
            &bundle.anchors,
        ));
    }
    anchor_checks.extend(anchor::check_sessions(&bundle.reviewer));
    if anchor_checks.is_empty() {
        out.push_str("[ -] anchors (not included in bundle)\n");
    }
    for c in &anchor_checks {
        if c.ok == Some(false) {
            all_ok = false;
        }
        let m = match c.ok {
            Some(ok) => mark(ok),
            None => " -",
        };
        out.push_str(&format!("[{m}] {}\n", c.line));
    }

    if !report.errors.is_empty() {
        out.push('\n');
        out.push_str("problems:\n");
        for e in &report.errors {
            out.push_str(&format!("  - {e}\n"));
        }
    }
    out.push('\n');
    out.push_str(if all_ok {
        "RESULT: VALID\n"
    } else {
        "RESULT: NOT VERIFIED\n"
    });
    Ok((out, all_ok))
}

fn mark(ok: bool) -> &'static str {
    if ok {
        "ok"
    } else {
        "!!"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        std::fs::read_to_string(&p).unwrap_or_else(|e| {
            panic!(
                "{}: {e} (run `cargo test` once to generate fixtures)",
                p.display()
            )
        })
    }

    #[test]
    fn valid_bundle_reports_valid() {
        let (text, ok) = check_bundle(&fixture("valid-bundle.json")).unwrap();
        assert!(ok, "{text}");
        assert!(text.contains("[ok] author signature"));
        assert!(text.contains("[ok] server countersignature"));
        assert!(text.contains("session chain intact (3 link(s))"));
        assert!(text.contains("ledger head matches chain head"));
        assert!(text.ends_with("RESULT: VALID\n"));
    }

    #[test]
    fn tampered_bundle_reports_failure() {
        let (text, ok) = check_bundle(&fixture("tampered-bundle.json")).unwrap();
        assert!(!ok);
        assert!(text.contains("[!!] author signature"));
        assert!(text.contains("[!!] server countersignature"));
        assert!(text.ends_with("RESULT: NOT VERIFIED\n"));
    }

    #[test]
    fn a_reading_certificate_as_its_page_downloads_it_verifies() {
        // The file the certificate page offers, byte for byte: the API's answer, with the
        // server's chain summary and a reading's time on screen.
        let (text, ok) = check_bundle(&fixture("reading-download.json")).unwrap();
        assert!(ok, "{text}");
        assert!(text.contains("scope         reading"), "{text}");
        assert!(!text.contains("origin "), "{text}");
        assert!(text.contains("the server states 1 link(s)"), "{text}");
    }

    #[test]
    fn broken_chain_bundle_reports_failure() {
        let (text, ok) = check_bundle(&fixture("broken-chain-bundle.json")).unwrap();
        assert!(!ok);
        assert!(text.contains("[ok] author signature"), "{text}");
        assert!(text.contains("session chain broken at link 1"), "{text}");
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        assert!(check_bundle("{").is_err());
        assert!(check_bundle("[]").is_err());
    }
}
