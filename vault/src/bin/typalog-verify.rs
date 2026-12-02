//! `typalog-verify bundle.json` — offline verifier for a Certificate of Composition.
//!
//! The bundle is the JSON returned by `GET /api/verify/:cert_id` (or a file the author saved):
//!
//! ```json
//! { "certificate": { ...payload... }, "author_signature": "...", "author_public_key": "...",
//!   "server_signature": "...", "server_public_key": "...",
//!   "chain": [ { "prev_hash": "...", "summary_hash": "...", "chain_hash": "..." } ] }
//! ```
//!
//! `chain` may also be the object form `{ "links": [...] }` or be absent. The file a certificate's
//! page downloads carries the server's summary instead, `{ "links": 3, "intact": true }`: that is
//! read as no chain to check here, and said so. Prints a human report and
//! exits 0 only if both signatures verify, the payload is schema-valid, the chain is intact and
//! (when a chain is present) its head equals the certificate's `ledger_head`.
//!
//! The page's file also carries `anchors`: each daily or certificate root with the proof that the
//! certificate is under it and the authorities' receipts (the RFC 3161 token, the Rekor entry),
//! and a reviewer's file carries `reviewer.sessions`, each with its day's proof. Those are checked
//! too (`typalog_vault::anchor`); a proof or receipt that does not match fails the bundle, and one
//! that is absent is reported, not failed.
//!
//! No network, no clock: everything is checked from the file alone.

use std::process::ExitCode;

use typalog_vault::bundle::check_bundle;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 || args[1] == "-h" || args[1] == "--help" {
        eprintln!("usage: typalog-verify <bundle.json>");
        eprintln!("       verifies a Typalog Certificate of Composition offline; exit 0 when everything checks out");
        return ExitCode::from(2);
    }
    let text = match std::fs::read_to_string(&args[1]) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cannot read {}: {e}", args[1]);
            return ExitCode::from(2);
        }
    };
    match check_bundle(&text) {
        Ok((report_text, ok)) => {
            print!("{report_text}");
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("invalid bundle: {e}");
            ExitCode::from(2)
        }
    }
}
