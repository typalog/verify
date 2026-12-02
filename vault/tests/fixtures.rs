//! Generates the verifier fixtures under `tests/fixtures/` and checks the built CLI against them.
//!
//! Keys are derived from fixed seeds so the files are reproducible; regenerate by deleting them and
//! running `cargo test`. The fixtures are committed so the CLI's own unit tests and third parties
//! have a known-good bundle to look at.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use typalog_vault::anchor::certificate_leaves;
use typalog_vault::certificate::{
    key_id, payload_canonical_bytes, verify_certificate, CertificatePayload, ModalityChars,
};
use typalog_vault::chain::{build_chain, chain_head, ChainLink};
use typalog_vault::hash::{merkle_proof, merkle_root_hex, sha256_hex};

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn seeded_key(seed: u8) -> SigningKey {
    // Deterministic, obviously-not-secret key material for fixtures.
    let mut bytes = [0u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = seed.wrapping_mul(31).wrapping_add(i as u8 * 7);
    }
    SigningKey::from_bytes(&bytes)
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

struct Signed {
    payload: CertificatePayload,
    author_sig: String,
    author_pub: String,
    server_sig: String,
    server_pub: String,
    chain: Vec<ChainLink>,
}

fn make_signed() -> Signed {
    let author = seeded_key(1);
    let server = seeded_key(2);
    let chain = build_chain(&[
        sha256_hex(b"session summary 1"),
        sha256_hex(b"session summary 2"),
        sha256_hex(b"session summary 3"),
    ]);
    let payload = CertificatePayload {
        schema: 1,
        cert_id: "6e1f0c2a-9b3d-4e5f-8a7b-0c1d2e3f4a5b".into(),
        scope: "document".into(),
        subject_id: "2a7b9c1d-3e4f-4a5b-9c8d-7e6f5a4b3c2d".into(),
        text_hash: sha256_hex(b"The quick brown fox jumps over the lazy dog.\n"),
        word_count: 9,
        ledger_head: chain_head(&chain).to_string(),
        session_count: chain.len() as u64,
        first_session_on: None,
        last_session_on: None,
        first_session_at: Some("2026-09-01T09:12:00Z".into()),
        last_session_at: Some("2026-09-20T22:41:13Z".into()),
        modality_chars: serde_json::to_value(ModalityChars {
            typed: 4200,
            autocorrect: 35,
            paste_quote: 120,
            paste_small: 40,
            ..Default::default()
        })
        .unwrap(),
        disclosure: "public_hash".into(),
        author_key_id: key_id(author.verifying_key().as_bytes()),
        issued_at: "2026-09-21T08:00:00Z".into(),
    };
    let canonical = payload_canonical_bytes(&payload);
    let author_sig = author.sign(&canonical);
    let mut msg = canonical.clone();
    msg.extend_from_slice(&author_sig.to_bytes());
    let server_sig = server.sign(&msg);
    Signed {
        payload,
        author_sig: b64(&author_sig.to_bytes()),
        author_pub: b64(author.verifying_key().as_bytes()),
        server_sig: b64(&server_sig.to_bytes()),
        server_pub: b64(server.verifying_key().as_bytes()),
        chain,
    }
}

fn bundle_json(s: &Signed, payload: &Value, chain: &[ChainLink]) -> String {
    let v = json!({
        "certificate": payload,
        "author_signature": s.author_sig,
        "author_public_key": s.author_pub,
        "server_signature": s.server_sig,
        "server_public_key": s.server_pub,
        "chain": chain,
    });
    let mut text = serde_json::to_string_pretty(&v).unwrap();
    text.push('\n');
    text
}

fn write_if_changed(name: &str, content: &str) {
    let path = fixtures_dir().join(name);
    std::fs::create_dir_all(fixtures_dir()).unwrap();
    if std::fs::read_to_string(&path).ok().as_deref() != Some(content) {
        std::fs::write(&path, content).unwrap();
    }
}

/// Writes the three fixtures. Deterministic: re-running produces identical bytes.
fn generate() -> (String, String, String) {
    let s = make_signed();
    let payload = serde_json::to_value(&s.payload).unwrap();

    let valid = bundle_json(&s, &payload, &s.chain);

    let mut tampered_payload = payload.clone();
    tampered_payload["word_count"] = json!(90_000);
    let tampered = bundle_json(&s, &tampered_payload, &s.chain);

    let mut broken_chain = s.chain.clone();
    broken_chain[1].summary_hash = sha256_hex(b"forged summary");
    let broken = bundle_json(&s, &payload, &broken_chain);

    write_if_changed("valid-bundle.json", &valid);
    write_if_changed("tampered-bundle.json", &tampered);
    write_if_changed("broken-chain-bundle.json", &broken);
    (valid, tampered, broken)
}

fn proof_value(leaves: &[String], i: usize) -> Value {
    json!({
        "leaf": leaves[i],
        "leaf_index": i,
        "leaf_count": leaves.len(),
        "path": merkle_proof(leaves, i)
            .into_iter()
            .map(|(h, side)| json!({"hash": h, "side": side}))
            .collect::<Vec<_>>()
    })
}

/// Receipts shaped like the authorities' answers: a token whose imprint is the root, and a Rekor
/// entry whose body names sha256(root hex). Not real signatures: the CLI checks what they name.
fn receipts(root: &str) -> Value {
    use base64::engine::general_purpose::STANDARD;
    let mut der = vec![0x30, 0x82, 0x01, 0x00, 0x04, 0x20];
    der.extend(hex::decode(root).unwrap());
    // An .ots proof as a calendar leaves it: header, the root, a pending attestation.
    let mut ots =
        b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94\x01\x08".to_vec();
    ots.extend(hex::decode(root).unwrap());
    ots.extend([0x00, 0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e]);
    let url = b"https://alice.btc.calendar.opentimestamps.org";
    ots.push(url.len() as u8 + 1);
    ots.push(url.len() as u8);
    ots.extend(url);
    let body = json!({"kind": "hashedrekord",
                      "spec": {"data": {"hash": {"algorithm": "sha256",
                                                 "value": sha256_hex(root.as_bytes())}}}});
    json!({
        "rfc3161": {"ok": true, "url": "https://freetsa.org/tsr", "at": "2026-12-02T00:10:03Z",
                    "response_der_b64": STANDARD.encode(&der)},
        "rekor": {"ok": true, "url": "https://rekor.sigstore.dev", "at": "2026-12-02T00:10:04Z",
                  "uuid": "fixture", "log_index": 4242,
                  "entry": {"logIndex": 4242, "body": STANDARD.encode(body.to_string())}},
        "ots": {"ok": true, "at": "2026-12-02T00:10:05Z",
                "calendars": ["https://alice.btc.calendar.opentimestamps.org"],
                "ots_b64": STANDARD.encode(&ots)}
    })
}

/// The valid bundle with its anchors: the certificate's own root and the next daily root (its id
/// among other leaves), each with proof and receipts; and the same with one proof step forged.
fn generate_anchored() -> (String, String) {
    let s = make_signed();
    let payload = serde_json::to_value(&s.payload).unwrap();
    let cert_leaf = sha256_hex(s.payload.cert_id.as_bytes());

    let own = certificate_leaves(&s.payload.cert_id, &s.server_sig, &s.payload.ledger_head);
    let own_root = merkle_root_hex(&own);
    let own_index = own.iter().position(|l| *l == cert_leaf).unwrap();

    let mut daily: Vec<String> = (0..5u8).map(|i| sha256_hex(&[i])).collect();
    daily.push(cert_leaf.clone());
    daily.sort();
    let daily_root = merkle_root_hex(&daily);
    let daily_index = daily.iter().position(|l| *l == cert_leaf).unwrap();

    let anchors = json!([
        {"anchor_kind": "certificate", "date": "2026-09-21", "merkle_root": own_root,
         "status": "anchored", "leaves": own, "inclusion": proof_value(&own, own_index),
         "receipts": receipts(&own_root)},
        {"anchor_kind": "daily", "date": "2026-09-21", "merkle_root": daily_root,
         "status": "anchored", "inclusion": proof_value(&daily, daily_index),
         "receipts": receipts(&daily_root)}
    ]);

    let with = |anchors: &Value| {
        let mut v: Value = serde_json::from_str(&bundle_json(&s, &payload, &s.chain)).unwrap();
        v["anchors"] = anchors.clone();
        let mut text = serde_json::to_string_pretty(&v).unwrap();
        text.push('\n');
        text
    };

    let good = with(&anchors);
    let mut forged = anchors.clone();
    forged[1]["inclusion"]["path"][0]["hash"] = json!(sha256_hex(b"a leaf that was never there"));
    let bad = with(&forged);

    write_if_changed("anchored-bundle.json", &good);
    write_if_changed("forged-anchor-bundle.json", &bad);
    (good, bad)
}

#[test]
fn anchored_bundles_check_their_proofs_and_receipts() {
    generate_anchored();
    let bin = env!("CARGO_BIN_EXE_typalog-verify");
    let run = |name: &str| {
        let out = std::process::Command::new(bin)
            .arg(fixtures_dir().join(name))
            .output()
            .expect("run typalog-verify");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).to_string(),
        )
    };

    let (code, text) = run("anchored-bundle.json");
    assert_eq!(code, Some(0), "{text}");
    assert!(
        text.contains("[ok] certificate's own anchor 2026-09-21: certificate is under root"),
        "{text}"
    );
    assert!(
        text.contains("[ok] daily anchor 2026-09-21: certificate is under root"),
        "{text}"
    );
    assert!(text.contains("RFC 3161 token names this root"), "{text}");
    assert!(
        text.contains("Rekor entry 4242 records this root"),
        "{text}"
    );
    assert!(
        text.contains("OpenTimestamps proof is for this root"),
        "{text}"
    );

    let (code, text) = run("forged-anchor-bundle.json");
    assert_eq!(code, Some(1), "{text}");
    assert!(
        text.contains("[!!] daily anchor 2026-09-21: inclusion proof does not fold"),
        "{text}"
    );
}

#[test]
fn fixtures_are_generated_and_self_consistent() {
    let (valid, tampered, _) = generate();
    let s = make_signed();
    let payload_json = serde_json::to_string(&s.payload).unwrap();
    let r = verify_certificate(
        &payload_json,
        &s.author_sig,
        &s.author_pub,
        &s.server_sig,
        &s.server_pub,
    );
    assert!(r.all_ok(), "{:?}", r.errors);

    // The files on disk are exactly what we just generated (determinism across runs).
    assert_eq!(
        std::fs::read_to_string(fixtures_dir().join("valid-bundle.json")).unwrap(),
        valid
    );
    assert_eq!(
        std::fs::read_to_string(fixtures_dir().join("tampered-bundle.json")).unwrap(),
        tampered
    );
}

#[test]
fn cli_exit_codes_follow_verification() {
    generate();
    let bin = env!("CARGO_BIN_EXE_typalog-verify");
    let run = |name: &str| {
        let out = std::process::Command::new(bin)
            .arg(fixtures_dir().join(name))
            .output()
            .expect("run typalog-verify");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).to_string(),
        )
    };

    let (code, text) = run("valid-bundle.json");
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("RESULT: VALID"));
    assert!(text.contains("session chain intact (3 link(s))"));

    let (code, text) = run("tampered-bundle.json");
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("[!!] author signature"));

    let (code, text) = run("broken-chain-bundle.json");
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("session chain broken at link 1"));

    let out = std::process::Command::new(bin).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = std::process::Command::new(bin)
        .arg(fixtures_dir().join("does-not-exist.json"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}
