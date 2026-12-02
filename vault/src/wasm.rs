//! wasm-bindgen surface. Everything JS can call lives here; the rest of the crate is plain Rust.

use crate::canon;
use crate::canon_json;
use crate::certificate;
use crate::chain::{self, ChainLink};
use crate::fingerprint;
use crate::hash;
use crate::telemetry::modality::Modality;
use crate::telemetry::rhythm::{KeyClass, RhythmSummary};
use crate::telemetry::session::SessionRecorder as Inner;
use crate::telemetry::trajectory::TrajectorySummary;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

fn to_js<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    // Plain objects, not JS Maps: results must survive JSON.stringify / postMessage as-is.
    let ser = serde_wasm_bindgen::Serializer::json_compatible();
    value
        .serialize(&ser)
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

fn from_js<T: for<'de> Deserialize<'de>>(value: JsValue) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub struct SessionRecorder {
    inner: Inner,
}

#[wasm_bindgen]
impl SessionRecorder {
    #[wasm_bindgen(constructor)]
    pub fn new(document_id: &str) -> SessionRecorder {
        SessionRecorder {
            inner: Inner::new(document_id),
        }
    }

    /// `key_class` codes: 0 glyph, 1 space, 2 punct, 3 enter, 4 backspace, 5 nav, 6 modifier, 7 other.
    pub fn key(&mut self, t_down_ms: f64, t_up_ms: f64, key_class: u8) {
        self.inner
            .key(t_down_ms, t_up_ms, KeyClass::from_code(key_class));
    }

    pub fn words(&mut self, t_ms: f64, words: u32) {
        self.inner.words(t_ms, words);
    }

    /// `modality` codes follow [`Modality::from_code`]: 0 typed, 1 dictated, 2 ime, 3 autocorrect,
    /// 4 paste_small, 5 paste_legacy, 6 paste_own_draft, 7 paste_quote, 8 paste_undeclared,
    /// 9 editor_accepted, 10 system, 11 paste_client (a client's manuscript brought in),
    /// 9 editor_accepted, 10 system, 11 paste_client (a client's manuscript brought in).
    pub fn insert(&mut self, t_ms: f64, modality: u8, chars: u32) {
        self.inner
            .insert(t_ms, Modality::from_code(modality), chars as u64);
    }

    #[wasm_bindgen(js_name = isEmpty)]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// The aggregate summary as a plain JS object. Raw timings are never included.
    pub fn summary(&mut self) -> Result<JsValue, JsValue> {
        to_js(&self.inner.summary())
    }

    /// SVG path for the live pulse wave.
    #[wasm_bindgen(js_name = pulsePath)]
    pub fn pulse_path(&mut self, width: f64, height: f64) -> String {
        let s = self.inner.summary();
        fingerprint::pause_wave_path(&s.rhythm, width, height)
    }
}

#[wasm_bindgen]
pub fn canonicalize(text: &str) -> String {
    canon::canonicalize(text)
}

#[wasm_bindgen(js_name = wordCount)]
pub fn word_count(text: &str) -> u32 {
    canon::word_count(text)
}

#[wasm_bindgen(js_name = textHash)]
pub fn text_hash(text: &str) -> String {
    hash::text_hash(text)
}

#[wasm_bindgen(js_name = sha256Hex)]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hash::sha256_hex(bytes)
}

#[wasm_bindgen(js_name = merkleRoot)]
pub fn merkle_root(leaves: Vec<String>) -> String {
    hash::merkle_root_hex(&leaves)
}

// ── Sprint 5: canonical JSON, certificates, chain, fingerprint card ─────────

/// Canonical JSON (sorted keys, compact, shortest numbers) of any JSON text. Throws on invalid JSON.
#[wasm_bindgen(js_name = canonicalJson)]
pub fn canonical_json(text: &str) -> Result<String, JsValue> {
    canon_json::canonicalize_text(text).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// SHA-256 hex of the canonical JSON of `text`. Throws on invalid JSON.
#[wasm_bindgen(js_name = canonicalJsonHash)]
pub fn canonical_json_hash(text: &str) -> Result<String, JsValue> {
    let v: serde_json::Value =
        serde_json::from_str(text).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(canon_json::hash_hex(&v))
}

/// Verify a certificate offline. Returns
/// `{ author_sig_ok: boolean, server_sig_ok: boolean, payload_hash: string, errors: string[] }`.
/// `payload_json` is the payload as JSON text; signatures and keys are base64url (no padding).
#[wasm_bindgen(js_name = verifyCertificate)]
pub fn verify_certificate(
    payload_json: &str,
    author_sig_b64url: &str,
    author_pub_b64url: &str,
    server_sig_b64url: &str,
    server_pub_b64url: &str,
) -> Result<JsValue, JsValue> {
    let report = certificate::verify_certificate(
        payload_json,
        author_sig_b64url,
        author_pub_b64url,
        server_sig_b64url,
        server_pub_b64url,
    );
    to_js(&report)
}

/// Check an evidence bundle whole, exactly as `typalog-verify` does (`bundle::check_bundle`):
/// returns `{ ok: boolean, report: string }`. Throws when the text is not a bundle at all.
#[wasm_bindgen(js_name = checkBundle)]
pub fn check_bundle(bundle_text: &str) -> Result<JsValue, JsValue> {
    #[derive(Serialize)]
    struct Out {
        ok: bool,
        report: String,
    }
    let (report, ok) =
        crate::bundle::check_bundle(bundle_text).map_err(|e| JsValue::from_str(&e))?;
    to_js(&Out { ok, report })
}

/// `author_key_id` for a base64url raw Ed25519 public key. Throws if the key does not decode.
#[wasm_bindgen(js_name = authorKeyId)]
pub fn author_key_id(public_key_b64url: &str) -> Result<String, JsValue> {
    let raw = certificate::decode_b64url("public_key", public_key_b64url)
        .map_err(|e| JsValue::from_str(&e))?;
    Ok(certificate::key_id(&raw))
}

/// `sha256(prev_hex || summary_hex)` as lowercase hex.
#[wasm_bindgen(js_name = chainHash)]
pub fn chain_hash(prev_hex: &str, summary_hex: &str) -> String {
    chain::chain_hash(prev_hex, summary_hex)
}

/// Result of [`verify_chain`]: `{ ok: true, links, head }` or `{ ok: false, index, reason }`.
#[derive(Serialize)]
#[serde(untagged)]
enum ChainVerdict {
    Ok {
        ok: bool,
        links: usize,
        head: String,
    },
    Broken {
        ok: bool,
        index: usize,
        reason: String,
    },
}

/// Verify an array of `{ prev_hash, summary_hash, chain_hash }` links. Never throws on a broken
/// chain (that is a result, not an error); throws only if the input is not an array of links.
#[wasm_bindgen(js_name = verifyChain)]
pub fn verify_chain(links: JsValue) -> Result<JsValue, JsValue> {
    let links: Vec<ChainLink> = from_js(links)?;
    let verdict = match chain::verify_chain(&links) {
        Ok(n) => ChainVerdict::Ok {
            ok: true,
            links: n,
            head: chain::chain_head(&links).to_string(),
        },
        Err(e) => ChainVerdict::Broken {
            ok: false,
            index: e.index,
            reason: e.reason,
        },
    };
    to_js(&verdict)
}

/// Accepts either a full `SessionSummary` (`{ rhythm, trajectory, ... }`) or a bare
/// `RhythmSummary` so the card can be drawn from whatever the caller has.
#[derive(Deserialize)]
#[serde(untagged)]
enum FingerprintInput {
    Session {
        rhythm: RhythmSummary,
        #[serde(default)]
        trajectory: TrajectorySummary,
    },
    Rhythm(RhythmSummary),
}

/// Standalone SVG fingerprint card. `summary` is a SessionSummary (or RhythmSummary) object,
/// `seed_hex` the author key id, `ink`/`paper` are `#rrggbb`. Throws only if `summary` does not
/// deserialise.
#[wasm_bindgen(js_name = fingerprintSvg)]
pub fn fingerprint_svg(
    summary: JsValue,
    seed_hex: &str,
    width: u32,
    height: u32,
    ink: &str,
    paper: &str,
) -> Result<String, JsValue> {
    let input: FingerprintInput = from_js(summary)?;
    let (rhythm, points): (RhythmSummary, Vec<(f64, u32)>) = match input {
        FingerprintInput::Session { rhythm, trajectory } => (
            rhythm,
            trajectory
                .points
                .iter()
                .map(|p| (p.t_ms, p.words))
                .collect(),
        ),
        FingerprintInput::Rhythm(r) => (r, Vec::new()),
    };
    Ok(fingerprint::fingerprint_svg(
        &rhythm, &points, seed_hex, width, height, ink, paper,
    ))
}

#[wasm_bindgen(js_name = vaultVersion)]
pub fn vault_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
