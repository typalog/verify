# Typalog Vault (Rust → WASM)

The Rust crate behind Typalog's Vault: the session recorder that runs in the writer's browser, the
canonical hashing, and the certificate checker. This copy is published so the checker can be read,
built and compared with what Typalog serves; see `../README.md` and `../verifier/SPEC.md`.

## Guarantees enforced here

- **No key identity.** Only `KeyClass` (glyph/space/punct/enter/backspace/nav/modifier) enters the crate.
- **Aggregates only.** `SessionRecorder` exposes a `SessionSummary`; raw timings never leave the Worker.
- **No clock, no I/O.** Timestamps are passed in; the crate is deterministic and fully testable.
- **Modality is first-class.** Dictation, IME, autocorrect, declared pastes, editor-accepted text are recorded as what they are and excluded from rhythm.
- **Verify only, never sign.** Ed25519 verification lives here so the offline verifier is one binary; signing keys stay in WebCrypto (author) and on the server. The fingerprint SVG is drawn from rhythm and trajectory numbers only and carries no character data besides `{"schema":1}`.

## Build

```sh
cargo test                 # unit + CLI + fixture tests (generates tests/fixtures/*.json)
cargo clippy --all-targets
node ../verifier/build.mjs        # → ../verifier/dist: the offline page and the command
cargo run --bin typalog-verify -- tests/fixtures/valid-bundle.json   # exit 0
```

Requires `rustup target add wasm32-unknown-unknown` and `cargo install wasm-pack --locked`.

## Canonical bytes (Sprint 5 contract)

Everything that is hashed or signed goes through `canon_json`: keys sorted bytewise at every level,
no whitespace, whole floats below 1e15 as integers, other floats in Erlang shortest round-trip form,
strings escaped like Jason (`\u00XX` uppercase for control chars, `/` and non-ASCII raw). This is
byte-for-byte what `Typalog.Vault.Canon` produces on the server; `docs/vault-fixtures/` holds the
shared golden and `canon_json::tests::shared_fixture_hashes_identically_across_languages` checks it.

## Layout

- `telemetry/rhythm.rs` — dwell/flight Welford stats, log-binned pause histogram, bursts, backspace topology, flight entropy
- `telemetry/trajectory.rs` — word-count curve, churn ratio, revision episodes (bounded points)
- `telemetry/modality.rs` — per-origin character mix
- `telemetry/session.rs` — `SessionRecorder` + canonical `summary_hash` (over `canon_json`)
- `canon.rs` — canonical text normalisation (NFC, LF, trailing-space strip, blank-line collapse)
- `canon_json.rs` — canonical JSON encoder (`encode`, `canonicalize_text`, `hash_hex`)
- `certificate.rs` — `CertificatePayload` v1, `payload_canonical_bytes`, `verify_certificate` → `VerifyReport`
- `chain.rs` — `chain_hash`, `verify_chain` → `Result<usize, ChainError>`, `ZERO_HASH`
- `hash.rs` — SHA-256, `text_hash`, Merkle root
- `fingerprint.rs` — `pause_wave_path`, `burst_curve_path`, `fingerprint_svg` (standalone card)
- `wasm.rs` — wasm-bindgen surface (`SessionRecorder`, `canonicalize`, `textHash`, `merkleRoot`, `canonicalJson`, `canonicalJsonHash`, `verifyCertificate`, `checkBundle`, `authorKeyId`, `chainHash`, `verifyChain`, `fingerprintSvg`)
- `anchor.rs` — anchors in a bundle: inclusion proofs, a certificate root's own leaves, what the RFC 3161 token and Rekor entry name; reviewer sessions' proofs and anchor days
- `bundle.rs` — `check_bundle`: the whole report for an evidence bundle, shared by the CLI and `checkBundle` (wasm)
- `bin/typalog-verify.rs` — offline CLI: `typalog-verify bundle.json` prints `check_bundle`'s report, exit 0 valid / 1 not verified / 2 unreadable
- `tests/fixtures.rs` — generates `tests/fixtures/{valid,tampered,broken-chain,anchored,forged-anchor}-bundle.json` with seeded keys and runs the CLI on them

The standalone page and published files that use this crate are built by `verifier/build.mjs`
(see `../README.md` and `../verifier/SPEC.md`).
