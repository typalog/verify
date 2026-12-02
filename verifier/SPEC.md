# Checking a Typalog Certificate of Composition

This is what a Typalog certificate is made of and how to check one without Typalog. The checker
published with it (`typalog-verify.html`, the `typalog-verify` command) does each step below, and
anyone can do them again with any SHA-256 and Ed25519 library.

A certificate records how a text was written in Typalog: when, over how many sessions, and how
the characters arrived (typed, dictated, pasted and declared, and so on). It describes the
process. It is not a judgement of authorship or originality, or of any tool used outside Typalog.

## 1. The evidence bundle

The bundle is one JSON file: the answer a certificate's page gets from Typalog, saved as it came.
The fields the checks read:

| Field | What it is |
| --- | --- |
| `certificate` | The signed payload (section 2). |
| `author_signature`, `author_public_key` | The author's Ed25519 signature and raw public key, base64url without padding. |
| `server_signature`, `server_public_key` | Typalog's countersignature and the raw public key that made it. |
| `chain` | The session chain as links (section 4), or the server's summary of it: `{"links": n, "intact": true}`. |
| `anchors` | Each timestamped root the certificate is under, with its proof and receipts (section 5). |
| `reviewer.sessions` | Only in a reviewer's bundle: each session with its own proof (section 6). |

A bundle may be wrapped as `{"data": {...}}`. Fields not listed here are for display.

## 2. The payload and its canonical bytes

What is signed is the payload's **canonical JSON**:

- object keys sorted by their bytes, at every level, with no whitespace;
- a float that is a whole number below 10^15 written as an integer (`12.0` as `12`), any other
  float in its shortest form that reads back to the same number;
- strings escaped as JSON requires, control characters as `\u00XX` with uppercase hex; `/` and
  non-ASCII characters written as they are.

Payload fields (schema 1):

| Field | Meaning |
| --- | --- |
| `schema` | `1` |
| `cert_id` | The certificate's id. |
| `scope` | `document` (one chapter), `project` (the whole work), `export` (a file made from it), `reading` (a reader's sessions), `pass` (an editor's sessions). |
| `subject_id` | What the scope refers to. |
| `text_hash` | SHA-256 of the canonical text (section 3); for `export`, of the file's bytes. |
| `word_count` | Words in that text. |
| `ledger_head` | The session chain's head (section 4). For `project`, the Merkle root over its chapters' heads, sorted. |
| `session_count` | Sessions recorded. |
| `first_session_on`, `last_session_on` | Days of the first and last session, `YYYY-MM-DD`, UTC. Certificates from before 17 Nov 2026 carry `first_session_at` and `last_session_at`, to the second, instead. |
| `modality_chars` | Characters by how they arrived: `typed`, `dictated`, `ime`, `autocorrect`, `paste_small`, `paste_legacy`, `paste_own_draft`, `paste_quote`, `paste_undeclared`, `editor_accepted`, `system`, `paste_client`. For a reading, `{"screen": seconds}`. |
| `disclosure` | `public`, `public_hash`, `reviewer` or `forensic`: how much the author chose to show. |
| `author_key_id` | First 16 hex characters of SHA-256 over the author's raw public key. |
| `issued_at` | When it was issued, ISO 8601, UTC. |
| `contributor_count`, `writers` | Stated when present: how many people wrote the recorded sessions, and who. |
| `presence_count` | Stated when present: how many sessions the author confirmed at the time with their passkey. |
| `signed_count` | Stated when present: how many sessions were signed on the writer's device by their own key. A browser that cannot hold a key records sessions unsigned. |

**Signatures.** `author_signature` is Ed25519 over the canonical payload bytes, by the key whose
id is `author_key_id`. `server_signature` is Ed25519 over the canonical payload bytes followed by
the author signature's 64 raw bytes. Because the countersignature covers the author's, neither
signature can be moved to another payload.

The author's key is made in their browser and can't be exported. Typalog holds only its public
half, so Typalog can't make the author's signature. Typalog's countersigning keys, current and
retired, are listed on `typalog.com/ledger`.

## 3. The text

The certificate holds a hash of the text, never the text. To check a copy, put it in canonical
form and hash it:

1. Unicode NFC.
2. CRLF and CR become LF.
3. Whitespace at the end of every line removed.
4. Runs of more than two blank lines become two.
5. Blank lines at the start and end removed, and exactly one LF at the end.

`text_hash` is SHA-256 over those UTF-8 bytes, as lowercase hex. A `project` text is its
chapters' plain text in order, joined by a blank line, before step 1. An `export` certificate
hashes the file's bytes as they are, with no canonical form.

A file Typalog certified on export carries its own verify link, written in before it was hashed,
so the link is part of what is certified: in an EPUB, a `dc:relation` in the package metadata; in
a Word file, the custom property "Typalog certificate"; in a PDF, `/TypalogCertificate` (and the
`/Subject` when it had none) in the document information, added as an incremental update.

## 4. The session chain

Each writing session is uploaded as a summary of counts and times (never text and never which
keys were pressed), and each summary is linked to the one before it:

- `chain_hash = SHA-256(prev_hash ‖ summary_hash)`, over the two lowercase hex **strings** as
  ASCII, not their decoded bytes;
- the first session's `prev_hash` is 64 zeros;
- the head is the last link, and must equal the payload's `ledger_head`.

A missing, reordered or edited session breaks every link after it.

## 5. The anchors

Typalog sends a Merkle root to three timestamp services it does not run, each of a different kind:
an RFC 3161 time-stamp authority (FreeTSA), Sigstore's Rekor transparency log, and OpenTimestamps,
which commits it into Bitcoin. A root is either:

- **daily**: over everything recorded that UTC day, built shortly after midnight. Its leaves are
  the chain hash of each session that arrived that day, `SHA-256(cert_id)` of each certificate
  issued, the hash of each saved draft, and `SHA-256(public key)` of each signing key on the first
  day it exists;
- **the certificate's own**: made the moment it is issued, over exactly three leaves:
  `SHA-256(cert_id)`, `SHA-256(server_signature)` (the base64url text) and `ledger_head`, sorted.

**The Merkle root.** Leaves are 32-byte hashes, written as hex. Each level hashes pairs of
neighbours, `SHA-256(left ‖ right)` over raw bytes. A lone last node is paired with itself. A
single leaf is its own root.

**Inclusion.** Each anchor in the bundle carries `inclusion`: `leaf` (here `SHA-256(cert_id)`),
`leaf_index`, `leaf_count` and `path`, one step per level from the leaf up. Each step is
`{"hash": hex, "side": "left" | "right"}`, the sibling going on its side. Folding the leaf up the
path must give the anchor's `merkle_root`. A certificate's own anchor also lists its `leaves`;
they must be the three above, and hash to the root.

**Receipts.** `receipts.rfc3161.response_der_b64` is the authority's time-stamp response in
base64 DER. Its message imprint is the root's 32 bytes, with SHA-256 as the algorithm. The checker
confirms the token names the root. To check the authority's signature on it, and the time it
states, use `openssl ts -verify` with that authority's certificate.

`receipts.rekor` gives the entry's `log_index` and `entry`. The entry's `body` (base64 JSON) is a
`hashedrekord` whose artifact hash is `SHA-256` of the root's hex text. It is signed with
Typalog's P-256 anchoring key, listed on `typalog.com/ledger`. The checker confirms the entry
names the root, and the entry can be looked up by its index on Rekor.

`receipts.ots.ots_b64` is an OpenTimestamps proof (an `.ots` file, base64) whose digest is the
root's 32 bytes. It holds one pending attestation per calendar that accepted the root. Within
hours the calendars commit it into a Bitcoin transaction. `ots upgrade` then completes the file,
and `ots verify` checks it against Bitcoin itself, with no party to trust. The checker confirms the
proof is for the root.

## 6. Sessions, for a reviewer

A reviewer's bundle lists each session with `chain_hash`, `ended_at`, `received_on` (the day it
reached Typalog) and `anchor`: the daily root it is under, with its `inclusion` proof. Each proof
must fold to its root. No session may be anchored on a day earlier than the day it says it ended.

A session's times come from the writer's device. Its anchor day comes from when Typalog received
it, and outside services fix that day. So a session can be shown to exist by its anchor day, and
can't be passed off as later than that. A session written offline arrives late; the record shows
how many did.

## 7. What a valid result means, and what it doesn't

**Valid** means:

- the payload is the one the author's key signed, and Typalog countersigned that;
- the sessions it describes are linked unbroken, where the chain is included;
- outside services dated a record that contains this certificate.

It does not mean:

- **who typed.** A person can type text they did not compose, and nothing in software can
  prevent that. The session record shows how the text arrived, so long, linear, unrevised typing
  can be seen for what it is;
- **anything about writing done outside Typalog**, or before the author started using it.

## 8. Building the checker yourself

The checker's source is the `vault/` crate. `cargo test` runs it against the example bundles. The
page is built by `node verifier/build.mjs`, which compiles the same code to WebAssembly and inlines
it, so the page and the command give the same report for the same file. `SHA256SUMS` lists the
hash of each published file.
