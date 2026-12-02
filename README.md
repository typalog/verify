# Typalog certificate checker

A Typalog Certificate of Composition records how a text was written in Typalog: over how many
sessions, between which days, and how the characters arrived. This repository is how to check one
**without trusting Typalog**: the checking code, a page built from it, a command-line tool, and a
plain description of every check.

## Check a certificate

1. On the certificate's page at typalog.com, download the **evidence bundle** (a `.json` file).
2. Open the checker at **https://typalog.github.io/verify/** and drop the bundle on it.

The page runs entirely in your browser. It loads nothing and sends nothing, and its
Content-Security-Policy makes the browser enforce that. You can save the page and open it later
with no connection.

Or use the command line, from this repository's
[releases](https://github.com/typalog/verify/releases):

```bash
typalog-verify bundle.json
```

It prints the same report as the page and exits `0` when everything checks out, `1` when something
doesn't, and `2` when the file isn't a bundle.

## What is checked

- the author's signature, made with a key that only exists in their browser;
- Typalog's countersignature over the author's;
- the chain of writing sessions behind the text, link by link;
- that each timestamp shown is for a record that contains this certificate (a Merkle proof), and
  that the RFC 3161 token, the Rekor entry and the OpenTimestamps proof (which `ots upgrade` and
  `ots verify` take into Bitcoin) all name that record;
- for a reviewer's bundle, every session's own proof, and that none was timestamped before the day
  it says it ended;
- optionally, that a copy of the text is the one the certificate describes.

[`verifier/SPEC.md`](verifier/SPEC.md) states each check exactly, so it can be redone with any
SHA-256 and Ed25519 library. A certificate describes how a text was written; it is not a judgement
of authorship or originality.

## Build it yourself

The published page and tools are built from this repository by
[GitHub Actions](.github/workflows). To build them yourself:

```bash
cd vault && cargo test && cd ..
node verifier/build.mjs
```

This needs Rust (the version is pinned in `rust-toolchain.toml`), `wasm-pack` 0.15.0 and Node.

The published site and each release are built by the workflows in `.github/workflows` from the
commit they name, and the build's log is public. `SHA256SUMS` on the site, and a `.sha256` beside
each release file, let you confirm a download is the file that was built. A build on your own
machine checks bundles the same way, though its bytes differ, as compiled code records the paths
it was built in.

| Path | What it is |
| --- | --- |
| `vault/` | The Rust crate: canonical hashing, signatures, the session chain, anchors and the bundle check (`src/bundle.rs`). It also holds the session recorder that runs in the writer's browser, which records counts and timings, never text or which keys were pressed. |
| `verifier/page.html` | The page's template; `build.mjs` compiles `vault/` to WebAssembly and inlines it. |
| `verifier/SPEC.md` | What a certificate is made of, and every check. |
| `docs/vault-fixtures/` | The canonical-JSON test file every implementation must hash identically. |

MIT licensed.
