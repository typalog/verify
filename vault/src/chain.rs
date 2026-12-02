//! Per-document hash chain over session summaries.
//!
//! `prev_hash` is the previous link's `chain_hash` (or [`ZERO_HASH`] for the first),
//! `chain_hash = sha256(prev_hash || summary_hash)` over the **hex strings** as ASCII bytes.
//! Mirrors `Typalog.Vault.Canon.chain_hash/2` and `Typalog.Vault.verify_chain/1` on the server.

use crate::hash::sha256_hex;
use serde::{Deserialize, Serialize};

/// Sixty-four zero hex digits: the `prev_hash` of a document's first session summary.
pub const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One row of the `session_summaries` table, as exposed by the public verify endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainLink {
    pub prev_hash: String,
    pub summary_hash: String,
    pub chain_hash: String,
}

/// Where and why a chain fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainError {
    /// Zero-based index of the offending link.
    pub index: usize,
    pub reason: String,
}

impl std::fmt::Display for ChainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "link {}: {}", self.index, self.reason)
    }
}

impl std::error::Error for ChainError {}

/// `sha256(prev_hex || summary_hex)` as lowercase hex. The inputs are concatenated as text, not
/// decoded, so mixed-case input would change the result; callers pass lowercase hex.
pub fn chain_hash(prev_hex: &str, summary_hex: &str) -> String {
    let mut buf = String::with_capacity(prev_hex.len() + summary_hex.len());
    buf.push_str(prev_hex);
    buf.push_str(summary_hex);
    sha256_hex(buf.as_bytes())
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Verify every link in order. Returns the number of links on success (the head is the last
/// `chain_hash`), or the first broken link.
pub fn verify_chain(links: &[ChainLink]) -> Result<usize, ChainError> {
    let mut expected_prev = ZERO_HASH.to_string();
    for (index, link) in links.iter().enumerate() {
        if !is_hex64(&link.prev_hash) {
            return Err(ChainError {
                index,
                reason: "prev_hash is not 64 lowercase hex chars".into(),
            });
        }
        if !is_hex64(&link.summary_hash) {
            return Err(ChainError {
                index,
                reason: "summary_hash is not 64 lowercase hex chars".into(),
            });
        }
        if !is_hex64(&link.chain_hash) {
            return Err(ChainError {
                index,
                reason: "chain_hash is not 64 lowercase hex chars".into(),
            });
        }
        if link.prev_hash != expected_prev {
            return Err(ChainError {
                index,
                reason: format!(
                    "prev_hash mismatch: expected {expected_prev}, found {}",
                    link.prev_hash
                ),
            });
        }
        let computed = chain_hash(&link.prev_hash, &link.summary_hash);
        if computed != link.chain_hash {
            return Err(ChainError {
                index,
                reason: format!(
                    "chain_hash mismatch: computed {computed}, found {}",
                    link.chain_hash
                ),
            });
        }
        expected_prev = link.chain_hash.clone();
    }
    Ok(links.len())
}

/// The ledger head for a verified chain: the last `chain_hash`, or [`ZERO_HASH`] when empty.
pub fn chain_head(links: &[ChainLink]) -> &str {
    links
        .last()
        .map(|l| l.chain_hash.as_str())
        .unwrap_or(ZERO_HASH)
}

/// Build a well-formed chain from summary hashes (test helper and fixture generator).
pub fn build_chain(summary_hashes: &[String]) -> Vec<ChainLink> {
    let mut prev = ZERO_HASH.to_string();
    summary_hashes
        .iter()
        .map(|s| {
            let ch = chain_hash(&prev, s);
            let link = ChainLink {
                prev_hash: prev.clone(),
                summary_hash: s.clone(),
                chain_hash: ch.clone(),
            };
            prev = ch;
            link
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summaries(n: usize) -> Vec<String> {
        (0..n)
            .map(|i| sha256_hex(format!("summary-{i}").as_bytes()))
            .collect()
    }

    #[test]
    fn chain_hash_is_sha256_of_concatenated_hex() {
        let a = sha256_hex(b"a");
        let got = chain_hash(ZERO_HASH, &a);
        let want = sha256_hex(format!("{ZERO_HASH}{a}").as_bytes());
        assert_eq!(got, want);
        assert_eq!(got.len(), 64);
    }

    #[test]
    fn empty_chain_is_valid_with_zero_head() {
        assert_eq!(verify_chain(&[]), Ok(0));
        assert_eq!(chain_head(&[]), ZERO_HASH);
    }

    #[test]
    fn well_formed_chain_verifies() {
        let links = build_chain(&summaries(5));
        assert_eq!(links[0].prev_hash, ZERO_HASH);
        assert_eq!(verify_chain(&links), Ok(5));
        assert_eq!(chain_head(&links), links[4].chain_hash);
    }

    #[test]
    fn broken_link_is_reported_at_its_index() {
        let mut links = build_chain(&summaries(4));
        // Tamper with the summary of link 2: its chain_hash no longer matches.
        links[2].summary_hash = sha256_hex(b"forged");
        let err = verify_chain(&links).unwrap_err();
        assert_eq!(err.index, 2);
        assert!(err.reason.contains("chain_hash mismatch"), "{err}");
    }

    #[test]
    fn spliced_link_breaks_prev_pointer() {
        let mut links = build_chain(&summaries(4));
        links.remove(1); // link 2 now points at a prev that is not the head
        let err = verify_chain(&links).unwrap_err();
        assert_eq!(err.index, 1);
        assert!(err.reason.contains("prev_hash mismatch"), "{err}");
    }

    #[test]
    fn first_link_must_start_at_zero() {
        let mut links = build_chain(&summaries(1));
        links[0].prev_hash = sha256_hex(b"not zero");
        links[0].chain_hash = chain_hash(&links[0].prev_hash, &links[0].summary_hash);
        let err = verify_chain(&links).unwrap_err();
        assert_eq!(err.index, 0);
        assert!(err.reason.contains("prev_hash mismatch"));
    }

    #[test]
    fn malformed_hex_is_rejected() {
        let links = vec![ChainLink {
            prev_hash: ZERO_HASH.into(),
            summary_hash: "ABC".into(),
            chain_hash: ZERO_HASH.into(),
        }];
        let err = verify_chain(&links).unwrap_err();
        assert_eq!(err.index, 0);
        assert!(err.reason.contains("summary_hash"));
    }
}
