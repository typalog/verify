//! SHA-256 helpers. Hex lowercase everywhere.

use sha2::{Digest, Sha256};

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// Hash of canonical text. This is *the* text identity used by certificates.
pub fn text_hash(text: &str) -> String {
    sha256_hex(crate::canon::canonicalize(text).as_bytes())
}

/// Binary Merkle root over hex leaves (already SHA-256). Odd nodes are duplicated. Empty → hash of
/// empty input so the function is total.
pub fn merkle_root_hex(leaves: &[String]) -> String {
    if leaves.is_empty() {
        return sha256_hex(b"");
    }
    let mut level: Vec<Vec<u8>> = leaves
        .iter()
        .map(|h| hex::decode(h).unwrap_or_default())
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut h = Sha256::new();
            h.update(&pair[0]);
            h.update(pair.get(1).unwrap_or(&pair[0]));
            next.push(h.finalize().to_vec());
        }
        level = next;
    }
    hex::encode(&level[0])
}

/// Fold a leaf up a Merkle audit path (one sibling per level, leaf first), as the server's
/// `Canon.merkle_proof/2` writes it: each step is `{"hash": hex, "side": "left" | "right"}`, the
/// sibling's bytes going on its side. The result equals the root exactly when the proof is valid.
/// `None` when a hash is not hex or a side is neither.
pub fn merkle_fold(leaf_hex: &str, path: &[(String, String)]) -> Option<String> {
    let mut acc = hex::decode(leaf_hex).ok()?;
    for (hash, side) in path {
        let sib = hex::decode(hash).ok()?;
        let mut h = Sha256::new();
        match side.as_str() {
            "left" => {
                h.update(&sib);
                h.update(&acc);
            }
            "right" => {
                h.update(&acc);
                h.update(&sib);
            }
            _ => return None,
        }
        acc = h.finalize().to_vec();
    }
    Some(hex::encode(acc))
}

/// The audit path for `leaves[index]`, mirroring `Canon.merkle_proof/2`: odd nodes pair with
/// themselves, as `merkle_root_hex` duplicates them. For fixtures and tests.
pub fn merkle_proof(leaves: &[String], index: usize) -> Vec<(String, String)> {
    let mut level: Vec<Vec<u8>> = leaves
        .iter()
        .map(|h| hex::decode(h).unwrap_or_default())
        .collect();
    let mut i = index;
    let mut path = Vec::new();
    while level.len() > 1 {
        let sib = if i.is_multiple_of(2) { i + 1 } else { i - 1 };
        let sib_bytes = level.get(sib).unwrap_or(&level[i]).clone();
        let side = if i.is_multiple_of(2) { "right" } else { "left" };
        path.push((hex::encode(sib_bytes), side.to_string()));
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut h = Sha256::new();
            h.update(&pair[0]);
            h.update(pair.get(1).unwrap_or(&pair[0]));
            next.push(h.finalize().to_vec());
        }
        level = next;
        i /= 2;
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn text_hash_ignores_canonical_noise() {
        assert_eq!(
            text_hash("Hello\r\nworld  \n"),
            text_hash("Hello\nworld\n\n\n")
        );
        assert_ne!(text_hash("Hello world"), text_hash("Hello  world"));
    }

    #[test]
    fn merkle_is_deterministic_and_order_sensitive() {
        let a = sha256_hex(b"a");
        let b = sha256_hex(b"b");
        let c = sha256_hex(b"c");
        let r1 = merkle_root_hex(&[a.clone(), b.clone(), c.clone()]);
        let r2 = merkle_root_hex(&[a.clone(), b.clone(), c.clone()]);
        let r3 = merkle_root_hex(&[b, a, c]);
        assert_eq!(r1, r2);
        assert_ne!(r1, r3);
        assert_eq!(r1.len(), 64);
    }

    #[test]
    fn every_leaf_folds_to_the_root_and_a_wrong_one_does_not() {
        for n in 1..=9 {
            let leaves: Vec<String> = (0..n).map(|i| sha256_hex(&[i as u8])).collect();
            let root = merkle_root_hex(&leaves);
            for (i, leaf) in leaves.iter().enumerate() {
                let path = merkle_proof(&leaves, i);
                assert_eq!(
                    merkle_fold(leaf, &path).as_deref(),
                    Some(root.as_str()),
                    "n={n} i={i}"
                );
                assert_ne!(
                    merkle_fold(&sha256_hex(b"x"), &path).as_deref(),
                    Some(root.as_str())
                );
            }
        }
    }

    #[test]
    fn single_leaf_is_itself() {
        let a = sha256_hex(b"only");
        assert_eq!(merkle_root_hex(std::slice::from_ref(&a)), a);
    }
}
