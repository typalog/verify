//! A recording session: one editor mounted on one document for one stretch of time.

use super::modality::{Modality, ModalityMix};
use super::rhythm::{KeyClass, RhythmRecorder, RhythmSummary};
use super::trajectory::{TrajectoryRecorder, TrajectorySummary};
use serde::{Deserialize, Serialize};

/// What leaves the device. Aggregates only.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub schema: u16,
    pub document_id: String,
    pub started_ms: f64,
    pub ended_ms: f64,
    pub rhythm: RhythmSummary,
    pub trajectory: TrajectorySummary,
    pub modality: ModalityMix,
    /// SHA-256 over the canonical JSON of every field above except this one.
    pub summary_hash: String,
}

pub const SUMMARY_SCHEMA: u16 = 1;

#[derive(Debug, Clone)]
pub struct SessionRecorder {
    document_id: String,
    started_ms: Option<f64>,
    last_ms: f64,
    rhythm: RhythmRecorder,
    trajectory: TrajectoryRecorder,
    modality: ModalityMix,
}

impl SessionRecorder {
    pub fn new(document_id: &str) -> Self {
        Self {
            document_id: document_id.to_string(),
            started_ms: None,
            last_ms: 0.0,
            rhythm: RhythmRecorder::new(),
            trajectory: TrajectoryRecorder::new(),
            modality: ModalityMix::default(),
        }
    }

    fn touch(&mut self, t_ms: f64) {
        if self.started_ms.is_none() {
            self.started_ms = Some(t_ms);
        }
        if t_ms > self.last_ms {
            self.last_ms = t_ms;
        }
    }

    pub fn key(&mut self, t_down_ms: f64, t_up_ms: f64, class: KeyClass) {
        self.touch(t_down_ms);
        self.touch(t_up_ms);
        self.rhythm.push(t_down_ms, t_up_ms, class);
    }

    pub fn words(&mut self, t_ms: f64, words: u32) {
        self.touch(t_ms);
        self.trajectory.push(t_ms, words);
    }

    pub fn insert(&mut self, t_ms: f64, modality: Modality, chars: u64) {
        self.touch(t_ms);
        self.modality.record(modality, chars);
    }

    pub fn is_empty(&self) -> bool {
        self.rhythm.is_empty() && self.modality.total_chars() == 0
    }

    pub fn summary(&mut self) -> SessionSummary {
        let mut s = SessionSummary {
            schema: SUMMARY_SCHEMA,
            document_id: self.document_id.clone(),
            started_ms: self.started_ms.unwrap_or(0.0),
            ended_ms: self.last_ms,
            rhythm: self.rhythm.summary(),
            trajectory: self.trajectory.summary(),
            modality: self.modality.clone(),
            summary_hash: String::new(),
        };
        s.summary_hash = summary_hash(&s);
        s
    }
}

/// SHA-256 over the canonical JSON ([`crate::canon_json`]: keys sorted at every level, compact,
/// whole floats as integers) of the summary with `summary_hash` set to `""`. This is exactly what
/// the server recomputes (`Typalog.Vault.verify_summary_hash/1`), so third parties can reproduce
/// it from the schema alone.
pub fn summary_hash(s: &SessionSummary) -> String {
    let mut clone = s.clone();
    clone.summary_hash = String::new();
    let value = serde_json::to_value(&clone).expect("summary serialises");
    crate::canon_json::hash_hex(&value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_hash_is_stable_and_self_excluding() {
        let mut r = SessionRecorder::new("doc-1");
        r.key(0.0, 80.0, KeyClass::Glyph);
        r.key(200.0, 270.0, KeyClass::Glyph);
        r.words(300.0, 12);
        r.insert(300.0, Modality::Typed, 2);
        let a = r.summary();
        let b = r.summary();
        assert_eq!(a.summary_hash, b.summary_hash);
        assert_eq!(a.summary_hash.len(), 64);
        assert_eq!(summary_hash(&a), a.summary_hash);
        assert_eq!(a.started_ms, 0.0);
        assert_eq!(a.ended_ms, 300.0);
    }

    #[test]
    fn summary_hash_is_over_sorted_canonical_json() {
        // The server re-derives the hash from the JSON it receives, sorting keys; the hash must
        // not depend on struct field order or on how the JSON was pretty-printed in transit.
        let mut r = SessionRecorder::new("doc-2");
        r.key(0.0, 80.0, KeyClass::Glyph);
        r.words(300.0, 12);
        let s = r.summary();
        let mut v = serde_json::to_value(&s).unwrap();
        v["summary_hash"] = serde_json::Value::String(String::new());
        let canonical = crate::canon_json::encode(&v);
        assert!(
            canonical.starts_with("{\"document_id\":\"doc-2\",\"ended_ms\":300,"),
            "{canonical}"
        );
        assert_eq!(
            s.summary_hash,
            crate::hash::sha256_hex(canonical.as_bytes())
        );
        // Round trip through pretty JSON (what the network carries) and back.
        let pretty = serde_json::to_string_pretty(&s).unwrap();
        let back: SessionSummary = serde_json::from_str(&pretty).unwrap();
        assert_eq!(summary_hash(&back), s.summary_hash);
    }

    #[test]
    fn empty_until_something_happens() {
        let mut r = SessionRecorder::new("d");
        assert!(r.is_empty());
        r.words(1.0, 5);
        assert!(r.is_empty());
        r.insert(2.0, Modality::PasteLegacy, 900);
        assert!(!r.is_empty());
    }
}
