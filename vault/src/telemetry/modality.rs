//! Where text came from. Every character range in a document has exactly one origin.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Modality {
    /// Typed on a keyboard in Typalog. Rhythm statistics apply.
    Typed,
    /// Speech-to-text. No rhythm; fully legitimate.
    Dictated,
    /// IME composition (CJK etc). No per-key rhythm; fully legitimate.
    Ime,
    /// Autocorrect / autocomplete replaced text.
    Autocorrect,
    /// Small paste under the Air-Lock threshold.
    PasteSmall,
    /// Air-Lock: author declared this as pre-Typalog work.
    PasteLegacy,
    /// Air-Lock: author declared this as their own draft from another device.
    PasteOwnDraft,
    /// Air-Lock: wrapped as an external quotation.
    PasteQuote,
    /// Air-Lock: author dismissed without declaring.
    PasteUndeclared,
    /// Accepted from an editorial pass.
    EditorAccepted,
    /// Programmatic insertion by Typalog itself (templates, seeds).
    System,
    /// Brought in by an editor, copyeditor or beta reader: a CLIENT's manuscript, not the
    /// account holder's. Never counts as their composition and is never "declared as theirs".
    PasteClient,
}

impl Modality {
    pub fn from_code(code: u8) -> Self {
        match code {
            0 => Modality::Typed,
            1 => Modality::Dictated,
            2 => Modality::Ime,
            3 => Modality::Autocorrect,
            4 => Modality::PasteSmall,
            5 => Modality::PasteLegacy,
            6 => Modality::PasteOwnDraft,
            7 => Modality::PasteQuote,
            8 => Modality::PasteUndeclared,
            9 => Modality::EditorAccepted,
            10 => Modality::System,
            11 => Modality::PasteClient,
            _ => Modality::System,
        }
    }

    /// Whether characters of this origin count as in-app composition.
    pub fn is_composition(self) -> bool {
        matches!(
            self,
            Modality::Typed | Modality::Dictated | Modality::Ime | Modality::Autocorrect
        )
    }

    /// Whether the author should be asked to declare before the Vault records it as theirs.
    pub fn is_declared_import(self) -> bool {
        matches!(
            self,
            Modality::PasteLegacy | Modality::PasteOwnDraft | Modality::PasteQuote
        )
    }
}

/// Character counts per modality for a session.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModalityMix {
    pub chars: BTreeMap<Modality, u64>,
    pub events: BTreeMap<Modality, u64>,
}

impl ModalityMix {
    pub fn record(&mut self, m: Modality, chars: u64) {
        *self.chars.entry(m).or_insert(0) += chars;
        *self.events.entry(m).or_insert(0) += 1;
    }

    pub fn total_chars(&self) -> u64 {
        self.chars.values().sum()
    }

    pub fn composition_chars(&self) -> u64 {
        self.chars
            .iter()
            .filter(|(m, _)| m.is_composition())
            .map(|(_, c)| c)
            .sum()
    }

    /// 0..1 share of characters that were composed in-app.
    pub fn composition_share(&self) -> f64 {
        let t = self.total_chars();
        if t == 0 {
            0.0
        } else {
            self.composition_chars() as f64 / t as f64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_counts_only_composition() {
        let mut m = ModalityMix::default();
        m.record(Modality::Typed, 600);
        m.record(Modality::Dictated, 200);
        m.record(Modality::PasteLegacy, 200);
        assert_eq!(m.total_chars(), 1000);
        assert!((m.composition_share() - 0.8).abs() < 1e-12);
        assert_eq!(m.events[&Modality::Typed], 1);
    }
}
