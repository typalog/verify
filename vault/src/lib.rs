//! # Typalog Vault
//!
//! Local-first primitives for the Vault: the record that proves a manuscript was *composed* in
//! Typalog rather than produced elsewhere and dropped in.
//!
//! Design rules this crate enforces at the type level:
//!
//! * **No key identity.** Keystroke events carry a [`KeyClass`], never which letter was pressed.
//!   The crate cannot be turned into a keylogger because the information is never given to it.
//! * **Aggregates only.** [`SessionRecorder`] keeps a bounded window of raw timings in memory for
//!   streaming statistics and exposes only a [`SessionSummary`] of aggregates. Raw timings never
//!   cross the WASM boundary outward.
//! * **No clock, no I/O.** Every timestamp is supplied by the caller in milliseconds. This keeps
//!   the crate deterministic and fully unit-testable.
//! * **Modality is first-class.** Dictation, IME composition, paste, autocorrect and accepted
//!   editorial suggestions are recorded as what they are and excluded from rhythm statistics.
//!   The Vault must never penalise an author for how they physically enter text.

pub mod anchor;
pub mod bundle;
pub mod canon;
pub mod canon_json;
pub mod certificate;
pub mod chain;
pub mod fingerprint;
pub mod hash;
pub mod telemetry;

#[cfg(target_arch = "wasm32")]
mod wasm;

pub use telemetry::{
    modality::Modality, rhythm::KeyClass, rhythm::RhythmSummary, session::SessionRecorder,
    session::SessionSummary, trajectory::TrajectorySummary,
};
