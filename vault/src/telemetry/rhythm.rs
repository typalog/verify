//! Keystroke rhythm statistics.
//!
//! Inputs are `(t_down, t_up, key_class)` triples. The **key class** deliberately erases which
//! letter was typed; only the physical category is known. Everything here is a streaming
//! aggregate so memory stays constant regardless of session length.

use super::welford::Welford;
use serde::{Deserialize, Serialize};

/// Physical category of a key. Letters and digits are one class on purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyClass {
    /// Any printable character that is not whitespace or punctuation.
    Glyph,
    Space,
    Punct,
    Enter,
    Backspace,
    /// Arrow keys, Home/End, PageUp/Down.
    Nav,
    /// Shift, Ctrl, Alt, Meta, CapsLock.
    Modifier,
    Other,
}

impl KeyClass {
    pub fn from_code(code: u8) -> Self {
        match code {
            0 => KeyClass::Glyph,
            1 => KeyClass::Space,
            2 => KeyClass::Punct,
            3 => KeyClass::Enter,
            4 => KeyClass::Backspace,
            5 => KeyClass::Nav,
            6 => KeyClass::Modifier,
            _ => KeyClass::Other,
        }
    }

    fn produces_text(self) -> bool {
        matches!(
            self,
            KeyClass::Glyph | KeyClass::Space | KeyClass::Punct | KeyClass::Enter
        )
    }
}

/// Log-spaced pause bins in milliseconds. The *shape* of this histogram is the most
/// characteristic human signal we have: composition is long-tailed and bursty.
pub const PAUSE_BIN_EDGES_MS: [f64; 11] = [
    50.0,
    100.0,
    200.0,
    400.0,
    800.0,
    1_600.0,
    3_200.0,
    6_400.0,
    12_800.0,
    30_000.0,
    f64::INFINITY,
];

/// A flight shorter than this is considered part of a typing burst.
pub const BURST_FLIGHT_MS: f64 = 250.0;

/// Gaps longer than this end the active period (the author walked away).
pub const IDLE_GAP_MS: f64 = 30_000.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackspaceKind {
    /// One or two characters: a typo fix.
    Typo,
    /// Three to twelve characters: rewrote a word.
    Word,
    /// More than twelve: killed a phrase or sentence.
    Phrase,
}

// `serde(default)`: the public verify JSON carries a deliberately COARSE rhythm (histogram, burst
// moments, key count) so the fingerprint can be drawn without exposing per-session indicators.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RhythmSummary {
    /// Keystrokes that produced text (glyph/space/punct/enter).
    pub text_keys: u64,
    pub backspaces: u64,
    pub nav_keys: u64,
    pub modifier_keys: u64,

    /// Down→up hold time, ms.
    pub dwell: Welford,
    /// Up→next-down time, ms, within the active period.
    pub flight: Welford,
    /// Flight before the first glyph of a word (after space/punct/enter). "Thinking" pauses.
    pub pre_word_flight: Welford,
    /// Flight between glyphs inside a word. "Motor" pauses.
    pub intra_word_flight: Welford,

    /// Counts per [`PAUSE_BIN_EDGES_MS`].
    pub pause_histogram: [u64; 11],

    pub burst_count: u64,
    /// Keystrokes per burst.
    pub burst_length: Welford,
    pub longest_burst: u64,

    pub backspace_runs_typo: u64,
    pub backspace_runs_word: u64,
    pub backspace_runs_phrase: u64,

    /// Shannon entropy in bits of the flight-time histogram. Synthetic injection collapses it.
    pub flight_entropy_bits: f64,

    /// Milliseconds of active typing (gaps > IDLE_GAP_MS excluded).
    pub active_ms: f64,
    /// Number of idle gaps longer than IDLE_GAP_MS.
    pub idle_gaps: u64,
}

#[derive(Debug, Clone, Default)]
pub struct RhythmRecorder {
    summary: RhythmSummary,
    last_up_ms: Option<f64>,
    last_class: Option<KeyClass>,
    current_burst: u64,
    backspace_run: u64,
    // Small fixed histogram of raw flights for entropy — bounded memory.
    flight_hist: [u64; 11],
}

impl RhythmRecorder {
    pub fn new() -> Self {
        Self {
            summary: RhythmSummary {
                dwell: Welford::new(),
                flight: Welford::new(),
                pre_word_flight: Welford::new(),
                intra_word_flight: Welford::new(),
                burst_length: Welford::new(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    pub fn push(&mut self, t_down_ms: f64, t_up_ms: f64, class: KeyClass) {
        if !t_down_ms.is_finite() || !t_up_ms.is_finite() || t_up_ms < t_down_ms {
            return;
        }
        let s = &mut self.summary;

        match class {
            KeyClass::Modifier => {
                s.modifier_keys += 1;
                // Modifiers do not break rhythm and are not timed.
                return;
            }
            KeyClass::Nav => s.nav_keys += 1,
            KeyClass::Backspace => s.backspaces += 1,
            k if k.produces_text() => s.text_keys += 1,
            KeyClass::Other => {}
            _ => {}
        }

        let dwell = t_up_ms - t_down_ms;
        if dwell < 5_000.0 {
            s.dwell.push(dwell);
        }

        if let Some(last_up) = self.last_up_ms {
            let flight = t_down_ms - last_up;
            if flight >= 0.0 {
                if flight > IDLE_GAP_MS {
                    s.idle_gaps += 1;
                    self.close_burst();
                } else {
                    s.active_ms += flight + dwell;
                    s.flight.push(flight);
                    let bin = bin_index(flight);
                    s.pause_histogram[bin] += 1;
                    self.flight_hist[bin] += 1;

                    if class == KeyClass::Glyph {
                        match self.last_class {
                            Some(KeyClass::Glyph) => s.intra_word_flight.push(flight),
                            Some(KeyClass::Space)
                            | Some(KeyClass::Punct)
                            | Some(KeyClass::Enter) => s.pre_word_flight.push(flight),
                            _ => {}
                        }
                    }

                    if flight < BURST_FLIGHT_MS && class.produces_text() {
                        self.current_burst += 1;
                    } else {
                        self.close_burst();
                        if class.produces_text() {
                            self.current_burst = 1;
                        }
                    }
                }
            }
        } else {
            s.active_ms += dwell;
            if class.produces_text() {
                self.current_burst = 1;
            }
        }

        if class == KeyClass::Backspace {
            self.backspace_run += 1;
        } else if self.backspace_run > 0 {
            self.close_backspace_run();
        }

        self.last_up_ms = Some(t_up_ms);
        self.last_class = Some(class);
    }

    fn close_burst(&mut self) {
        if self.current_burst >= 2 {
            let s = &mut self.summary;
            s.burst_count += 1;
            s.burst_length.push(self.current_burst as f64);
            if self.current_burst > s.longest_burst {
                s.longest_burst = self.current_burst;
            }
        }
        self.current_burst = 0;
    }

    fn close_backspace_run(&mut self) {
        let s = &mut self.summary;
        match self.backspace_run {
            1 | 2 => s.backspace_runs_typo += 1,
            3..=12 => s.backspace_runs_word += 1,
            _ => s.backspace_runs_phrase += 1,
        }
        self.backspace_run = 0;
    }

    /// Finalise open runs and compute derived values. Idempotent.
    pub fn summary(&mut self) -> RhythmSummary {
        self.close_burst();
        if self.backspace_run > 0 {
            self.close_backspace_run();
        }
        self.summary.flight_entropy_bits = entropy_bits(&self.flight_hist);
        self.summary.clone()
    }

    pub fn is_empty(&self) -> bool {
        self.summary.text_keys == 0 && self.summary.backspaces == 0
    }
}

fn bin_index(ms: f64) -> usize {
    PAUSE_BIN_EDGES_MS
        .iter()
        .position(|&edge| ms < edge)
        .unwrap_or(PAUSE_BIN_EDGES_MS.len() - 1)
}

pub fn entropy_bits(hist: &[u64]) -> f64 {
    let total: u64 = hist.iter().sum();
    if total == 0 {
        return 0.0;
    }
    let t = total as f64;
    -hist
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / t;
            p * p.log2()
        })
        .sum::<f64>()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn type_word(r: &mut RhythmRecorder, t: &mut f64, len: usize, flight: f64, dwell: f64) {
        for _ in 0..len {
            r.push(*t, *t + dwell, KeyClass::Glyph);
            *t += dwell + flight;
        }
        r.push(*t, *t + dwell, KeyClass::Space);
        *t += dwell + flight;
    }

    #[test]
    fn bins_are_monotonic_and_cover_range() {
        assert_eq!(bin_index(0.0), 0);
        assert_eq!(bin_index(49.9), 0);
        assert_eq!(bin_index(50.0), 1);
        assert_eq!(bin_index(29_999.0), 9);
        assert_eq!(bin_index(100_000.0), 10);
    }

    #[test]
    fn counts_text_keys_and_bursts() {
        let mut r = RhythmRecorder::new();
        let mut t = 0.0;
        type_word(&mut r, &mut t, 5, 120.0, 80.0);
        type_word(&mut r, &mut t, 4, 120.0, 80.0);
        let s = r.summary();
        assert_eq!(s.text_keys, 11); // 9 glyphs + 2 spaces
        assert_eq!(s.burst_count, 1);
        assert_eq!(s.longest_burst, 11);
        assert!(s.pre_word_flight.count >= 1);
        assert!(s.intra_word_flight.count >= 7);
    }

    #[test]
    fn idle_gap_closes_burst_and_is_not_active_time() {
        let mut r = RhythmRecorder::new();
        let mut t = 0.0;
        type_word(&mut r, &mut t, 3, 100.0, 60.0);
        t += 60_000.0; // walked away
        type_word(&mut r, &mut t, 3, 100.0, 60.0);
        let s = r.summary();
        assert_eq!(s.idle_gaps, 1);
        assert_eq!(s.burst_count, 2);
        assert!(s.active_ms < 5_000.0);
    }

    #[test]
    fn backspace_topology_is_classified() {
        let mut r = RhythmRecorder::new();
        let mut t = 0.0;
        for _ in 0..2 {
            r.push(t, t + 50.0, KeyClass::Backspace);
            t += 150.0;
        }
        r.push(t, t + 50.0, KeyClass::Glyph);
        t += 150.0;
        for _ in 0..6 {
            r.push(t, t + 50.0, KeyClass::Backspace);
            t += 150.0;
        }
        r.push(t, t + 50.0, KeyClass::Glyph);
        t += 150.0;
        for _ in 0..20 {
            r.push(t, t + 50.0, KeyClass::Backspace);
            t += 150.0;
        }
        let s = r.summary();
        assert_eq!(s.backspace_runs_typo, 1);
        assert_eq!(s.backspace_runs_word, 1);
        assert_eq!(s.backspace_runs_phrase, 1);
        assert_eq!(s.backspaces, 28);
    }

    #[test]
    fn scripted_injection_has_low_entropy_and_cv() {
        // Perfectly regular timing: what a script produces.
        let mut robot = RhythmRecorder::new();
        let mut t = 0.0;
        for _ in 0..200 {
            robot.push(t, t + 40.0, KeyClass::Glyph);
            t += 40.0 + 90.0;
        }
        let rs = robot.summary();

        // Human-ish: jittered flights spanning several bins.
        let mut human = RhythmRecorder::new();
        let mut t = 0.0;
        let mut seed: u64 = 42;
        for i in 0..200 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let jitter = (seed >> 33) as f64 / (1u64 << 31) as f64; // 0..1
            let flight = 60.0 + jitter * 400.0 + if i % 9 == 0 { 1_500.0 } else { 0.0 };
            human.push(t, t + 70.0 + jitter * 40.0, KeyClass::Glyph);
            t += 70.0 + flight;
        }
        let hs = human.summary();

        assert!(
            rs.flight_entropy_bits < 0.5,
            "robot entropy {}",
            rs.flight_entropy_bits
        );
        assert!(
            hs.flight_entropy_bits > 1.5,
            "human entropy {}",
            hs.flight_entropy_bits
        );
        assert!(rs.flight.cv() < 0.05);
        assert!(hs.flight.cv() > 0.3);
    }

    #[test]
    fn modifiers_do_not_disturb_flight() {
        let mut r = RhythmRecorder::new();
        r.push(0.0, 80.0, KeyClass::Glyph);
        r.push(100.0, 400.0, KeyClass::Modifier); // held shift
        r.push(200.0, 280.0, KeyClass::Glyph);
        let s = r.summary();
        assert_eq!(s.flight.count, 1);
        assert!((s.flight.mean - 120.0).abs() < 1e-9);
        assert_eq!(s.modifier_keys, 1);
    }

    #[test]
    fn rejects_malformed_events() {
        let mut r = RhythmRecorder::new();
        r.push(100.0, 50.0, KeyClass::Glyph); // up before down
        r.push(f64::NAN, 1.0, KeyClass::Glyph);
        assert!(r.is_empty());
    }
}
