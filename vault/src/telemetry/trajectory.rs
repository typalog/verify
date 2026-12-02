//! Word-count trajectory over a session: how the manuscript grew, in steps.

use serde::{Deserialize, Serialize};

/// Cap on stored trajectory points; older points are thinned by halving resolution.
pub const MAX_POINTS: usize = 240;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct TrajectoryPoint {
    pub t_ms: f64,
    pub words: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrajectorySummary {
    pub start_words: u32,
    pub end_words: u32,
    pub peak_words: u32,
    /// Sum of positive deltas.
    pub words_added: u64,
    /// Sum of negative deltas (absolute).
    pub words_deleted: u64,
    /// deleted / added, 0 when nothing added. Composition churns; transcription does not.
    pub churn_ratio: f64,
    /// Number of distinct revision episodes (a delete after growth).
    pub revision_episodes: u64,
    /// Downsampled curve for charting. Bounded by [`MAX_POINTS`].
    pub points: Vec<TrajectoryPoint>,
}

#[derive(Debug, Clone, Default)]
pub struct TrajectoryRecorder {
    summary: TrajectorySummary,
    last_words: Option<u32>,
    stride: u32,
    since_last_kept: u32,
    was_growing: bool,
}

impl TrajectoryRecorder {
    pub fn new() -> Self {
        Self {
            stride: 1,
            ..Default::default()
        }
    }

    pub fn push(&mut self, t_ms: f64, words: u32) {
        if !t_ms.is_finite() {
            return;
        }
        let s = &mut self.summary;
        match self.last_words {
            None => {
                s.start_words = words;
                s.peak_words = words;
                s.points.push(TrajectoryPoint { t_ms, words });
            }
            Some(prev) => {
                if words > prev {
                    s.words_added += (words - prev) as u64;
                    self.was_growing = true;
                } else if words < prev {
                    s.words_deleted += (prev - words) as u64;
                    if self.was_growing {
                        s.revision_episodes += 1;
                    }
                    self.was_growing = false;
                }
                if words > s.peak_words {
                    s.peak_words = words;
                }
                self.since_last_kept += 1;
                if self.since_last_kept >= self.stride {
                    s.points.push(TrajectoryPoint { t_ms, words });
                    self.since_last_kept = 0;
                    if s.points.len() > MAX_POINTS {
                        // Thin: keep every other point, double the stride.
                        let thinned: Vec<_> = s.points.iter().step_by(2).copied().collect();
                        s.points = thinned;
                        self.stride = self.stride.saturating_mul(2);
                    }
                }
            }
        }
        s.end_words = words;
        self.last_words = Some(words);
    }

    pub fn summary(&self) -> TrajectorySummary {
        let mut s = self.summary.clone();
        s.churn_ratio = if s.words_added == 0 {
            0.0
        } else {
            s.words_deleted as f64 / s.words_added as f64
        };
        // Always include the final point so the curve ends where the session ended.
        if let (Some(last), Some(end)) = (s.points.last().copied(), self.last_words) {
            if last.words != end {
                s.points.push(TrajectoryPoint {
                    t_ms: last.t_ms,
                    words: end,
                });
            }
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_added_deleted_and_churn() {
        let mut r = TrajectoryRecorder::new();
        r.push(0.0, 100);
        r.push(1.0, 150);
        r.push(2.0, 140);
        r.push(3.0, 200);
        let s = r.summary();
        assert_eq!(s.start_words, 100);
        assert_eq!(s.end_words, 200);
        assert_eq!(s.peak_words, 200);
        assert_eq!(s.words_added, 110);
        assert_eq!(s.words_deleted, 10);
        assert_eq!(s.revision_episodes, 1);
        assert!((s.churn_ratio - 10.0 / 110.0).abs() < 1e-12);
    }

    #[test]
    fn point_count_is_bounded() {
        let mut r = TrajectoryRecorder::new();
        for i in 0..5_000u32 {
            r.push(i as f64, i);
        }
        let s = r.summary();
        assert!(s.points.len() <= MAX_POINTS + 1, "{}", s.points.len());
        assert_eq!(s.points.last().unwrap().words, 4_999);
    }
}
