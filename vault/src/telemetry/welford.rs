//! Welford's online algorithm for mean and variance. Numerically stable, O(1) memory.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct Welford {
    pub count: u64,
    pub mean: f64,
    m2: f64,
    /// `+∞` while empty. JSON has no infinity, so it travels as `null`.
    pub min: f64,
    /// `-∞` while empty; `null` on the wire.
    pub max: f64,
}

/// Wire shape: identical to the serialised form, but `min`/`max` accept `null` (what serde_json
/// writes for ±∞) and map back to the empty sentinels, so serialise → parse → serialise is
/// byte-stable and `summary_hash` can be recomputed from received JSON.
#[derive(Deserialize, Default)]
#[serde(default)]
struct WelfordWire {
    count: u64,
    mean: f64,
    #[serde(default)]
    m2: f64,
    #[serde(default)]
    min: Option<f64>,
    #[serde(default)]
    max: Option<f64>,
}

impl<'de> Deserialize<'de> for Welford {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let w = WelfordWire::deserialize(d)?;
        Ok(Welford {
            count: w.count,
            mean: w.mean,
            m2: w.m2,
            min: w.min.unwrap_or(f64::INFINITY),
            max: w.max.unwrap_or(f64::NEG_INFINITY),
        })
    }
}

impl Welford {
    pub fn new() -> Self {
        Self {
            count: 0,
            mean: 0.0,
            m2: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
        }
    }

    pub fn push(&mut self, x: f64) {
        if !x.is_finite() {
            return;
        }
        self.count += 1;
        let delta = x - self.mean;
        self.mean += delta / self.count as f64;
        let delta2 = x - self.mean;
        self.m2 += delta * delta2;
        if x < self.min {
            self.min = x;
        }
        if x > self.max {
            self.max = x;
        }
    }

    /// Population variance. Returns 0 for fewer than two samples.
    pub fn variance(&self) -> f64 {
        if self.count < 2 {
            0.0
        } else {
            self.m2 / self.count as f64
        }
    }

    pub fn std_dev(&self) -> f64 {
        self.variance().sqrt()
    }

    /// Coefficient of variation (std/mean). The single most useful "is this a machine" number:
    /// scripted keystroke injection collapses it toward zero.
    pub fn cv(&self) -> f64 {
        if self.mean.abs() < f64::EPSILON {
            0.0
        } else {
            self.std_dev() / self.mean
        }
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mean_and_variance_match_naive() {
        let xs = [2.0, 4.0, 4.0, 4.0, 5.0, 5.0, 7.0, 9.0];
        let mut w = Welford::new();
        for &x in &xs {
            w.push(x);
        }
        assert!((w.mean - 5.0).abs() < 1e-12);
        assert!((w.variance() - 4.0).abs() < 1e-12);
        assert!((w.std_dev() - 2.0).abs() < 1e-12);
        assert_eq!(w.min, 2.0);
        assert_eq!(w.max, 9.0);
    }

    #[test]
    fn json_round_trip_preserves_empty_sentinels() {
        let empty = Welford::new();
        let json = serde_json::to_string(&empty).unwrap();
        assert!(json.contains("\"min\":null"));
        let back: Welford = serde_json::from_str(&json).unwrap();
        assert_eq!(back, empty);
        assert_eq!(serde_json::to_string(&back).unwrap(), json);

        let mut w = Welford::new();
        w.push(3.0);
        w.push(5.0);
        let back: Welford = serde_json::from_str(&serde_json::to_string(&w).unwrap()).unwrap();
        assert_eq!(back, w);
    }

    #[test]
    fn ignores_non_finite() {
        let mut w = Welford::new();
        w.push(f64::NAN);
        w.push(f64::INFINITY);
        assert!(w.is_empty());
    }
}
