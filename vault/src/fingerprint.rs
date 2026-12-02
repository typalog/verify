//! Linguistic fingerprint: deterministic SVG from session rhythm.
//!
//! Generated from *rhythm* and *trajectory*, never from text, so it cannot leak prose. The same
//! numbers drive the wave in the Pulse hover ([`pause_wave_path`]) and the shareable card
//! ([`fingerprint_svg`]).
//!
//! Determinism rules: only rational arithmetic on `f64` (no `exp`/`sin`/`pow`, whose last bits
//! differ between libm implementations), every number printed through [`fmt`] with two decimals.
//! Same inputs must give the identical string on native and wasm.

use crate::telemetry::rhythm::RhythmSummary;

/// Returns an SVG `d` attribute for a smooth wave on a `width` × `height` canvas whose
/// amplitude at each of 11 log-spaced x positions is the normalised pause-histogram frequency.
pub fn pause_wave_path(r: &RhythmSummary, width: f64, height: f64) -> String {
    let total: u64 = r.pause_histogram.iter().sum();
    if total == 0 || width <= 0.0 || height <= 0.0 {
        return format!("M0 {h} L{w} {h}", h = fmt(height / 2.0), w = fmt(width));
    }
    let n = r.pause_histogram.len();
    let mid = height / 2.0;
    let pts: Vec<(f64, f64)> = r
        .pause_histogram
        .iter()
        .enumerate()
        .map(|(i, &c)| {
            let x = width * i as f64 / (n - 1) as f64;
            let amp = (c as f64 / total as f64) * (height * 0.9) / 2.0;
            // Alternate above/below the midline so the wave reads as a wave.
            let y = if i % 2 == 0 { mid - amp } else { mid + amp };
            (x, y)
        })
        .collect();
    smooth_path(&pts)
}

/// Secondary stroke: the burst-length distribution as a rational bump centred on the mean burst
/// length (relative to the longest burst), widened by its coefficient of variation. Long, even
/// bursts give a tall narrow hump; ragged typing gives a low wide one.
pub fn burst_curve_path(r: &RhythmSummary, width: f64, height: f64) -> String {
    if r.burst_length.count == 0 || r.longest_burst == 0 || width <= 0.0 || height <= 0.0 {
        return format!("M0 {h} L{w} {h}", h = fmt(height * 0.75), w = fmt(width));
    }
    let base = height * 0.78;
    let longest = r.longest_burst as f64;
    let centre = (r.burst_length.mean / longest).clamp(0.0, 1.0);
    let spread = (r.burst_length.cv().clamp(0.05, 1.5) * 0.35).max(0.06);
    let tall = (r.burst_count as f64 / (r.burst_count as f64 + 12.0)) * height * 0.42;
    const STEPS: usize = 24;
    let pts: Vec<(f64, f64)> = (0..=STEPS)
        .map(|i| {
            let u = i as f64 / STEPS as f64;
            let z = (u - centre) / spread;
            // Witch of Agnesi: 1 / (1 + z²). Smooth, bounded, and libm-free.
            let bump = 1.0 / (1.0 + z * z);
            (u * width, base - bump * tall)
        })
        .collect();
    smooth_path(&pts)
}

/// Complete standalone SVG document for the shareable fingerprint card.
///
/// * `trajectory_points` — `(t_ms, words)` pairs from the session trajectory; knots along the
///   bottom edge are spaced by time and sized by how many words changed since the previous point.
/// * `seed_hex` — a hex string (the author key id) that seeds a two-colour palette, mixed toward
///   `ink_hex`. Different authors get different hues from the same rhythm.
/// * `ink_hex` / `paper_hex` — `#rrggbb` (or `rrggbb`, `#rgb`). Unparseable → black / white.
///
/// Contains a `<metadata>` element with `{"schema":1}` and otherwise no character data at all:
/// nothing here can carry prose.
#[allow(clippy::too_many_arguments)]
pub fn fingerprint_svg(
    rhythm: &RhythmSummary,
    trajectory_points: &[(f64, u32)],
    seed_hex: &str,
    width: u32,
    height: u32,
    ink_hex: &str,
    paper_hex: &str,
) -> String {
    let width = width.clamp(16, 8192);
    let height = height.clamp(16, 8192);
    let w = width as f64;
    let h = height as f64;

    let ink = parse_hex_colour(ink_hex).unwrap_or([0, 0, 0]);
    let paper = parse_hex_colour(paper_hex).unwrap_or([255, 255, 255]);
    let (c1, c2) = palette(seed_hex, ink);

    let wave_w = w;
    let wave_h = h * 0.62;
    let wave = pause_wave_path(rhythm, wave_w, wave_h);
    let burst = burst_curve_path(rhythm, wave_w, wave_h);
    let wave_y = h * 0.08;

    let mut knots = String::new();
    let base_y = h * 0.88;
    if trajectory_points.len() >= 2 {
        let t0 = trajectory_points
            .iter()
            .map(|p| p.0)
            .fold(f64::INFINITY, f64::min);
        let t1 = trajectory_points
            .iter()
            .map(|p| p.0)
            .fold(f64::NEG_INFINITY, f64::max);
        let span = if t1 > t0 && t0.is_finite() && t1.is_finite() {
            t1 - t0
        } else {
            1.0
        };
        let max_delta = trajectory_points
            .windows(2)
            .map(|p| (p[1].1 as i64 - p[0].1 as i64).unsigned_abs())
            .max()
            .unwrap_or(0)
            .max(1) as f64;
        let r_min = (h * 0.006).max(0.6);
        let r_max = (h * 0.028).max(1.5);
        let inset = w * 0.03;
        let mut prev_words: Option<u32> = None;
        for &(t, words) in trajectory_points {
            if !t.is_finite() {
                continue;
            }
            let u = ((t - t0) / span).clamp(0.0, 1.0);
            let x = inset + u * (w - 2.0 * inset);
            let delta = prev_words
                .map(|p| (words as i64 - p as i64).unsigned_abs() as f64)
                .unwrap_or(0.0);
            let r = r_min + (delta / max_delta).clamp(0.0, 1.0) * (r_max - r_min);
            // Deletions sink below the baseline; additions sit on it.
            let sunk = prev_words.is_some_and(|p| words < p);
            let cy = if sunk { base_y + r * 0.6 } else { base_y };
            let fill = if sunk { c2 } else { c1 };
            knots.push_str(&format!(
                "<circle cx=\"{}\" cy=\"{}\" r=\"{}\" fill=\"{}\"/>",
                fmt(x),
                fmt(cy),
                fmt(r),
                hex_colour(fill)
            ));
            prev_words = Some(words);
        }
    }

    let stroke_main = (h * 0.012).max(1.0);
    let stroke_thin = (stroke_main * 0.45).max(0.5);

    let mut svg = String::with_capacity(2048 + knots.len());
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height}\" viewBox=\"0 0 {width} {height}\" role=\"img\">"
    ));
    svg.push_str("<metadata>{\"schema\":1}</metadata>");
    svg.push_str(&format!(
        "<rect width=\"{width}\" height=\"{height}\" fill=\"{}\"/>",
        hex_colour(paper)
    ));
    svg.push_str(&format!(
        "<line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"{}\" stroke-opacity=\"0.35\" stroke-width=\"{}\"/>",
        fmt(w * 0.03),
        fmt(base_y),
        fmt(w * 0.97),
        fmt(base_y),
        hex_colour(ink),
        fmt(stroke_thin)
    ));
    svg.push_str(&format!("<g transform=\"translate(0 {})\" fill=\"none\" stroke-linecap=\"round\" stroke-linejoin=\"round\">", fmt(wave_y)));
    svg.push_str(&format!(
        "<path d=\"{burst}\" stroke=\"{}\" stroke-width=\"{}\" stroke-opacity=\"0.85\"/>",
        hex_colour(c2),
        fmt(stroke_thin)
    ));
    svg.push_str(&format!(
        "<path d=\"{wave}\" stroke=\"{}\" stroke-width=\"{}\"/>",
        hex_colour(c1),
        fmt(stroke_main)
    ));
    svg.push_str("</g>");
    svg.push_str(&knots);
    svg.push_str("</svg>");
    svg
}

/// Cubic-Bézier smoothing through points with horizontal tangents at each sample.
fn smooth_path(pts: &[(f64, f64)]) -> String {
    let mut d = format!("M{} {}", fmt(pts[0].0), fmt(pts[0].1));
    for i in 1..pts.len() {
        let (x0, y0) = pts[i - 1];
        let (x1, y1) = pts[i];
        let cx = (x0 + x1) / 2.0;
        d.push_str(&format!(
            " C{} {} {} {} {} {}",
            fmt(cx),
            fmt(y0),
            fmt(cx),
            fmt(y1),
            fmt(x1),
            fmt(y1)
        ));
    }
    d
}

/// Two hues from the seed, each mixed 55/45 toward the ink so they sit on any paper.
fn palette(seed_hex: &str, ink: [u8; 3]) -> ([u8; 3], [u8; 3]) {
    let mut acc: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed_hex.bytes() {
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => continue,
        };
        acc ^= v as u64;
        acc = acc.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let h1 = (acc & 0xffff) as f64 / 65535.0;
    let h2 = (h1 + 0.38 + ((acc >> 16) & 0xff) as f64 / 255.0 * 0.12) % 1.0;
    let s1 = 0.55 + ((acc >> 24) & 0xff) as f64 / 255.0 * 0.3;
    let s2 = 0.45 + ((acc >> 32) & 0xff) as f64 / 255.0 * 0.3;
    let a = mix(hsl_to_rgb(h1, s1, 0.45), ink, 0.45);
    let b = mix(hsl_to_rgb(h2, s2, 0.55), ink, 0.45);
    (a, b)
}

fn mix(a: [u8; 3], b: [u8; 3], t: f64) -> [u8; 3] {
    let f = |x: u8, y: u8| {
        (x as f64 * (1.0 - t) + y as f64 * t)
            .round()
            .clamp(0.0, 255.0) as u8
    };
    [f(a[0], b[0]), f(a[1], b[1]), f(a[2], b[2])]
}

fn hsl_to_rgb(h: f64, s: f64, l: f64) -> [u8; 3] {
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let hp = h * 6.0;
    let x = c * (1.0 - ((hp % 2.0) - 1.0).abs());
    let (r, g, b) = match hp as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let m = l - c / 2.0;
    let q = |v: f64| ((v + m) * 255.0).round().clamp(0.0, 255.0) as u8;
    [q(r), q(g), q(b)]
}

fn parse_hex_colour(s: &str) -> Option<[u8; 3]> {
    let s = s.trim().trim_start_matches('#');
    match s.len() {
        6 => {
            let v = u32::from_str_radix(s, 16).ok()?;
            Some([(v >> 16) as u8, (v >> 8) as u8, v as u8])
        }
        3 => {
            let v = u32::from_str_radix(s, 16).ok()?;
            let e = |n: u32| ((n & 0xf) * 17) as u8;
            Some([e(v >> 8), e(v >> 4), e(v)])
        }
        _ => None,
    }
}

fn hex_colour(c: [u8; 3]) -> String {
    format!("#{:02x}{:02x}{:02x}", c[0], c[1], c[2])
}

fn fmt(v: f64) -> String {
    let s = format!("{:.2}", v);
    let t = s.trim_end_matches('0').trim_end_matches('.');
    if t == "-0" {
        "0".to_string()
    } else {
        t.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::welford::Welford;

    fn sample_rhythm() -> RhythmSummary {
        let mut r = RhythmSummary {
            dwell: Welford::new(),
            burst_length: Welford::new(),
            ..Default::default()
        };
        r.pause_histogram = [3, 10, 25, 30, 12, 6, 3, 1, 0, 0, 0];
        for len in [4.0, 7.0, 12.0, 5.0, 9.0, 22.0, 6.0] {
            r.burst_length.push(len);
        }
        r.burst_count = 7;
        r.longest_burst = 22;
        r
    }

    fn sample_points() -> Vec<(f64, u32)> {
        vec![
            (0.0, 100),
            (1_000.0, 130),
            (2_500.0, 128),
            (4_000.0, 170),
            (9_000.0, 210),
            (12_000.0, 205),
        ]
    }

    #[test]
    fn empty_is_flat_line() {
        let r = RhythmSummary::default();
        assert_eq!(pause_wave_path(&r, 100.0, 40.0), "M0 20 L100 20");
        assert_eq!(burst_curve_path(&r, 100.0, 40.0), "M0 30 L100 30");
    }

    #[test]
    fn deterministic_and_bounded() {
        let mut r = RhythmSummary {
            dwell: Welford::new(),
            ..Default::default()
        };
        r.pause_histogram = [3, 10, 25, 30, 12, 6, 3, 1, 0, 0, 0];
        let a = pause_wave_path(&r, 200.0, 60.0);
        let b = pause_wave_path(&r, 200.0, 60.0);
        assert_eq!(a, b);
        assert!(a.starts_with("M0 "));
        assert!(a.contains(" C"));
        assert!(!a.contains("NaN"));
    }

    #[test]
    fn svg_is_deterministic() {
        let r = sample_rhythm();
        let pts = sample_points();
        let a = fingerprint_svg(&r, &pts, "9f86d081884c7d65", 600, 240, "#1a1a1a", "#f7f3ea");
        let b = fingerprint_svg(&r, &pts, "9f86d081884c7d65", 600, 240, "#1a1a1a", "#f7f3ea");
        assert_eq!(a, b);
    }

    #[test]
    fn svg_is_standalone_and_carries_only_schema_metadata() {
        let svg = fingerprint_svg(
            &sample_rhythm(),
            &sample_points(),
            "9f86d081884c7d65",
            600,
            240,
            "#1a1a1a",
            "#f7f3ea",
        );
        assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
        assert!(svg.ends_with("</svg>"));
        assert!(svg.contains("<metadata>{\"schema\":1}</metadata>"));
        assert!(svg.contains("viewBox=\"0 0 600 240\""));
        assert!(!svg.contains("<text"));
        assert!(!svg.contains("NaN") && !svg.contains("inf"));
        // Strip every tag: the only character data left must be the metadata JSON.
        let mut text = String::new();
        let mut in_tag = false;
        for c in svg.chars() {
            match c {
                '<' => in_tag = true,
                '>' => in_tag = false,
                c if !in_tag => text.push(c),
                _ => {}
            }
        }
        assert_eq!(text, "{\"schema\":1}");
        // Two paths (wave + burst), knots for every trajectory point.
        assert_eq!(svg.matches("<path ").count(), 2);
        assert_eq!(svg.matches("<circle ").count(), sample_points().len());
    }

    #[test]
    fn palette_depends_on_seed_and_ink() {
        let r = sample_rhythm();
        let pts = sample_points();
        let a = fingerprint_svg(&r, &pts, "9f86d081884c7d65", 600, 240, "#1a1a1a", "#f7f3ea");
        let b = fingerprint_svg(&r, &pts, "0000000000000000", 600, 240, "#1a1a1a", "#f7f3ea");
        let c = fingerprint_svg(&r, &pts, "9f86d081884c7d65", 600, 240, "#ffffff", "#f7f3ea");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert!(
            a.contains("fill=\"#f7f3ea\""),
            "paper colour is used as background"
        );
    }

    #[test]
    fn colour_parsing_is_lenient() {
        assert_eq!(parse_hex_colour("#abcdef"), Some([0xab, 0xcd, 0xef]));
        assert_eq!(parse_hex_colour("ABCDEF"), Some([0xab, 0xcd, 0xef]));
        assert_eq!(parse_hex_colour("#fff"), Some([255, 255, 255]));
        assert_eq!(parse_hex_colour("nope"), None);
        let svg = fingerprint_svg(&sample_rhythm(), &[], "zz", 100, 50, "bad", "worse");
        assert!(svg.contains("fill=\"#ffffff\""));
        assert_eq!(svg.matches("<circle ").count(), 0);
    }

    #[test]
    fn hsl_endpoints() {
        assert_eq!(hsl_to_rgb(0.0, 1.0, 0.5), [255, 0, 0]);
        assert_eq!(hsl_to_rgb(1.0 / 3.0, 1.0, 0.5), [0, 255, 0]);
        assert_eq!(hsl_to_rgb(0.0, 0.0, 1.0), [255, 255, 255]);
    }

    #[test]
    fn degenerate_inputs_do_not_panic() {
        let r = sample_rhythm();
        let svg = fingerprint_svg(
            &r,
            &[(f64::NAN, 1), (5.0, 2), (5.0, 3)],
            "ab",
            0,
            0,
            "#000",
            "#fff",
        );
        assert!(svg.starts_with("<svg") && svg.ends_with("</svg>"));
        assert!(!svg.contains("NaN"));
    }
}
