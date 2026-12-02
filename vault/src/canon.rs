//! Canonical text normalisation so that hashes are reproducible by anyone from the schema.
//!
//! Rules (publish these with the certificate schema):
//! 1. Unicode NFC.
//! 2. CRLF and CR → LF.
//! 3. Trailing whitespace stripped from every line.
//! 4. Runs of more than two consecutive blank lines collapsed to two.
//! 5. Leading/trailing blank lines removed; exactly one trailing LF.

use unicode_normalization::UnicodeNormalization;

pub fn canonicalize(input: &str) -> String {
    let nfc: String = input.nfc().collect();
    let unified = nfc.replace("\r\n", "\n").replace('\r', "\n");

    let mut out: Vec<&str> = Vec::new();
    let mut blank_run = 0usize;
    for line in unified.split('\n') {
        let trimmed = line.trim_end_matches(|c: char| c.is_whitespace());
        if trimmed.is_empty() {
            blank_run += 1;
            if blank_run <= 2 {
                out.push("");
            }
        } else {
            blank_run = 0;
            out.push(trimmed);
        }
    }
    while out.first().is_some_and(|l| l.is_empty()) {
        out.remove(0);
    }
    while out.last().is_some_and(|l| l.is_empty()) {
        out.pop();
    }
    if out.is_empty() {
        return String::new();
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
}

/// Word count matching what the UI shows: whitespace-separated tokens after canonicalisation.
pub fn word_count(input: &str) -> u32 {
    canonicalize(input).split_whitespace().count() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_line_endings_and_trailing_space() {
        assert_eq!(
            canonicalize("a  \r\nb\r\n\r\n\r\n\r\nc\n\n"),
            "a\nb\n\n\nc\n"
        );
    }

    #[test]
    fn nfc_makes_composed_and_decomposed_equal() {
        let composed = "caf\u{e9}";
        let decomposed = "cafe\u{301}";
        assert_eq!(canonicalize(composed), canonicalize(decomposed));
    }

    #[test]
    fn empty_and_whitespace_only_are_empty() {
        assert_eq!(canonicalize(""), "");
        assert_eq!(canonicalize("  \n\n \t"), "");
    }

    #[test]
    fn idempotent() {
        let once = canonicalize("x\r\n\n\n\n y  \n");
        assert_eq!(canonicalize(&once), once);
    }

    #[test]
    fn counts_words() {
        assert_eq!(word_count("one two\nthree   four"), 4);
        assert_eq!(word_count(""), 0);
    }
}
