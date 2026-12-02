//! Canonical JSON: the byte form that everything in the Vault hashes and signs.
//!
//! Rules (published with the certificate schema; mirrored by `Typalog.Vault.Canon` on the server):
//!
//! 1. Object keys sorted lexicographically **bytewise** at every level.
//! 2. No whitespace.
//! 3. Numbers: integers as plain decimal. A float that is whole and `|f| < 1e15` is emitted as an
//!    integer (so `12.0` and `12` are the same bytes). Any other finite float is emitted in
//!    Erlang/OTP "shortest round-trip" form (`0.1`, `1.0e21`, `1.0e-7`, `1234567890123456.0`),
//!    because that is what the server's `Jason.encode!` produces and both sides must agree.
//! 4. Strings JSON-escaped: `"`, `\\`, `\b \f \n \r \t`, other control characters as
//!    `\u00XX` with **uppercase** hex (Jason's convention). Everything else, including non-ASCII, is
//!    emitted raw as UTF-8. `/` is not escaped.
//! 5. `null`, `true`, `false` as usual. Non-finite floats cannot appear in a
//!    [`serde_json::Value`]; they would be `null`.
//!
//! If you change anything here you have changed what every existing signature means. Don't.

use serde_json::{Number, Value};

/// Canonical encoding of a JSON value as a string.
pub fn encode(v: &Value) -> String {
    let mut out = String::with_capacity(128);
    write_value(&mut out, v);
    out
}

/// Canonical encoding as bytes: exactly what gets hashed and signed.
pub fn encode_bytes(v: &Value) -> Vec<u8> {
    encode(v).into_bytes()
}

/// Parse arbitrary JSON text and re-emit it canonically.
pub fn canonicalize_text(text: &str) -> Result<String, serde_json::Error> {
    let v: Value = serde_json::from_str(text)?;
    Ok(encode(&v))
}

/// SHA-256 hex (lowercase) of the canonical encoding.
pub fn hash_hex(v: &Value) -> String {
    crate::hash::sha256_hex(encode(v).as_bytes())
}

fn write_value(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => write_number(out, n),
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // serde_json::Map is a BTreeMap unless `preserve_order` is enabled somewhere in the
            // dependency graph; sort explicitly so the output never depends on that.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push('{');
            for (i, (k, val)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, k);
                out.push(':');
                write_value(out, val);
            }
            out.push('}');
        }
    }
}

fn write_number(out: &mut String, n: &Number) {
    if let Some(u) = n.as_u64() {
        out.push_str(&u.to_string());
    } else if let Some(i) = n.as_i64() {
        out.push_str(&i.to_string());
    } else if let Some(f) = n.as_f64() {
        out.push_str(&format_float(f));
    } else {
        out.push_str("null");
    }
}

/// Canonical text for an `f64`. Whole values below 1e15 in magnitude become integers; everything
/// else follows Erlang's `float_to_list(F, [short])` (Ryu digits + OTP's fixed/scientific switch).
pub fn format_float(f: f64) -> String {
    if !f.is_finite() {
        return "null".to_string();
    }
    if f == f.trunc() && f.abs() < 1e15 {
        // `-0.0 as i64` is 0, matching Elixir's `trunc(-0.0)`.
        return (f as i64).to_string();
    }

    // Rust's `{:e}` is the shortest round-trip representation (Grisu with Dragon fallback), the
    // same digit string Ryu produces.
    let sci = format!("{:e}", f.abs());
    let (mantissa, exp) = sci.split_once('e').expect("LowerExp always contains 'e'");
    let exp: i32 = exp.parse().expect("exponent is an integer");
    let mut digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let mut ryu_exp = exp - (digits.len() as i32 - 1);
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
        ryu_exp += 1;
    }
    let olen = digits.len() as i32;
    let sci_exp = ryu_exp + olen - 1;
    let output: u64 = digits.parse().unwrap_or(u64::MAX);

    // OTP erts/emulator/ryu/to_chars.h decision table.
    let (lower, upper) = if olen == 1 {
        (-4, 2)
    } else if sci_exp >= 10 {
        (-(olen + 2), 2)
    } else {
        (-(olen + 2), 1)
    };
    let in_window = lower <= ryu_exp && ryu_exp <= upper;
    let big_int_edge = (output >= (1u64 << 53) && ryu_exp == 0)
        || (output > (1u64 << 52) / 5 && ryu_exp == 1)
        || (output > (1u64 << 51) / 25 && ryu_exp == 2);
    let fixed = in_window && !big_int_edge;

    let mut out = String::with_capacity(24);
    if f.is_sign_negative() {
        out.push('-');
    }
    if fixed {
        if ryu_exp >= 0 {
            out.push_str(&digits);
            for _ in 0..ryu_exp {
                out.push('0');
            }
            out.push_str(".0");
        } else {
            let whole = olen + ryu_exp;
            if whole > 0 {
                out.push_str(&digits[..whole as usize]);
                out.push('.');
                out.push_str(&digits[whole as usize..]);
            } else {
                out.push_str("0.");
                for _ in 0..(-whole) {
                    out.push('0');
                }
                out.push_str(&digits);
            }
        }
    } else {
        out.push_str(&digits[..1]);
        out.push('.');
        if olen > 1 {
            out.push_str(&digits[1..]);
        } else {
            out.push('0');
        }
        out.push('e');
        out.push_str(&sci_exp.to_string());
    }
    out
}

fn write_string(out: &mut String, s: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let b = c as u32;
                out.push_str("\\u00");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0xf) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_recursively_and_strips_whitespace() {
        let v: Value = serde_json::from_str(
            r#"{ "z": 1, "a": { "y": [1.0, 2.5], "b": null }, "m": true, "f": 1e21 }"#,
        )
        .unwrap();
        assert_eq!(
            encode(&v),
            r#"{"a":{"b":null,"y":[1,2.5]},"f":1.0e21,"m":true,"z":1}"#
        );
    }

    #[test]
    fn key_order_is_bytewise() {
        let v: Value =
            serde_json::from_str(r#"{"":1,"a":2,"B":3,"aa":4,"a b":5,"é":6,"z":7}"#).unwrap();
        // Captured from the server: Typalog.Vault.Canon.encode/1.
        assert_eq!(
            encode(&v),
            "{\"\":1,\"B\":3,\"a\":2,\"a b\":5,\"aa\":4,\"z\":7,\"é\":6}"
        );
    }

    #[test]
    fn floats_match_erlang_short_format() {
        // Every pair below was captured from `Jason.encode!` on OTP 28 after Canon.normalize/1.
        let cases: &[(f64, &str)] = &[
            (1.0e-7, "1.0e-7"),
            (1.0e-6, "1.0e-6"),
            (1.0e-5, "1.0e-5"),
            (0.0001, "0.0001"),
            (0.001, "0.001"),
            (0.1, "0.1"),
            (1.5, "1.5"),
            (12.5, "12.5"),
            (123456.75, "123456.75"),
            (1.0e14 + 0.5, "100000000000000.5"),
            (1.0e15 + 0.5, "1000000000000000.5"),
            (1.0e16 + 2.0, "1.0000000000000002e16"),
            (1.2e15, "1.2e15"),
            (1.23e15, "1.23e15"),
            (1.234567890123456e15, "1234567890123456.0"),
            (1.5e15, "1.5e15"),
            (1.5e22, "1.5e22"),
            (123.0e14, "1.23e16"),
            (1.0e15, "1.0e15"),
            (1.0e16, "1.0e16"),
            (1.0e21, "1.0e21"),
            (1.7976931348623157e308, "1.7976931348623157e308"),
            (2.2250738585072014e-308, "2.2250738585072014e-308"),
            (1.0e-323, "1.0e-323"),
            (5.0e-324, "5.0e-324"),
            (0.000123456, "1.23456e-4"),
            (1.23456e-7, "1.23456e-7"),
            (999999999999999.9, "999999999999999.9"),
            (99999999999999.98, "99999999999999.98"),
            (12345678901234.5, "12345678901234.5"),
            (1234567890123456.7, "1234567890123456.8"),
            (0.30000000000000004, "0.30000000000000004"),
            (123456789.125, "123456789.125"),
            (9007199254740992.0, "9.007199254740992e15"),
            (4503599627370497.0, "4503599627370497.0"),
            (123456789012345678.0, "1.2345678901234568e17"),
            (-1.0e15, "-1.0e15"),
            (-1.0e-7, "-1.0e-7"),
            (-1.5, "-1.5"),
            // Whole floats below 1e15 collapse to integers.
            (100.0, "100"),
            (1.0e14, "100000000000000"),
            (999000000000000.0, "999000000000000"),
            (-12.0, "-12"),
            (0.0, "0"),
            (-0.0, "0"),
        ];
        for (f, want) in cases {
            assert_eq!(format_float(*f), *want, "input {f:?}");
        }
    }

    #[test]
    fn strings_escape_like_jason() {
        let s: String =
            (0u8..0x20).map(|b| b as char).collect::<String>() + "\u{7f}\u{2028}é😀/ÿ\"\\";
        let v = Value::String(s);
        let want = "\"\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007\\b\\t\\n\\u000B\\f\\r\\u000E\\u000F\\u0010\\u0011\\u0012\\u0013\\u0014\\u0015\\u0016\\u0017\\u0018\\u0019\\u001A\\u001B\\u001C\\u001D\\u001E\\u001F\u{7f}\u{2028}é😀/ÿ\\\"\\\\\"";
        assert_eq!(encode(&v), want);
    }

    #[test]
    fn integers_keep_full_precision() {
        let v = json!({"u": u64::MAX, "i": i64::MIN, "z": 0});
        assert_eq!(
            encode(&v),
            format!("{{\"i\":{},\"u\":{},\"z\":0}}", i64::MIN, u64::MAX)
        );
    }

    #[test]
    fn canonicalize_text_rejects_garbage() {
        assert!(canonicalize_text("{nope").is_err());
        assert_eq!(canonicalize_text(" [ 1 , 2 ] ").unwrap(), "[1,2]");
    }

    #[test]
    fn hash_is_over_canonical_bytes() {
        let a: Value = serde_json::from_str(r#"{"b":2,"a":1}"#).unwrap();
        let b: Value = serde_json::from_str(r#"{ "a" : 1.0 , "b" : 2 }"#).unwrap();
        assert_eq!(hash_hex(&a), hash_hex(&b));
        assert_eq!(hash_hex(&a), crate::hash::sha256_hex(br#"{"a":1,"b":2}"#));
    }

    /// Cross-language conformance: docs/vault-fixtures is shared with the Elixir server and the
    /// TypeScript client. All three must hash the same payload to the same digest.
    #[test]
    fn shared_fixture_hashes_identically_across_languages() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/vault-fixtures");
        let payload =
            std::fs::read_to_string(dir.join("canonical-payload.json")).expect("fixture json");
        let expected =
            std::fs::read_to_string(dir.join("canonical-payload.sha256")).expect("fixture sha");
        let v: Value = serde_json::from_str(&payload).unwrap();
        let canonical = encode(&v);
        assert_eq!(
            crate::hash::sha256_hex(canonical.as_bytes()),
            expected.trim()
        );
        // Whole floats are integers: "_float": 12.0 and 12 are the same bytes.
        let with_float = payload.replace("\"_float\": 12", "\"_float\": 12.0");
        assert_ne!(with_float, payload);
        assert_eq!(canonicalize_text(&with_float).unwrap(), canonical);
    }

    // ── property tests ─────────────────────────────────────────────────────

    fn arb_key() -> impl Strategy<Value = String> {
        prop_oneof![
            "[a-z_]{1,6}",
            "[A-Za-z0-9 _\\-]{0,8}",
            "\\PC{0,4}", // arbitrary printable unicode
        ]
    }

    fn arb_leaf() -> impl Strategy<Value = Value> {
        prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(|i| json!(i)),
            any::<u64>().prop_map(|u| json!(u)),
            // Finite floats across the whole exponent range, plus everyday magnitudes.
            prop_oneof![
                any::<f64>().prop_filter("finite", |f| f.is_finite()),
                -1.0e6f64..1.0e6,
                (0.0f64..1.0),
                (1.0e13f64..1.0e18),
            ]
            .prop_map(|f| Value::Number(Number::from_f64(f).unwrap())),
            ".*".prop_map(Value::String),
        ]
    }

    fn arb_value() -> impl Strategy<Value = Value> {
        arb_leaf().prop_recursive(4, 64, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                prop::collection::vec((arb_key(), inner), 0..6).prop_map(|pairs| {
                    let mut m = serde_json::Map::new();
                    for (k, v) in pairs {
                        m.insert(k, v);
                    }
                    Value::Object(m)
                }),
            ]
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// encode(parse(encode(v))) == encode(v): the canonical form is a fixed point.
        #[test]
        fn encode_is_a_fixed_point(v in arb_value()) {
            let once = encode(&v);
            let reparsed: Value = serde_json::from_str(&once).expect("canonical output parses");
            prop_assert_eq!(encode(&reparsed), once);
        }

        /// Canonical output never contains insignificant whitespace and always parses.
        #[test]
        fn output_is_compact(v in arb_value()) {
            let s = encode(&v);
            // Whole floats collapse to integers, so compare canonical text rather than Values.
            let reparsed: Value = serde_json::from_str(&s).unwrap();
            prop_assert_eq!(encode(&reparsed), s.clone());
            // Whitespace may only ever appear inside string literals: strip strings and check.
            let stripped = {
                let mut out = String::new();
                let mut in_str = false;
                let mut esc = false;
                for c in s.chars() {
                    if in_str {
                        if esc { esc = false; } else if c == '\\' { esc = true; } else if c == '"' { in_str = false; }
                    } else if c == '"' {
                        in_str = true;
                    } else {
                        out.push(c);
                    }
                }
                out
            };
            prop_assert!(!stripped.chars().any(char::is_whitespace), "{}", s);
        }

        /// Input key order never changes the output: shuffle the pairs of an object's JSON text.
        #[test]
        fn key_order_in_input_is_irrelevant(
            pairs in prop::collection::btree_map(arb_key(), arb_value(), 0..8),
            seed in any::<u64>(),
        ) {
            let mut items: Vec<(String, Value)> = pairs.into_iter().collect();
            let sorted_text = {
                let parts: Vec<String> = items
                    .iter()
                    .map(|(k, v)| format!("{}:{}", serde_json::to_string(k).unwrap(), serde_json::to_string(v).unwrap()))
                    .collect();
                format!("{{{}}}", parts.join(","))
            };
            // Deterministic Fisher–Yates with a tiny LCG so the case is reproducible.
            let mut state = seed;
            for i in (1..items.len()).rev() {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                let j = (state >> 33) as usize % (i + 1);
                items.swap(i, j);
            }
            let shuffled_text = {
                let parts: Vec<String> = items
                    .iter()
                    .map(|(k, v)| format!(" {} : {} ", serde_json::to_string(k).unwrap(), serde_json::to_string(v).unwrap()))
                    .collect();
                format!("{{ {} }}", parts.join(" , "))
            };
            let a = canonicalize_text(&sorted_text).unwrap();
            let b = canonicalize_text(&shuffled_text).unwrap();
            prop_assert_eq!(a, b);
        }

        /// Float spelling always round-trips to the identical f64.
        #[test]
        fn float_spelling_round_trips(f in any::<f64>().prop_filter("finite", |f| f.is_finite())) {
            let s = format_float(f);
            let back: f64 = s.parse().unwrap();
            prop_assert!(back == f || (back == 0.0 && f == 0.0), "{f:?} -> {s} -> {back:?}");
            prop_assert!(!s.contains('+'));
            prop_assert!(!s.contains('E'));
        }
    }
}
