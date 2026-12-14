// SPDX-License-Identifier: MIT OR Apache-2.0
//! Text encodings the report uses: hexadecimal, Base64 and ASCII-only JSON.

use std::fmt::Write as _;

/// `bytes` as lower-case hexadecimal.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a String cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// `bytes` as upper-case hexadecimal, the way Windows shows thumbprints and serial numbers.
pub(crate) fn hex_upper(bytes: &[u8]) -> String {
    hex_lower(bytes).to_ascii_uppercase()
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// `bytes` in standard Base64 with padding (RFC 4648, section 4).
pub(crate) fn base64(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let group = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        let symbols = chunk.len() + 1;
        for index in 0..4 {
            if index < symbols {
                let shift = 18 - 6 * index;
                let sextet = (group >> shift) & 0x3F;
                let symbol = BASE64.get(sextet as usize).copied().unwrap_or(b'=');
                text.push(char::from(symbol));
            } else {
                text.push('=');
            }
        }
    }
    text
}

/// Replaces every non-ASCII character of a JSON document with `\uXXXX` escapes (a surrogate
/// pair above U+FFFF).
///
/// The input must be JSON as `serde_json` writes it, where a non-ASCII character can only occur
/// inside a string, so the result is the same document in pure ASCII. Windows PowerShell 5.1
/// reads a program's output in the console code page, and ASCII survives every code page.
pub(crate) fn ascii_json(json: &str) -> String {
    let mut text = String::with_capacity(json.len());
    for character in json.chars() {
        if character.is_ascii() {
            text.push(character);
        } else {
            let mut units = [0_u16; 2];
            for unit in character.encode_utf16(&mut units) {
                // Writing to a String cannot fail.
                let _ = write!(text, "\\u{unit:04x}");
            }
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_has_two_digits_per_byte() {
        assert_eq!(hex_lower(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
        assert_eq!(hex_upper(&[0x00, 0x0f, 0xa0, 0xff]), "000FA0FF");
        assert_eq!(hex_lower(&[]), "");
    }

    #[test]
    fn base64_matches_the_rfc_4648_test_vectors() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(input.as_bytes()), expected, "{input}");
        }
        assert_eq!(base64(&[0xff, 0xfe, 0xfd]), "//79");
    }

    #[test]
    fn non_ascii_text_is_escaped_and_reads_back_the_same() {
        let value = serde_json::json!({ "message": "Acesso negado. \u{e9} \u{1F600}", "n": 1 });
        let json = serde_json::to_string(&value).unwrap();
        let ascii = ascii_json(&json);
        assert!(ascii.is_ascii());
        // Built from parts so the expected escapes appear in the source as plain ASCII.
        let escape = |unit: u16| format!("{}u{unit:04x}", '\\');
        assert!(ascii.contains(&escape(0x00e9)), "{ascii}");
        assert!(ascii.contains(&format!("{}{}", escape(0xd83d), escape(0xde00))), "{ascii}");
        let back: serde_json::Value = serde_json::from_str(&ascii).unwrap();
        assert_eq!(back, value);
    }

    #[test]
    fn ascii_json_leaves_ascii_alone() {
        let json = r#"{"a":"b\\c","d":[1,2]}"#;
        assert_eq!(ascii_json(json), json);
    }
}
