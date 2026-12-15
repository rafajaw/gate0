use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(HEX_DIGITS[(byte >> 4) as usize] as char);
        text.push(HEX_DIGITS[(byte & 0x0f) as usize] as char);
    }
    text
}

pub fn encode_base64(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let combined = (group[0] as u32) << 16
            | (*group.get(1).unwrap_or(&0) as u32) << 8
            | *group.get(2).unwrap_or(&0) as u32;
        for position in 0..4 {
            let is_padding = position > group.len();
            let sextet = (combined >> (18 - 6 * position)) & 0x3f;
            text.push(if is_padding {
                '='
            } else {
                BASE64_ALPHABET[sextet as usize] as char
            });
        }
    }
    text
}

// Base64url without padding (RFC 4648 §5), as Web Push keys and JWTs use it.
pub fn encode_base64url(bytes: &[u8]) -> String {
    encode_base64(bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_")
}

// Reads base64url or standard base64, padded or not, but only in its canonical spelling: a length no encoder produces, stray
// padding, or leftover bits that are not zero are refused, so one value has one accepted text.
pub fn decode_base64url(text: &str) -> Option<Vec<u8>> {
    let unpadded = text.trim_end_matches('=');
    let padding = text.len() - unpadded.len();
    let has_valid_padding = padding == 0 || (padding <= 2 && text.len().is_multiple_of(4));
    if !has_valid_padding || unpadded.len() % 4 == 1 {
        return None;
    }

    let mut bits: u32 = 0;
    let mut bit_count = 0;
    let mut bytes = Vec::with_capacity(text.len() * 3 / 4);
    for character in unpadded.bytes() {
        let value = match character {
            b'A'..=b'Z' => character - b'A',
            b'a'..=b'z' => character - b'a' + 26,
            b'0'..=b'9' => character - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        bits = (bits << 6) | value as u32;
        bit_count += 6;
        if bit_count >= 8 {
            bit_count -= 8;
            bytes.push((bits >> bit_count) as u8);
            bits &= (1 << bit_count) - 1;
        }
    }
    if bits != 0 {
        return None;
    }
    Some(bytes)
}

pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }

    let mut bytes = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().chunks(2) {
        let high_nibble = (pair[0] as char).to_digit(16)?;
        let low_nibble = (pair[1] as char).to_digit(16)?;
        bytes.push((high_nibble * 16 + low_nibble) as u8);
    }
    Some(bytes)
}

pub fn decode_hex_array<const LENGTH: usize>(text: &str) -> Option<[u8; LENGTH]> {
    decode_hex(text)?.try_into().ok()
}

pub fn compute_sha256_hex(bytes: &[u8]) -> String {
    encode_lowercase_hex(&Sha256::digest(bytes))
}

pub fn compute_sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn generate_random_bytes<const LENGTH: usize>() -> [u8; LENGTH] {
    let mut bytes = [0u8; LENGTH];
    getrandom::fill(&mut bytes).expect("the operating system random source must be available");
    bytes
}

pub fn generate_random_hex<const LENGTH: usize>() -> String {
    encode_lowercase_hex(&generate_random_bytes::<LENGTH>())
}

pub fn generate_random_fraction() -> f64 {
    let random_integer = u64::from_le_bytes(generate_random_bytes::<8>()) >> 11;
    random_integer as f64 / (1u64 << 53) as f64
}

pub fn read_unix_milliseconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock must be after 1970")
        .as_millis() as i64
}

pub fn read_unix_seconds() -> i64 {
    read_unix_milliseconds() / 1000
}

const SECONDS_PER_DAY: i64 = 86400;
const DAYS_FROM_YEAR_ZERO_MARCH_TO_EPOCH: i64 = 719468;
const DAYS_PER_400_YEARS: i64 = 146097;

// One exact form, "2026-11-30 04:51:23 UTC", because a signed decision carries the time as text: the signer, the panel and
// every verifier must write the same bytes for the same second.
pub fn format_unix_seconds_as_utc(unix_seconds: i64) -> String {
    let (year, month, day) = convert_days_to_civil_date(unix_seconds.div_euclid(SECONDS_PER_DAY));
    let second_of_day = unix_seconds.rem_euclid(SECONDS_PER_DAY);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        second_of_day / 3600,
        second_of_day % 3600 / 60,
        second_of_day % 60
    )
}

// Howard Hinnant's civil_from_days: the proleptic Gregorian date of a day count, with years that start in March so the
// leap day falls at the end of the year.
fn convert_days_to_civil_date(days_since_epoch: i64) -> (i64, i64, i64) {
    let days_since_year_zero = days_since_epoch + DAYS_FROM_YEAR_ZERO_MARCH_TO_EPOCH;
    let era = days_since_year_zero.div_euclid(DAYS_PER_400_YEARS);
    let day_of_era = days_since_year_zero.rem_euclid(DAYS_PER_400_YEARS);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = year_of_era + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

pub fn truncate_text(text: &str, maximum_characters: usize) -> String {
    if text.chars().count() <= maximum_characters {
        return text.to_string();
    }

    let mut truncated: String = text.chars().take(maximum_characters).collect();
    truncated.push('…');
    truncated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_and_rejects_bad_input() {
        let encoded = encode_lowercase_hex(&[0x00, 0xab, 0xff]);
        assert_eq!(
            encoded, "00abff",
            "hex must be lowercase and two digits per byte"
        );
        assert_eq!(
            decode_hex(&encoded),
            Some(vec![0x00, 0xab, 0xff]),
            "decoding must invert encoding"
        );
        assert_eq!(decode_hex("abc"), None, "odd length is not hex");
        assert_eq!(decode_hex("zz"), None, "non-hex digits are rejected");
    }

    #[test]
    fn utc_text_matches_the_calendar() {
        let vectors = [
            (0, "1970-01-01 00:00:00 UTC"),
            (-1, "1969-12-31 23:59:59 UTC"),
            (951782400, "2000-02-29 00:00:00 UTC"),
            (1796014283, "2026-11-30 04:51:23 UTC"),
            (253402300799, "9999-12-31 23:59:59 UTC"),
        ];
        for (unix_seconds, expected) in vectors {
            assert_eq!(
                format_unix_seconds_as_utc(unix_seconds),
                expected,
                "the signed time text for {unix_seconds} must match the calendar"
            );
        }
    }

    // *SECURITY*  -  One value, one accepted text: a non-canonical spelling of the same bytes is refused.
    #[test]
    fn base64_accepts_only_canonical_spellings() {
        assert_eq!(
            decode_base64url("QQ"),
            Some(b"A".to_vec()),
            "the canonical unpadded form reads"
        );
        assert_eq!(
            decode_base64url("QQ=="),
            Some(b"A".to_vec()),
            "the canonical padded form reads"
        );
        for refused in ["QR", "QR==", "Q", "QQ=", "QQ===", "QUI=Q", "QUJ"] {
            assert_eq!(
                decode_base64url(refused),
                None,
                "{refused:?} is not a canonical spelling"
            );
        }
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(
            decode_base64url(&encode_base64url(&bytes)),
            Some(bytes.clone()),
            "every encoding this code makes reads back"
        );
        assert_eq!(
            decode_base64url(&encode_base64(&bytes)),
            Some(bytes),
            "standard padded base64 reads back"
        );
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ];
        for (input, expected) in vectors {
            assert_eq!(
                encode_base64(input.as_bytes()),
                expected,
                "RFC 4648 vector for {input:?}"
            );
        }
    }

    #[test]
    fn sha256_matches_the_known_empty_digest() {
        let empty_digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(
            compute_sha256_hex(b""),
            empty_digest,
            "SHA-256 of the empty input is a published constant"
        );
    }

    #[test]
    fn random_fraction_stays_in_unit_interval() {
        for _ in 0..1000 {
            let fraction = generate_random_fraction();
            assert!(
                (0.0..1.0).contains(&fraction),
                "a fraction must be in [0, 1)"
            );
        }
    }
}
