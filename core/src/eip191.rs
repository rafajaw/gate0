// The Ethereum wallet arm: an Ethereum address verifies an operator's approvals and claims, and an owner's
// policy file, through EIP-191 personal messages: keccak256("\x19Ethereum Signed Message:\n" + the message's byte length
// in decimal + the message), the form every Ethereum wallet signs with personal_sign. gate0 never touches an Ethereum
// network: the wallet signs, the client carries the signature, and this module recovers the signer and compares it.

use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{Message, Secp256k1};
use sha3::{Digest, Keccak256};

pub const KEY_TYPE_EIP191: &str = "eip191";
// *SECURITY*  -  As for a Bitcoin wallet: the database and the audit log keep a domain-separated hash of
// the address, never the address; the signed policy file names the address in full so a person can match it against the
// wallet's screen. A signature still travels with the address, which must hash to the enrolled value before it is checked.
pub const EIP191_ADDRESS_HASH_DOMAIN: &str = "gate0-v1|eip191-address|";
const PERSONAL_MESSAGE_PREFIX: &str = "\x19Ethereum Signed Message:\n";
const ADDRESS_HEX_CHARACTERS: usize = 40;
const ADDRESS_BYTES: usize = 20;
const SIGNATURE_BYTES: usize = 65;
const COMPACT_SIGNATURE_BYTES: usize = 64;
const UNCOMPRESSED_POINT_TAG_BYTES: usize = 1;
// Half the order of secp256k1: a signature whose s is above it is the malleable twin of a canonical one (EIP-2).
const HALF_CURVE_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

pub fn compute_keccak256(bytes: &[u8]) -> [u8; 32] {
    Keccak256::digest(bytes).into()
}

// The hash an Ethereum wallet signs for a personal message (EIP-191, version 0x45).
pub fn compute_personal_message_hash(message: &str) -> [u8; 32] {
    let prefixed = format!("{PERSONAL_MESSAGE_PREFIX}{}{message}", message.len());
    compute_keccak256(prefixed.as_bytes())
}

// *SECURITY*  -  An address is 0x and 40 hex digits. Written in mixed case it must carry a valid EIP-55 checksum, so a typo
// in the owner's file is refused instead of enrolling an address no wallet holds. The canonical form is lowercase.
pub fn validate_eip191_address(address_text: &str) -> Result<String, String> {
    let trimmed = address_text.trim();
    let Some(hex_digits) = trimmed.strip_prefix("0x") else {
        return Err(format!(
            "the Ethereum address {trimmed:?} must start with 0x"
        ));
    };
    let is_hex = hex_digits.len() == ADDRESS_HEX_CHARACTERS
        && hex_digits
            .chars()
            .all(|character| character.is_ascii_hexdigit());
    if !is_hex {
        return Err(format!(
            "the Ethereum address {trimmed:?} must be 0x and {ADDRESS_HEX_CHARACTERS} hex digits"
        ));
    }

    let lowercase = hex_digits.to_ascii_lowercase();
    let is_single_case = hex_digits == lowercase || hex_digits == hex_digits.to_ascii_uppercase();
    if !is_single_case && compute_eip55_checksum(&lowercase) != hex_digits {
        return Err(format!(
            "the Ethereum address {trimmed:?} has a wrong EIP-55 checksum: check it against the wallet, or write it in lowercase"
        ));
    }
    Ok(format!("0x{lowercase}"))
}

fn compute_eip55_checksum(lowercase_hex: &str) -> String {
    let digest = compute_keccak256(lowercase_hex.as_bytes());
    lowercase_hex
        .chars()
        .enumerate()
        .map(|(index, character)| {
            let nibble = if index % 2 == 0 {
                digest[index / 2] >> 4
            } else {
                digest[index / 2] & 0x0f
            };
            if nibble >= 8 {
                character.to_ascii_uppercase()
            } else {
                character
            }
        })
        .collect()
}

pub fn compute_eip191_address_hash(address_text: &str) -> Result<String, String> {
    let canonical_address = validate_eip191_address(address_text)?;
    Ok(crate::util::compute_sha256_hex(
        format!("{EIP191_ADDRESS_HASH_DOMAIN}{canonical_address}").as_bytes(),
    ))
}

pub fn derive_eip191_key_id(address_hash: &str) -> String {
    format!(
        "k-{}",
        &address_hash[..crate::sign::EXECUTOR_KEY_ID_HEX_CHARACTERS]
    )
}

pub fn parse_eip191_public_key(text: &str) -> Result<String, String> {
    let Some(address_text) = text.trim().strip_prefix("eip191:") else {
        return Err("an Ethereum key is written as \"eip191:0x<address>\"".to_string());
    };
    compute_eip191_address_hash(address_text)
}

// *SECURITY*  -  The signature is the wallet's 65 bytes, r, s and v, in hex with or without 0x. v is 27 or 28 (or 0 or 1,
// as some devices write it); s must be in the lower half of the curve order, so each signature has one valid form.
fn parse_signature(signature_text: &str) -> Result<RecoverableSignature, String> {
    let trimmed = signature_text.trim();
    let hex_digits = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    let bytes = crate::util::decode_hex(hex_digits)
        .ok_or_else(|| "the Ethereum signature is not hex".to_string())?;
    if bytes.len() != SIGNATURE_BYTES {
        return Err(format!(
            "the Ethereum signature has {} bytes; personal_sign gives {SIGNATURE_BYTES} (r, s and v)",
            bytes.len()
        ));
    }

    let s_bytes = &bytes[32..COMPACT_SIGNATURE_BYTES];
    if s_bytes > &HALF_CURVE_ORDER[..] {
        return Err("the Ethereum signature's s is in the upper half of the curve order; a wallet signs with the lower one (EIP-2)".to_string());
    }
    let recovery_byte = bytes[COMPACT_SIGNATURE_BYTES];
    let recovery_number = match recovery_byte {
        27 | 28 => recovery_byte - 27,
        0 | 1 => recovery_byte,
        other => {
            return Err(format!(
                "the Ethereum signature's v is {other}; it must be 27 or 28"
            ));
        }
    };
    let recovery_id = RecoveryId::from_i32(i32::from(recovery_number))
        .map_err(|error| format!("the Ethereum signature's v does not parse: {error}"))?;
    RecoverableSignature::from_compact(&bytes[..COMPACT_SIGNATURE_BYTES], recovery_id)
        .map_err(|error| format!("the Ethereum signature does not parse: {error}"))
}

// The lowercase address whose key signed `message` as a personal message.
pub fn recover_eip191_address(message: &str, signature_text: &str) -> Result<String, String> {
    let signature = parse_signature(signature_text)?;
    let digest = Message::from_digest(compute_personal_message_hash(message));
    let public_key = Secp256k1::verification_only()
        .recover_ecdsa(&digest, &signature)
        .map_err(|error| format!("no key recovers from the Ethereum signature: {error}"))?;
    let point = public_key.serialize_uncompressed();
    let point_hash = compute_keccak256(&point[UNCOMPRESSED_POINT_TAG_BYTES..]);
    Ok(format!(
        "0x{}",
        crate::util::encode_lowercase_hex(&point_hash[point_hash.len() - ADDRESS_BYTES..])
    ))
}

// *SECURITY*  -  The message verifies only when the key that signed it is the address's key: recovery always yields some
// key, so the comparison is the check.
pub fn verify_eip191_message(
    address_text: &str,
    message: &str,
    signature_text: &str,
) -> Result<(), String> {
    let expected_address = validate_eip191_address(address_text)?;
    let signer_address = recover_eip191_address(message, signature_text)?;
    if signer_address != expected_address {
        return Err(format!(
            "the Ethereum signature was made by {signer_address}, not by {expected_address}"
        ));
    }
    Ok(())
}

// *SECURITY*  -  The stored hash pins the wallet: a signature presented with any other address is refused before it is checked.
pub fn verify_eip191_approval(
    enrolled_address_hash: &str,
    address_text: &str,
    message: &str,
    signature_text: &str,
) -> Result<(), String> {
    let presented_hash = compute_eip191_address_hash(address_text)?;
    if presented_hash != enrolled_address_hash {
        return Err(format!(
            "the address presented with the signature hashes to {presented_hash}, not to the enrolled {enrolled_address_hash}"
        ));
    }
    verify_eip191_message(address_text, message, signature_text)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The web3.js documentation's example account (its key is public and signs nothing real), and signatures made with it
    // by an independent from-scratch Keccak and secp256k1, so these vectors share no code with this module.
    const VECTOR_ADDRESS: &str = "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23";
    const VECTOR_SOME_DATA_SIGNATURE: &str = "0xb91467e570a6466aa9e9876cbcd013baba02900b8979d43fe208a4a4f339f5fd6007e74cd82e037b800186422fc2da167c747ef045e5d18a5f5d4300f8e1a0291c";
    const VECTOR_CLAIM_LINE: &str = "gate0 CLAIM KEY (acme): eip191 pending-token-1";
    const VECTOR_CLAIM_SIGNATURE: &str = "0xbb50e2d89a4ed70663d080659fe0ad4b9bc3e06c17a227433966cb59ceee020d16ca9b486416f5429358e5d24c723f9c51d8f993fe94e5bcaebf2f04448eda7d1c";
    // The verifier checks any text; this line is in the approval shape of before 2026-12-16, without the body's hash.
    const VECTOR_APPROVAL_LINE: &str = r#"gate0 APPROVE until 2025-11-25 19:48:25 UTC (acme/support): db.run_sql {"sql":"DROP TABLE users;"}"#;
    const VECTOR_APPROVAL_SIGNATURE: &str = "0xbb50e2d89a4ed70663d080659fe0ad4b9bc3e06c17a227433966cb59ceee020d45ffe3f0314606f5c51bf3350aba1ca53d88d530c1a5af6e1b02b614046766271b";

    #[test]
    fn the_published_and_independent_vectors_verify() {
        assert_eq!(
            crate::util::encode_lowercase_hex(&compute_keccak256(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
            "Keccak-256, not SHA3-256, of nothing"
        );
        assert_eq!(
            crate::util::encode_lowercase_hex(&compute_personal_message_hash("Some data")),
            "1da44b586eb0729ff70a73c326926f6ed5a25f5b056e7f47fbc6e58d86871655",
            "the web3.js example's personal-message hash"
        );
        verify_eip191_message(VECTOR_ADDRESS, "Some data", VECTOR_SOME_DATA_SIGNATURE)
            .expect("the web3.js example signature verifies");
        verify_eip191_message(VECTOR_ADDRESS, VECTOR_CLAIM_LINE, VECTOR_CLAIM_SIGNATURE)
            .expect("a claim line signed by the vector wallet verifies");
        verify_eip191_message(
            VECTOR_ADDRESS,
            VECTOR_APPROVAL_LINE,
            VECTOR_APPROVAL_SIGNATURE,
        )
        .expect("an approval line signed by the vector wallet verifies");
    }

    #[test]
    fn another_line_another_address_or_a_malleable_signature_is_refused() {
        assert!(
            verify_eip191_message(VECTOR_ADDRESS, "Some data.", VECTOR_SOME_DATA_SIGNATURE)
                .is_err(),
            "a signature must not verify for another line"
        );
        assert!(
            verify_eip191_message(
                "0x0000000000000000000000000000000000000001",
                "Some data",
                VECTOR_SOME_DATA_SIGNATURE
            )
            .is_err(),
            "a signature must not verify for another address"
        );

        let signature =
            crate::util::decode_hex(VECTOR_SOME_DATA_SIGNATURE.trim_start_matches("0x"))
                .expect("the vector is hex");
        let order = [
            0xffu8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
            0xd0, 0x36, 0x41, 0x41,
        ];
        let mut high_s = [0u8; 32];
        let mut borrow = 0i16;
        for index in (0..32).rev() {
            let difference = i16::from(order[index]) - i16::from(signature[32 + index]) - borrow;
            high_s[index] = ((difference + 256) % 256) as u8;
            borrow = if difference < 0 { 1 } else { 0 };
        }
        let mut twin = signature.clone();
        twin[32..64].copy_from_slice(&high_s);
        twin[64] = if signature[64] == 27 { 28 } else { 27 };
        let error = verify_eip191_message(
            VECTOR_ADDRESS,
            "Some data",
            &crate::util::encode_lowercase_hex(&twin),
        )
        .expect_err("the high-s twin of a valid signature must be refused");
        assert!(
            error.contains("upper half"),
            "the error names the malleable form: {error}"
        );

        let mut wrong_v = signature;
        wrong_v[64] = 29;
        assert!(
            verify_eip191_message(
                VECTOR_ADDRESS,
                "Some data",
                &crate::util::encode_lowercase_hex(&wrong_v)
            )
            .is_err(),
            "v must be 27 or 28"
        );
    }

    #[test]
    fn addresses_are_checked_and_enrolled_as_a_hash() {
        assert_eq!(
            validate_eip191_address(VECTOR_ADDRESS),
            Ok("0x2c7536e3605d9c16a7a3d7b1898e529396a65c23".to_string()),
            "a checksummed address is canonical in lowercase"
        );
        assert!(
            validate_eip191_address("0x2c7536e3605d9c16a7a3d7b1898e529396a65c23").is_ok(),
            "lowercase needs no checksum"
        );
        assert!(
            validate_eip191_address("0x2C7536e3605D9C16a7a3D7b1898e529396a65c23").is_err(),
            "a mixed-case address with a wrong checksum is refused"
        );
        assert!(
            validate_eip191_address("2c7536e3605d9c16a7a3d7b1898e529396a65c23").is_err(),
            "the 0x prefix is required"
        );
        assert!(
            validate_eip191_address("0x2c7536e3605d9c16a7a3d7b1898e529396a65c2").is_err(),
            "an address has 40 hex digits"
        );

        let enrolled =
            parse_eip191_public_key(&format!("eip191:{VECTOR_ADDRESS}")).expect("the key parses");
        assert_eq!(
            enrolled.len(),
            64,
            "the enrolled material is a SHA-256 hash, never the address"
        );
        assert!(
            !enrolled.contains("2c7536"),
            "the address does not appear in the enrolled material"
        );
        verify_eip191_approval(
            &enrolled,
            VECTOR_ADDRESS,
            VECTOR_CLAIM_LINE,
            VECTOR_CLAIM_SIGNATURE,
        )
        .expect("the enrolled wallet approves");
        assert!(
            verify_eip191_approval(
                &enrolled,
                "0x0000000000000000000000000000000000000001",
                VECTOR_CLAIM_LINE,
                VECTOR_CLAIM_SIGNATURE
            )
            .is_err(),
            "another address is refused before the signature is checked"
        );
    }
}
