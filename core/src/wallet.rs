// The hardware-wallet arm: an operator's Bitcoin address verifies approvals and signed documents
// through BIP-322 generic signed messages. gate0 never touches the Bitcoin network;
// the wallet signs, the client carries the proof, and this module only checks it.

// The bitcoin crate is here for its types alone (the address, and the transactions BIP-322 verifies
// over). Every hash and signature check stays inside bip322.
use bitcoin::Address;
use std::str::FromStr;

pub const KEY_TYPE_BIP322: &str = "bip322";
// *SECURITY*  -  The enrolled material is a domain-separated hash, never the address itself, so the database and the
// audit log cannot link an operator to a Bitcoin address. The signed policy file names the address in full on purpose,
// so the owner and the operator can match it against the wallet's own screen; privacy comes from
// using a fresh address. A proof still carries the address, and it must hash to the enrolled value before it is checked.
pub const BIP322_ADDRESS_HASH_DOMAIN: &str = "gate0-v1|bip322-address|";

pub fn compute_bip322_address_hash(address_text: &str) -> Result<String, String> {
    let canonical_address = validate_bip322_address(address_text)?;

    Ok(crate::util::compute_sha256_hex(
        format!("{BIP322_ADDRESS_HASH_DOMAIN}{canonical_address}").as_bytes(),
    ))
}

pub fn derive_bip322_key_id(address_hash: &str) -> String {
    format!(
        "k-{}",
        &address_hash[..crate::sign::EXECUTOR_KEY_ID_HEX_CHARACTERS]
    )
}

pub fn parse_bip322_public_key(text: &str) -> Result<String, String> {
    let Some(address_text) = text.trim().strip_prefix("bip322:") else {
        return Err("a wallet key is written as \"bip322:<Bitcoin address>\"".to_string());
    };
    compute_bip322_address_hash(address_text)
}

// *SECURITY*  -  The stored hash pins the wallet: a proof signed by any other address is refused before the signature is checked.
pub fn verify_bip322_approval(
    enrolled_address_hash: &str,
    address_text: &str,
    message: &str,
    signature_text: &str,
) -> Result<(), String> {
    let presented_hash = compute_bip322_address_hash(address_text)?;
    if presented_hash != enrolled_address_hash {
        return Err(format!(
            "the address presented with the proof hashes to {presented_hash}, not to the enrolled {enrolled_address_hash}"
        ));
    }

    verify_bip322_message(address_text, message, signature_text)
}

pub fn validate_bip322_address(address_text: &str) -> Result<String, String> {
    let trimmed = address_text.trim();
    let address = Address::from_str(trimmed)
        .map_err(|error| format!("the Bitcoin address {trimmed:?} does not parse: {error}"))?;

    Ok(address.assume_checked().to_string())
}

// *SECURITY*  -  Only `Valid` may approve. An inconclusive proof means the validator could not read
// the script type, which denies; it must never be treated as a pass or as a signature failure.
pub fn verify_bip322_message(
    address_text: &str,
    message: &str,
    signature_text: &str,
) -> Result<(), String> {
    let address = validate_bip322_address(address_text)?;
    let signature = signature_text.trim();
    let proof_format = if signature.starts_with(bip322::SIMPLE_SIGNATURE_PREFIX) {
        "simple"
    } else {
        "full"
    };
    let (is_valid, failures) = verify_with_fallback(&address, message, signature, proof_format);

    if is_valid {
        return Ok(());
    }
    Err(format!(
        "the BIP-322 {proof_format} proof for {address} does not verify: {}",
        failures.join("; ")
    ))
}

fn verify_with_fallback(
    address: &str,
    message: &str,
    signature: &str,
    first_format: &str,
) -> (bool, Vec<String>) {
    let formats = if first_format == "simple" {
        ["simple", "full"]
    } else {
        ["full", "simple"]
    };
    let mut failures = Vec::new();

    for format in formats {
        match verify_once(address, message, signature, format) {
            Ok(()) => return (true, failures),
            Err(reason) => failures.push(format!("{format}: {reason}")),
        }
    }
    (false, failures)
}

fn verify_once(
    address: &str,
    message: &str,
    signature: &str,
    proof_format: &str,
) -> Result<(), String> {
    let verification = if proof_format == "simple" {
        bip322::verify_simple_encoded(address, message, signature)
    } else {
        bip322::verify_full_encoded(address, message, signature)
    };

    match verification {
        Ok(bip322::Verification::Valid { .. }) => Ok(()),
        Ok(bip322::Verification::Inconclusive) => Err(
            "the proof is inconclusive: this validator cannot interpret that script type"
                .to_string(),
        ),
        Err(error) => Err(format!("{error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The official BIP-322 test vectors, from bitcoin/bips bip-0322/generated-test-vectors.json.
    const LEGACY_FULL_ADDRESS: &str = "13vU5PUSuArDXJdCWZvUFEbgJ2wcmtSJWn";
    const LEGACY_FULL_MESSAGE: &str = "MOISC5NCQ42ADH2SUXLELUJOWH";
    const LEGACY_FULL_PROOF: &str = "fulAgAAAAGn3Z6t/gsHNyHdgZTOVro0Hej+qbd/ilU1ACalKoHX3gAAAABqRzBEAiB+8t/tm8Jm6zYv9JGZZVlAUjmqg7ZglIA39U+bim8EKQIgDv3E5cHOagN+xYgN3ZQjTYlAJp/WyslwJWuFP1TmM3IBIQJcPK2h9SY+Ki1oussvHnMdFAhJgsYBFPl+rNcMv9P1ROAHAAABAAAAAAAAAAABauAHAAA=";

    const TAPROOT_FULL_ADDRESS: &str =
        "bc1pve87s3l2levjmhetzr2f9xvep3y266xty0hnefmyv8tkxc3e4qssll2kdu";
    const TAPROOT_FULL_MESSAGE: &str = "XQMVC3YR6AOGZIHLSUQ2NSSBI2";
    const TAPROOT_FULL_PROOF: &str = "fulAgAAAAABAROFPNY6Zt8hFK0YQq5Wb6wk/CnUYEPtQ0HTHDyzNROrAAAAAADgBwAAAQAAAAAAAAAAAWoBQNRdLOo5XZY0SBqAsLZNr/z3Bqrmo3OxVn7e4tD/OOD4H9U/L1unq5Nmdz+S1w7SHtt46bFwnd8xnRVan8BofFfgBwAA";

    const NATIVE_SEGWIT_ADDRESS: &str = "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l";
    const NATIVE_SEGWIT_SIMPLE_PROOF: &str = "smpAkcwRAIgM2gBAQqvZX15ZiysmKmQpDrG83avLIT492QBzLnQIxYCIBaTpOaD20qRlEylyxFSeEA2ba9YOixpX8z46TSDtS40ASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=";

    #[test]
    fn a_full_proof_for_a_legacy_address_verifies() {
        assert!(
            verify_bip322_message(LEGACY_FULL_ADDRESS, LEGACY_FULL_MESSAGE, LEGACY_FULL_PROOF)
                .is_ok(),
            "the BIP-322 vector for a P2PKH address must verify"
        );
    }

    #[test]
    fn a_full_proof_for_a_taproot_address_verifies() {
        assert!(
            verify_bip322_message(
                TAPROOT_FULL_ADDRESS,
                TAPROOT_FULL_MESSAGE,
                TAPROOT_FULL_PROOF
            )
            .is_ok(),
            "the BIP-322 vector for a P2TR (Schnorr) address must verify"
        );
    }

    #[test]
    fn a_simple_proof_for_a_native_segwit_address_verifies() {
        assert!(
            verify_bip322_message(NATIVE_SEGWIT_ADDRESS, "", NATIVE_SEGWIT_SIMPLE_PROOF).is_ok(),
            "the BIP-322 simple vector for a P2WPKH address must verify"
        );
    }

    #[test]
    fn a_proof_for_another_message_is_refused() {
        let other_message = "MOISC5NCQ42ADH2SUXLELUJOWX";
        let outcome = verify_bip322_message(LEGACY_FULL_ADDRESS, other_message, LEGACY_FULL_PROOF);

        assert!(
            outcome.is_err(),
            "a proof must bind the exact message; another message must not verify"
        );
    }

    #[test]
    fn a_proof_for_another_address_is_refused() {
        let other_address = NATIVE_SEGWIT_ADDRESS;
        let outcome = verify_bip322_message(other_address, LEGACY_FULL_MESSAGE, LEGACY_FULL_PROOF);

        assert!(
            outcome.is_err(),
            "a proof must bind the enrolled address; another address must not verify"
        );
    }

    #[test]
    fn a_malformed_proof_is_refused() {
        let outcome = verify_bip322_message(NATIVE_SEGWIT_ADDRESS, "", "not-valid-base64!!!");

        assert!(
            outcome.is_err(),
            "a malformed proof must be refused, never treated as valid"
        );
    }

    #[test]
    fn an_address_that_does_not_parse_is_refused() {
        assert!(
            validate_bip322_address("not-an-address").is_err(),
            "enrollment must refuse what BIP-322 could never verify"
        );
        assert_eq!(
            validate_bip322_address(" 13vU5PUSuArDXJdCWZvUFEbgJ2wcmtSJWn ")
                .expect("a trimmed address parses"),
            LEGACY_FULL_ADDRESS,
            "the stored address is the canonical form the wallet showed"
        );
    }

    #[test]
    fn the_enrolled_material_is_a_domain_separated_hash() {
        let address_hash =
            compute_bip322_address_hash(LEGACY_FULL_ADDRESS).expect("a valid address hashes");

        assert_eq!(
            address_hash.len(),
            64,
            "the enrolled material is a 64-hex SHA-256 digest"
        );
        assert_ne!(
            address_hash, LEGACY_FULL_ADDRESS,
            "the address itself is never stored"
        );
        assert!(
            !address_hash.contains(LEGACY_FULL_ADDRESS),
            "no part of the address survives in the stored material"
        );
        assert_eq!(
            address_hash,
            compute_bip322_address_hash(&format!("  {LEGACY_FULL_ADDRESS}\n"))
                .expect("whitespace does not change the hash"),
            "the same address always hashes the same"
        );
        assert_ne!(
            address_hash,
            compute_bip322_address_hash(TAPROOT_FULL_ADDRESS).expect("the other address hashes"),
            "two addresses never share a hash"
        );
    }

    #[test]
    fn the_address_hash_ignores_the_bech32_letter_case() {
        let uppercase = "BC1Q9VZA2E8X573NCZRLZMS0WVX3GSQJX7VAVGKX0L";
        let lowercase = "bc1q9vza2e8x573nczrlzms0wvx3gsqjx7vavgkx0l";

        assert_eq!(
            compute_bip322_address_hash(uppercase).expect("an uppercase bech32 address parses"),
            compute_bip322_address_hash(lowercase).expect("the lowercase form parses"),
            "canonicalization happens before hashing, so the case a wallet shows does not matter"
        );
    }

    #[test]
    fn the_key_id_is_derived_from_the_address_hash() {
        let address_hash =
            compute_bip322_address_hash(LEGACY_FULL_ADDRESS).expect("a valid address hashes");
        let kid = derive_bip322_key_id(&address_hash);

        assert_eq!(
            kid,
            format!("k-{}", &address_hash[..16]),
            "the kid exposes only the first 16 hex of the hash"
        );
        assert_eq!(
            kid.len(),
            18,
            "a kid is the k- prefix and 16 hex characters, like every other key type"
        );
    }
}
