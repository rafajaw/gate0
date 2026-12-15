// The ML-DSA-87 half of gate0's hybrid keys: FIPS 204, through libcrux-ml-dsa. The P-384 half and the
// composition live beside this module; this one owns the post-quantum signature alone. The context string
// binds a signature to gate0, so the same key cannot be used to sign something else that verifies here.

use crate::util::generate_random_bytes;
use libcrux_ml_dsa::ml_dsa_87::{
    MLDSA87Signature, MLDSA87SigningKey, MLDSA87VerificationKey, generate_key_pair, sign, verify,
};

pub const MLDSA87_PUBLIC_KEY_BYTES: usize = 2592;
pub const MLDSA87_SECRET_KEY_BYTES: usize = 4896;
pub const MLDSA87_SIGNATURE_BYTES: usize = 4627;
pub const MLDSA87_SIGNATURE_CONTEXT: &[u8] = b"gate0-v1";

pub struct GeneratedMldsaKey {
    pub secret_key: [u8; MLDSA87_SECRET_KEY_BYTES],
    pub public_key: [u8; MLDSA87_PUBLIC_KEY_BYTES],
}

pub fn generate_mldsa_key() -> GeneratedMldsaKey {
    generate_mldsa_key_from_seed(&generate_random_bytes::<32>())
}

// A seed fixes the whole key pair, which is what the NIST vectors and the pinned test below rely on.
pub fn generate_mldsa_key_from_seed(seed: &[u8; 32]) -> GeneratedMldsaKey {
    let pair = generate_key_pair(*seed);
    GeneratedMldsaKey {
        secret_key: *pair.signing_key.as_ref(),
        public_key: *pair.verification_key.as_ref(),
    }
}

// Hedged signing: FIPS 204 mixes fresh randomness into every signature, so two signatures over the same
// line differ and both verify. A caller that needs the deterministic form passes zero randomness.
pub fn sign_mldsa(
    secret_key: &[u8; MLDSA87_SECRET_KEY_BYTES],
    line: &[u8],
    context: &[u8],
    randomness: &[u8; 32],
) -> Result<[u8; MLDSA87_SIGNATURE_BYTES], String> {
    let signing_key = MLDSA87SigningKey::new(*secret_key);
    let signature = sign(&signing_key, line, context, *randomness)
        .map_err(|_| "the ML-DSA-87 half could not sign".to_string())?;
    Ok(*signature.as_ref())
}

// *SECURITY*  -  A verification answer is a boolean and the caller must treat false as a refusal. Every
// malformed input is false, never an error the caller can mishandle.
pub fn verify_mldsa(
    public_key: &[u8; MLDSA87_PUBLIC_KEY_BYTES],
    line: &[u8],
    context: &[u8],
    signature: &[u8; MLDSA87_SIGNATURE_BYTES],
) -> bool {
    let verification_key = MLDSA87VerificationKey::new(*public_key);
    let signature = MLDSA87Signature::new(*signature);
    verify(&verification_key, line, context, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::{compute_sha256_hex, decode_hex_array};

    // The first official NIST ACVP keyGen vector for ML-DSA-87. The comparison report in the share folder
    // records the full run; these two hashes pin the same seed as a regression guard here.
    const VECTOR_SEED_HEX: &str =
        "8998D24AC3C5BC14F7A882DB264AD148BDA19CA0245B5FF3619C23886EAAE8E8";
    const VECTOR_PUBLIC_KEY_SHA256: &str =
        "50fd0cb1bdcec5db75098c5acfd140cd0cf09ebae89b761fab699e549b81f8ef";
    const VECTOR_SECRET_KEY_SHA256: &str =
        "5a4eab3182818d36036fdfc369f8019d136fc404e687f40f65169b5606132ff8";

    // The same key signs these exact bytes under the gate0 context with zero randomness.
    const GATE0_VECTOR_LINE: &[u8] = b"gate0 KAT";
    const GATE0_VECTOR_SIGNATURE_SHA256: &str =
        "27fc8de3d8a00aca4c289d20fc5c508d01393e2cec4ac5db86873f48f41ad261";

    fn vector_key() -> GeneratedMldsaKey {
        generate_mldsa_key_from_seed(
            &decode_hex_array::<32>(VECTOR_SEED_HEX).expect("the ACVP seed is 32 bytes"),
        )
    }

    #[test]
    fn the_acvp_keygen_vector_is_stable() {
        let key = vector_key();
        assert_eq!(
            compute_sha256_hex(&key.public_key),
            VECTOR_PUBLIC_KEY_SHA256,
            "the ML-DSA-87 public key from the ACVP seed must not change"
        );
        assert_eq!(
            compute_sha256_hex(&key.secret_key),
            VECTOR_SECRET_KEY_SHA256,
            "the ML-DSA-87 secret key from the ACVP seed must not change"
        );
    }

    #[test]
    fn the_gate0_context_vector_is_stable_and_verifies() {
        let key = vector_key();
        let signature = sign_mldsa(
            &key.secret_key,
            GATE0_VECTOR_LINE,
            MLDSA87_SIGNATURE_CONTEXT,
            &[0u8; 32],
        )
        .expect("the vector key signs");
        assert_eq!(
            compute_sha256_hex(&signature),
            GATE0_VECTOR_SIGNATURE_SHA256,
            "the gate0 context signature must not change"
        );
        assert!(
            verify_mldsa(
                &key.public_key,
                GATE0_VECTOR_LINE,
                MLDSA87_SIGNATURE_CONTEXT,
                &signature
            ),
            "the signature the same key made must verify"
        );
    }

    #[test]
    fn a_changed_byte_a_changed_line_or_another_context_is_refused() {
        let key = vector_key();
        let signature = sign_mldsa(
            &key.secret_key,
            GATE0_VECTOR_LINE,
            MLDSA87_SIGNATURE_CONTEXT,
            &[4u8; 32],
        )
        .expect("the vector key signs");

        let mut tampered = signature;
        tampered[0] ^= 0x01;
        assert!(
            !verify_mldsa(
                &key.public_key,
                GATE0_VECTOR_LINE,
                MLDSA87_SIGNATURE_CONTEXT,
                &tampered
            ),
            "one changed signature byte must be refused"
        );
        assert!(
            !verify_mldsa(
                &key.public_key,
                b"gate0 KAT ",
                MLDSA87_SIGNATURE_CONTEXT,
                &signature
            ),
            "a changed line must be refused"
        );
        assert!(
            !verify_mldsa(&key.public_key, GATE0_VECTOR_LINE, b"gate0-v2", &signature),
            "another context must be refused"
        );
    }

    #[test]
    fn hedged_signatures_differ_and_both_verify() {
        let key = vector_key();
        let first = sign_mldsa(
            &key.secret_key,
            GATE0_VECTOR_LINE,
            MLDSA87_SIGNATURE_CONTEXT,
            &[1u8; 32],
        )
        .expect("the first signature");
        let second = sign_mldsa(
            &key.secret_key,
            GATE0_VECTOR_LINE,
            MLDSA87_SIGNATURE_CONTEXT,
            &[2u8; 32],
        )
        .expect("the second signature");
        assert!(
            first != second,
            "hedged signing must mix fresh randomness into the signature"
        );
        assert!(
            verify_mldsa(
                &key.public_key,
                GATE0_VECTOR_LINE,
                MLDSA87_SIGNATURE_CONTEXT,
                &first
            ),
            "the first hedged signature must verify"
        );
        assert!(
            verify_mldsa(
                &key.public_key,
                GATE0_VECTOR_LINE,
                MLDSA87_SIGNATURE_CONTEXT,
                &second
            ),
            "the second hedged signature must verify"
        );
    }
}
