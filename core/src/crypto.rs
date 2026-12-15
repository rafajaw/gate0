use crate::util::{decode_hex_array, generate_random_bytes};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};

const XCHACHA_NONCE_LENGTH: usize = 24;

pub type SymmetricKey = [u8; 32];

pub fn load_master_key(environment_variable: &str) -> Result<Option<SymmetricKey>, String> {
    let value = std::env::var(environment_variable).unwrap_or_default();
    if value.is_empty() {
        return Ok(None);
    }

    let Some(master_key) = decode_hex_array::<32>(value.trim()) else {
        return Err(format!(
            "{environment_variable} must be 64 hex characters (32 bytes); generate one with: openssl rand -hex 32"
        ));
    };
    Ok(Some(master_key))
}

pub fn generate_symmetric_key() -> SymmetricKey {
    generate_random_bytes::<32>()
}

pub fn compose_associated_data(purpose: &str, account_id: i64) -> Vec<u8> {
    format!("gate0|{purpose}|account:{account_id}").into_bytes()
}

// *SECURITY*  -  The associated data binds each blob to its purpose and account, so a sealed blob cannot be moved to another account or field.
pub fn seal(key: &SymmetricKey, plaintext: &[u8], associated_data: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(&(*key).into());
    let nonce_bytes = generate_random_bytes::<XCHACHA_NONCE_LENGTH>();
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: plaintext,
                aad: associated_data,
            },
        )
        .expect("encryption fails only for inputs beyond 256 GiB");

    let mut sealed = Vec::with_capacity(XCHACHA_NONCE_LENGTH + ciphertext.len());
    sealed.extend_from_slice(&nonce_bytes);
    sealed.extend_from_slice(&ciphertext);
    sealed
}

pub fn open(key: &SymmetricKey, sealed: &[u8], associated_data: &[u8]) -> Result<Vec<u8>, String> {
    if sealed.len() < XCHACHA_NONCE_LENGTH {
        return Err(format!(
            "sealed blob is {} bytes, shorter than its nonce",
            sealed.len()
        ));
    }

    let (nonce_bytes, ciphertext) = sealed.split_at(XCHACHA_NONCE_LENGTH);
    let nonce_array: [u8; XCHACHA_NONCE_LENGTH] = nonce_bytes
        .try_into()
        .expect("split_at returned exactly the nonce length");
    let cipher = XChaCha20Poly1305::new(&(*key).into());
    cipher
        .decrypt(
            &XNonce::from(nonce_array),
            Payload {
                msg: ciphertext,
                aad: associated_data,
            },
        )
        .map_err(|_| {
            "sealed blob failed authentication (wrong key, wrong account, or tampered data)"
                .to_string()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_round_trip_with_matching_context() {
        let key = generate_symmetric_key();
        let associated_data = compose_associated_data("body", 7);
        let sealed = seal(&key, b"{\"tool\":\"db.query\"}", &associated_data);
        assert_eq!(
            open(&key, &sealed, &associated_data).expect("matching key and context must open"),
            b"{\"tool\":\"db.query\"}".to_vec(),
            "opening must return the plaintext"
        );
    }

    #[test]
    fn wrong_key_wrong_account_or_tampering_fail_closed() {
        let key = generate_symmetric_key();
        let sealed = seal(&key, b"secret", &compose_associated_data("body", 7));
        assert!(
            open(
                &generate_symmetric_key(),
                &sealed,
                &compose_associated_data("body", 7)
            )
            .is_err(),
            "another key must not open the blob"
        );
        assert!(
            open(&key, &sealed, &compose_associated_data("body", 8)).is_err(),
            "another account's context must not open the blob"
        );

        let mut tampered = sealed.clone();
        let last_index = tampered.len() - 1;
        tampered[last_index] ^= 1;
        assert!(
            open(&key, &tampered, &compose_associated_data("body", 7)).is_err(),
            "a flipped bit must fail authentication"
        );
    }
}
