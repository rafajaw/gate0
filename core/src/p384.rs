// The P-384 half of gate0's hybrid keys: ECDSA over NIST P-384 with SHA-384, through ring. The key is
// written and stored as an OpenSSH `ecdsa-sha2-nistp384` public key blob, so the same key type serves the
// browser (WebCrypto), a YubiKey through PIV, and the hybrid key. Verification is fixed-width `r||s`.

use crate::sign::read_openssh_string;
use crate::util::{decode_base64url, decode_hex_array, encode_base64};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};

pub const KEY_TYPE_NISTP384: &str = "nistp384";
pub const P384_PUBLIC_KEY_BYTES: usize = 97;
pub const P384_SIGNATURE_BYTES: usize = 96;
const P384_OPENSSH_ALGORITHM: &[u8] = b"ecdsa-sha2-nistp384";
const P384_OPENSSH_CURVE: &[u8] = b"nistp384";
const UNCOMPRESSED_POINT_PREFIX: u8 = 0x04;

pub struct GeneratedP384Key {
    pub secret_key_pkcs8: Vec<u8>,
    pub public_key: [u8; P384_PUBLIC_KEY_BYTES],
}

// The stored secret is ring's PKCS#8 document: the private scalar and the public point, in the form
// `EcdsaKeyPair::from_pkcs8` reads back. The hybrid key wraps it beside the ML-DSA-87 secret.
pub fn generate_p384_key() -> GeneratedP384Key {
    let random = SystemRandom::new();
    let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &random)
        .expect("the operating system random source must be available");
    let key_pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, document.as_ref(), &random)
            .expect("ring reads back the key it just generated");
    GeneratedP384Key {
        secret_key_pkcs8: document.as_ref().to_vec(),
        public_key: public_key_of(&key_pair),
    }
}

pub fn derive_p384_public_key(
    secret_key_pkcs8: &[u8],
) -> Result<[u8; P384_PUBLIC_KEY_BYTES], String> {
    let random = SystemRandom::new();
    let key_pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, secret_key_pkcs8, &random)
            .map_err(|_| "the stored P-384 key is not a decodable PKCS#8 document".to_string())?;
    Ok(public_key_of(&key_pair))
}

fn public_key_of(key_pair: &EcdsaKeyPair) -> [u8; P384_PUBLIC_KEY_BYTES] {
    key_pair
        .public_key()
        .as_ref()
        .try_into()
        .expect("a P-384 public key is an uncompressed point of 97 bytes")
}

// *SECURITY*  -  ECDSA uses a random nonce, so two signatures over the same line differ and both verify.
// A signing failure fails closed: the caller never gets a signature it can treat as an allow.
pub fn sign_p384(
    secret_key_pkcs8: &[u8],
    line: &[u8],
) -> Result<[u8; P384_SIGNATURE_BYTES], String> {
    let random = SystemRandom::new();
    let key_pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, secret_key_pkcs8, &random)
            .map_err(|_| "the stored P-384 key is not a decodable PKCS#8 document".to_string())?;
    let signature = key_pair
        .sign(&random, line)
        .map_err(|_| "the P-384 half could not sign".to_string())?;
    Ok(signature
        .as_ref()
        .try_into()
        .expect("a P-384 signature is 96 bytes of r||s"))
}

// *SECURITY*  -  False on every malformed input, so an approval never passes on an unverified path.
pub fn verify_p384(
    public_key: &[u8; P384_PUBLIC_KEY_BYTES],
    line: &[u8],
    signature: &[u8; P384_SIGNATURE_BYTES],
) -> bool {
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, public_key)
        .verify(line, signature)
        .is_ok()
}

// The operator and owner key path stores the OpenSSH blob and a 96-byte `r||s` signature in hex.
pub fn verify_p384_text(material: &str, line: &[u8], signature_hex: &str) -> bool {
    let Some(blob) = decode_base64url(material) else {
        return false;
    };
    let Ok(public_key) = read_p384_public_key(&blob) else {
        return false;
    };
    let Some(signature) = decode_hex_array::<P384_SIGNATURE_BYTES>(signature_hex) else {
        return false;
    };
    verify_p384(&public_key, line, &signature)
}

// The stored material is standard base64 of the OpenSSH blob, the same shape the FIDO arm uses. A pasted
// `.pub` line is accepted at the claim and rewritten to the one-token form by the caller.
pub fn parse_p384_public_key(material: &str) -> Result<String, String> {
    let blob = decode_base64url(material.trim()).ok_or_else(|| "a P-384 key is written as \"nistp384:<base64 OpenSSH public key>\", as in the .pub file".to_string())?;
    read_p384_public_key(&blob)?;
    Ok(encode_base64(&blob))
}

pub fn read_p384_public_key(blob: &[u8]) -> Result<[u8; P384_PUBLIC_KEY_BYTES], String> {
    let mut offset = 0;
    let algorithm = read_openssh_string(blob, &mut offset)?;
    if algorithm != P384_OPENSSH_ALGORITHM {
        return Err("the OpenSSH key is not an ecdsa-sha2-nistp384 key".to_string());
    }
    let curve = read_openssh_string(blob, &mut offset)?;
    if curve != P384_OPENSSH_CURVE {
        return Err("the OpenSSH P-384 key names another curve".to_string());
    }
    let point = read_openssh_string(blob, &mut offset)?;
    if offset != blob.len()
        || point.len() != P384_PUBLIC_KEY_BYTES
        || point.first() != Some(&UNCOMPRESSED_POINT_PREFIX)
    {
        return Err("the OpenSSH P-384 key is not one uncompressed 97-byte point".to_string());
    }
    point
        .try_into()
        .map_err(|_| "the OpenSSH P-384 key is malformed".to_string())
}

pub fn encode_p384_public_key(public_key: &[u8; P384_PUBLIC_KEY_BYTES]) -> String {
    let mut blob = Vec::with_capacity(
        4 + P384_OPENSSH_ALGORITHM.len() + 4 + P384_OPENSSH_CURVE.len() + 4 + P384_PUBLIC_KEY_BYTES,
    );
    append_openssh_string(&mut blob, P384_OPENSSH_ALGORITHM);
    append_openssh_string(&mut blob, P384_OPENSSH_CURVE);
    append_openssh_string(&mut blob, public_key);
    encode_base64(&blob)
}

fn append_openssh_string(blob: &mut Vec<u8>, value: &[u8]) {
    blob.extend_from_slice(&(value.len() as u32).to_be_bytes());
    blob.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    // A published ecdsa-sha2-nistp384 public key blob (from an example in a YubiKey PIV guide). The test
    // checks the parser against a real OpenSSH encoding, not against this module's own writer.
    const EXAMPLE_OPENSSH_BLOB: &str = "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBNIVFLPCfG1nlUL6RC43FCVA7DrnVeBz9N4X6n9sG+j5vLYdzCFXUgTcfpnPCIkMI0ytCCWHNQWzuvApUfO4wBsjNHxnlGZGGZyn7kvQzgnr0U72n/cVw/kvq45kFaB+zg==";

    #[test]
    fn a_real_openssh_blob_parses_and_round_trips() {
        let point = read_p384_public_key(
            &decode_base64url(EXAMPLE_OPENSSH_BLOB).expect("the example is base64"),
        )
        .expect("a real ecdsa-sha2-nistp384 blob parses");
        assert_eq!(
            point[0], UNCOMPRESSED_POINT_PREFIX,
            "a stored P-384 public key is an uncompressed point"
        );
        assert_eq!(
            encode_p384_public_key(&point),
            EXAMPLE_OPENSSH_BLOB,
            "the writer must reproduce the real OpenSSH encoding"
        );
    }

    #[test]
    fn a_generated_key_signs_and_verifies() {
        let generated = generate_p384_key();
        assert_eq!(
            derive_p384_public_key(&generated.secret_key_pkcs8)
                .expect("the generated key reads back"),
            generated.public_key,
            "the derived public key must be the one generation returned"
        );
        let signature =
            sign_p384(&generated.secret_key_pkcs8, b"gate0 P-384 KAT").expect("the key signs");
        assert!(
            verify_p384(&generated.public_key, b"gate0 P-384 KAT", &signature),
            "the signature the same key made must verify"
        );
    }

    #[test]
    fn a_changed_byte_or_line_is_refused() {
        let generated = generate_p384_key();
        let signature =
            sign_p384(&generated.secret_key_pkcs8, b"gate0 P-384 KAT").expect("the key signs");
        let mut tampered = signature;
        tampered[0] ^= 0x01;
        assert!(
            !verify_p384(&generated.public_key, b"gate0 P-384 KAT", &tampered),
            "one changed signature byte must be refused"
        );
        assert!(
            !verify_p384(&generated.public_key, b"gate0 P-384 KAT ", &signature),
            "a changed line must be refused"
        );
    }

    #[test]
    fn another_curve_or_a_short_point_is_refused() {
        assert!(
            parse_p384_public_key("not-base64!!!").is_err(),
            "a malformed blob must be refused at the claim"
        );
        assert!(
            read_p384_public_key(b"short").is_err(),
            "a truncated blob must be refused"
        );
    }
}
