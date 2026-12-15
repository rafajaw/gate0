// SLH-DSA (FIPS 205), the default signature of gate0's own keys. The owner key and the license sign with
// SLH-DSA-SHA2-256s, which is slow to sign and signed rarely; the keys that sign on every action (gate0's
// decision key, the executors and a software operator key) sign with SLH-DSA-SHA2-128s. Its security rests
// on the hash function alone, which gate0 already depends on through the SHA-256 body identity, so it
// carries no classical half.

use crate::util::{decode_base64url, encode_base64url, generate_random_bytes};
use slh_dsa::signature::Keypair;
use slh_dsa::{ParameterSet, Sha2_128s, Sha2_256s, Signature, SigningKey, VerifyingKey};

pub const KEY_TYPE_SLH_DSA_128S: &str = "slh-dsa-sha2-128s";
pub const KEY_TYPE_SLH_DSA_256S: &str = "slh-dsa-sha2-256s";
pub const SLH_DSA_KEY_TYPES: [&str; 2] = [KEY_TYPE_SLH_DSA_128S, KEY_TYPE_SLH_DSA_256S];
// The context binds a signature to gate0, as it does for the hybrid's ML-DSA half.
pub const SLH_DSA_SIGNATURE_CONTEXT: &[u8] = b"gate0-v1";
// The longest signature as text: 29,792 bytes of SLH-DSA-SHA2-256s in base64url.
pub const MAXIMUM_SLH_DSA_SIGNATURE_CHARACTERS: usize = 39_723;

// The stored secret is "<key type>:<base64url FIPS 205 secret key>": SK.seed, SK.prf, PK.seed and PK.root.
// The public key is its second half, PK.seed and PK.root, written in base64url after the same type.
pub struct GeneratedSlhDsaKey {
    pub key_type: &'static str,
    pub stored_secret: String,
    pub public_key: String,
    pub kid: String,
}

pub fn is_slh_dsa_key_type(key_type: &str) -> bool {
    SLH_DSA_KEY_TYPES.contains(&key_type)
}

pub fn generate_slh_dsa_key(key_type: &str) -> Result<GeneratedSlhDsaKey, String> {
    match key_type {
        KEY_TYPE_SLH_DSA_128S => Ok(generate_with_seeds::<Sha2_128s>(
            KEY_TYPE_SLH_DSA_128S,
            &generate_random_bytes::<16>(),
            &generate_random_bytes::<16>(),
            &generate_random_bytes::<16>(),
        )),
        KEY_TYPE_SLH_DSA_256S => Ok(generate_with_seeds::<Sha2_256s>(
            KEY_TYPE_SLH_DSA_256S,
            &generate_random_bytes::<32>(),
            &generate_random_bytes::<32>(),
            &generate_random_bytes::<32>(),
        )),
        other => Err(format!(
            "the key type {other:?} is not an SLH-DSA type; use {KEY_TYPE_SLH_DSA_128S} or {KEY_TYPE_SLH_DSA_256S}"
        )),
    }
}

// FIPS 205 key generation is three random seeds into slh_keygen_internal; the seeds come from the operating
// system above, and from the NIST vectors in the tests.
fn generate_with_seeds<P: ParameterSet>(
    key_type: &'static str,
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
) -> GeneratedSlhDsaKey {
    let signing_key = SigningKey::<P>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
    let public_key = encode_base64url(&signing_key.verifying_key().to_bytes());
    let kid = crate::sign::derive_executor_key_id(key_type, &public_key);
    GeneratedSlhDsaKey {
        key_type,
        stored_secret: format!("{key_type}:{}", encode_base64url(&signing_key.to_bytes())),
        public_key,
        kid,
    }
}

pub fn parse_slh_dsa_public_key(key_type: &str, material: &str) -> Result<String, String> {
    let expected_bytes = match key_type {
        KEY_TYPE_SLH_DSA_128S => 32,
        KEY_TYPE_SLH_DSA_256S => 64,
        other => return Err(format!("the key type {other:?} is not an SLH-DSA type")),
    };
    let public_key = decode_base64url(material.trim())
        .filter(|bytes| bytes.len() == expected_bytes)
        .ok_or_else(|| {
            format!("an {key_type} public key is {expected_bytes} bytes in base64url")
        })?;
    Ok(encode_base64url(&public_key))
}

// Reads a stored secret and returns its key type and public key, so a key file or an environment variable names
// its own type and the kid follows from it.
pub fn read_slh_dsa_secret(stored_secret: &str) -> Result<(&'static str, String), String> {
    let (key_type, secret) = split_stored_secret(stored_secret)?;
    let public_key_start = secret.len() / 2;
    Ok((key_type, encode_base64url(&secret[public_key_start..])))
}

fn split_stored_secret(stored_secret: &str) -> Result<(&'static str, Vec<u8>), String> {
    let Some((named_type, material)) = stored_secret.trim().split_once(':') else {
        return Err(
            "an SLH-DSA secret is written as \"<key type>:<base64url secret key>\"".to_string(),
        );
    };
    let (key_type, expected_bytes) = match named_type {
        KEY_TYPE_SLH_DSA_128S => (KEY_TYPE_SLH_DSA_128S, 64),
        KEY_TYPE_SLH_DSA_256S => (KEY_TYPE_SLH_DSA_256S, 128),
        other => {
            return Err(format!(
                "the secret names {other:?}, not {KEY_TYPE_SLH_DSA_128S} or {KEY_TYPE_SLH_DSA_256S}"
            ));
        }
    };
    let secret = decode_base64url(material)
        .filter(|bytes| bytes.len() == expected_bytes)
        .ok_or_else(|| {
            format!("an {key_type} secret key is {expected_bytes} bytes in base64url")
        })?;
    Ok((key_type, secret))
}

// *SECURITY*  -  Hedged signing: fresh randomness enters every signature, as FIPS 205 recommends against fault
// and side-channel attacks. A signature that does not verify under the key's own public half is never released,
// because a faulty SLH-DSA signature can leak what a forger needs. The result is the signature in base64url.
pub fn sign_slh_dsa(stored_secret: &str, line: &[u8]) -> Result<String, String> {
    sign_slh_dsa_with_context(stored_secret, line, SLH_DSA_SIGNATURE_CONTEXT)
}

// Another context binds a signature to another use of a key type, such as the Enterprise license.
pub fn sign_slh_dsa_with_context(
    stored_secret: &str,
    line: &[u8],
    context: &[u8],
) -> Result<String, String> {
    let (key_type, secret) = split_stored_secret(stored_secret)?;
    let signature = match key_type {
        KEY_TYPE_SLH_DSA_128S => {
            sign_with_context::<Sha2_128s>(&secret, line, context, &generate_random_bytes::<16>())?
        }
        _ => {
            sign_with_context::<Sha2_256s>(&secret, line, context, &generate_random_bytes::<32>())?
        }
    };
    Ok(encode_base64url(&signature))
}

fn sign_with_context<P: ParameterSet>(
    secret: &[u8],
    line: &[u8],
    context: &[u8],
    randomness: &[u8],
) -> Result<Vec<u8>, String> {
    assert_eq!(
        randomness.len() * 4,
        secret.len(),
        "the signing randomness is one seed long"
    );
    let signing_key = SigningKey::<P>::try_from(secret)
        .map_err(|_| "the stored SLH-DSA secret has the wrong length".to_string())?;
    let signature = signing_key
        .try_sign_with_context(line, context, Some(randomness))
        .map_err(|_| "the SLH-DSA context is longer than 255 bytes".to_string())?;
    let is_verified = signing_key
        .verifying_key()
        .try_verify_with_context(line, context, &signature)
        .is_ok();
    if !is_verified {
        return Err(
            "the SLH-DSA signature did not verify under its own key, so it was not released"
                .to_string(),
        );
    }
    Ok(signature.to_bytes().to_vec())
}

// *SECURITY*  -  A verification answer is a boolean and the caller must treat false as a refusal. An unknown type,
// a malformed key or signature, a changed line or another context are all false.
pub fn verify_slh_dsa(key_type: &str, material: &str, line: &[u8], signature: &str) -> bool {
    verify_slh_dsa_with_context(
        key_type,
        material,
        line,
        signature,
        SLH_DSA_SIGNATURE_CONTEXT,
    )
}

pub fn verify_slh_dsa_with_context(
    key_type: &str,
    material: &str,
    line: &[u8],
    signature: &str,
    context: &[u8],
) -> bool {
    let Some(public_key) = decode_base64url(material) else {
        return false;
    };
    let Some(signature) = decode_base64url(signature) else {
        return false;
    };
    match key_type {
        KEY_TYPE_SLH_DSA_128S => {
            verify_with_context::<Sha2_128s>(&public_key, line, context, &signature)
        }
        KEY_TYPE_SLH_DSA_256S => {
            verify_with_context::<Sha2_256s>(&public_key, line, context, &signature)
        }
        _ => false,
    }
}

fn verify_with_context<P: ParameterSet>(
    public_key: &[u8],
    line: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(verifying_key) = VerifyingKey::<P>::try_from(public_key) else {
        return false;
    };
    let Ok(signature) = Signature::<P>::try_from(signature) else {
        return false;
    };
    verifying_key
        .try_verify_with_context(line, context, &signature)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::compute_sha256_hex;

    fn decode_vector_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| {
                u8::from_str_radix(&text[index..index + 2], 16).expect("the vector is hex")
            })
            .collect()
    }

    // NIST ACVP, SLH-DSA-keyGen-FIPS205, internalProjection.json: test group 1, case 1 (SHA2-128s) and group 9,
    // case 81 (SHA2-256s), from github.com/usnistgov/ACVP-Server, gen-val/json-files.
    const KEYGEN_128S: [&str; 5] = [
        "1010A04FBDBBE331EF54E52B4E58BCB0",
        "0A7334AC5998AF386CD155D989D6246C",
        "50DB57E8F03F02B7C670E4611F07C8CF",
        "50DB57E8F03F02B7C670E4611F07C8CF3C91E93CD3E8586312337465D64B2056",
        "1010A04FBDBBE331EF54E52B4E58BCB00A7334AC5998AF386CD155D989D6246C50DB57E8F03F02B7C670E4611F07C8CF3C91E93CD3E8586312337465D64B2056",
    ];
    const KEYGEN_256S: [&str; 5] = [
        "D4466E3880072ADAB7912C3F611586DFAB5A1EB795AC29346DBB3EBC78A99886",
        "C5353A37929DF10759C1563B51F6B220D9181F9FD048247038059561EC0B2C79",
        "350173F770E5B16B2399F47885602D12BA18C1E41AF0DC814A496E128B1CD7E2",
        "350173F770E5B16B2399F47885602D12BA18C1E41AF0DC814A496E128B1CD7E29306F92E3D8649FACAAB44B854C963E587CD93B9B7F146B678F3B1F0E74C9FDD",
        "D4466E3880072ADAB7912C3F611586DFAB5A1EB795AC29346DBB3EBC78A99886C5353A37929DF10759C1563B51F6B220D9181F9FD048247038059561EC0B2C79350173F770E5B16B2399F47885602D12BA18C1E41AF0DC814A496E128B1CD7E29306F92E3D8649FACAAB44B854C963E587CD93B9B7F146B678F3B1F0E74C9FDD",
    ];

    // NIST ACVP, SLH-DSA-sigGen-FIPS205, internalProjection.json, the external pure hedged groups that match how
    // gate0 signs: group 55, case 474 (SHA2-128s) and group 59, case 513 (SHA2-256s). The secret key, the message,
    // the context, the additional randomness and the SHA-256 of the expected signature.
    const SIGGEN_128S: [&str; 5] = [
        "4085AA627900B840E149131467EE210A349DB60AD221A61D8F30C278B6219822A7C2591C9210FDFF46AEF06A5E85C67C37E9650533D3D5031144007DE6E0661D",
        "0B",
        "265C4F768725885441A70C6E3DE2D2CB18E56AC77AE4C4739EB27BB6DAE931D526249BFCCC1B89D776F16D495EF047E3A96884D19F",
        "6CAF778985EB529567F28E9AA0C9E482",
        "a4907ba3b95b01ad46170e4810fa4928afe8b4098fce595dc63c7d509594a5a7",
    ];
    const SIGGEN_256S: [&str; 5] = [
        "161CC1DFACD21E089CC5B05513549A6A5A82ED88E008CE99290C14D71F02F4DCD7496042B817662E2C35608841BB160F84ABA8DC0BD615AE1EEF654F69A9CFA94EDC364DE93A7C9A498DDB05C89C4E725FBFBAD9406435AB040B1943B836F1B249592C274695B2FDC30886E179BF1E21F3721D08BBEF8F56F8A4494891441B44",
        "CB",
        "D49452A7FB622396E8775B94AAD2FB03CE770416C63DAF055AFF951FBAE977834194B673E7174A8C5A481D14CE9D3FED2AF7C94FD77C758B0739BF46EE7EDF068B2932EAC025FB98C7DC933BC8B73F1945849E9AEF02AD737E7799E2B01169ED84E5CB0DB78572C891B95284F0F302A01B6F58586C64EC5637E96F33EE8C511961832FCB585A899EDC0BFEDB59E45DEDAA886E012BCA71B4B1236840234FD48F94AC694DE1AD298A718322DE189D7A9F299282C21CE6C5CAD1117881E5FA21FFE91779D48486802D4B8BE8F09543C629A44D3A454EBDA60D80EDD462DA74155974B721DFC71EED64D7D180C3F445B8A67452F5FB5396B60BF640F271EB58FF",
        "B3B20333FB2400FF27ADE9E377E349D2874482DF64C8433F570A3CE0D8533BE1",
        "dc124b73dd17e7d279f24c3b224c9c7dc52269dde7a8debbfaeca89cf19cdf7d",
    ];

    fn check_keygen_vector<P: ParameterSet>(key_type: &'static str, vector: [&str; 5]) {
        let generated = generate_with_seeds::<P>(
            key_type,
            &decode_vector_hex(vector[0]),
            &decode_vector_hex(vector[1]),
            &decode_vector_hex(vector[2]),
        );
        assert_eq!(
            decode_base64url(&generated.public_key).expect("base64url"),
            decode_vector_hex(vector[3]),
            "the {key_type} public key must match the NIST vector"
        );
        assert_eq!(
            generated.stored_secret,
            format!(
                "{key_type}:{}",
                encode_base64url(&decode_vector_hex(vector[4]))
            ),
            "the {key_type} secret key must match the NIST vector"
        );
        assert_eq!(
            read_slh_dsa_secret(&generated.stored_secret).expect("the stored secret reads"),
            (key_type, generated.public_key.clone()),
            "the public key is the second half of the stored secret"
        );
    }

    fn check_siggen_vector<P: ParameterSet>(key_type: &str, vector: [&str; 5]) {
        let secret = decode_vector_hex(vector[0]);
        let (message, context) = (decode_vector_hex(vector[1]), decode_vector_hex(vector[2]));
        let signature =
            sign_with_context::<P>(&secret, &message, &context, &decode_vector_hex(vector[3]))
                .expect("the vector key signs");
        assert_eq!(
            compute_sha256_hex(&signature),
            vector[4],
            "the {key_type} hedged signature must match the NIST vector"
        );
        assert!(
            verify_with_context::<P>(&secret[secret.len() / 2..], &message, &context, &signature),
            "the {key_type} vector signature must verify"
        );
    }

    #[test]
    fn the_nist_keygen_vectors_match() {
        check_keygen_vector::<Sha2_128s>(KEY_TYPE_SLH_DSA_128S, KEYGEN_128S);
        check_keygen_vector::<Sha2_256s>(KEY_TYPE_SLH_DSA_256S, KEYGEN_256S);
    }

    #[test]
    fn the_nist_hedged_signing_vectors_match() {
        check_siggen_vector::<Sha2_128s>(KEY_TYPE_SLH_DSA_128S, SIGGEN_128S);
        check_siggen_vector::<Sha2_256s>(KEY_TYPE_SLH_DSA_256S, SIGGEN_256S);
    }

    // The decision vector published with the integration contract: the NIST key above, the Ed25519 vector's decision
    // line, the gate0 context, and FIPS 205's deterministic signing (the randomness is PK.seed), so any implementation
    // can reproduce it. Pinned by the SHA-256 of the signature.
    #[test]
    fn the_published_decision_vector_is_stable() {
        let secret = decode_vector_hex(KEYGEN_128S[4]);
        let line = b"gate0 APPROVE db.query (0x60b35093aa96b9387c3157f515f5f2db30034d78401814f6b205ea59357589d1) until 2025-11-25 19:46:40 UTC [acme]";
        let signature = sign_with_context::<Sha2_128s>(
            &secret,
            line,
            SLH_DSA_SIGNATURE_CONTEXT,
            &secret[32..48],
        )
        .expect("the vector key signs");
        assert_eq!(
            compute_sha256_hex(&signature),
            "6cf677145e53e7eacb4b5d1f8150460be36500c8991c81215c449969678470c8",
            "the published deterministic decision signature must not change"
        );
        assert!(
            verify_slh_dsa(
                KEY_TYPE_SLH_DSA_128S,
                &encode_base64url(&decode_vector_hex(KEYGEN_128S[3])),
                line,
                &encode_base64url(&signature)
            ),
            "the published signature verifies under the published key"
        );
    }

    #[test]
    fn a_gate0_signature_verifies_and_any_change_is_refused() {
        let key = generate_slh_dsa_key(KEY_TYPE_SLH_DSA_128S).expect("a known type");
        let line = b"gate0 APPROVE read_tickets (0x00) until 2026-12-14 06:00:00 UTC [acme]";
        let signature = sign_slh_dsa(&key.stored_secret, line).expect("the key signs");
        assert_eq!(
            decode_base64url(&signature).expect("base64url").len(),
            7856,
            "an SLH-DSA-SHA2-128s signature is 7,856 bytes"
        );
        assert!(
            verify_slh_dsa(KEY_TYPE_SLH_DSA_128S, &key.public_key, line, &signature),
            "the signature the key made must verify"
        );

        let mut tampered = decode_base64url(&signature).expect("base64url");
        tampered[100] ^= 0x01;
        assert!(
            !verify_slh_dsa(
                KEY_TYPE_SLH_DSA_128S,
                &key.public_key,
                line,
                &encode_base64url(&tampered)
            ),
            "one changed signature byte must be refused"
        );
        assert!(
            !verify_slh_dsa(
                KEY_TYPE_SLH_DSA_128S,
                &key.public_key,
                b"gate0 APPROVE read_tickets (0x01)",
                &signature
            ),
            "a changed line must be refused"
        );
        assert!(
            !verify_with_context::<Sha2_128s>(
                &decode_base64url(&key.public_key).expect("base64url"),
                line,
                b"gate0-v2",
                &decode_base64url(&signature).expect("base64url")
            ),
            "another context must be refused"
        );
        assert!(
            !verify_slh_dsa(KEY_TYPE_SLH_DSA_256S, &key.public_key, line, &signature),
            "the other SLH-DSA type must be refused"
        );
        assert!(
            !verify_slh_dsa("slh-dsa-shake-128s", &key.public_key, line, &signature),
            "an unknown type must be refused"
        );
        assert!(
            !verify_slh_dsa(
                KEY_TYPE_SLH_DSA_128S,
                &key.public_key,
                line,
                "not base64url!"
            ),
            "a malformed signature must be refused"
        );
    }

    #[test]
    fn hedged_signatures_differ_and_both_verify() {
        let key = generate_slh_dsa_key(KEY_TYPE_SLH_DSA_128S).expect("a known type");
        let first = sign_slh_dsa(&key.stored_secret, b"gate0 KAT").expect("the first signature");
        let second = sign_slh_dsa(&key.stored_secret, b"gate0 KAT").expect("the second signature");
        assert!(
            first != second,
            "hedged signing must mix fresh randomness into the signature"
        );
        assert!(
            verify_slh_dsa(KEY_TYPE_SLH_DSA_128S, &key.public_key, b"gate0 KAT", &first),
            "the first hedged signature must verify"
        );
        assert!(
            verify_slh_dsa(
                KEY_TYPE_SLH_DSA_128S,
                &key.public_key,
                b"gate0 KAT",
                &second
            ),
            "the second hedged signature must verify"
        );
    }

    #[test]
    fn a_malformed_key_or_secret_is_refused() {
        assert!(
            parse_slh_dsa_public_key(KEY_TYPE_SLH_DSA_128S, &encode_base64url(&[7u8; 64])).is_err(),
            "a 256s-sized key is not a 128s key"
        );
        assert!(
            parse_slh_dsa_public_key(KEY_TYPE_SLH_DSA_256S, &encode_base64url(&[7u8; 64])).is_ok(),
            "64 bytes is a 256s key"
        );
        assert!(
            parse_slh_dsa_public_key("nistp384", &encode_base64url(&[7u8; 32])).is_err(),
            "another type is not parsed here"
        );
        assert!(
            read_slh_dsa_secret(&format!(
                "{KEY_TYPE_SLH_DSA_128S}:{}",
                encode_base64url(&[7u8; 63])
            ))
            .is_err(),
            "a short secret is refused"
        );
        assert!(
            read_slh_dsa_secret(&encode_base64url(&[7u8; 64])).is_err(),
            "a secret must name its type"
        );
        assert!(
            generate_slh_dsa_key("nistp384+mldsa87").is_err(),
            "only an SLH-DSA type generates here"
        );
    }
}
