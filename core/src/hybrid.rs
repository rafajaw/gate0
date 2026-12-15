// The hybrid key gate0's own code holds: one P-384 key and one ML-DSA-87 key, and a signature counts
// only when both halves verify over the same line. The two halves come from different assumption
// families, so a break in either leaves the other standing.

use crate::mldsa::{
    self, MLDSA87_PUBLIC_KEY_BYTES, MLDSA87_SECRET_KEY_BYTES, MLDSA87_SIGNATURE_BYTES,
    MLDSA87_SIGNATURE_CONTEXT,
};
use crate::p384::{self, P384_PUBLIC_KEY_BYTES, P384_SIGNATURE_BYTES};
use crate::util::{
    decode_base64url, decode_hex_array, encode_base64, encode_base64url, encode_lowercase_hex,
    generate_random_bytes,
};
use serde_json::{Value, json};

pub const KEY_TYPE_HYBRID: &str = "nistp384+mldsa87";
pub const HYBRID_PUBLIC_KEY_BYTES: usize = P384_PUBLIC_KEY_BYTES + MLDSA87_PUBLIC_KEY_BYTES;
pub const HYBRID_SIGNATURE_BYTES: usize = P384_SIGNATURE_BYTES + MLDSA87_SIGNATURE_BYTES;

pub struct HybridSecretKey {
    pub p384_pkcs8: Vec<u8>,
    pub mldsa_secret: [u8; MLDSA87_SECRET_KEY_BYTES],
    pub public_key: String,
}

pub struct GeneratedHybridKey {
    pub secret_key: HybridSecretKey,
    pub public_key: String,
    pub kid: String,
}

// The material is the P-384 OpenSSH blob in standard base64, a dot, and the ML-DSA-87 public key in
// base64url. A dot cannot appear in either encoding, so the one separator is unambiguous.
pub fn compose_hybrid_public_key(
    p384_public_key: &[u8; P384_PUBLIC_KEY_BYTES],
    mldsa_public_key: &[u8; MLDSA87_PUBLIC_KEY_BYTES],
) -> String {
    format!(
        "{}.{}",
        p384::encode_p384_public_key(p384_public_key),
        encode_base64url(mldsa_public_key)
    )
}

pub fn parse_hybrid_public_key(
    material: &str,
) -> Result<([u8; P384_PUBLIC_KEY_BYTES], [u8; MLDSA87_PUBLIC_KEY_BYTES]), String> {
    let Some((p384_text, mldsa_text)) = material.split_once('.') else {
        return Err(
            "a hybrid key is written as \"nistp384+mldsa87:<P-384 blob>.<ML-DSA-87 public key>\""
                .to_string(),
        );
    };
    if mldsa_text.contains('.') {
        return Err("a hybrid key has exactly one dot between its two halves".to_string());
    }
    let point = p384::read_p384_public_key(
        &decode_base64url(p384_text).ok_or_else(|| "the P-384 half is not base64".to_string())?,
    )?;
    let mldsa_public_key = decode_base64url(mldsa_text)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "the ML-DSA-87 half is not a 2592-byte base64url public key".to_string())?;
    Ok((point, mldsa_public_key))
}

pub fn generate_hybrid_key() -> GeneratedHybridKey {
    generate_hybrid_key_with(p384::generate_p384_key(), mldsa::generate_mldsa_key())
}

// A seed fixes the ML-DSA-87 half. The P-384 half is generated from the operating system, so this is
// only for tests that need a reproducible post-quantum half.
pub fn generate_hybrid_key_from_seed(seed: &[u8; 32]) -> GeneratedHybridKey {
    generate_hybrid_key_with(
        p384::generate_p384_key(),
        mldsa::generate_mldsa_key_from_seed(seed),
    )
}

fn generate_hybrid_key_with(
    p384_key: p384::GeneratedP384Key,
    mldsa_key: mldsa::GeneratedMldsaKey,
) -> GeneratedHybridKey {
    let public_key = compose_hybrid_public_key(&p384_key.public_key, &mldsa_key.public_key);
    let kid = derive_hybrid_key_id(&public_key);
    GeneratedHybridKey {
        secret_key: HybridSecretKey {
            p384_pkcs8: p384_key.secret_key_pkcs8,
            mldsa_secret: mldsa_key.secret_key,
            public_key: public_key.clone(),
        },
        public_key,
        kid,
    }
}

pub fn derive_hybrid_key_id(material: &str) -> String {
    crate::sign::derive_executor_key_id(KEY_TYPE_HYBRID, material)
}

// *SECURITY*  -  Both halves sign the same bytes, and a failure in either produces no signature. The
// result is `<192 hex P-384 r||s>.<base64url ML-DSA-87 signature>`.
pub fn sign_hybrid(secret_key: &HybridSecretKey, line: &[u8]) -> Result<String, String> {
    let p384_signature = p384::sign_p384(&secret_key.p384_pkcs8, line)?;
    let mldsa_signature = mldsa::sign_mldsa(
        &secret_key.mldsa_secret,
        line,
        MLDSA87_SIGNATURE_CONTEXT,
        &generate_random_bytes::<32>(),
    )?;
    Ok(format!(
        "{}.{}",
        encode_lowercase_hex(&p384_signature),
        encode_base64url(&mldsa_signature)
    ))
}

// The stored form is what the database holds (sealed or not) and what an executor reads from its environment.
pub fn sign_stored_hybrid(secret: &[u8], line: &[u8]) -> Result<String, String> {
    let secret_key = decode_hybrid_secret(secret)?;
    sign_hybrid(&secret_key, line)
}

// *SECURITY*  -  A hybrid signature passes only when both halves verify over the same line. Every
// malformed material or signature is false, never an error a caller can mishandle.
pub fn verify_hybrid(material: &str, line: &[u8], signature: &str) -> bool {
    let Ok((p384_public_key, mldsa_public_key)) = parse_hybrid_public_key(material) else {
        return false;
    };
    let Some((p384_text, mldsa_text)) = signature.split_once('.') else {
        return false;
    };
    let Some(p384_signature) = decode_hex_array::<P384_SIGNATURE_BYTES>(p384_text) else {
        return false;
    };
    let Some(mldsa_signature) =
        decode_base64url(mldsa_text).and_then(|bytes| bytes.try_into().ok())
    else {
        return false;
    };

    p384::verify_p384(&p384_public_key, line, &p384_signature)
        && mldsa::verify_mldsa(
            &mldsa_public_key,
            line,
            MLDSA87_SIGNATURE_CONTEXT,
            &mldsa_signature,
        )
}

// The secret is kept as JSON because the two halves have different shapes: the P-384 PKCS#8 document
// is variable length, the ML-DSA-87 secret is fixed. Only gate0's own code reads it.
pub fn encode_hybrid_secret(secret_key: &HybridSecretKey) -> Vec<u8> {
    let document = json!({ "p384": encode_base64(&secret_key.p384_pkcs8), "mldsa": encode_base64url(&secret_key.mldsa_secret), "public_key": secret_key.public_key });
    serde_json::to_vec(&document).expect("the hybrid secret always serializes")
}

pub fn decode_hybrid_secret(bytes: &[u8]) -> Result<HybridSecretKey, String> {
    let document: Value = serde_json::from_slice(bytes)
        .map_err(|_| "the stored hybrid key is not a JSON document".to_string())?;
    let p384_pkcs8 = decode_base64url(
        document["p384"]
            .as_str()
            .ok_or("the stored hybrid key has no P-384 half".to_string())?,
    )
    .ok_or("the stored P-384 half is not base64".to_string())?;
    let mldsa_secret = decode_base64url(
        document["mldsa"]
            .as_str()
            .ok_or("the stored hybrid key has no ML-DSA-87 half".to_string())?,
    )
    .and_then(|bytes| bytes.try_into().ok())
    .ok_or("the stored ML-DSA-87 half is not 4896 bytes".to_string())?;
    let public_key = document["public_key"]
        .as_str()
        .ok_or("the stored hybrid key has no public material".to_string())?
        .to_string();
    Ok(HybridSecretKey {
        p384_pkcs8,
        mldsa_secret,
        public_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTOR_SEED: &str = "8998D24AC3C5BC14F7A882DB264AD148BDA19CA0245B5FF3619C23886EAAE8E8";

    fn vector_key() -> GeneratedHybridKey {
        generate_hybrid_key_from_seed(
            &decode_hex_array::<32>(VECTOR_SEED).expect("the ACVP seed is 32 bytes"),
        )
    }

    #[test]
    fn a_hybrid_key_signs_and_both_halves_verify() {
        let key = vector_key();
        let signature =
            sign_hybrid(&key.secret_key, b"gate0 hybrid KAT").expect("the hybrid key signs");
        assert!(
            verify_hybrid(&key.public_key, b"gate0 hybrid KAT", &signature),
            "both halves over the same line must verify"
        );
        assert_eq!(
            key.kid,
            derive_hybrid_key_id(&key.public_key),
            "the kid is derived from the material"
        );
        assert_eq!(key.kid.len(), 18, "a kid is k- and 16 hex characters");
    }

    #[test]
    fn the_material_has_two_halves_and_one_dot() {
        let key = vector_key();
        assert_eq!(
            key.public_key.matches('.').count(),
            1,
            "the material has exactly one dot between its halves"
        );
        let (point, mldsa_public_key) =
            parse_hybrid_public_key(&key.public_key).expect("the material parses");
        assert_eq!(point[0], 0x04, "the P-384 half is an uncompressed point");
        assert_eq!(
            point.len(),
            P384_PUBLIC_KEY_BYTES,
            "the P-384 half is 97 bytes"
        );
        assert_eq!(
            mldsa_public_key.len(),
            MLDSA87_PUBLIC_KEY_BYTES,
            "the ML-DSA-87 half is 2592 bytes"
        );
    }

    #[test]
    fn one_bad_half_or_a_missing_dot_is_refused() {
        let key = vector_key();
        let signature =
            sign_hybrid(&key.secret_key, b"gate0 hybrid KAT").expect("the hybrid key signs");

        let (p384_text, mldsa_text) = signature
            .split_once('.')
            .expect("the signature has two halves");
        let changed_p384_nibble = if p384_text.starts_with('0') { '1' } else { '0' };
        let changed_mldsa_character = if mldsa_text.starts_with('A') {
            'B'
        } else {
            'A'
        };
        let broken_p384 = format!("{changed_p384_nibble}{}.{}", &p384_text[1..], mldsa_text);
        let broken_mldsa = format!("{p384_text}.{changed_mldsa_character}{}", &mldsa_text[1..]);
        assert!(
            !verify_hybrid(&key.public_key, b"gate0 hybrid KAT", &broken_p384),
            "a changed P-384 half must be refused"
        );
        assert!(
            !verify_hybrid(&key.public_key, b"gate0 hybrid KAT", &broken_mldsa),
            "a changed ML-DSA-87 half must be refused"
        );
        assert!(
            !verify_hybrid(&key.public_key, b"gate0 hybrid KAT", p384_text),
            "a signature with one half must be refused"
        );
        assert!(
            !verify_hybrid(&key.public_key, b"gate0 hybrid KAT ", &signature),
            "a changed line must be refused"
        );
    }

    #[test]
    fn another_key_cannot_use_the_signature() {
        let key = vector_key();
        let other = generate_hybrid_key();
        let signature =
            sign_hybrid(&key.secret_key, b"gate0 hybrid KAT").expect("the hybrid key signs");
        assert!(
            !verify_hybrid(&other.public_key, b"gate0 hybrid KAT", &signature),
            "another key's material must not verify this signature"
        );
    }

    // The published hybrid decision vector: the P-384 half is randomized, so a vector pins one
    // verification, not one signing run. Anyone can verify it with the two halves.
    const VECTOR_LINE: &str = "gate0 APPROVE db.query (0x60b35093aa96b9387c3157f515f5f2db30034d78401814f6b205ea59357589d1) until 2025-11-25 19:46:40 UTC [acme]";
    const VECTOR_MATERIAL: &str = "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBHHYXcPYx/6O9FuE4r57R2whOscsEIHh54zLrLIDD3/Xj7vCOHaRK/t51b3UEjfOOBQojoozKS64WC3pwTAJFRMiTUFPqHph9r4vpPnNbEzYkB7dHzFqOfF/lPQ7qIi8iw==.MFtAPQ01dYP_IpVQMILXaxeG9e0idCAUFpKIZ4ig4BVbjyqfQWlIivSgUMA3xL5ya7hl6zw5tzaWirx2hv8g-wDAbM33Sl69Qhm-1juYvB9B2GlytcT9lBA-VwQ_G0HJYDnQcZZt1y4hIcIqYCT9_cb7fFATmz7RW1tHipSXjGvuCtQqoHggo-lkubhJ2HY-ggHU8B2cKwelLoaBRTufX-SVPkXP_RjKja0LD-CH8V03I7ThgY_J7yzXPY84NfwXFKbxOzoiLzzcvSU9DWp4tUaCxKxvG2yECVSHIhTnI_tS4qiarPp8r0w7z35Ri4YZvE1IXXEtcHzvdsvHcsHOtMsrUoI7JKRVZIH1FTkcXmRaMfONocr5XG1BLCOhVPsLyr3a0OZSnUSqarL3AcKnQ_QiRN4BmrqAg4cfrY18xL6tr_ZikftU_lPNEKhcDCDpzdkZ3NXLtE0WKcUtoAeRUmR3c70z6ZNeSN0fnsm2W207UwJz61v4xKLsT8MGzdtQYxkKrEcrUkGtDAdnzTAbniWGaJvfpZ6KBuwfX-bV3qUqwRc8DNQyqUozeqW2Fps_gexGMQfdALjQhw1MW9DcbT2h6I3rQZd1vMskfgV_n3Cg9c1K7m9bNTxyWCFN2STEPN3ZAQbECyys8SpnRhqO0qiO2JrtAaV7M45HYJOA76uOfaDdFm7i4bvPpPv9qsDf-Tc5NqsD0Xrw96ksiOIapfgrf3pFiA7CdvctEG7Du6y3q46FocZT4_30DYNt_VBU81YPl2qEK_DESMLREbi2enlN5MChLqqzvI_2laXx5A6Aok6V6F2S961PDs2MVlRT7qfXDRKRxGCIganwbmiNMmzJ3VtbI81mo6aiLSKtzU9u8bxt99-V6DBuWpl83FhVzNGf1URqTstS1DEkDlxFQP_4EZnvTP_-A8R6kfmXIdFFNmwrxS6AYRwwPQr62RWfeIqLx8zdr5eT093NOGJOCGTgFXkHlycCCjcqSLZSMqM-g76DgSRoI0lAdVD0LtjILbHGvm22YhjYW14eWyJ40P4jI0_V8Rhs9zQPa2OqbADsnNEHaDCX1pHssfBpEHOHWKdyCyt92oKmcI_IFr7btXUAKJejO8ctRX9af1FyptotQRpASK8cy-jBR_FA5b3wdxK9s8kq9ZPVSn9amne4dJ2AMA0itKAS17NzitLxF9xEc98z3tdb0zR_N-AkusGWFLJ8LWWdDWLl_BT7De2Jno5yfr23s5HlX4Z6oF4Yr43Y31C78waGg8K_Drd23C_V0b20OYbk7DXJs1Czru1SrLqLuvLmr-SGDEKKZKRmXEiu9HO6PStRVmDzjZ1VNDff0YJOltPgvgaksjBSQHebhh78M6TxIsmpKri9qFJ5s5W1mzVXTyv5_u9cSn8Uudn5ht9_Xy839FdDZ2M5LHTwSKU7KxnlnDMvWoxhb6wM6eX9RoPxd1ov7CnaNg2vl1vXZk9FXnRWt4t0qPpJDP7UPVggHlceGN52_frTT2BLjPormMdykYixg_IyfUUXwkX1djt7KfEsWZFQIlzpTSPskPr91d5lzNtA7rdJGXeglwMSoxnOAvKzlYIsBEI8N4IZgX6qvFP-fXdRv-TVvwpS_b49GxVbaZY2EywIia6XX6Yb2ETj6tMV6Y4d-osqhhWI0_j6DDlgRS_ABoDrF0MVRrQ40n3lwg7novV06IApRk4I2ZgUOrN9Ln7LHqpDgqTZNJHiKy8P4VgSNg9w6IEntzmYxoVxKqwI3bYI0vet-OFhnxd_ieKNNuY5dGB8ved_9UUqv6DPeq5cqgarQkUwzspxS5NhSFLajGveUXlzD47svc-U3qe2F-IkSTVxPN6INWctkDE4pc0vUieAlgW6BBt7UCwRqqtwG5Dcuy6gi7Jxn9du8Z5iNnPcke9yRfdI9gvgAGIC76IK9roj120_mmfNU5FT0CsOuO8qgaGAzO0ZEWelK7Lu5vAvA1orQKK8xcUR-DULUE_zAYtIuoduVtPNnu810W0Vo_-VmYNeyxlSrw_fyuS5yl7n2t7ZNMmdRr3SZW1qq-Y4GncDMCVwK79DUUOni0R8j5q_ZayZYIPH7hCW7EtQ_mFhKAh1dLPl-oi6UPQO9E0fQ_4cqUStmmJaS6dMtGXkvdX2B6a_DuxKLGcEkRwwjEU9jClIuxta9QYgJ_xKlBWSZl_BVuq7LgT1k4WAWARmhUFTJiT_JSqHfif33a8txfi7kwPvwYYKNOAhVsAwBKINy77R4GW9uhesN6bIM-h6O6-7wjlMNCdI9QiS4yBXp6hJN27yyRe_nMNhPZ5feESsazzLrtMXquMNjiat3MdC47fzPH22SZYUPkynGwn1QP3YNcigz3vbZPxuWg0GXpbthS0urSX54BuiT0qacVYJAKV5IyRK0fWnCJosxQ3V-sDXjYn5iOIkLBcceSwsJJbgwpw13AwaCF3oFa9eUBFxjsSS5Xpu-tlc_it74Pp6wlxYkZc7uY-NMr2u0tMFppGMmsT6lxACVX9WnLMPFf1uvZWtt2FTdGU_25kAWfW9nCNiPT53C1E1Pl3YTFodn8WpKv3-JpUbM0HIuXksn2Ls39rkN6PMD05HFrzZaLVLtqXWiItJnoQu95vSQsCtMn5U-uDhXlsz_Hd704nPeLT3Slz4FJKxpdBwmBFJ32ZRJTT79R6VgbWwGSiILTqM5m3_p6R3ZOjCJDflo1QxzOJiw-KAnJBvlt5X1JYauOd26heYtRdkzesofvY_eypYbc8VWtTc71fwtJ6ouui8Xd0jx0M2RmGFhcV8DYbkXl0XrPHeWCgZdhbD5BxBmr2o4U-3iZtMW0H9xyZKqJGU8VSrtIhVp9n-YocqJvvv_qCLFZk9cNHksUcrY5m31NuDYtc9b7AeW_DavuiyttLzW-IdXynHCOvP0GwNQbUfIo8GF18wYKQmIxTSLSa_x7JDiBgDAVid1BZxMipGMS0TShdM7avZ_vasM2SXKlyzZNcd2q9eek031Rf-4JTloLNKPE35qJwpKK5iAcTpZvkCuhqePfxOBUN9Vs7QkDgaVaRz4pAOEAJxKHZqVhUa_NonarE7WLk8bsBkDypdUxwqbc6vgJO0l5SZJtRHXVqJiOVO9F12LOzOmJHxMeZZILdkb8AX2q1Vxz7M4jCH37WXgfw-b8VBiio67snBk7OH8Ilht3bKgL6t2InffqtUyXmP0z7HwDQHB9QLhGkz5_dIfiCQYAX-QBmCvmlA78wVo7C9yrz9gvqWtX_cgF5KiGFKAJ8p1Rk9_68Fllyv9BTtCdSwda3XWOJaR1D7yciCZviaTfzHIJvmLsnwOzg93vHT3h4_kJ6ntU9LQ97yr-6t26VxI084lPUFO7HxE_s3kuaOsuZctOPEcvQxM7END59ZlSNSiHU51DG2IK8lZ0X4Naf2Bvceey53FSLiwIWyg2EmhvqayIzKdYnW";
    const VECTOR_KID: &str = "k-22126e60e6ec9622";
    const VECTOR_SIGNATURE: &str = "ae0294396fbd063a95622260931d0dd1f7429440870fdbde588a46be04b86424211941d5d9b3b4042aa6d65f20e6829822cb0d40c462a418be448dfd4ba27e102a248eb9523703aa3a2585b6250c58204864dc5e7c8c9ed270d76a828e63eda8.dRCXkxmhY45xGcV5c9H1hIEgB-InA4uhlcWOteNgjtK8OxylTpZcfJ6DRly7mNc3KeSVg3pWw08p9x8YyFjSeJA8ySZuy-11Z9-1aeLWXKlsoa1Ir5mKFM1g7Q1ayfbBTJKZZgyq3v39ZTk9bPV0g2qTy_G5TD-xKKo2novbIbefZjmgOGrz0A_WORa_FpocKfx-9vWHW3QHq5NBbFS47ioktsdiT8E2UhSqny023bHAj9RB64LLWYN6odmPjv_4hxdNGeQRF1N_xy44WipC-InAX235DsOzsGLYUuPNNVUGkKnEK-nL87HYkNin20d5kpk8nsAnBOebZuGBKMOdH-taIUHW1pLj8Mty-JzAccNRZFulnjY9ImLYLwjhuYIdKUUx3Fb4ucHT8o5Wjz9hRerQGnpGHbASXsv2W3UxrPTcZAAZOCK7ak6gAuMPOoGN-kWoDKEHF_RZHHICSQNibcguTEN7wEcxqQSUK4oZJw9ja-pFey8NF51UnZEYx9EbUldNVLvejkDALt8HyV5H0yOBByeodjsOp34OS6nTbEC5uluS5FdzyBsSfYeNE4NvC-7db_DyX4XWb8V4zB8xFrvLbYGHMjroWe_D7jqiWiQlqWe-oGSDSex27mzy5ybz9GunnLrNqvkr33MGwkJ5U27vP2axs9C7NUDYh2y5w5mpH-5aAKQUUIlSavRu4N3lTaYDSZ4WaAQWuLYM52K4eK6pFuvywqC8aqV4kDCtoGpK-6pJYdzQmbYJYt0h5Zxz88P3ABd6cLe9jb97d9p0gGXGp1UNjs0PiqPF8yn9klso5rTuTr-RjpXgWLkzeYnqmFY_P2QXxVSYMS8_r7KcpxAC53sYfuaxXQuFtGGVH9mMjTC25XVQzoqLQBph9QwVkT-ykQfopOfLF7jtlIWLQCvixhaiIuMnPuMWh_MVpGWZTyJzdcU4_-Rcu46S_PDHElAr2VawcCclDTBYrzGCEGxyXVfsozHy71t2rzf1eqPFIc9WD4JO6bTpFV3pB54_wYxI6T1bKIFYps2JX90SP8_kBU3FBeoF6YfrBvCeW-F1_bz_qzQjLD--LR1Syid1dgPP8bgAUs8TZ-3KkRIyM3IEbSlsDX_pPErT_C6ytgB11UzI1tF5Nph2vsnNhNZZ-gdl8NRwsIeBRd4-TF50OugQu5iT_-TGFMY04Ghi6vKVs_HsWNg9hXVLnw-ZoZZci79H7aYWNRPsG-A_5GmzBRaXy_61h5xbpDXPX052VlzXRiuqvu5txFiJJ-WDZK_wfYeS22bZ9-ZkYrUvwsyUfZ6tRkcFjgFNCPaSeR1BXp26Oubk6WwaKjttNXkOUUEUCv_KUV9dY9wau72huZ3Xw1Hv_mBo-qPro5ExpMBuwYA0_e7D8Hcbemq5DNGb4I3S8wITwGY7iG9YrV2KHuWbMbnc3fS7Sge6Ilyfk3OxExEgxw7_TEjJapEgFvswQUiga8Kxa0ZfpQOGbqiqps5V6m8dAmh1Z7jd4NYO2XS1VU9ANlrLiuuagsCuaS2abNdbZmzVHi55Mni2lrfA0P2HMOAuNpMgh1rODnEOaael_C4tHbrq1qfLEYIccZBXXXQNrUrhdqlMVh0hbzl_9LaGqjo1KZMvjRgAUikCqiTGoVfQrFxsOmKdih4eN71So-UXN4cEAPtm0WCextre7HZzEyD3J__1rOxvR3JqpgfUMuPVHGZTsaqWTiCWL13vLEeDLN1MghCZ_-I3owOUEki0Fk-PTHqYDj1I9TFO3Qlx8s5FChaMibyQyeQF92SiCXobt_4P09kTUvcgqEZ3vhY2EkgeU0S8prg1Q44RojsTfcHlAX3XfVZZ8setYJFtEsI_wkPTAR7FCuNfN7mxpPHvhRZbfwlUwNufALQ-Ay7qQg3lowXQEcBZ6usWWWd0gcJIfjy_eiRRsGE0JaS7jtqmcdTkprRqJkk6zmdIGglYcZVZX7TrWG8Z9Mkk8Riylx13UUjBHOs7Pd_BCWY-rtgX_ZXl9S47viuVAZFPO7aO9buYH_4r5P8jCASS12n3NTfI_8dcXTFHoyZZvYZKjKRpAu5a3hS6t57lS4sCWzQiFMq3jDcJPsTV1Pi1ivROkVylTYFqiXj4ASWszE3xBojEPsVElH9WVOJQYJlGkc6WAsfxbWu137GH2wgAp5yhBSgT558Fres_JMFV_pmlZXYiLn0SrmRcpbOLX5XlLNFsatTgbZOHKz6SXU5g_J-cHpVQI51jUzPbOd0axKeEzcyTARhpHjt7OGcdUabVMV107upTMxj9Kx9wo3_K-7HvkXlX9aTWeJxX_la4WFGDaSM14qZXAJ0pe-bbP4sArOJ0GNba3kAHMWJOp9RiT-16idIxVdvV3STBfbp4FN4NZFr9WkegnkkiNzL55RFX4G8cziTxym1msXoHJ0ra171p2wI0qdd3f2NGzaEC6yuJ-Vif3EN-MYH28GHHU9nfSIgRCqAR9pKoqpOdGNZ-oa1pnJDLPE_PhfpJZwnITnBCf3cLDkpuYsWwN_aiDPmRBF5pw7wfktDAkEzYgESPCQHWyiq6L_aGxwLSVj3U9xqQTrz_qFhi4wQl5ITu8FigZbL7E5tAbU6lNN2T7cZ_23pnjYp16cbeSFMZOg-XVrzNwstIAInJ6VfhZWVhb-f7KjCUAx8a9K2dBHqfLnr2cfVlQpEVKoNUJnbiHp7d-cxzmInvZ_8isDwd4qeMSLTd3uoAyTGl1zrH90vZzLD42P0BRvMLxJgiLUdxDHSt0v7lK2eUjs3wMQxMppbOgtIJqb929JmXSEI2_tcvxYc4skslLtHTu0ui0-8t83YZQ8m9ysqKan0uYa6XxT_ETuD1JcmVJm8ytDkuoEcDbtzzCtvcmEnc8uk_irnrALe5Q9mUG-yu-i81E31T-MAewxtUiFZEB9bcD2dCqOg6c9VyHgP9XP1LhIzwW9rZe5BZPL03RA5ZHEwcdJWztQxr6xkSkEoctFR_XX50ezgi3n3nMECiUBc8wEwyLFYp_QZ_Ea11Nmr2fpeqeswc0eeGaeqbk9F6KW7quuh7io3IqPOTpW3svmGVj5tT4OnhWH3-giz_bv8wgaL-tQgT-ZIBlhekh4xGJ-QR7bwpzQMlyCemp9_HcrGZaoOCyO8Ifl5kepB2OsaK5T50TCXtTxcCOE-iPo8LLu2BzraEzJiffX5BsVhmxFWK6ZmShLgqT4vUqoQwR6ecirUQQYS0NHehSndPt_f6nU08hRinFdKxcWebpDc6JKUQyLpmOXJoC58pDVkvGb9PcdthhxHp243HdMazaPZgPTXdGVYr_Wk7gVViV_i4JPEv12OrtF8rWSmiu4M_ugpIb05j1p3uKF4ljC-ogehNH4DjJKoQhAAkik1f6-n6v1uQZR6CNN_1f_IMFXPsJ3FG7lPEH_8t5bgr6HCScIjTku6Sgj9GTJZSeth2T1hMLGg8PbcYqmSKJujla1vugUWhKpf2h7J39S_ejCZ2w8axerlwdUmQ9BP_T140t-mV39TYoGeWsvHp3f6GU-EKj2honNsiXWy-C18nH6l__lqK_pDkocpvJ2GtL6wdVIsTjX6KlSTXwM4K4rXIyuEI4rFa-kLQ09sGy2QiLgp7cEqRFCuYw0Ln-0kZENzwRuBYpx71IErZuXMgILIa84rEnYhx5mhIUriejMgcXp343hZHWw6b4M1dSHYvkvBJ7nlpdmnRTR5ym7E2FdrCx64hqgkDhOXDHX9VZAuEILa7Ohv-GgVYp7akk62D13LnK46n8nXYWYTIEA6VfzgTHY4EV40Zc3mG8Yrg3Nqg4JnMKAuAtIUbjQ9EGj-It_qFMv_Yey4glBnPgq4Zysdv6k4C1wXsZbxL4sBF49tEKVTjCtoScafz6Tqie9FiRF-m0BEdab1Ao5Q9fBqcZ-ekwB485KXRZ_zzLXSXd96d6BNTAdkQv9B4PPrDmNSUNhMR47Z0iRLk-z6sRQ-zPlhb1MU9-D4X50bx5DZFUvFBA8ZAYzf8xu0t4iljhQ--BocYDlD1R8gMAbs6F0EuvmZEV22JcFJer0t9zCtPfLlKJv5yfIuRnXkLexh0cKZ5_NPsZyNB7RkqDtZm-enfwiCnraJateRsw1Tj0BaYBQ0wmbXTPpByKtuoQ-sNtWNTdn3pA9blYHc-XCdgJrdL0-OY9XoREoSwvxo4okXzPXfP7Zu57m7iNDNtbQ9JbKPnFKsus7bfzgAZOb-PxJsgBCS8P8USf1_9bJPZmsxaialApXySGs81jfrBSxnkatLr-7vL3jTlinSd8JhBXv9wWKBwoSYpjMREmuM-qMwjm7E6he93Vt1eDhiSxCCc7BIQSlbuN39oIJ80zKLScVjr44U0iYdAohwVjhmyi6X3RtKYETFxrDL75KwGFkPO8K4M_BjH8E37NkBHfgbBeH4TVnArMglDtm_JABfAVc2FpnGEAQKKLIcIqT8QektGYFl15IV6For2iWNuH1WQ4ZFAGa0GF27jxChnob8quuKeTeABlhQ3yCv--22Fvk7CUmS_9HMSDXHhQrLD_liCZ-RAKdTb2uiI0O36wgsPeFDCzun6Kj0g1hvh0cDh55qS4GrC0Ym9Szzsni4j1UOByZk_bG8dOzEh6I3YdAF3GvnlM_B18BVWR6Ny7XV6ivMwutLkY2YYHDulUdD8O3xQl7yh4qZp7S3u9804-QjtHFlnOvSKnA9BBsEw1CerMD2L8ZV-VbIU5V8eK_eDF5kEByMD-vA2rgYZTLkXuUnKntVerlus5Jzg0y6ngrU3i29zdQGxIFTZ7KTnKQrt1ixFAZ-yNI1FcDTTKFzqwUVeDP1jOZAJNAarXIGvgNrMRVVysjLZyc_xNiWvsueBozlDhwSA8UK7FBCX8-_XkdWyts3w7MFr-LR3AhTlFJ8MzR6MHCQSEtznS8ExnUC5DzU-k5QJtN3Mco-qp465xq0yeJjuMLfvKDEa6Z5R2A8MCaWNJE5QmK2qyzPmg07zNRapOcxrWioVAlYUIZAc4gBFfzcXziDxjCBGi8JNtfO5JELWAEvl_idTrTXeA3VuxUNl50CN4z1FRjcadXkfnelnO_jrgvn6YymVyoStyvyD3rMbdxjF3hpdbZn9Pvx6df9q6tHXj9fm_kEznc5U1yXcU59SscjbnNJdVORIWsBjO-rvbOO9hjH9A4lbhbZyUfhlcEdXWPZdUcbE2omWmExzmwzQ4ARLbQ-1MacBNuFBVfk-YdcDuwiO96npoAA5N2EfXehyCuCi7LpQq0iE1FzXmNvMGPG6WOYXhBfI5ARNrxz1KAunnb5HqxPpii_3sH9d7h8bPN1dxM6UeHXwUnsHHvipjQ-Uwz1dHtYv07KheiX85SlDLbMUmx4rrEicjQM-Chp9_0H4ILQzQFktx2nxVsUcN2nEaf_BqsixdH0ZW2OlkLsVcpz5gpA8kcqySFrW3eZg7EiLvjxvZ6wK88VwX86KAvGL8ABGFQbXP27pFB2Qi58X3sa3D_iZvSFrtS2IJVh0DjRVk1872BBpoIyeMnpOQOVjr3VLPnaGZiy05PdFHsPgzWNJaYkaQZjsMFD_F6ai6xU0GkZO9QSdyrvmnSu4t5aeCGUyZ4Uxfgi5Gng9QTnjaxRQZ1hOIKeBoo9N0FZTlG-LDGyHOTxawx2QteWemem6fMsKbxpBvvAwD2J_XouD84QKd0fK2qfptLgwVFssgieDiWsdZNxaiqr6giJRGmr_bgqH6vDo-rlOm1niSUeYH0BXhP9FMY1M0ieg0391CoMwoNuIlT6CHPASfFkWTFJBh1W2x3AjlZuc8SrzAiKgONp_uSEd1TlJL44ZaHYRmOAq8GjLdNjQwdUmtNOWqrt4EXRvHbP8F4ixVKokbNnkq23gA8aSDVEcks1_vhcBpi8OVR7Iqofa6dofctilZcB3fXzUIRwGws5tH02dEzPWr1WXwaZAQsA7j9zn7gUv3KKWgHsJ_nk-RxInducf4IVNg81xfP7g6_arROftATAsCcTp39GUoHrl1IFq6VY1_-xusouYedpmpsl6r3s27-BR6PJ6TOxwu6sTaXqLrc7j7_Vmw8kDGy9JU1yQoLy_3OT9NzmLj5yzyjxPfJKe0_v_JyhBUlRxiQIIChaVw-MDKGJ_gJnT4-jqAAAAAAAAAAAAAAAJDBkgKC82QA";

    #[test]
    fn the_published_hybrid_decision_vector_verifies() {
        assert!(
            verify_hybrid(VECTOR_MATERIAL, VECTOR_LINE.as_bytes(), VECTOR_SIGNATURE),
            "the published hybrid vector must verify with both halves"
        );
        assert_eq!(
            derive_hybrid_key_id(VECTOR_MATERIAL),
            VECTOR_KID,
            "the published kid is derived from the material"
        );
        assert!(
            !verify_hybrid(VECTOR_MATERIAL, b"another line", VECTOR_SIGNATURE),
            "another line must be refused"
        );
    }

    #[test]
    fn the_secret_round_trips() {
        let key = vector_key();
        let encoded = encode_hybrid_secret(&key.secret_key);
        let decoded = decode_hybrid_secret(&encoded).expect("the stored secret reads back");
        let signature =
            sign_hybrid(&decoded, b"gate0 hybrid KAT").expect("the decoded secret signs");
        assert!(
            verify_hybrid(&key.public_key, b"gate0 hybrid KAT", &signature),
            "the decoded secret must be the same key"
        );
    }
}
