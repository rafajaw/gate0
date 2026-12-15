// The passkey arm: a WebAuthn credential signs gate0's messages as assertions. The key is the P-256 point the
// browser hands out with getPublicKey(), bound to its relying-party id, so no CBOR attestation is ever parsed: the
// enrollment claim proves possession by signing the enrollment message, exactly as the other key types do.

use crate::util::{
    compute_sha256, decode_base64url, decode_hex, encode_base64url, encode_lowercase_hex,
};
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use serde_json::Value;

pub const KEY_TYPE_WEBAUTHN: &str = "webauthn";
const P256_UNCOMPRESSED_POINT_BYTES: usize = 65;
const P256_UNCOMPRESSED_POINT_TAG: u8 = 0x04;
// The DER header every P-256 SubjectPublicKeyInfo starts with; what follows it is the uncompressed point.
const P256_SUBJECT_PUBLIC_KEY_INFO_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const AUTHENTICATOR_DATA_MINIMUM_BYTES: usize = 37;
const RELYING_PARTY_HASH_BYTES: usize = 32;
const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const CLIENT_DATA_TYPE_GET: &str = "webauthn.get";
const ASSERTION_PARTS: usize = 3;
const LOCAL_DEVELOPMENT_HOST: &str = "localhost";
const MAXIMUM_RELYING_PARTY_ID_CHARACTERS: usize = 253;

// The key is "<relying-party id>:<point>", written with the point as 130 hex, as base64url, or as the base64url
// SubjectPublicKeyInfo getPublicKey() returns. The stored material is always "<relying-party id>:<130 lowercase hex>".
// The relying-party id is part of the key: a passkey signs only for the site it was made on, and an executor checks the
// same binding from the signed file alone.
pub fn parse_webauthn_key(material: &str) -> Result<String, String> {
    let Some((relying_party_id, encoded_point)) = material.trim().split_once(':') else {
        return Err("a passkey is written as \"webauthn:<site>:<public key>\", for example \"webauthn:gate0.example.com:<130 hex>\"".to_string());
    };
    validate_relying_party_id(relying_party_id)?;
    let point = decode_p256_point(encoded_point)?;
    Ok(format!(
        "{relying_party_id}:{}",
        encode_lowercase_hex(&point)
    ))
}

fn validate_relying_party_id(relying_party_id: &str) -> Result<(), String> {
    let has_valid_characters = relying_party_id.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'.'
    });
    let has_valid_shape = !relying_party_id.is_empty()
        && relying_party_id.len() <= MAXIMUM_RELYING_PARTY_ID_CHARACTERS
        && !relying_party_id.starts_with('.')
        && !relying_party_id.ends_with('.');
    if !has_valid_characters || !has_valid_shape {
        return Err(format!(
            "the passkey site {relying_party_id:?} is not a lowercase host name such as gate0.example.com or localhost"
        ));
    }
    Ok(())
}

fn decode_p256_point(text: &str) -> Result<Vec<u8>, String> {
    let decoded = if text.len() == 2 * P256_UNCOMPRESSED_POINT_BYTES {
        decode_hex(text)
    } else {
        decode_base64url(text)
    };
    let Some(decoded) = decoded else {
        return Err(
            "the passkey's public key is neither 130 hex characters nor base64url".to_string(),
        );
    };
    let point = decoded
        .strip_prefix(P256_SUBJECT_PUBLIC_KEY_INFO_PREFIX.as_slice())
        .map(<[u8]>::to_vec)
        .unwrap_or(decoded);
    if point.len() != P256_UNCOMPRESSED_POINT_BYTES || point[0] != P256_UNCOMPRESSED_POINT_TAG {
        return Err(format!(
            "the passkey's public key is {} bytes; an ES256 passkey's uncompressed P-256 point is 65 bytes starting with 04",
            point.len()
        ));
    }
    Ok(point)
}

// *SECURITY*  -  An assertion approves exactly one message only when every binding holds: the challenge is the SHA-256 of
// the message, the client says "webauthn.get" from the key's own site and not from a frame of another, the authenticator
// signed for that site's hash with the user both present and verified (a PIN or a biometric), and the P-256 signature
// covers the authenticator data and the hash of the client data. The signature counter is not tracked: an executor cannot
// keep one, and the single-use nonce inside the message already stops a replay.
pub fn verify_webauthn_assertion(
    material: &str,
    message: &str,
    assertion: &str,
) -> Result<(), String> {
    let (relying_party_id, point_hex) = material
        .split_once(':')
        .ok_or_else(|| "the enrolled passkey has no site".to_string())?;
    let point = decode_hex(point_hex)
        .ok_or_else(|| "the enrolled passkey's point is not hex".to_string())?;
    let parts: Vec<&str> = assertion.trim().split('.').collect();
    if parts.len() != ASSERTION_PARTS {
        return Err("a passkey signature is <authenticatorData>.<clientDataJSON>.<signature>, each base64url".to_string());
    }
    let decode_part = |part: &str, name: &str| {
        decode_base64url(part)
            .ok_or_else(|| format!("the passkey signature's {name} is not base64url"))
    };
    let authenticator_data = decode_part(parts[0], "authenticatorData")?;
    let client_data_json = decode_part(parts[1], "clientDataJSON")?;
    let der_signature = decode_part(parts[2], "signature")?;

    let client_data: Value = serde_json::from_slice(&client_data_json)
        .map_err(|_| "the passkey's clientDataJSON is not JSON".to_string())?;
    if client_data["type"].as_str() != Some(CLIENT_DATA_TYPE_GET) {
        return Err(format!(
            "the passkey signed a {:?}, not a {CLIENT_DATA_TYPE_GET:?}",
            client_data["type"]
        ));
    }
    let expected_challenge = encode_base64url(&compute_sha256(message.as_bytes()));
    if client_data["challenge"].as_str() != Some(expected_challenge.as_str()) {
        return Err("the passkey's challenge is not the SHA-256 of this message".to_string());
    }
    if client_data["crossOrigin"] == Value::Bool(true) {
        return Err("the passkey signed inside a frame of another site".to_string());
    }
    check_origin_belongs_to_site(client_data["origin"].as_str(), relying_party_id)?;

    if authenticator_data.len() < AUTHENTICATOR_DATA_MINIMUM_BYTES {
        return Err("the passkey's authenticatorData is too short".to_string());
    }
    if authenticator_data[..RELYING_PARTY_HASH_BYTES] != compute_sha256(relying_party_id.as_bytes())
    {
        return Err(format!(
            "the passkey signed for another site than {relying_party_id}"
        ));
    }
    let flags = authenticator_data[RELYING_PARTY_HASH_BYTES];
    if flags & FLAG_USER_PRESENT == 0 || flags & FLAG_USER_VERIFIED == 0 {
        return Err(
            "the passkey did not verify the user (a PIN or a biometric is required)".to_string(),
        );
    }

    let mut signed_bytes = authenticator_data.clone();
    signed_bytes.extend_from_slice(&compute_sha256(&client_data_json));
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point)
        .verify(&signed_bytes, &der_signature)
        .map_err(|_| "the passkey signature does not verify".to_string())
}

// The origin is the site itself or one of its subdomains over HTTPS; plain HTTP is allowed only for localhost, as browsers do.
fn check_origin_belongs_to_site(
    origin: Option<&str>,
    relying_party_id: &str,
) -> Result<(), String> {
    let origin = origin.ok_or_else(|| "the passkey's client data names no origin".to_string())?;
    let (scheme, authority) = origin
        .split_once("://")
        .ok_or_else(|| format!("the passkey's origin {origin:?} is not a web origin"))?;
    let host = authority.split(':').next().unwrap_or("");
    let is_site_over_https = scheme == "https"
        && (host == relying_party_id || host.ends_with(&format!(".{relying_party_id}")));
    let is_local_development = relying_party_id == LOCAL_DEVELOPMENT_HOST
        && host == LOCAL_DEVELOPMENT_HOST
        && (scheme == "http" || scheme == "https");
    let has_no_path = !authority.contains('/');
    if !(is_site_over_https || is_local_development) || !has_no_path {
        return Err(format!(
            "the passkey signed on {origin:?}, which is not {relying_party_id}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Generated test vectors: a throwaway P-256 key, the relying party "localhost" on http://localhost:8080,
    // and assertions built to the WebAuthn Level 3 layout. Each invalid vector is signed validly and breaks one binding.
    const POINT_HEX: &str = "04f61b7ce3cff4837cdc691ecf3f52a7a7e49de5cbfa5bb826af327f96b8eef1f8cf904d5b15c01e75e6e6cf19d026e1e1b76dc809d94b59a3bbbec8ce81d6c635";
    const SUBJECT_PUBLIC_KEY_INFO_BASE64URL: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE9ht848_0g3zcaR7PP1Knp-Sd5cv6W7gmrzJ_lrju8fjPkE1bFcAedebmzxnQJuHht23ICdlLWaO7vsjOgdbGNQ";
    const MESSAGE: &str = "gate0-v1|acme|allow|60b35093aa96b9387c3157f515f5f2db30034d78401814f6b205ea59357589d1|00112233445566778899aabbccddeeff|1764100000|k-test";
    const VALID: &str = "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAQ.eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiM0pXREpaMFl5eTRIREp1bGR0RlZIT0Q0T0FsZ011T3U1OUFtWDBOZVZQSSIsIm9yaWdpbiI6Imh0dHA6Ly9sb2NhbGhvc3Q6ODA4MCIsImNyb3NzT3JpZ2luIjpmYWxzZX0.MEUCIQDlqIpXByscoaZ37DhRRUW59Qg6ZoMaQwz2QXrFzOqP0gIgYn1LzJ7b2Gg9w71kv1pc-I7hXoRUv6wXmaDaMiH_PkM";
    const WITHOUT_USER_VERIFICATION: &str = "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MBAAAAAQ.eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiM0pXREpaMFl5eTRIREp1bGR0RlZIT0Q0T0FsZ011T3U1OUFtWDBOZVZQSSIsIm9yaWdpbiI6Imh0dHA6Ly9sb2NhbGhvc3Q6ODA4MCIsImNyb3NzT3JpZ2luIjpmYWxzZX0.MEUCIHh1Jp_zC8Qybhn6vO6E1uEX3ixEg_zgtFSerXsMCd6zAiEA5YGULPd0x4HvN_wzIY69KZEEV0-hzF9ejSAZPB0sKGw";
    const CREATE_TYPE: &str = "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAQ.eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiM0pXREpaMFl5eTRIREp1bGR0RlZIT0Q0T0FsZ011T3U1OUFtWDBOZVZQSSIsIm9yaWdpbiI6Imh0dHA6Ly9sb2NhbGhvc3Q6ODA4MCIsImNyb3NzT3JpZ2luIjpmYWxzZX0.MEQCIELDLYyaLle2oFLAXfrJVAVZab87SJPtdRbkGmO_FhcfAiA6chT_NboTqdGfWjgZE_25ioutXs9dgnh1MngFRciAfA";
    const OTHER_SITE_HASH: &str = "nBgN4M1pnueIl8R8_bPn7h11kG4xt3RqR0fepTaQmDcFAAAAAQ.eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiM0pXREpaMFl5eTRIREp1bGR0RlZIT0Q0T0FsZ011T3U1OUFtWDBOZVZQSSIsIm9yaWdpbiI6Imh0dHA6Ly9sb2NhbGhvc3Q6ODA4MCIsImNyb3NzT3JpZ2luIjpmYWxzZX0.MEQCIBokRVjWRc0eMfKsXuJiqV1lh3YWx7h2cBlayE9w7XO9AiB6is_1T3JVsEu9j0rXTxg7fKTXOYmLjLB0rqlxkVQeKA";
    const OTHER_ORIGIN: &str = "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAQ.eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiM0pXREpaMFl5eTRIREp1bGR0RlZIT0Q0T0FsZ011T3U1OUFtWDBOZVZQSSIsIm9yaWdpbiI6Imh0dHBzOi8vZXZpbC5leGFtcGxlIiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ.MEUCIE2QH4CmM8TDRihRV4Tu5jknWaxijp1J_cNCe8Rt23MgAiEAjYMAaXenDxGytXVV6RVqvkwB0qUBzovhA8DeKum2ERs";
    const CROSS_ORIGIN: &str = "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAQ.eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiM0pXREpaMFl5eTRIREp1bGR0RlZIT0Q0T0FsZ011T3U1OUFtWDBOZVZQSSIsIm9yaWdpbiI6Imh0dHA6Ly9sb2NhbGhvc3Q6ODA4MCIsImNyb3NzT3JpZ2luIjp0cnVlfQ.MEUCICji_BP0dBm07vx1ohmWbjGtwstcZy5FjL-xlGhXRE9cAiEA8GsQZmqO1sHjg0SVeVEDiNq41AhnpqXAnZfHYU-Sou0";

    fn enrolled_material() -> String {
        parse_webauthn_key(&format!("localhost:{POINT_HEX}")).expect("the vector key parses")
    }

    #[test]
    fn the_key_parses_from_hex_and_from_the_browsers_subject_public_key_info() {
        let from_spki =
            parse_webauthn_key(&format!("localhost:{SUBJECT_PUBLIC_KEY_INFO_BASE64URL}"))
                .expect("getPublicKey()'s SPKI must parse");
        assert_eq!(
            from_spki,
            enrolled_material(),
            "the SPKI and the hex point must name the same key"
        );
        assert!(
            parse_webauthn_key(POINT_HEX).is_err(),
            "a passkey without its site must be refused"
        );
        assert!(
            parse_webauthn_key(&format!("Gate0.Example:{POINT_HEX}")).is_err(),
            "the site must be a lowercase host name"
        );
        assert!(
            parse_webauthn_key("localhost:04abcd").is_err(),
            "a short point must be refused"
        );
    }

    #[test]
    fn a_valid_assertion_approves_exactly_its_message() {
        let material = enrolled_material();
        assert_eq!(
            verify_webauthn_assertion(&material, MESSAGE, VALID),
            Ok(()),
            "the vector assertion must verify"
        );
        let other_message = MESSAGE.replace("1764100000", "1764100001");
        assert!(
            verify_webauthn_assertion(&material, &other_message, VALID).is_err(),
            "the assertion must not approve another message"
        );
        let other_site = material.replacen("localhost", "gate0.example.com", 1);
        assert!(
            verify_webauthn_assertion(&other_site, MESSAGE, VALID).is_err(),
            "the assertion must not verify for another site's key"
        );
    }

    #[test]
    fn each_broken_binding_fails_closed() {
        let material = enrolled_material();
        for (name, assertion) in [
            ("no user verification", WITHOUT_USER_VERIFICATION),
            ("a create ceremony", CREATE_TYPE),
            ("another site's hash", OTHER_SITE_HASH),
            ("another origin", OTHER_ORIGIN),
            ("a cross-origin frame", CROSS_ORIGIN),
            ("two parts", "a.b"),
            ("garbage", "!.!.!"),
        ] {
            assert!(
                verify_webauthn_assertion(&material, MESSAGE, assertion).is_err(),
                "an assertion with {name} must be refused"
            );
        }
    }
}
