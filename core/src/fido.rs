// The FIDO security-key arm: an OpenSSH `sk-ssh-ed25519@openssh.com` key signs gate0's messages with
// `ssh-keygen -Y sign -n gate0`. The signature is an SSHSIG envelope (OpenSSH PROTOCOL.sshsig) whose inner signature is
// the authenticator's, over the application hash, its flags, its counter and the hash of the signed data (PROTOCOL.u2f).

use crate::sign::read_openssh_string;
use crate::util::{compute_sha256, decode_base64url, encode_base64};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha512};

pub const KEY_TYPE_FIDO_ED25519: &str = "sk-ssh-ed25519@openssh.com";
pub const SSHSIG_NAMESPACE: &str = "gate0";
const SSHSIG_MAGIC: &[u8] = b"SSHSIG";
const SSHSIG_VERSION: u32 = 1;
const SSHSIG_ARMOR_BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const SSHSIG_ARMOR_END: &str = "-----END SSH SIGNATURE-----";
const HASH_SHA256: &str = "sha256";
const HASH_SHA512: &str = "sha512";
const ED25519_KEY_BYTES: usize = 32;
const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_EXTENSIONS_PRESENT: u8 = 0x80;

// The key is the base64 OpenSSH public key blob (what `ssh-keygen` writes after the type in `id_ed25519_sk.pub`); the
// stored material is that blob re-encoded as standard base64. The application (usually "ssh:") is inside the blob, and
// the authenticator signs its hash, so a key made for another application cannot approve here.
pub fn parse_fido_key(material: &str) -> Result<String, String> {
    let blob = decode_base64url(material.trim()).ok_or_else(|| "a FIDO key is written as \"sk-ssh-ed25519@openssh.com:<base64 public key>\", as in the .pub file".to_string())?;
    read_fido_public_key(&blob)?;
    Ok(encode_base64(&blob))
}

// A pasted `.pub` line ("sk-ssh-ed25519@openssh.com AAAA… comment") is accepted at the claim and rewritten to the one-token form.
pub fn parse_pasted_fido_key(text: &str) -> Result<String, String> {
    let trimmed = text.trim();
    let prefixed = format!("{KEY_TYPE_FIDO_ED25519}:");
    if let Some(material) = trimmed.strip_prefix(&prefixed) {
        return parse_fido_key(material);
    }
    let mut words = trimmed.split_whitespace();
    if words.next() == Some(KEY_TYPE_FIDO_ED25519) {
        return parse_fido_key(words.next().unwrap_or(""));
    }
    parse_fido_key(trimmed)
}

struct FidoPublicKey<'blob> {
    key: &'blob [u8],
    application: &'blob [u8],
}

fn read_fido_public_key(blob: &[u8]) -> Result<FidoPublicKey<'_>, String> {
    let mut offset = 0;
    let key_type = read_openssh_string(blob, &mut offset)?;
    if key_type != KEY_TYPE_FIDO_ED25519.as_bytes() {
        return Err(format!("the key is not a {KEY_TYPE_FIDO_ED25519} key"));
    }
    let key = read_openssh_string(blob, &mut offset)?;
    let application = read_openssh_string(blob, &mut offset)?;
    if key.len() != ED25519_KEY_BYTES || application.is_empty() || offset != blob.len() {
        return Err("the FIDO public key is malformed".to_string());
    }
    Ok(FidoPublicKey { key, application })
}

fn read_byte(bytes: &[u8], offset: &mut usize) -> Result<u8, String> {
    let value = *bytes
        .get(*offset)
        .ok_or_else(|| "the SSH signature is truncated".to_string())?;
    *offset += 1;
    Ok(value)
}

fn read_u32(bytes: &[u8], offset: &mut usize) -> Result<u32, String> {
    let field = bytes
        .get(*offset..*offset + 4)
        .ok_or_else(|| "the SSH signature is truncated".to_string())?;
    *offset += 4;
    Ok(u32::from_be_bytes(field.try_into().expect("four bytes")))
}

fn append_openssh_string(buffer: &mut Vec<u8>, value: &[u8]) {
    buffer.extend_from_slice(&(value.len() as u32).to_be_bytes());
    buffer.extend_from_slice(value);
}

fn remove_armor(armored: &str) -> Result<Vec<u8>, String> {
    let trimmed = armored.trim();
    let Some(body) = trimmed
        .strip_prefix(SSHSIG_ARMOR_BEGIN)
        .and_then(|rest| rest.strip_suffix(SSHSIG_ARMOR_END))
    else {
        return Err(format!(
            "paste the whole signature ssh-keygen wrote, from {SSHSIG_ARMOR_BEGIN} to {SSHSIG_ARMOR_END}"
        ));
    };
    let joined: String = body
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    decode_base64url(&joined).ok_or_else(|| "the SSH signature is not base64".to_string())
}

// *SECURITY*  -  A FIDO signature approves exactly one message only when the envelope names the enrolled key, the
// namespace is gate0's (so a signature made for files or git commits cannot be replayed here), the authenticator saw the
// user present (a touch), no extension data is hidden in the signed bytes, and the Ed25519 signature covers the
// application hash, the flags, the counter and the hash of the SSHSIG signed data, which carries the message's hash.
pub fn verify_fido_signature(
    material: &str,
    message: &str,
    armored_signature: &str,
) -> Result<(), String> {
    let enrolled_blob = decode_base64url(material)
        .ok_or_else(|| "the enrolled FIDO key is not base64".to_string())?;
    let enrolled = read_fido_public_key(&enrolled_blob)?;
    let envelope = remove_armor(armored_signature)?;

    let mut offset = 0;
    if envelope.get(..SSHSIG_MAGIC.len()) != Some(SSHSIG_MAGIC) {
        return Err("the signature is not an SSH signature (SSHSIG)".to_string());
    }
    offset += SSHSIG_MAGIC.len();
    if read_u32(&envelope, &mut offset)? != SSHSIG_VERSION {
        return Err("the SSH signature has an unknown version".to_string());
    }
    let public_key = read_openssh_string(&envelope, &mut offset)?;
    let namespace = read_openssh_string(&envelope, &mut offset)?;
    let reserved = read_openssh_string(&envelope, &mut offset)?;
    let hash_algorithm = read_openssh_string(&envelope, &mut offset)?;
    let signature_blob = read_openssh_string(&envelope, &mut offset)?;
    if offset != envelope.len() {
        return Err("the SSH signature has trailing bytes".to_string());
    }
    if public_key != enrolled_blob.as_slice() {
        return Err("the SSH signature was made by another key".to_string());
    }
    if namespace != SSHSIG_NAMESPACE.as_bytes() {
        return Err(format!(
            "the SSH signature's namespace is {:?}; sign with -n {SSHSIG_NAMESPACE}",
            String::from_utf8_lossy(namespace)
        ));
    }

    let message_hash = match hash_algorithm {
        algorithm if algorithm == HASH_SHA512.as_bytes() => {
            Sha512::digest(message.as_bytes()).to_vec()
        }
        algorithm if algorithm == HASH_SHA256.as_bytes() => {
            compute_sha256(message.as_bytes()).to_vec()
        }
        _ => return Err("the SSH signature uses an unknown hash".to_string()),
    };
    let mut signed_data = SSHSIG_MAGIC.to_vec();
    append_openssh_string(&mut signed_data, namespace);
    append_openssh_string(&mut signed_data, reserved);
    append_openssh_string(&mut signed_data, hash_algorithm);
    append_openssh_string(&mut signed_data, &message_hash);

    let mut inner_offset = 0;
    if read_openssh_string(signature_blob, &mut inner_offset)? != KEY_TYPE_FIDO_ED25519.as_bytes() {
        return Err(format!(
            "the inner signature is not a {KEY_TYPE_FIDO_ED25519} signature"
        ));
    }
    let signature_bytes = read_openssh_string(signature_blob, &mut inner_offset)?;
    let flags = read_byte(signature_blob, &mut inner_offset)?;
    let counter = read_u32(signature_blob, &mut inner_offset)?;
    if inner_offset != signature_blob.len() {
        return Err("the inner signature has trailing bytes".to_string());
    }
    if flags & FLAG_USER_PRESENT == 0 {
        return Err(
            "the security key did not see the user present (touch it when it blinks)".to_string(),
        );
    }
    if flags & FLAG_EXTENSIONS_PRESENT != 0 {
        return Err(
            "the security key signed extension data, which gate0 does not accept".to_string(),
        );
    }

    let mut authenticator_signed = compute_sha256(enrolled.application).to_vec();
    authenticator_signed.push(flags);
    authenticator_signed.extend_from_slice(&counter.to_be_bytes());
    authenticator_signed.extend_from_slice(&compute_sha256(&signed_data));
    let signature_array: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| "the security key's signature is not 64 bytes".to_string())?;
    let key_array: [u8; 32] = enrolled.key.try_into().expect("the key length was checked");
    let verifying_key = VerifyingKey::from_bytes(&key_array)
        .map_err(|_| "the enrolled FIDO key is not an Ed25519 point".to_string())?;
    verifying_key
        .verify_strict(
            &authenticator_signed,
            &Signature::from_bytes(&signature_array),
        )
        .map_err(|_| "the security key's signature does not verify".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Generated test vectors: the RFC 8032 test-1 key acting as the authenticator, application "ssh:", counter
    // 7. The SSHSIG envelope these vectors use reproduced OpenSSH 10.2's `ssh-keygen -Y sign` bytes exactly for a plain
    // ssh-ed25519 key; the authenticator layer follows PROTOCOL.u2f. Each invalid vector breaks one binding.
    const PUBLIC_KEY_BLOB: &str = "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1EaAAAABHNzaDo=";
    const MESSAGE: &str = "gate0-v1|acme|allow|60b35093aa96b9387c3157f515f5f2db30034d78401814f6b205ea59357589d1|00112233445566778899aabbccddeeff|1764100000|k-test";
    const VALID: &str = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAg11qYAY\nKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURoAAAAEc3NoOgAAAAVnYXRlMAAAAAAAAAAG\nc2hhNTEyAAAAZwAAABpzay1zc2gtZWQyNTUxOUBvcGVuc3NoLmNvbQAAAEDcrGLmcOPgSa\nYzxMDBK6RT9n/QG0PVgV3nNzOsniCUcO7KyWpMpe3sNpThR3HwEToH8aYqhzgQ/fKj3/r3\nMwsMAQAAAAc=\n-----END SSH SIGNATURE-----";
    const VALID_SHA256: &str = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAg11qYAY\nKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURoAAAAEc3NoOgAAAAVnYXRlMAAAAAAAAAAG\nc2hhMjU2AAAAZwAAABpzay1zc2gtZWQyNTUxOUBvcGVuc3NoLmNvbQAAAEDwbaUgO+rKK7\nG/77iJserLCLJ2gcYhLRaR8D9vloV8PE/BpMloJBFyleBeTcAQ0QWnVUw7wbMZpa7B1nO4\nrJACAQAAAAc=\n-----END SSH SIGNATURE-----";
    const WITHOUT_PRESENCE: &str = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAg11qYAY\nKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURoAAAAEc3NoOgAAAAVnYXRlMAAAAAAAAAAG\nc2hhNTEyAAAAZwAAABpzay1zc2gtZWQyNTUxOUBvcGVuc3NoLmNvbQAAAEBVaqjSBlhxtt\ng9Qr36qOaXSzBP5n8cb5R9yK1Zd7ywBQerVhzTV+ZiwD6DUaLshYadjtE53VsqvjgmxAc0\nGMsNAAAAAAc=\n-----END SSH SIGNATURE-----";
    const OTHER_NAMESPACE: &str = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAg11qYAY\nKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURoAAAAEc3NoOgAAAARmaWxlAAAAAAAAAAZz\naGE1MTIAAABnAAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAQOhS9OTOI0wSv1\nBH7DYCUDjOqLVjDBjK/1ETUcDhcvcYWdoLXxpdj0I8mHoUvKoilO+Gpr/oY5pasGiDlj8V\nhQcBAAAABw==\n-----END SSH SIGNATURE-----";
    const WITH_EXTENSIONS: &str = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAg11qYAY\nKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURoAAAAEc3NoOgAAAAVnYXRlMAAAAAAAAAAG\nc2hhNTEyAAAAZwAAABpzay1zc2gtZWQyNTUxOUBvcGVuc3NoLmNvbQAAAEAh04T2qwXAc3\niltWh1lAleXADMpsO6TG9/Fb8rldvwBdo66vS5b799x0ivW4tC2t64/xBi5uHoNaKVKBXq\nCvEJgQAAAAc=\n-----END SSH SIGNATURE-----";
    const OTHER_KEY_IN_ENVELOPE: &str = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAg4iPTT6\nzN071gDeGaqQnpblTddFwAAbn53a6/yR6/8TkAAAAEc3NoOgAAAAVnYXRlMAAAAAAAAAAG\nc2hhNTEyAAAAZwAAABpzay1zc2gtZWQyNTUxOUBvcGVuc3NoLmNvbQAAAEDcrGLmcOPgSa\nYzxMDBK6RT9n/QG0PVgV3nNzOsniCUcO7KyWpMpe3sNpThR3HwEToH8aYqhzgQ/fKj3/r3\nMwsMAQAAAAc=\n-----END SSH SIGNATURE-----";

    #[test]
    fn the_key_parses_from_the_pub_line_and_the_one_token_form() {
        let canonical = parse_fido_key(PUBLIC_KEY_BLOB).expect("the vector blob parses");
        assert_eq!(
            canonical, PUBLIC_KEY_BLOB,
            "the stored material is the standard base64 blob"
        );
        let pasted = parse_pasted_fido_key(&format!(
            "{KEY_TYPE_FIDO_ED25519} {PUBLIC_KEY_BLOB} alice@laptop"
        ))
        .expect("a .pub line parses at the paste boundary");
        assert_eq!(pasted, canonical, "the pasted .pub line names the same key");
        assert!(
            parse_fido_key("AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea")
                .is_err(),
            "a plain ssh-ed25519 blob is not a FIDO key"
        );
    }

    #[test]
    fn a_valid_signature_approves_exactly_its_message() {
        assert_eq!(
            verify_fido_signature(PUBLIC_KEY_BLOB, MESSAGE, VALID),
            Ok(()),
            "the sha512 vector must verify"
        );
        assert_eq!(
            verify_fido_signature(PUBLIC_KEY_BLOB, MESSAGE, VALID_SHA256),
            Ok(()),
            "the sha256 vector must verify"
        );
        assert!(
            verify_fido_signature(PUBLIC_KEY_BLOB, &MESSAGE.replace("acme", "acme2"), VALID)
                .is_err(),
            "the signature must not approve another message"
        );
    }

    #[test]
    fn each_broken_binding_fails_closed() {
        for (name, signature) in [
            ("no user presence", WITHOUT_PRESENCE),
            ("another namespace", OTHER_NAMESPACE),
            ("extension data", WITH_EXTENSIONS),
            ("another key in the envelope", OTHER_KEY_IN_ENVELOPE),
            ("no armor", "U1NIU0lH"),
        ] {
            assert!(
                verify_fido_signature(PUBLIC_KEY_BLOB, MESSAGE, signature).is_err(),
                "a signature with {name} must be refused"
            );
        }
    }
}
