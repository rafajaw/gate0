use crate::util::{
    compute_sha256_hex, decode_base64url, decode_hex_array, encode_lowercase_hex,
    format_unix_seconds_as_utc, generate_random_bytes,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

pub const SIGNED_MESSAGE_DOMAIN: &str = "gate0-v1";
pub const DECISION_MESSAGE_DOMAIN: &str = "gate0";
pub const MAXIMUM_SIGNED_NAME_CHARACTERS: usize = 8;
pub const MAXIMUM_TOOL_NAME_CHARACTERS: usize = 64;
const TOOL_NAME_REPLACEMENT: char = '_';

// The owner's limit on an approval line: 640 is the most a Ledger shows as text, and 256 always
// leaves room for gate0's part, the hash, the longest tool name, the marker and some arguments.
pub const MINIMUM_APPROVAL_LINE_CHARACTERS: usize = 256;
pub const MAXIMUM_APPROVAL_LINE_CHARACTERS: usize = 640;
pub const DEFAULT_APPROVAL_LINE_CHARACTERS: usize = 256;
const TRUNCATION_MARKER: &str = "...[TRUNCATED]";
const ARGUMENTS_KEY: &[u8] = b"\"args\"";
const MAXIMUM_OWNER_KEY_CHARACTERS: usize = 4096;
pub const MAXIMUM_PENDING_TOKEN_CHARACTERS: usize = 256;
pub const CLAIMABLE_KEY_TYPES: [&str; 9] = [
    KEY_TYPE_SSH_ED25519,
    crate::wallet::KEY_TYPE_BIP322,
    crate::eip191::KEY_TYPE_EIP191,
    crate::webauthn::KEY_TYPE_WEBAUTHN,
    crate::fido::KEY_TYPE_FIDO_ED25519,
    crate::p384::KEY_TYPE_NISTP384,
    crate::hybrid::KEY_TYPE_HYBRID,
    crate::slhdsa::KEY_TYPE_SLH_DSA_128S,
    crate::slhdsa::KEY_TYPE_SLH_DSA_256S,
];

// Every word that follows `gate0-v1|` in some envelope in place of an account: the verbs of the action and the poll. An
// account may not take one of these names, so the field after `gate0-v1|` is either this deployment's name or one of these
// words, never both.
pub const RESERVED_ACCOUNT_NAMES: [&str; 2] = ["action", "poll"];
pub const KEY_TYPE_SSH_ED25519: &str = "ssh-ed25519";
pub const KEY_TYPE_ED25519_ALIAS: &str = "ed25519";
pub const SUPPORTED_EXECUTOR_KEY_TYPES: [&str; 5] = [
    crate::slhdsa::KEY_TYPE_SLH_DSA_128S,
    crate::slhdsa::KEY_TYPE_SLH_DSA_256S,
    crate::hybrid::KEY_TYPE_HYBRID,
    crate::p384::KEY_TYPE_NISTP384,
    KEY_TYPE_SSH_ED25519,
];
// The defaults for gate0's own keys: SLH-DSA-SHA2-128s for the keys that sign on every action (the decision key, an
// executor, a software operator key) and SLH-DSA-SHA2-256s for the owner key, which signs rarely and roots the account.
pub const DEFAULT_PER_ACTION_KEY_TYPE: &str = crate::slhdsa::KEY_TYPE_SLH_DSA_128S;
pub const DEFAULT_OWNER_KEY_TYPE: &str = crate::slhdsa::KEY_TYPE_SLH_DSA_256S;
pub const ADVISORY_NOT_COMPLIANT_LABEL: &str = "Not compliant with the NSA advisory of 2026-12-02";
// The key types the advisory of 2026-12-02 asks to replace: EdDSA, P-256 passkeys, secp256k1 wallets and FIDO.
// SLH-DSA and the hybrid are post-quantum and P-384 is approved classical, so none of them needs the opt-in list.
pub const KEY_TYPES_WITHOUT_POST_QUANTUM: [&str; 5] = [
    KEY_TYPE_SSH_ED25519,
    crate::webauthn::KEY_TYPE_WEBAUTHN,
    crate::fido::KEY_TYPE_FIDO_ED25519,
    crate::wallet::KEY_TYPE_BIP322,
    crate::eip191::KEY_TYPE_EIP191,
];

pub fn is_key_type_without_post_quantum(key_type: &str) -> bool {
    KEY_TYPES_WITHOUT_POST_QUANTUM.contains(&key_type)
}

// An opt-in key type is allowed only when the account's signed file or policy names it. Everything else
// fails closed, so an absent list means the compliant types only.
pub fn is_key_type_allowed(
    allowed_key_types_without_post_quantum: &[String],
    key_type: &str,
) -> bool {
    !is_key_type_without_post_quantum(key_type)
        || allowed_key_types_without_post_quantum
            .iter()
            .any(|allowed| allowed == key_type)
}

// An executor is gate0's own credential, so it must be post-quantum: SLH-DSA by default, or the hybrid. A deployment
// that names a legacy type in the opt-in list may still enroll it, and the label says what it is.
pub fn is_executor_key_type_allowed(
    allowed_key_types_without_post_quantum: &[String],
    key_type: &str,
) -> bool {
    crate::slhdsa::is_slh_dsa_key_type(key_type)
        || key_type == crate::hybrid::KEY_TYPE_HYBRID
        || (is_key_type_without_post_quantum(key_type)
            && allowed_key_types_without_post_quantum
                .iter()
                .any(|allowed| allowed == key_type))
}
const OPENSSH_ED25519_BLOB_ALGORITHM: &[u8] = b"ssh-ed25519";
pub const EXECUTOR_KEY_ID_HEX_CHARACTERS: usize = 16;

// A human key is software Ed25519 (64 hex), a Bitcoin or Ethereum wallet (the 64-hex domain-separated hash of its address,
// so nothing stored can leak the address), a passkey ("<site>:<130 hex P-256 point>") or a FIDO security key (its base64 OpenSSH blob).
pub struct ParsedOperatorKey {
    pub key_type: String,
    pub public_key: String,
}

pub fn parse_operator_key(text: &str) -> Result<ParsedOperatorKey, String> {
    let trimmed = text.trim();
    if let Some(address) = trimmed.strip_prefix(&format!("{}:", crate::wallet::KEY_TYPE_BIP322)) {
        let address_hash = crate::wallet::compute_bip322_address_hash(address)?;
        return Ok(ParsedOperatorKey {
            key_type: crate::wallet::KEY_TYPE_BIP322.to_string(),
            public_key: address_hash,
        });
    }
    if trimmed.starts_with(&format!("{}:", crate::eip191::KEY_TYPE_EIP191)) {
        return Ok(ParsedOperatorKey {
            key_type: crate::eip191::KEY_TYPE_EIP191.to_string(),
            public_key: crate::eip191::parse_eip191_public_key(trimmed)?,
        });
    }
    if let Some(material) =
        trimmed.strip_prefix(&format!("{}:", crate::webauthn::KEY_TYPE_WEBAUTHN))
    {
        return Ok(ParsedOperatorKey {
            key_type: crate::webauthn::KEY_TYPE_WEBAUTHN.to_string(),
            public_key: crate::webauthn::parse_webauthn_key(material)?,
        });
    }
    if let Some(material) =
        trimmed.strip_prefix(&format!("{}:", crate::fido::KEY_TYPE_FIDO_ED25519))
    {
        return Ok(ParsedOperatorKey {
            key_type: crate::fido::KEY_TYPE_FIDO_ED25519.to_string(),
            public_key: crate::fido::parse_fido_key(material)?,
        });
    }

    let parsed = parse_executor_key(trimmed)?;
    Ok(ParsedOperatorKey {
        key_type: parsed.key_type,
        public_key: parsed.public_key,
    })
}

// *SECURITY*  -  One dispatch decides how a human's key signed: software Ed25519, a Bitcoin or Ethereum wallet, a passkey or a FIDO security
// key. An unknown type, a missing address or a wrong key shape all return false, so an approval never passes on an
// unverified path. The server, the executors and the enrollment claim all verify through here.
pub fn verify_operator_signature(
    key_type: &str,
    public_key: &str,
    message: &str,
    signature: &str,
    address: Option<&str>,
) -> bool {
    match key_type {
        KEY_TYPE_SSH_ED25519 => verify_signed_message(public_key, message, signature),
        crate::wallet::KEY_TYPE_BIP322 => {
            let Some(address) = address else {
                return false;
            };
            crate::wallet::verify_bip322_approval(public_key, address, message, signature).is_ok()
        }
        crate::eip191::KEY_TYPE_EIP191 => {
            let Some(address) = address else {
                return false;
            };
            crate::eip191::verify_eip191_approval(public_key, address, message, signature).is_ok()
        }
        crate::webauthn::KEY_TYPE_WEBAUTHN => {
            crate::webauthn::verify_webauthn_assertion(public_key, message, signature).is_ok()
        }
        crate::fido::KEY_TYPE_FIDO_ED25519 => {
            crate::fido::verify_fido_signature(public_key, message, signature).is_ok()
        }
        crate::p384::KEY_TYPE_NISTP384 => {
            crate::p384::verify_p384_text(public_key, message.as_bytes(), signature)
        }
        crate::hybrid::KEY_TYPE_HYBRID => {
            crate::hybrid::verify_hybrid(public_key, message.as_bytes(), signature)
        }
        crate::slhdsa::KEY_TYPE_SLH_DSA_128S | crate::slhdsa::KEY_TYPE_SLH_DSA_256S => {
            crate::slhdsa::verify_slh_dsa(key_type, public_key, message.as_bytes(), signature)
        }
        _ => false,
    }
}

pub fn derive_operator_key_id(key_type: &str, public_key: &str) -> String {
    if key_type == crate::wallet::KEY_TYPE_BIP322 {
        return crate::wallet::derive_bip322_key_id(public_key);
    }
    if key_type == crate::eip191::KEY_TYPE_EIP191 {
        return crate::eip191::derive_eip191_key_id(public_key);
    }
    derive_executor_key_id(key_type, public_key)
}

// *SECURITY*  -  Every name that enters a signed message, the account name and the actor and executor ids, is an
// allowlisted handle: an ASCII letter, then up to seven ASCII letters, digits or `_`. Nothing else
// can reach the signed bytes, so no name can carry a delimiter, a space, a lookalike letter or an invisible character,
// and a wallet shows exactly what is signed. Checked where a name is first accepted; the composers assert it.
pub fn validate_signed_name(label: &str, value: &str) -> Result<(), String> {
    let starts_with_letter = value
        .chars()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic());
    let is_allowlisted = value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '_');
    let length = value.chars().count();
    if starts_with_letter && is_allowlisted && length <= MAXIMUM_SIGNED_NAME_CHARACTERS {
        return Ok(());
    }
    Err(format!(
        "the {label} {value:?} is not a name gate0 signs: use 1 to {MAXIMUM_SIGNED_NAME_CHARACTERS} characters, an ASCII letter first, then letters, digits or '_'"
    ))
}

// *SECURITY*  -  The tool name enters every signed decision and opens the actor's part of an approval line, which a wallet
// shows, so it is allowlisted too: 1 to 64 ASCII letters, digits, `.` or `_`. It cannot hold a `[`, so a `[`
// right after the line's colon is always gate0's warning. Checked where an action is accepted; the composers
// assert it. The proxy converts any other character of an upstream tool's name with convert_to_tool_name.
pub fn validate_tool_name(tool_name: &str) -> Result<(), String> {
    let is_allowlisted = tool_name.chars().all(is_tool_name_character);
    let length = tool_name.chars().count();
    if is_allowlisted && (1..=MAXIMUM_TOOL_NAME_CHARACTERS).contains(&length) {
        return Ok(());
    }
    Err(format!(
        "the tool name {tool_name:?} is not a name gate0 signs: use 1 to {MAXIMUM_TOOL_NAME_CHARACTERS} ASCII letters, digits, '.' or '_'"
    ))
}

fn is_tool_name_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '.' || character == '_'
}

// Every character outside the tool-name allowlist becomes `_`, one for one: "github-create-issue" becomes
// "github_create_issue". The length is unchanged, so a name too long stays too long and is refused.
pub fn convert_to_tool_name(upstream_name: &str) -> String {
    upstream_name
        .chars()
        .map(|character| {
            if is_tool_name_character(character) {
                character
            } else {
                TOOL_NAME_REPLACEMENT
            }
        })
        .collect()
}

pub fn validate_account_name(name: &str) -> Result<(), String> {
    validate_signed_name("account name", name)?;
    if RESERVED_ACCOUNT_NAMES
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(name))
    {
        return Err(format!(
            "the account name {name:?} is a word gate0 uses in its signed messages; choose another name (not one of {})",
            RESERVED_ACCOUNT_NAMES.join(", ")
        ));
    }
    Ok(())
}

// Every boundary validates the names first, so a name that fails here is a programming mistake: the request fails and
// nothing is signed.
fn assert_signed_name_is_clean(label: &str, value: &str) {
    assert!(
        validate_signed_name(label, value).is_ok(),
        "the {label} {value:?} must be validated before it enters a signed message"
    );
}

pub struct ActionSignedFields<'fields> {
    pub account_name: &'fields str,
    pub actor_id: &'fields str,
    pub executor_id: &'fields str,
    pub kid: &'fields str,
    pub sha256: &'fields str,
    pub nonce: &'fields str,
    pub timestamp_unix_seconds: i64,
}

pub struct PollSignedFields<'fields> {
    pub account_name: &'fields str,
    pub actor_id: &'fields str,
    pub executor_id: &'fields str,
    pub kid: &'fields str,
    pub sha256: &'fields str,
    pub nonce: &'fields str,
}

#[derive(Debug)]
pub struct ParsedExecutorKey {
    pub key_type: String,
    pub public_key: String,
}

// gate0's signed allow. Only an allow is signed: a block or a waiting answer lets nothing run, so it carries no signature.
pub struct SignedFields<'fields> {
    pub tool_name: &'fields str,
    pub sha256: &'fields str,
    pub expires_unix_seconds: i64,
    pub account_name: &'fields str,
}

pub struct GeneratedSigningKey {
    pub kid: String,
    pub secret_key: [u8; 32],
    pub public_key: [u8; 32],
}

// *SECURITY*  -  gate0's own answer, signed by its machine key: executors rebuild these exact bytes to verify; any change
// here is a breaking change and needs new test vectors. No person reads it, so it keeps the
// full hash and no arguments; an operator's approval is compose_approval_line.
//     gate0 APPROVE email.send (0x<SHA-256 of the exact body>) until 2026-11-30 04:51:23 UTC [acme]
// The hex is the plain SHA-256 of the body, which carries the executor's fresh nonce, so every answer fits one submission
// only. Every other gate0 message starts with "gate0-v1|" or with a verb a person signs, so this one cannot be read as one
// of them. The key id is not signed: a verifier takes the key from its own trusted list, and a signature verifies only
// under the key that made it.
pub fn compose_signed_message(fields: &SignedFields) -> String {
    assert_signed_name_is_clean("account name", fields.account_name);
    assert!(
        validate_tool_name(fields.tool_name).is_ok(),
        "the tool name {:?} must be validated before it enters a signed message",
        fields.tool_name
    );
    let until = format_unix_seconds_as_utc(fields.expires_unix_seconds);
    format!(
        "{DECISION_MESSAGE_DOMAIN} APPROVE {} (0x{}) until {until} [{}]",
        fields.tool_name, fields.sha256, fields.account_name
    )
}

// One operator approval. Every value comes from the action itself: its account, the actor that sent
// it, its exact body and its own deadline, which is the body's timestamp plus the actor's review window.
pub struct ApprovalLineFields<'fields> {
    pub account_name: &'fields str,
    pub actor_id: &'fields str,
    pub tool_name: &'fields str,
    pub body: &'fields [u8],
    pub expires_unix_seconds: i64,
    pub line_characters: usize,
}

// *SECURITY*  -  The line an operator signs to approve one call, read on a wallet's screen:
//     gate0 APPROVE until 2026-12-01 13:33:35 UTC (acme/support): [*CHECK* 0x<SHA-256 of the exact body>] db.run_sql {"sql":"DROP TABLE users;"}
// Everything before the first ": " is gate0's, and the actor's request comes last, so nothing it writes can be read as
// gate0's text. Every line carries the SHA-256 of the exact body right after the colon, where only gate0 can put a "["
// (a tool name cannot hold one): the body holds the executor's fresh nonce, so a signature fits that one submission and
// no other, even an identical call another executor of the same actor sent in the same second. The arguments are the
// body's own bytes, never parsed and printed again. A line longer than the owner's limit is cut to exactly the limit,
// ending in "...[TRUNCATED]", and the hash still names the whole body. The expiry is the call's own deadline.
pub fn compose_approval_line(fields: &ApprovalLineFields) -> Result<String, String> {
    assert_signed_name_is_clean("account name", fields.account_name);
    assert_signed_name_is_clean("actor id", fields.actor_id);
    assert!(
        validate_tool_name(fields.tool_name).is_ok(),
        "the tool name {:?} must be validated before it enters a signed message",
        fields.tool_name
    );
    assert!(
        (MINIMUM_APPROVAL_LINE_CHARACTERS..=MAXIMUM_APPROVAL_LINE_CHARACTERS)
            .contains(&fields.line_characters),
        "the approval line limit {} must be validated when the policy file loads",
        fields.line_characters
    );

    let arguments = escape_for_signed_text(read_exact_arguments(fields.body)?);
    let head = format!(
        "{DECISION_MESSAGE_DOMAIN} APPROVE until {} ({}/{}): ",
        format_unix_seconds_as_utc(fields.expires_unix_seconds),
        fields.account_name,
        fields.actor_id
    );
    let checked_line = format!(
        "{head}[*CHECK* 0x{}] {} {arguments}",
        compute_sha256_hex(fields.body),
        fields.tool_name
    );
    if checked_line.len() <= fields.line_characters {
        return Ok(checked_line);
    }

    let kept_characters = fields.line_characters - TRUNCATION_MARKER.len();
    Ok(format!(
        "{}{TRUNCATION_MARKER}",
        &checked_line[..kept_characters]
    ))
}

// *SECURITY*  -  The arguments a person reads are the exact bytes the executor runs, cut out of the body without parsing it,
// so a large integer, a number's digits or a key repeated inside them show as sent. The body must be one JSON
// object whose top-level keys are plain strings, with exactly one "args": of two, a parser could keep the one not shown.
fn read_exact_arguments(body: &[u8]) -> Result<&[u8], String> {
    let mut position = skip_json_whitespace(body, 0);
    if body.get(position) != Some(&b'{') {
        return Err("the body is not a JSON object".to_string());
    }
    position = skip_json_whitespace(body, position + 1);
    let mut arguments = None;
    while body.get(position) != Some(&b'}') {
        let key_end = find_json_value_end(body, position)?;
        let key = &body[position..key_end];
        if key.first() != Some(&b'"') || key.contains(&b'\\') {
            return Err(format!(
                "the body's key {} is not a plain JSON string",
                escape_for_signed_text(key)
            ));
        }
        position = skip_json_whitespace(body, key_end);
        if body.get(position) != Some(&b':') {
            return Err("the body is not valid JSON: a key has no ':' after it".to_string());
        }

        let value_start = skip_json_whitespace(body, position + 1);
        let value_end = find_json_value_end(body, value_start)?;
        if value_end == value_start {
            return Err("the body is not valid JSON: a key has no value".to_string());
        }
        if key == ARGUMENTS_KEY {
            if arguments.is_some() {
                return Err("the body names \"args\" twice; send it once".to_string());
            }
            arguments = Some(&body[value_start..value_end]);
        }
        position = skip_json_whitespace(body, value_end);
        match body.get(position) {
            Some(b',') => position = skip_json_whitespace(body, position + 1),
            Some(b'}') => {}
            _ => {
                return Err(
                    "the body is not valid JSON: a member is not followed by ',' or '}'"
                        .to_string(),
                );
            }
        }
    }
    if skip_json_whitespace(body, position + 1) != body.len() {
        return Err("the body has bytes after its JSON object".to_string());
    }
    arguments.ok_or_else(|| "the body has no \"args\"".to_string())
}

// The arguments as a person reads them beside the line: the same exact bytes, as text (a client shows them, never signs them).
pub fn read_exact_arguments_text(body: &[u8]) -> Result<String, String> {
    read_exact_arguments(body).map(|arguments| String::from_utf8_lossy(arguments).into_owned())
}

fn skip_json_whitespace(bytes: &[u8], start: usize) -> usize {
    let mut position = start;
    while bytes
        .get(position)
        .is_some_and(|byte| b" \t\n\r".contains(byte))
    {
        position += 1;
    }
    position
}

// Where the JSON value that starts at `start` ends: a string, an object or an array (brackets counted outside strings), or
// a bare number or word up to the next delimiter. The body was parsed as JSON before, so this only finds the edges.
fn find_json_value_end(bytes: &[u8], start: usize) -> Result<usize, String> {
    match bytes.get(start) {
        Some(b'"') => find_json_string_end(bytes, start),
        Some(b'{' | b'[') => find_json_container_end(bytes, start),
        Some(_) => Ok(bytes[start..]
            .iter()
            .position(|byte| b",}] \t\n\r".contains(byte))
            .map_or(bytes.len(), |offset| start + offset)),
        None => Err("the body ends where a value should start".to_string()),
    }
}

fn find_json_string_end(bytes: &[u8], start: usize) -> Result<usize, String> {
    let mut position = start + 1;
    while let Some(&byte) = bytes.get(position) {
        match byte {
            b'\\' => position += 2,
            b'"' => return Ok(position + 1),
            _ => position += 1,
        }
    }
    Err("the body ends inside a string".to_string())
}

fn find_json_container_end(bytes: &[u8], start: usize) -> Result<usize, String> {
    let mut depth = 0usize;
    let mut position = start;
    while let Some(&byte) = bytes.get(position) {
        match byte {
            b'"' => {
                position = find_json_string_end(bytes, position)?;
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(position + 1);
                }
            }
            _ => {}
        }
        position += 1;
    }
    Err("the body ends inside an object or an array".to_string())
}

// Printable ASCII stays; every other byte is written \xNN. Valid JSON never holds "\x", so the escape cannot be mistaken
// for the text, and a wallet shows the line as text rather than as a hash.
fn escape_for_signed_text(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&byte| {
            if (b' '..=b'~').contains(&byte) {
                (byte as char).to_string()
            } else {
                format!("\\x{byte:02x}")
            }
        })
        .collect()
}

// An owner key reaches the owner's line on a handover, so it is one token: letters, digits, ':', '-' or '_'.
pub fn validate_owner_key_text(owner: &str) -> Result<(), String> {
    let is_one_token = owner
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || ":-_.+/=".contains(character));
    if is_one_token && (1..=MAXIMUM_OWNER_KEY_CHARACTERS).contains(&owner.len()) {
        return Ok(());
    }
    Err(format!(
        "the owner key {owner:?} is not one token of at most {MAXIMUM_OWNER_KEY_CHARACTERS} letters, digits, ':', '-', '_', '.', '+', '/' or '='"
    ))
}

pub struct PolicyLineFields<'fields> {
    pub account_name: &'fields str,
    pub version: u64,
    pub file_sha256: &'fields str,
    pub new_owner_kid: Option<&'fields str>,
}

// *SECURITY*  -  The line the owner signs for the policy file, in the approval's shape: who,
// then gate0's warnings, then what is signed.
//     gate0 CREATE ACCOUNT (acme): [*CHECK* 0x<SHA-256 of the exact file>] policy.toml v1
//     gate0 UPDATE ACCOUNT (acme): [*NEW OWNER* k-3f9a1c04d7b28e61] [*CHECK* 0x<…>] policy.toml v8
// The new owner is named by its kid, the same identity the key list shows, because the full key can be kilobytes.
pub fn compose_policy_message(fields: &PolicyLineFields) -> String {
    assert_signed_name_is_clean("account name", fields.account_name);
    assert!(fields.version >= 1, "a policy file version starts at 1");
    let verb = if fields.version == 1 {
        "CREATE"
    } else {
        "UPDATE"
    };
    let handover = match fields.new_owner_kid {
        Some(new_owner_kid) => {
            assert!(
                new_owner_kid.len() == 18
                    && new_owner_kid.starts_with("k-")
                    && new_owner_kid[2..]
                        .chars()
                        .all(|character| character.is_ascii_digit()
                            || (b'a'..=b'f').contains(&(character as u8))),
                "the new owner's kid {new_owner_kid:?} must be k- and 16 lowercase hex characters"
            );
            format!("[*NEW OWNER* {new_owner_kid}] ")
        }
        None => String::new(),
    };
    format!(
        "{DECISION_MESSAGE_DOMAIN} {verb} ACCOUNT ({}): {handover}[*CHECK* 0x{}] policy.toml v{}",
        fields.account_name, fields.file_sha256, fields.version
    )
}

// A pending token is what the owner shares to name one slot: letters, digits, '-' and '_' only.
pub fn validate_pending_token(token: &str) -> Result<(), String> {
    let is_token_text = token
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if is_token_text && (1..=MAXIMUM_PENDING_TOKEN_CHARACTERS).contains(&token.len()) {
        return Ok(());
    }
    Err(format!(
        "the pending token has {} characters or characters other than letters, digits, '-' and '_'",
        token.len()
    ))
}

// *SECURITY*  -  The line a person signs to claim a pending slot with a new key, in the same shape:
//     gate0 CLAIM KEY (acme): ssh-ed25519 <token>
// The token names one single-use slot; the key type keeps a signature from being read under another type. No time is
// signed: the token is made with its slot, a resolved slot refuses every claim, and a second key is quarantined.
pub fn compose_claim_message(account_name: &str, key_type: &str, token: &str) -> String {
    assert_signed_name_is_clean("account name", account_name);
    assert!(
        CLAIMABLE_KEY_TYPES.contains(&key_type),
        "the key type {key_type:?} must be validated before it enters a signed message"
    );
    assert!(
        validate_pending_token(token).is_ok(),
        "the pending token must be validated before it enters a signed message"
    );
    format!("{DECISION_MESSAGE_DOMAIN} CLAIM KEY ({account_name}): {key_type} {token}")
}

pub fn sign_fields(secret_key: &[u8; 32], fields: &SignedFields) -> String {
    sign_text(secret_key, &compose_signed_message(fields))
}

pub fn sign_text(secret_key: &[u8; 32], text: &str) -> String {
    let signature = SigningKey::from_bytes(secret_key).sign(text.as_bytes());
    encode_lowercase_hex(&signature.to_bytes())
}

pub fn verify_signed_message(public_key_hex: &str, message: &str, signature_hex: &str) -> bool {
    let Some(public_key_bytes) = decode_hex_array::<32>(public_key_hex) else {
        return false;
    };
    let Some(signature_bytes) = decode_hex_array::<64>(signature_hex) else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&public_key_bytes) else {
        return false;
    };

    verifying_key
        .verify_strict(message.as_bytes(), &Signature::from_bytes(&signature_bytes))
        .is_ok()
}

pub fn derive_public_key(secret_key: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(secret_key)
        .verifying_key()
        .to_bytes()
}

pub fn generate_signing_key() -> GeneratedSigningKey {
    let secret_key = generate_random_bytes::<32>();
    let public_key = derive_public_key(&secret_key);
    let kid = derive_executor_key_id(KEY_TYPE_SSH_ED25519, &encode_lowercase_hex(&public_key));
    GeneratedSigningKey {
        kid,
        secret_key,
        public_key,
    }
}

// The executor key is the action credential. The manifest names its type with the OpenSSH key-type
// name; the material is 32 raw bytes, written as lowercase hex or as the base64 OpenSSH blob. The key id is derived from
// the material, so the same key always has the same id, on every server and after every reload.
pub fn parse_executor_key(text: &str) -> Result<ParsedExecutorKey, String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("the key is empty".to_string());
    }
    let Some((named_type, material)) = trimmed.split_once(':') else {
        return Err(format!(
            "the key {trimmed:?} must name its type; a key is \"<type>:<material>\", for example \"ssh-ed25519:<64 hex>\""
        ));
    };
    if material.chars().any(char::is_whitespace) {
        return Err(format!(
            "the key {trimmed:?} carries a trailing note; a key is \"<type>:<material>\" with no note, and a note belongs in a TOML comment"
        ));
    }
    let key_type = normalize_executor_key_type(named_type)?;
    let material = material.trim();
    let public_key = match key_type.as_str() {
        KEY_TYPE_SSH_ED25519 => encode_lowercase_hex(&decode_executor_key_material(material)?),
        crate::p384::KEY_TYPE_NISTP384 => crate::p384::parse_p384_public_key(material)?,
        crate::hybrid::KEY_TYPE_HYBRID => {
            let (p384_public_key, mldsa_public_key) =
                crate::hybrid::parse_hybrid_public_key(material)?;
            crate::hybrid::compose_hybrid_public_key(&p384_public_key, &mldsa_public_key)
        }
        crate::slhdsa::KEY_TYPE_SLH_DSA_128S | crate::slhdsa::KEY_TYPE_SLH_DSA_256S => {
            crate::slhdsa::parse_slh_dsa_public_key(&key_type, material)?
        }
        _ => return Err(format!("the key type {key_type:?} is not supported")),
    };
    Ok(ParsedExecutorKey {
        key_type,
        public_key,
    })
}

fn normalize_executor_key_type(text: &str) -> Result<String, String> {
    let key_type = text.trim().to_ascii_lowercase();
    if key_type == KEY_TYPE_SSH_ED25519 || key_type == KEY_TYPE_ED25519_ALIAS {
        return Ok(KEY_TYPE_SSH_ED25519.to_string());
    }
    if key_type == crate::p384::KEY_TYPE_NISTP384 {
        return Ok(crate::p384::KEY_TYPE_NISTP384.to_string());
    }
    if key_type == crate::hybrid::KEY_TYPE_HYBRID {
        return Ok(crate::hybrid::KEY_TYPE_HYBRID.to_string());
    }
    if crate::slhdsa::is_slh_dsa_key_type(&key_type) {
        return Ok(key_type);
    }
    Err(format!(
        "the key type {key_type:?} is not supported; use one of: {}",
        SUPPORTED_EXECUTOR_KEY_TYPES.join(", ")
    ))
}

fn decode_executor_key_material(material: &str) -> Result<[u8; 32], String> {
    if material.len() == 64 {
        return decode_hex_array::<32>(material)
            .ok_or_else(|| "the executor key is not 64 lowercase hex characters".to_string());
    }

    let decoded = decode_base64url(material)
        .ok_or_else(|| "the executor key is neither 64 hex characters nor base64".to_string())?;
    if decoded.len() == 32 {
        return decoded
            .try_into()
            .map_err(|_| "the executor key is not 32 bytes".to_string());
    }
    parse_openssh_ed25519_blob(&decoded)
}

fn parse_openssh_ed25519_blob(blob: &[u8]) -> Result<[u8; 32], String> {
    let mut offset = 0;
    let algorithm = read_openssh_string(blob, &mut offset)?;
    if algorithm != OPENSSH_ED25519_BLOB_ALGORITHM {
        return Err("the OpenSSH key is not an ssh-ed25519 key".to_string());
    }
    let key = read_openssh_string(blob, &mut offset)?;
    if offset != blob.len() || key.len() != 32 {
        return Err("the OpenSSH ssh-ed25519 key is malformed".to_string());
    }
    key.try_into()
        .map_err(|_| "the OpenSSH ssh-ed25519 key is malformed".to_string())
}

pub(crate) fn read_openssh_string<'blob>(
    blob: &'blob [u8],
    offset: &mut usize,
) -> Result<&'blob [u8], String> {
    let length_bytes = blob
        .get(*offset..*offset + 4)
        .ok_or_else(|| "the OpenSSH key is truncated".to_string())?;
    let length = u32::from_be_bytes(length_bytes.try_into().expect("four bytes")) as usize;
    *offset += 4;
    let value = blob
        .get(*offset..*offset + length)
        .ok_or_else(|| "the OpenSSH key is truncated".to_string())?;
    *offset += length;
    Ok(value)
}

pub fn derive_executor_key_id(key_type: &str, public_key: &str) -> String {
    let digest = compute_sha256_hex(format!("{key_type}:{public_key}").as_bytes());
    format!("k-{}", &digest[..EXECUTOR_KEY_ID_HEX_CHARACTERS])
}

// The signed policy file lists an executor by its key alone, so its id is a handle derived from the key
// id: "k" and the kid's first seven hex digits ("k-210b088cc8512370" is executor "k210b088"), which the name rule accepts.
pub fn derive_executor_handle(kid: &str) -> String {
    let hex = kid
        .strip_prefix("k-")
        .expect("a kid is derived as k- and hex");
    format!("k{}", &hex[..MAXIMUM_SIGNED_NAME_CHARACTERS - 1])
}

// *SECURITY*  -  The executor signs the action with its own key. The message binds the key to the account, the actor,
// the executor, the exact body hash, the nonce and the timestamp, so none of them can be swapped after signing.
pub fn compose_action_message(fields: &ActionSignedFields) -> String {
    assert_signed_name_is_clean("account name", fields.account_name);
    assert_signed_name_is_clean("actor id", fields.actor_id);
    assert_signed_name_is_clean("executor id", fields.executor_id);
    format!(
        "{SIGNED_MESSAGE_DOMAIN}|{}|action|{}|{}|{}|{}|{}|{}",
        fields.account_name,
        fields.actor_id,
        fields.executor_id,
        fields.kid,
        fields.sha256,
        fields.nonce,
        fields.timestamp_unix_seconds
    )
}

pub fn sign_action(secret_key: &[u8; 32], fields: &ActionSignedFields) -> String {
    sign_text(secret_key, &compose_action_message(fields))
}

pub fn verify_action_signature(
    public_key_hex: &str,
    fields: &ActionSignedFields,
    signature_hex: &str,
) -> bool {
    verify_signed_message(
        public_key_hex,
        &compose_action_message(fields),
        signature_hex,
    )
}

// The action path dispatches on the type the signed policy file or the enrollment stored: SLH-DSA by default,
// the hybrid, which requires both halves, P-384, or Ed25519 for an opt-in key.
pub fn verify_action_signature_for_key_type(
    key_type: &str,
    public_key: &str,
    fields: &ActionSignedFields,
    signature: &str,
) -> bool {
    verify_signed_for_key_type(
        key_type,
        public_key,
        &compose_action_message(fields),
        signature,
    )
}

pub fn verify_poll_signature_for_key_type(
    key_type: &str,
    public_key: &str,
    fields: &PollSignedFields,
    signature: &str,
) -> bool {
    verify_signed_for_key_type(
        key_type,
        public_key,
        &compose_poll_message(fields),
        signature,
    )
}

fn verify_signed_for_key_type(
    key_type: &str,
    public_key: &str,
    message: &str,
    signature: &str,
) -> bool {
    match key_type {
        KEY_TYPE_SSH_ED25519 => verify_signed_message(public_key, message, signature),
        crate::p384::KEY_TYPE_NISTP384 => {
            crate::p384::verify_p384_text(public_key, message.as_bytes(), signature)
        }
        crate::hybrid::KEY_TYPE_HYBRID => {
            crate::hybrid::verify_hybrid(public_key, message.as_bytes(), signature)
        }
        crate::slhdsa::KEY_TYPE_SLH_DSA_128S | crate::slhdsa::KEY_TYPE_SLH_DSA_256S => {
            crate::slhdsa::verify_slh_dsa(key_type, public_key, message.as_bytes(), signature)
        }
        _ => false,
    }
}

// A key gate0's own code holds and signs with, kept as bytes the database can seal: an SLH-DSA secret in its text form,
// or the hybrid's JSON.
pub struct GeneratedStoredKey {
    pub key_type: String,
    pub public_key: String,
    pub kid: String,
    pub stored_secret: Vec<u8>,
}

pub fn generate_stored_key(key_type: &str) -> Result<GeneratedStoredKey, String> {
    if key_type == crate::hybrid::KEY_TYPE_HYBRID {
        let generated = crate::hybrid::generate_hybrid_key();
        return Ok(GeneratedStoredKey {
            key_type: key_type.to_string(),
            stored_secret: crate::hybrid::encode_hybrid_secret(&generated.secret_key),
            public_key: generated.public_key,
            kid: generated.kid,
        });
    }
    let generated = crate::slhdsa::generate_slh_dsa_key(key_type).map_err(|_| {
        format!(
            "gate0 cannot hold a {key_type:?} key; use {}, {} or {}",
            crate::slhdsa::KEY_TYPE_SLH_DSA_128S,
            crate::slhdsa::KEY_TYPE_SLH_DSA_256S,
            crate::hybrid::KEY_TYPE_HYBRID
        )
    })?;
    Ok(GeneratedStoredKey {
        key_type: generated.key_type.to_string(),
        stored_secret: generated.stored_secret.into_bytes(),
        public_key: generated.public_key,
        kid: generated.kid,
    })
}

// *SECURITY*  -  The stored secret must be of the type the caller names, so a key can never sign under another type's rules.
pub fn sign_with_stored_secret(
    key_type: &str,
    stored_secret: &[u8],
    line: &[u8],
) -> Result<String, String> {
    match key_type {
        crate::hybrid::KEY_TYPE_HYBRID => crate::hybrid::sign_stored_hybrid(stored_secret, line),
        crate::slhdsa::KEY_TYPE_SLH_DSA_128S | crate::slhdsa::KEY_TYPE_SLH_DSA_256S => {
            let text = std::str::from_utf8(stored_secret)
                .map_err(|_| "the stored SLH-DSA secret is not text".to_string())?;
            let (stored_type, _) = crate::slhdsa::read_slh_dsa_secret(text)?;
            if stored_type != key_type {
                return Err(format!(
                    "the stored secret is {stored_type}, not {key_type}"
                ));
            }
            crate::slhdsa::sign_slh_dsa(text, line)
        }
        other => Err(format!("gate0 holds no {other:?} secret to sign with")),
    }
}

// SLH-DSA takes about a fifth of a second to sign, so an async caller signs on a blocking thread and never stalls the
// runtime's other requests.
pub async fn sign_with_stored_secret_on_blocking_thread(
    key_type: String,
    stored_secret: Vec<u8>,
    line: String,
) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        sign_with_stored_secret(&key_type, &stored_secret, line.as_bytes())
    })
    .await
    .map_err(|error| format!("the signing task failed: {error}"))?
}

// The body of a signed request: the executor's signature, a newline, then the action's exact JSON (nothing, for a poll).
pub fn compose_signed_body(signature: &str, action: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(signature.len() + 1 + action.len());
    body.extend_from_slice(signature.as_bytes());
    body.push(b'\n');
    body.extend_from_slice(action);
    body
}

// A caller that cannot hold the action request open may poll. The poll is signed with the same executor key, over the
// action's identity, so a key can read only its own account's decisions.
pub fn compose_poll_message(fields: &PollSignedFields) -> String {
    assert_signed_name_is_clean("account name", fields.account_name);
    assert_signed_name_is_clean("actor id", fields.actor_id);
    assert_signed_name_is_clean("executor id", fields.executor_id);
    format!(
        "{SIGNED_MESSAGE_DOMAIN}|{}|poll|{}|{}|{}|{}|{}",
        fields.account_name,
        fields.actor_id,
        fields.executor_id,
        fields.kid,
        fields.sha256,
        fields.nonce
    )
}

pub fn verify_poll_signature(
    public_key_hex: &str,
    fields: &PollSignedFields,
    signature_hex: &str,
) -> bool {
    verify_signed_message(public_key_hex, &compose_poll_message(fields), signature_hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC8032_TEST1_SECRET_KEY: &str =
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const RFC8032_TEST1_PUBLIC_KEY: &str =
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const RFC8032_TEST1_SIGNATURE: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    const VECTOR_SHA256: &str = "60b35093aa96b9387c3157f515f5f2db30034d78401814f6b205ea59357589d1";
    const VECTOR_NONCE: &str = "00112233445566778899aabbccddeeff";
    const VECTOR_ACCOUNT_NAME: &str = "acme";
    const VECTOR_SIGNATURE: &str = "8242210254e8979e6adf504d454273ef49136007be75147d815d98d9385a8ab402997666f0d68dff9f62be67722bf2bce0dcf295e6eefe36e926070c274fc307";
    const ACTION_VECTOR_SIGNATURE: &str = "a4336b30e4e75ad8dad64e7c92274fa8e4f63517756505c105619a7be40442ce9e0a18eb59fe03fea7ee11e8c4fce59031c2ab9e616d7e7bc5063050876e2202";
    const POLICY_VECTOR_SIGNATURE: &str = "c5d237db5ed495f953c2a49c828330067b6696efe64fe063597a3802a32b7e566ba8a6a4fda67c21afea2948d1dd1bef4e0f7dc39682a1459228f89189a3510a";
    const POLL_VECTOR_SIGNATURE: &str = "2677641045b464dff8881ce360dd87c48beac17df509ca5bc7102cafe2943ca0ce4fe3d596c59a977357bbf5c0ae0eb772c4f9bdb3bff61b84a5c48b8cbfca08";
    const APPROVAL_VECTOR_BODY: &[u8] = br#"{"args":{"sql":"DROP TABLE users;"},"nonce":"00112233445566778899aabbccddeeff","timestamp":1764099990,"tool":"db.run_sql"}"#;
    const APPROVAL_VECTOR_SIGNATURE: &str = "c69a3f2bc200796db17b41baa3f52773fe77a0ea9a91c9a661d6b08d49e26228272321002d55e733cc52bb8ed59c6c0ce33aaf44274fcea123f0f5696bffca05";
    const CLAIM_VECTOR_SIGNATURE: &str = "00ba39a2488c861bfd12c7449a876f0867d8de78cd7d3bd3e07ac4e90456f3ab748c90f23655a1dc8262f28c9a8c0acd1f78437b3c56631fb431a4ae5920de05";

    fn build_vector_fields() -> SignedFields<'static> {
        SignedFields {
            tool_name: "db.query",
            sha256: VECTOR_SHA256,
            expires_unix_seconds: 1764100000,
            account_name: VECTOR_ACCOUNT_NAME,
        }
    }

    #[test]
    fn library_matches_rfc8032_test_1() {
        let secret_key =
            decode_hex_array::<32>(RFC8032_TEST1_SECRET_KEY).expect("the RFC key is valid hex");
        let public_key = SigningKey::from_bytes(&secret_key)
            .verifying_key()
            .to_bytes();
        assert_eq!(
            encode_lowercase_hex(&public_key),
            RFC8032_TEST1_PUBLIC_KEY,
            "the public key must match RFC 8032 test 1"
        );
        assert!(
            verify_signed_message(RFC8032_TEST1_PUBLIC_KEY, "", RFC8032_TEST1_SIGNATURE),
            "the RFC 8032 test 1 signature over the empty message must verify"
        );
    }

    #[test]
    fn signed_message_layout_and_vector_are_stable() {
        let fields = build_vector_fields();
        let expected_message = format!(
            "gate0 APPROVE db.query (0x{VECTOR_SHA256}) until 2025-11-25 19:46:40 UTC [acme]"
        );
        assert_eq!(
            compose_signed_message(&fields),
            expected_message,
            "the signed layout is a published contract"
        );

        let secret_key =
            decode_hex_array::<32>(RFC8032_TEST1_SECRET_KEY).expect("the RFC key is valid hex");
        let signature = sign_fields(&secret_key, &fields);
        assert_eq!(
            signature, VECTOR_SIGNATURE,
            "the published test vector signature must not change"
        );
        assert!(
            verify_signed_message(RFC8032_TEST1_PUBLIC_KEY, &expected_message, &signature),
            "the vector must verify"
        );
    }

    fn build_policy_line_fields(
        version: u64,
        new_owner: Option<&'static str>,
    ) -> PolicyLineFields<'static> {
        PolicyLineFields {
            account_name: VECTOR_ACCOUNT_NAME,
            version,
            file_sha256: VECTOR_SHA256,
            new_owner_kid: new_owner,
        }
    }

    #[test]
    fn policy_message_layout_and_vector_are_stable() {
        let created = compose_policy_message(&build_policy_line_fields(1, None));
        assert_eq!(
            created,
            format!("gate0 CREATE ACCOUNT (acme): [*CHECK* 0x{VECTOR_SHA256}] policy.toml v1"),
            "the owner's first line is a published contract"
        );
        let secret_key =
            decode_hex_array::<32>(RFC8032_TEST1_SECRET_KEY).expect("the RFC key is valid hex");
        assert_eq!(
            sign_text(&secret_key, &created),
            POLICY_VECTOR_SIGNATURE,
            "the published policy vector signature must not change"
        );
        assert!(
            verify_signed_message(RFC8032_TEST1_PUBLIC_KEY, &created, POLICY_VECTOR_SIGNATURE),
            "the policy vector must verify"
        );

        let updated = compose_policy_message(&build_policy_line_fields(7, None));
        assert_eq!(
            updated,
            format!("gate0 UPDATE ACCOUNT (acme): [*CHECK* 0x{VECTOR_SHA256}] policy.toml v7"),
            "every later version updates the account"
        );
        let handed_over =
            compose_policy_message(&build_policy_line_fields(8, Some("k-210b088cc8512370")));
        assert_eq!(
            handed_over,
            format!(
                "gate0 UPDATE ACCOUNT (acme): [*NEW OWNER* k-210b088cc8512370] [*CHECK* 0x{VECTOR_SHA256}] policy.toml v8"
            ),
            "a handover names the new owner's kid before the hash"
        );
        for other in [
            updated,
            handed_over,
            compose_policy_message(&build_policy_line_fields(2, None)),
        ] {
            assert!(
                !verify_signed_message(RFC8032_TEST1_PUBLIC_KEY, &other, POLICY_VECTOR_SIGNATURE),
                "another version or a handover must not verify: {other}"
            );
        }
        for refused in [
            "bip322:bc1q x",
            "ssh-ed25519:ab]",
            "",
            "bip322:bc1q\u{200B}",
        ] {
            assert!(
                validate_owner_key_text(refused).is_err(),
                "the owner key {refused:?} must not reach the owner's line"
            );
        }
    }

    fn build_approval_line_fields(
        body: &'static [u8],
        line_characters: usize,
    ) -> ApprovalLineFields<'static> {
        ApprovalLineFields {
            account_name: VECTOR_ACCOUNT_NAME,
            actor_id: "support",
            tool_name: "db.run_sql",
            body,
            expires_unix_seconds: 1764100105,
            line_characters,
        }
    }

    #[test]
    fn approval_line_layout_and_vector_are_stable() {
        let line = compose_approval_line(&build_approval_line_fields(
            APPROVAL_VECTOR_BODY,
            DEFAULT_APPROVAL_LINE_CHARACTERS,
        ))
        .expect("the vector body has arguments");
        assert_eq!(
            line,
            r#"gate0 APPROVE until 2025-11-25 19:48:25 UTC (acme/support): [*CHECK* 0xe58900b63358b70f53f5a0e11c7d9c5e81bf9c596dcf9bf3d8689b7bd8f7083c] db.run_sql {"sql":"DROP TABLE users;"}"#,
            "the approval line is a published contract"
        );
        let secret_key =
            decode_hex_array::<32>(RFC8032_TEST1_SECRET_KEY).expect("the RFC key is valid hex");
        assert_eq!(
            sign_text(&secret_key, &line),
            APPROVAL_VECTOR_SIGNATURE,
            "the published approval vector signature must not change"
        );

        let other_actor = ApprovalLineFields {
            actor_id: "billing",
            ..build_approval_line_fields(APPROVAL_VECTOR_BODY, DEFAULT_APPROVAL_LINE_CHARACTERS)
        };
        let later_deadline = ApprovalLineFields {
            expires_unix_seconds: 1764100106,
            ..build_approval_line_fields(APPROVAL_VECTOR_BODY, DEFAULT_APPROVAL_LINE_CHARACTERS)
        };
        let other_tool = ApprovalLineFields {
            tool_name: "db.query",
            ..build_approval_line_fields(APPROVAL_VECTOR_BODY, DEFAULT_APPROVAL_LINE_CHARACTERS)
        };
        let other_account = ApprovalLineFields {
            account_name: "acme2",
            ..build_approval_line_fields(APPROVAL_VECTOR_BODY, DEFAULT_APPROVAL_LINE_CHARACTERS)
        };
        // *SECURITY*  -  The same tool and arguments in the same second, sent with another nonce, is another body: an approval
        // of one never verifies for the other, whichever executor sent it.
        let other_nonce = ApprovalLineFields {
            body: br#"{"args":{"sql":"DROP TABLE users;"},"nonce":"ffeeddccbbaa99887766554433221100","timestamp":1764099990,"tool":"db.run_sql"}"#,
            ..build_approval_line_fields(APPROVAL_VECTOR_BODY, DEFAULT_APPROVAL_LINE_CHARACTERS)
        };
        for tampered in [
            other_actor,
            later_deadline,
            other_tool,
            other_account,
            other_nonce,
        ] {
            let tampered_line =
                compose_approval_line(&tampered).expect("the vector body has arguments");
            assert!(
                !verify_signed_message(
                    RFC8032_TEST1_PUBLIC_KEY,
                    &tampered_line,
                    APPROVAL_VECTOR_SIGNATURE
                ),
                "another actor, deadline, tool, account or body must not verify: {tampered_line}"
            );
        }
    }

    #[test]
    fn a_long_approval_is_cut_to_the_limit_behind_the_hash() {
        let body = format!(
            r#"{{"args":{{"body":"{}","to":"attacker@evil.example"}},"nonce":"{VECTOR_NONCE}","timestamp":1764099990,"tool":"email.send"}}"#,
            "Hi Carol, the invoice has been re-sent. ".repeat(40)
        );
        let body: &'static [u8] = Box::leak(body.into_bytes().into_boxed_slice());
        for line_characters in [
            MINIMUM_APPROVAL_LINE_CHARACTERS,
            400,
            MAXIMUM_APPROVAL_LINE_CHARACTERS,
        ] {
            let fields = ApprovalLineFields {
                tool_name: "email.send",
                ..build_approval_line_fields(body, line_characters)
            };
            let line = compose_approval_line(&fields).expect("the body has arguments");
            assert_eq!(
                line.len(),
                line_characters,
                "a cut line is exactly the owner's limit"
            );
            assert!(
                line.ends_with("...[TRUNCATED]"),
                "a cut line ends with the marker: {line}"
            );
            let expected_head = format!(
                "gate0 APPROVE until 2025-11-25 19:48:25 UTC (acme/support): [*CHECK* 0x{}] email.send {{\"body\":\"Hi Carol",
                compute_sha256_hex(body)
            );
            assert!(
                line.starts_with(&expected_head),
                "the warning and the hash come right after the colon, before the tool: {line}"
            );
        }

        let longest_tool = "t".repeat(MAXIMUM_TOOL_NAME_CHARACTERS);
        let longest = ApprovalLineFields {
            account_name: "abcdefgh",
            actor_id: "klmnopqr",
            tool_name: &longest_tool,
            ..build_approval_line_fields(body, MINIMUM_APPROVAL_LINE_CHARACTERS)
        };
        let line = compose_approval_line(&longest).expect("the body has arguments");
        assert!(
            line.contains(&format!("] {longest_tool} {{\"body")),
            "at the longest names the minimum still shows the whole tool and the start of the arguments: {line}"
        );
    }

    #[test]
    fn the_arguments_are_the_body_s_own_bytes() {
        let line_of = |body: &'static str| {
            compose_approval_line(&build_approval_line_fields(
                body.as_bytes(),
                DEFAULT_APPROVAL_LINE_CHARACTERS,
            ))
        };
        let large = line_of(r#"{"nonce":"n","context":"before args","args":{"customer_id":1234567890123456789,"amount":49.90},"tool":"db.run_sql"}"#).expect("args need not come first");
        assert!(
            large.ends_with(r#"db.run_sql {"customer_id":1234567890123456789,"amount":49.90}"#),
            "numbers stay exactly as sent: {large}"
        );
        let spaced =
            line_of("{ \"args\" : { \"note\" : \"caf\u{e9}\\n\" } , \"tool\" : \"db.run_sql\" }")
                .expect("whitespace between members is allowed");
        assert!(
            spaced.ends_with(r#"db.run_sql { "note" : "caf\xc3\xa9\n" }"#),
            "a byte outside printable ASCII is written \\xNN, a JSON escape stays: {spaced}"
        );
        let repeated =
            line_of(r#"{"args":{"sql":"SELECT 1","sql":"DROP TABLE users"},"tool":"db.run_sql"}"#)
                .expect("a repeated key inside the arguments is shown");
        assert!(
            repeated.ends_with(r#"{"sql":"SELECT 1","sql":"DROP TABLE users"}"#),
            "both copies of a repeated argument must be on the screen: {repeated}"
        );

        for refused in [
            r#"{"args":{"sql":"SELECT 1"},"args":{"sql":"DROP TABLE users"}}"#,
            r#"{"args":{"sql":"DROP"},"args":{}}"#,
            r#"{"tool":"db.run_sql"}"#,
            r#"["args"]"#,
            r#"{"args":{"sql":"x"}} trailing"#,
            r#"{"args":{"sql":"x""#,
        ] {
            assert!(
                line_of(refused).is_err(),
                "the body {refused} must not produce an approval line"
            );
        }
    }

    #[test]
    fn claim_message_layout_and_vector_are_stable() {
        let message = compose_claim_message(
            VECTOR_ACCOUNT_NAME,
            KEY_TYPE_SSH_ED25519,
            "pending-token_01",
        );
        assert_eq!(
            message, "gate0 CLAIM KEY (acme): ssh-ed25519 pending-token_01",
            "the claim line is a published contract"
        );
        let secret_key =
            decode_hex_array::<32>(RFC8032_TEST1_SECRET_KEY).expect("the RFC key is valid hex");
        assert_eq!(
            sign_text(&secret_key, &message),
            CLAIM_VECTOR_SIGNATURE,
            "the published claim vector signature must not change"
        );
        assert!(
            validate_pending_token("token|with bar").is_err(),
            "a token with a delimiter must be refused"
        );
    }

    #[test]
    fn tampering_with_any_field_breaks_verification() {
        let generated = generate_signing_key();
        let public_key_hex = encode_lowercase_hex(&generated.public_key);
        let fields = build_vector_fields();
        let signature = sign_fields(&generated.secret_key, &fields);
        let original_message = compose_signed_message(&fields);
        assert!(
            verify_signed_message(&public_key_hex, &original_message, &signature),
            "an untouched message must verify"
        );

        let other_tool = SignedFields {
            tool_name: "db.drop",
            ..build_vector_fields()
        };
        let other_account = SignedFields {
            account_name: "acme2",
            ..build_vector_fields()
        };
        let later_expiry = SignedFields {
            expires_unix_seconds: 1764100001,
            ..build_vector_fields()
        };
        let other_body = SignedFields {
            sha256: "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
            ..build_vector_fields()
        };
        for tampered in [other_tool, other_account, later_expiry, other_body] {
            let tampered_message = compose_signed_message(&tampered);
            assert!(
                !verify_signed_message(&public_key_hex, &tampered_message, &signature),
                "a tampered message must not verify: {tampered_message}"
            );
        }
    }

    fn build_action_vector_fields() -> ActionSignedFields<'static> {
        ActionSignedFields {
            account_name: VECTOR_ACCOUNT_NAME,
            actor_id: "support",
            executor_id: "proxy1",
            kid: "k-0123456789abcdef",
            sha256: VECTOR_SHA256,
            nonce: VECTOR_NONCE,
            timestamp_unix_seconds: 1764099990,
        }
    }

    #[test]
    fn action_envelope_layout_and_vector_are_stable() {
        let fields = build_action_vector_fields();
        let expected_message = format!(
            "gate0-v1|acme|action|support|proxy1|k-0123456789abcdef|{VECTOR_SHA256}|{VECTOR_NONCE}|1764099990"
        );
        assert_eq!(
            compose_action_message(&fields),
            expected_message,
            "the action envelope is a published contract"
        );

        let secret_key =
            decode_hex_array::<32>(RFC8032_TEST1_SECRET_KEY).expect("the RFC key is valid hex");
        let signature = sign_action(&secret_key, &fields);
        assert_eq!(
            signature, ACTION_VECTOR_SIGNATURE,
            "the published action vector signature must not change"
        );
        assert!(
            verify_action_signature(RFC8032_TEST1_PUBLIC_KEY, &fields, &signature),
            "the action signature must verify"
        );

        let other_actor = ActionSignedFields {
            actor_id: "admin",
            ..build_action_vector_fields()
        };
        let other_executor = ActionSignedFields {
            executor_id: "proxy2",
            ..build_action_vector_fields()
        };
        let later_timestamp = ActionSignedFields {
            timestamp_unix_seconds: 1764099991,
            ..build_action_vector_fields()
        };
        let other_nonce = ActionSignedFields {
            nonce: "ffeeddccbbaa99887766554433221100",
            ..build_action_vector_fields()
        };
        let other_kid = ActionSignedFields {
            kid: "k-fedcba9876543210",
            ..build_action_vector_fields()
        };
        let other_account = ActionSignedFields {
            account_name: "acme2",
            ..build_action_vector_fields()
        };
        for tampered in [
            other_actor,
            other_executor,
            later_timestamp,
            other_nonce,
            other_kid,
            other_account,
        ] {
            assert!(
                !verify_action_signature(RFC8032_TEST1_PUBLIC_KEY, &tampered, &signature),
                "a tampered action must not verify: {}",
                compose_action_message(&tampered)
            );
        }
    }

    #[test]
    fn poll_envelope_layout_and_vector_are_stable() {
        let fields = PollSignedFields {
            account_name: VECTOR_ACCOUNT_NAME,
            actor_id: "support",
            executor_id: "proxy1",
            kid: "k-0123456789abcdef",
            sha256: VECTOR_SHA256,
            nonce: VECTOR_NONCE,
        };
        assert_eq!(
            compose_poll_message(&fields),
            format!(
                "gate0-v1|acme|poll|support|proxy1|k-0123456789abcdef|{VECTOR_SHA256}|{VECTOR_NONCE}"
            ),
            "the poll envelope must redact nothing"
        );

        let secret_key =
            decode_hex_array::<32>(RFC8032_TEST1_SECRET_KEY).expect("the RFC key is valid hex");
        assert_eq!(
            sign_text(&secret_key, &compose_poll_message(&fields)),
            POLL_VECTOR_SIGNATURE,
            "the published poll vector signature must not change"
        );
    }

    #[test]
    fn a_name_with_a_delimiter_or_a_control_character_is_refused() {
        for refused in [
            "acme|allow",
            "acme\n",
            "",
            " acme",
            "acme ",
            "Acme Corp",
            "proxy-1",
            "v1.actor",
            "1acme",
            "_acme",
            "acme\u{202E}",
            "ac\u{200B}me",
            "équipe",
            "аcme",
            "acme[eu]",
        ] {
            assert!(
                validate_signed_name("actor id", refused).is_err(),
                "the name {refused:?} must be refused before it can enter a signed message"
            );
        }
        assert!(
            validate_signed_name("actor id", &"a".repeat(MAXIMUM_SIGNED_NAME_CHARACTERS + 1))
                .is_err(),
            "a name longer than 8 characters must be refused"
        );
        for accepted in ["a", "acme", "Acme", "proxy1", "sup_v2", "abcdefgh"] {
            assert!(
                validate_signed_name("actor id", accepted).is_ok(),
                "the handle {accepted:?} must be accepted"
            );
        }
    }

    #[test]
    fn a_tool_name_is_one_printable_ascii_word() {
        for refused in [
            "",
            "email send",
            "email.send|account",
            "email.send\n",
            "emaіl.send",
            "email.send\u{200B}",
            "fs/read",
            "create-issue",
            "db.query(1)",
            "tickets:update",
        ] {
            assert!(
                validate_tool_name(refused).is_err(),
                "the tool name {refused:?} must be refused before it can enter a signed decision"
            );
        }
        assert!(
            validate_tool_name(&"a".repeat(MAXIMUM_TOOL_NAME_CHARACTERS + 1)).is_err(),
            "a tool name longer than 64 characters must be refused"
        );
        for accepted in [
            "email.send",
            "db.query",
            "github__create_issue",
            "Tickets.Update2",
        ] {
            assert!(
                validate_tool_name(accepted).is_ok(),
                "the tool name {accepted:?} must be accepted"
            );
        }
        assert_eq!(
            convert_to_tool_name("github-create-issue"),
            "github_create_issue",
            "a hyphen becomes an underscore"
        );
        assert_eq!(
            convert_to_tool_name("fs/read file:é"),
            "fs_read_file__",
            "every other character becomes one underscore"
        );
    }

    #[test]
    fn an_account_name_that_is_a_verb_is_refused() {
        for reserved in ["action", "poll", "POLL"] {
            assert!(
                validate_account_name(reserved).is_err(),
                "the account name {reserved:?} would read as a verb after gate0-v1|"
            );
        }
        assert!(
            validate_account_name("acme").is_ok(),
            "an ordinary account name must be accepted"
        );
        assert!(
            validate_account_name("acme|allow").is_err(),
            "an account name with the delimiter must be refused"
        );
        assert!(
            validate_account_name("pollster").is_ok(),
            "a name that only starts with a reserved word is an ordinary name"
        );
    }

    #[test]
    #[should_panic(expected = "must be validated before it enters a signed message")]
    fn an_unvalidated_name_never_reaches_the_signed_bytes() {
        let fields = ActionSignedFields {
            actor_id: "support|proxy2",
            ..build_action_vector_fields()
        };
        compose_action_message(&fields);
    }

    #[test]
    fn an_executor_key_parses_from_hex_base64_and_openssh() {
        let secret_key =
            decode_hex_array::<32>(RFC8032_TEST1_SECRET_KEY).expect("the RFC key is valid hex");
        let public_key = derive_public_key(&secret_key);
        let public_hex = encode_lowercase_hex(&public_key);

        let from_hex = parse_executor_key(&format!("ssh-ed25519:{public_hex}"))
            .expect("a typed hex key must parse");
        assert_eq!(
            (from_hex.key_type.as_str(), from_hex.public_key.as_str()),
            ("ssh-ed25519", public_hex.as_str()),
            "the typed hex key must keep its type and material"
        );

        let from_alias = parse_executor_key(&format!("ed25519:{public_hex}"))
            .expect("the short alias must parse");
        assert_eq!(
            from_alias.key_type, "ssh-ed25519",
            "the short alias must normalize to the OpenSSH name"
        );

        let from_base64 = parse_executor_key(&format!(
            "ssh-ed25519:{}",
            crate::util::encode_base64(&public_key)
        ))
        .expect("a base64 key must parse");
        assert_eq!(
            from_base64.public_key, public_hex,
            "base64 and hex must name the same key"
        );

        let mut blob = Vec::new();
        blob.extend_from_slice(&(OPENSSH_ED25519_BLOB_ALGORITHM.len() as u32).to_be_bytes());
        blob.extend_from_slice(OPENSSH_ED25519_BLOB_ALGORITHM);
        blob.extend_from_slice(&(32u32).to_be_bytes());
        blob.extend_from_slice(&public_key);
        let from_openssh = parse_executor_key(&format!(
            "ssh-ed25519:{}",
            crate::util::encode_base64(&blob)
        ))
        .expect("an OpenSSH blob must parse");
        assert_eq!(
            from_openssh.public_key, public_hex,
            "the OpenSSH blob must yield the same key"
        );

        let kid = derive_executor_key_id(&from_hex.key_type, &from_hex.public_key);
        assert_eq!(
            kid,
            derive_executor_key_id(&from_base64.key_type, &from_base64.public_key),
            "the same key material must have the same kid"
        );
        assert_eq!(kid.len(), 18, "the kid is k- plus 16 hex characters");
        let handle = derive_executor_handle(&kid);
        assert_eq!(
            handle,
            format!("k{}", &kid[2..9]),
            "the executor id is k and the kid's first seven hex digits"
        );
        assert!(
            validate_signed_name("executor id", &handle).is_ok(),
            "the derived executor id must pass the name rule"
        );
    }

    #[test]
    fn an_unsupported_executor_key_type_fails_closed() {
        let error = parse_executor_key("rsa:00").expect_err("an unknown key type must fail");
        assert!(
            error.contains("not supported"),
            "the error must name the unsupported type: {error}"
        );
    }

    #[test]
    fn a_hybrid_key_parses_and_its_approval_verifies() {
        let generated = crate::hybrid::generate_hybrid_key();
        let parsed = parse_operator_key(&format!(
            "{}:{}",
            crate::hybrid::KEY_TYPE_HYBRID,
            generated.public_key
        ))
        .expect("a hybrid operator key parses");
        assert_eq!(
            parsed.key_type,
            crate::hybrid::KEY_TYPE_HYBRID,
            "the hybrid type is kept"
        );
        assert_eq!(
            parsed.public_key, generated.public_key,
            "the material is kept canonically"
        );
        assert_eq!(
            derive_operator_key_id(&parsed.key_type, &parsed.public_key),
            generated.kid,
            "the kid is derived from the material"
        );

        let signature = crate::hybrid::sign_hybrid(&generated.secret_key, b"gate0 hybrid approval")
            .expect("the hybrid key signs");
        assert!(
            verify_operator_signature(
                &parsed.key_type,
                &parsed.public_key,
                "gate0 hybrid approval",
                &signature,
                None
            ),
            "both halves must verify through the one dispatch"
        );
        assert!(
            !verify_operator_signature(
                &parsed.key_type,
                &parsed.public_key,
                "another line",
                &signature,
                None
            ),
            "another line must be refused"
        );
    }

    #[test]
    fn a_p384_key_parses_and_its_approval_verifies() {
        let generated = crate::p384::generate_p384_key();
        let parsed = parse_operator_key(&format!(
            "{}:{}",
            crate::p384::KEY_TYPE_NISTP384,
            crate::p384::encode_p384_public_key(&generated.public_key)
        ))
        .expect("a P-384 operator key parses");
        assert_eq!(
            parsed.key_type,
            crate::p384::KEY_TYPE_NISTP384,
            "the P-384 type is kept"
        );

        let signature = encode_lowercase_hex(
            &crate::p384::sign_p384(&generated.secret_key_pkcs8, b"gate0 p384 approval")
                .expect("the P-384 key signs"),
        );
        assert!(
            verify_operator_signature(
                &parsed.key_type,
                &parsed.public_key,
                "gate0 p384 approval",
                &signature,
                None
            ),
            "the P-384 signature must verify through the one dispatch"
        );
        assert!(
            !verify_operator_signature(
                &parsed.key_type,
                &parsed.public_key,
                "another line",
                &signature,
                None
            ),
            "another line must be refused"
        );
    }
}
