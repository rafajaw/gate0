use crate::app::AppState;
use crate::backend::{HttpRequest, read_url_scheme_and_host, send_http_request_on_blocking_thread};
use crate::config::PushConfig;
use crate::crypto::{compose_associated_data, open, seal};
use crate::store::{Account, ActionRecord};
use crate::util::{decode_base64url, encode_base64url, read_unix_milliseconds, read_unix_seconds};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::json;
use std::time::Duration;

const VAPID_KEY_NAME: &str = "vapid";
const PURPOSE_VAPID_KEY: &str = "vapid_key";
const SERVER_LEVEL_ACCOUNT: i64 = 0;
const RECORD_SIZE: u32 = 4096;
pub const UNCOMPRESSED_P256_POINT_BYTES: usize = 65;
pub const AUTH_SECRET_BYTES: usize = 16;
const VAPID_VALIDITY_SECONDS: i64 = 12 * 3600;
const PUSH_TIME_TO_LIVE_SECONDS: &str = "300";
const PUSH_TIMEOUT: Duration = Duration::from_secs(10);
const LOOPBACK_HOSTS: [&str; 2] = ["127.0.0.1", "localhost"];

struct OutputLength(usize);

impl KeyType for OutputLength {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand_hkdf(salt: &[u8], input_key_material: &[u8], info: &[u8], output: &mut [u8]) {
    let pseudo_random_key = Salt::new(HKDF_SHA256, salt).extract(input_key_material);
    let info_parts = [info];
    let okm = pseudo_random_key
        .expand(&info_parts, OutputLength(output.len()))
        .expect("HKDF-SHA256 can expand to these lengths");
    okm.fill(output)
        .expect("the output length matches the requested length");
}

// RFC 8291 §3.3–3.4: the content-encryption key and nonce from the ECDH secret, the subscription's auth secret and the salt.
pub fn derive_content_keys(
    ecdh_secret: &[u8],
    auth_secret: &[u8],
    user_agent_public_key: &[u8],
    server_public_key: &[u8],
    salt: &[u8],
) -> ([u8; 16], [u8; 12]) {
    let mut key_info = b"WebPush: info\0".to_vec();
    key_info.extend_from_slice(user_agent_public_key);
    key_info.extend_from_slice(server_public_key);
    let mut input_key_material = [0u8; 32];
    expand_hkdf(auth_secret, ecdh_secret, &key_info, &mut input_key_material);

    let mut content_key = [0u8; 16];
    let mut nonce = [0u8; 12];
    expand_hkdf(
        salt,
        &input_key_material,
        b"Content-Encoding: aes128gcm\0",
        &mut content_key,
    );
    expand_hkdf(
        salt,
        &input_key_material,
        b"Content-Encoding: nonce\0",
        &mut nonce,
    );
    (content_key, nonce)
}

// RFC 8188 header: salt, record size, key id length and the server's ephemeral public key.
pub fn compose_content_header(salt: &[u8], server_public_key: &[u8]) -> Vec<u8> {
    let mut header = salt.to_vec();
    header.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    header.push(server_public_key.len() as u8);
    header.extend_from_slice(server_public_key);
    header
}

// *SECURITY*  -  Each push uses a fresh ephemeral key and salt, so the push service sees only ciphertext (RFC 8291).
pub fn encrypt_push_payload(
    user_agent_public_key: &[u8],
    auth_secret: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let random = SystemRandom::new();
    let ephemeral_key = EphemeralPrivateKey::generate(&ECDH_P256, &random)
        .map_err(|_| "cannot create an ephemeral key".to_string())?;
    let server_public_key = ephemeral_key
        .compute_public_key()
        .map_err(|_| "cannot compute the ephemeral public key".to_string())?
        .as_ref()
        .to_vec();
    let peer_key = UnparsedPublicKey::new(&ECDH_P256, user_agent_public_key);
    let ecdh_secret = agree_ephemeral(ephemeral_key, &peer_key, |shared| shared.to_vec())
        .map_err(|_| "the subscription's p256dh key is not a valid P-256 point".to_string())?;

    let mut salt = [0u8; 16];
    random
        .fill(&mut salt)
        .map_err(|_| "no randomness for the salt".to_string())?;
    let (content_key, nonce) = derive_content_keys(
        &ecdh_secret,
        auth_secret,
        user_agent_public_key,
        &server_public_key,
        &salt,
    );

    let mut record = payload.to_vec();
    record.push(2);
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_128_GCM, &content_key).expect("a 16-byte key fits AES-128-GCM"),
    );
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::empty(),
        &mut record,
    )
    .map_err(|_| "AES-GCM sealing failed".to_string())?;

    let mut body = compose_content_header(&salt, &server_public_key);
    body.extend_from_slice(&record);
    Ok(body)
}

fn sign_vapid_token(
    key_pair: &EcdsaKeyPair,
    audience: &str,
    subject: &str,
) -> Result<String, String> {
    let header = encode_base64url(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = encode_base64url(json!({ "aud": audience, "exp": read_unix_seconds() + VAPID_VALIDITY_SECONDS, "sub": subject }).to_string().as_bytes());
    let signing_input = format!("{header}.{claims}");
    let signature = key_pair
        .sign(&SystemRandom::new(), signing_input.as_bytes())
        .map_err(|_| "VAPID signing failed".to_string())?;
    Ok(format!(
        "{signing_input}.{}",
        encode_base64url(signature.as_ref())
    ))
}

// The VAPID key identifies this gate0 to the push services. It is created once and sealed under the master key when one is set.
pub async fn load_vapid_key(state: &AppState) -> Result<EcdsaKeyPair, String> {
    let random = SystemRandom::new();
    let associated_data = compose_associated_data(PURPOSE_VAPID_KEY, SERVER_LEVEL_ACCOUNT);
    let stored = match state.database.load_server_key(VAPID_KEY_NAME).await? {
        Some(stored) => stored,
        None => {
            let generated = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random)
                .map_err(|_| "cannot generate the VAPID key".to_string())?;
            let (secret, is_sealed) = match state.master_key.as_ref() {
                Some(master_key) => (seal(master_key, generated.as_ref(), &associated_data), true),
                None => (generated.as_ref().to_vec(), false),
            };
            state
                .database
                .load_or_insert_server_key(
                    VAPID_KEY_NAME,
                    &secret,
                    is_sealed,
                    read_unix_milliseconds(),
                )
                .await?
        }
    };
    let pkcs8 = match (stored.1, state.master_key.as_ref()) {
        (false, _) => stored.0,
        (true, Some(master_key)) => open(master_key, &stored.0, &associated_data)?,
        (true, None) => {
            return Err("the VAPID key is sealed but no master key is configured".to_string());
        }
    };
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &random)
        .map_err(|_| "the stored VAPID key is unreadable".to_string())
}

pub async fn read_vapid_public_key(state: &AppState) -> Result<String, String> {
    Ok(encode_base64url(
        load_vapid_key(state).await?.public_key().as_ref(),
    ))
}

// *SECURITY*  -  gate0 posts to subscription endpoints, so only HTTPS push services on the allow-list are accepted; plain HTTP
// is allowed for loopback hosts only, for local tests. Anything else would let a reviewer make gate0 call arbitrary URLs.
pub fn check_push_endpoint(push: &PushConfig, endpoint: &str) -> Result<(), String> {
    let (is_https, host) = read_url_scheme_and_host(endpoint)?;
    let is_allowed_host = push
        .allowed_hosts
        .iter()
        .any(|allowed| host == *allowed || host.ends_with(&format!(".{allowed}")));
    if !is_allowed_host {
        return Err(format!(
            "{host} is not an allowed push service ({})",
            push.allowed_hosts.join(", ")
        ));
    }
    let is_loopback = LOOPBACK_HOSTS.contains(&host.as_str());
    if !is_https && !is_loopback {
        return Err("push endpoints must use https".to_string());
    }
    Ok(())
}

// Each waiting item is pushed once: to the operator it was assigned to, or, when nobody online could take it, to every
// operator the routes allow. The push shows only the risk level and the tool.
pub async fn notify_waiting_action(
    state: &AppState,
    account: &Account,
    record: &ActionRecord,
    assigned_operator_id: Option<i64>,
    eligible_teams: Option<&[String]>,
    tool_name: &str,
) -> Result<(), String> {
    let Some(push) = state.config.push.as_ref() else {
        return Ok(());
    };
    let actor_operators = read_actor_operators(state, record);
    let subscriptions = state
        .database
        .list_push_subscriptions(
            account.account_id,
            &actor_operators,
            assigned_operator_id,
            if assigned_operator_id.is_some() {
                None
            } else {
                eligible_teams
            },
        )
        .await?;
    if subscriptions.is_empty() {
        return Ok(());
    }
    if !state
        .database
        .claim_push(record.action_id, read_unix_milliseconds())
        .await?
    {
        return Ok(());
    }

    let risk_level = record.risk_level.as_deref();
    let payload = json!({ "risk_level": risk_level, "tool": tool_name }).to_string();
    send_push_payload(state, push, account.account_id, subscriptions, payload).await
}

// The operators the loaded signed policy file names for the action's actor; none when there is no file or no such actor.
fn read_actor_operators(state: &AppState, record: &ActionRecord) -> Vec<String> {
    let loaded = state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .clone();
    let (Some(loaded), Some(actor_id)) = (loaded, record.actor_id.as_deref()) else {
        return Vec::new();
    };
    loaded
        .manifest
        .resolve_actor(actor_id)
        .map(|actor| actor.operators)
        .unwrap_or_else(|_| Vec::new())
}

// A delayed action is pushed once to each subscribed operator of its actor, with the time it runs, so someone away from the screen can
// still block it in time. Like any push, it carries only the risk level, the tool and that time.
pub async fn notify_delayed_action(
    state: &AppState,
    account: &Account,
    record: &ActionRecord,
    tool_name: &str,
) -> Result<(), String> {
    let Some(push) = state.config.push.as_ref() else {
        return Ok(());
    };
    let Some(delayed_until_ms) = record.delayed_until_ms else {
        return Ok(());
    };
    let subscriptions = state
        .database
        .list_push_subscriptions(
            account.account_id,
            &read_actor_operators(state, record),
            None,
            None,
        )
        .await?;
    if subscriptions.is_empty() {
        return Ok(());
    }
    if !state
        .database
        .claim_push(record.action_id, read_unix_milliseconds())
        .await?
    {
        return Ok(());
    }

    let payload =
        json!({ "risk_level": "medium", "tool": tool_name, "runs_at": delayed_until_ms / 1000 })
            .to_string();
    send_push_payload(state, push, account.account_id, subscriptions, payload).await
}

async fn send_push_payload(
    state: &AppState,
    push: &PushConfig,
    account_id: i64,
    subscriptions: Vec<(String, String, String)>,
    payload: String,
) -> Result<(), String> {
    let key_pair = load_vapid_key(state).await?;
    let public_key = encode_base64url(key_pair.public_key().as_ref());
    let mut requests = Vec::with_capacity(subscriptions.len());
    for (endpoint, p256dh, auth) in subscriptions {
        if check_push_endpoint(push, &endpoint).is_err() {
            continue;
        }
        let (Some(user_agent_public_key), Some(auth_secret)) =
            (decode_base64url(&p256dh), decode_base64url(&auth))
        else {
            continue;
        };
        let body = encrypt_push_payload(&user_agent_public_key, &auth_secret, payload.as_bytes())?;
        let (is_https, host) = read_url_scheme_and_host(&endpoint)?;
        let audience = format!("{}://{host}", if is_https { "https" } else { "http" });
        let token = sign_vapid_token(&key_pair, &audience, &push.subject)?;
        let headers = vec![
            ("TTL".to_string(), PUSH_TIME_TO_LIVE_SECONDS.to_string()),
            ("Urgency".to_string(), "high".to_string()),
            ("Content-Encoding".to_string(), "aes128gcm".to_string()),
            (
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ),
            (
                "Authorization".to_string(),
                format!("vapid t={token}, k={public_key}"),
            ),
        ];
        requests.push((
            endpoint.clone(),
            HttpRequest {
                method: "POST",
                url: endpoint,
                headers,
                body,
                timeout: PUSH_TIMEOUT,
            },
        ));
    }

    let client = state.database.client().await?;
    tokio::spawn(async move {
        for (endpoint, request) in requests {
            match send_http_request_on_blocking_thread(request).await {
                Ok(response) if response.status == 404 || response.status == 410 => {
                    let _removal_is_best_effort = client.execute("DELETE FROM push_subscriptions WHERE account_id = $1 AND endpoint = $2", &[&account_id, &endpoint]).await;
                }
                Ok(response) if response.status >= 300 => eprintln!(
                    "gate0: push service answered {} for an account {account_id} subscription",
                    response.status
                ),
                Ok(_) => {}
                Err(error) => eprintln!("gate0: push failed: {error}"),
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey as SignaturePublicKey};

    fn decode(text: &str) -> Vec<u8> {
        decode_base64url(text).expect("the RFC 8291 vector is valid base64url")
    }

    #[test]
    fn the_key_schedule_matches_rfc_8291_appendix_a() {
        let (content_key, nonce) = derive_content_keys(
            &decode("kyrL1jIIOHEzg3sM2ZWRHDRB62YACZhhSlknJ672kSs"),
            &decode("BTBZMqHH6r4Tts7J_aSIgg"),
            &decode(
                "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
            ),
            &decode(
                "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
            ),
            &decode("DGv6ra1nlYgDCS1FRnbzlw"),
        );
        assert_eq!(
            encode_base64url(&content_key),
            "oIhVW04MRdy2XN9CiKLxTg",
            "the CEK must match the RFC"
        );
        assert_eq!(
            encode_base64url(&nonce),
            "4h_95klXJ5E_qnoN",
            "the nonce must match the RFC"
        );

        let header = compose_content_header(
            &decode("DGv6ra1nlYgDCS1FRnbzlw"),
            &decode(
                "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
            ),
        );
        assert_eq!(
            encode_base64url(&header),
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
            "the header must match the RFC"
        );
    }

    #[test]
    fn a_push_payload_decrypts_with_the_subscription_keys() {
        let random = SystemRandom::new();
        let user_agent_key =
            EphemeralPrivateKey::generate(&ECDH_P256, &random).expect("a test key");
        let user_agent_public_key = user_agent_key
            .compute_public_key()
            .expect("a public key")
            .as_ref()
            .to_vec();
        let auth_secret = [7u8; AUTH_SECRET_BYTES];
        let body = encrypt_push_payload(
            &user_agent_public_key,
            &auth_secret,
            br#"{"risk_level":"high","tool":"shell.run"}"#,
        )
        .expect("encryption must work");

        let salt = &body[0..16];
        let server_public_key = &body[21..21 + UNCOMPRESSED_P256_POINT_BYTES];
        let ecdh_secret = agree_ephemeral(
            user_agent_key,
            &UnparsedPublicKey::new(&ECDH_P256, server_public_key),
            |shared| shared.to_vec(),
        )
        .expect("the agreement must work");
        let (content_key, nonce) = derive_content_keys(
            &ecdh_secret,
            &auth_secret,
            &user_agent_public_key,
            server_public_key,
            salt,
        );
        let mut record = body[21 + UNCOMPRESSED_P256_POINT_BYTES..].to_vec();
        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &content_key).expect("a key"));
        let plaintext = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut record,
            )
            .expect("the record must decrypt");
        assert_eq!(
            plaintext, b"{\"risk_level\":\"high\",\"tool\":\"shell.run\"}\x02",
            "the payload and its last-record delimiter must come back"
        );
    }

    #[test]
    fn vapid_tokens_verify_and_endpoints_are_restricted() {
        let random = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random)
            .expect("a test key");
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
                .expect("the key loads");
        let token = sign_vapid_token(
            &key_pair,
            "https://fcm.googleapis.com",
            "mailto:ops@example.com",
        )
        .expect("signing must work");
        let (signing_input, signature) = token.rsplit_once('.').expect("a JWT has three parts");
        let verifier =
            SignaturePublicKey::new(&ECDSA_P256_SHA256_FIXED, key_pair.public_key().as_ref());
        assert!(
            verifier
                .verify(signing_input.as_bytes(), &decode(signature))
                .is_ok(),
            "the VAPID token must verify with the server key"
        );

        let push = PushConfig {
            subject: "mailto:ops@example.com".to_string(),
            allowed_hosts: vec![
                "fcm.googleapis.com".to_string(),
                "push.apple.com".to_string(),
                "127.0.0.1".to_string(),
            ],
        };
        assert!(
            check_push_endpoint(&push, "https://fcm.googleapis.com/fcm/send/abc").is_ok(),
            "a listed push service is accepted"
        );
        assert!(
            check_push_endpoint(&push, "https://web.push.apple.com/Q1").is_ok(),
            "a subdomain of a listed service is accepted"
        );
        assert!(
            check_push_endpoint(&push, "https://169.254.169.254/latest").is_err(),
            "an unlisted host must be refused"
        );
        assert!(
            check_push_endpoint(&push, "http://fcm.googleapis.com/x").is_err(),
            "plain HTTP must be refused outside loopback"
        );
        assert!(
            check_push_endpoint(&push, "https://evilfcm.googleapis.com.attacker.example/x")
                .is_err(),
            "a look-alike host must be refused"
        );
    }
}
