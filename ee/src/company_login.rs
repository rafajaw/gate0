//! Company login (OIDC) for one account's operators, who are matched by their email.

use gate0_core::app::AppState;
use gate0_core::auth::{SCOPE_ADMIN, SCOPE_REVIEWER, generate_api_token, hash_api_token};
use gate0_core::backend::{HttpRequest, send_http_request_on_blocking_thread};
use gate0_core::config::Config;
use gate0_core::http::{ApiError, ResponseBody, respond_bytes};
use gate0_core::store::describe_database_error;
use gate0_core::util::{
    compute_sha256, decode_base64url, encode_base64url, generate_random_hex,
    read_unix_milliseconds, read_unix_seconds,
};
use hyper::Response;
use hyper::body::Bytes;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents, UnparsedPublicKey,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAXIMUM_SESSION_HOURS: i64 = 24 * 30;
const LOGIN_VALIDITY: Duration = Duration::from_secs(600);
const MAXIMUM_PENDING_LOGINS: usize = 10_000;
const PROVIDER_REFRESH: Duration = Duration::from_secs(3600);
const PROVIDER_TIMEOUT: Duration = Duration::from_secs(10);
const CLOCK_SKEW_SECONDS: i64 = 60;

// The `[oidc]` section of the server config. The core keeps it as raw TOML, and this edition reads it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret_env: String,
    pub redirect_url: String,
    pub account_id: i64,
    #[serde(default)]
    pub allowed_email_domains: Vec<String>,
    #[serde(default = "default_session_hours")]
    pub session_hours: i64,
}

fn default_session_hours() -> i64 {
    12
}

struct PendingLogin {
    nonce: String,
    code_verifier: String,
    started: Instant,
}

struct OidcProvider {
    authorization_endpoint: String,
    token_endpoint: String,
    keys: Vec<Value>,
    fetched: Instant,
}

pub struct CompanyLogin {
    oidc: OidcConfig,
    pending_logins: Mutex<HashMap<String, PendingLogin>>,
    provider: tokio::sync::Mutex<Option<OidcProvider>>,
}

impl CompanyLogin {
    // A wrong `[oidc]` section stops the start, like any other config error.
    pub fn load(config: &Config) -> Result<Option<CompanyLogin>, String> {
        let Some(section) = config.oidc.clone() else {
            return Ok(None);
        };
        let oidc: OidcConfig = section
            .try_into()
            .map_err(|error| format!("the [oidc] section is invalid: {error}"))?;
        if !oidc.issuer.starts_with("https://") && !oidc.issuer.starts_with("http://127.0.0.1") {
            return Err("[oidc] issuer must be an https:// URL".to_string());
        }
        if oidc.session_hours <= 0 || oidc.session_hours > MAXIMUM_SESSION_HOURS {
            return Err(format!(
                "[oidc] session_hours must be between 1 and {MAXIMUM_SESSION_HOURS}"
            ));
        }
        Ok(Some(CompanyLogin {
            oidc,
            pending_logins: Mutex::new(HashMap::new()),
            provider: tokio::sync::Mutex::new(None),
        }))
    }
}

async fn fetch_json(url: &str) -> Result<Value, String> {
    let request = HttpRequest {
        method: "GET",
        url: url.to_string(),
        headers: vec![("Accept".to_string(), "application/json".to_string())],
        body: Vec::new(),
        timeout: PROVIDER_TIMEOUT,
    };
    let response = send_http_request_on_blocking_thread(request).await?;
    if response.status != 200 {
        return Err(format!("{url} answered HTTP {}", response.status));
    }
    serde_json::from_slice(&response.body)
        .map_err(|error| format!("{url} answered invalid JSON: {error}"))
}

async fn fetch_provider(oidc: &OidcConfig) -> Result<OidcProvider, String> {
    let discovery = fetch_json(&format!(
        "{}/.well-known/openid-configuration",
        oidc.issuer.trim_end_matches('/')
    ))
    .await?;
    if discovery["issuer"].as_str() != Some(oidc.issuer.as_str()) {
        return Err(format!(
            "the discovery document names issuer {}, not {}",
            discovery["issuer"], oidc.issuer
        ));
    }
    let read_endpoint = |name: &str| {
        discovery[name]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("the discovery document has no {name}"))
    };
    let jwks_uri = read_endpoint("jwks_uri")?;
    let keys = fetch_json(&jwks_uri).await?["keys"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    Ok(OidcProvider {
        authorization_endpoint: read_endpoint("authorization_endpoint")?,
        token_endpoint: read_endpoint("token_endpoint")?,
        keys,
        fetched: Instant::now(),
    })
}

async fn load_provider(
    login: &CompanyLogin,
    needs_fresh_keys: bool,
) -> Result<(String, String, Vec<Value>), String> {
    let mut cached = login.provider.lock().await;
    let is_stale = cached
        .as_ref()
        .map(|provider| {
            provider.fetched.elapsed() > PROVIDER_REFRESH
                || (needs_fresh_keys && provider.fetched.elapsed() > Duration::from_secs(60))
        })
        .unwrap_or(true);
    if is_stale {
        *cached = Some(fetch_provider(&login.oidc).await?);
    }
    let provider = cached.as_ref().expect("the provider was just fetched");
    Ok((
        provider.authorization_endpoint.clone(),
        provider.token_endpoint.clone(),
        provider.keys.clone(),
    ))
}

fn encode_query_component(text: &str) -> String {
    text.bytes()
        .map(|byte| {
            if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
                (byte as char).to_string()
            } else {
                format!("%{byte:02X}")
            }
        })
        .collect()
}

fn read_query_parameter(query: &str, name: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| decode_query_component(value))
}

fn decode_query_component(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let hex_pair = if bytes[index] == b'%' && index + 2 < bytes.len() {
            std::str::from_utf8(&bytes[index + 1..index + 3])
                .ok()
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        } else {
            None
        };
        match (bytes[index], hex_pair) {
            (b'%', Some(byte)) => {
                decoded.push(byte);
                index += 3;
            }
            (b'+', _) => {
                decoded.push(b' ');
                index += 1;
            }
            (byte, _) => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).to_string()
}

fn respond_redirect(location: &str) -> Response<ResponseBody> {
    let mut response = respond_bytes(302, "text/plain; charset=utf-8", Bytes::new());
    response.headers_mut().insert(
        "Location",
        location
            .parse()
            .expect("the redirect location is a valid header value"),
    );
    response
}

// *SECURITY*  -  Authorization code flow with PKCE, a one-time state and a nonce bound into the ID token.
pub async fn handle_get_oidc_start(
    login: &CompanyLogin,
) -> Result<Response<ResponseBody>, ApiError> {
    let oidc = &login.oidc;
    let (authorization_endpoint, _, _) = load_provider(login, false).await.map_err(|error| {
        ApiError::new(
            502,
            format!("the identity provider cannot be reached: {error}"),
            "check [oidc] issuer and the provider's availability",
        )
    })?;
    let (login_state, nonce, code_verifier) = (
        generate_random_hex::<16>(),
        generate_random_hex::<16>(),
        generate_random_hex::<32>(),
    );
    let code_challenge = encode_base64url(&compute_sha256(code_verifier.as_bytes()));
    {
        let mut pending = login
            .pending_logins
            .lock()
            .expect("the login map is never poisoned");
        pending.retain(|_, login| login.started.elapsed() < LOGIN_VALIDITY);
        if pending.len() >= MAXIMUM_PENDING_LOGINS {
            return Err(ApiError::new(
                429,
                "too many logins in progress",
                "try again in a few minutes",
            ));
        }
        pending.insert(
            login_state.clone(),
            PendingLogin {
                nonce: nonce.clone(),
                code_verifier,
                started: Instant::now(),
            },
        );
    }
    let separator = if authorization_endpoint.contains('?') {
        '&'
    } else {
        '?'
    };
    let location = format!(
        "{authorization_endpoint}{separator}response_type=code&client_id={}&redirect_uri={}&scope=openid%20email&state={login_state}&nonce={nonce}&code_challenge={code_challenge}&code_challenge_method=S256",
        encode_query_component(&oidc.client_id),
        encode_query_component(&oidc.redirect_url)
    );
    Ok(respond_redirect(&location))
}

pub async fn handle_get_oidc_callback(
    login: &CompanyLogin,
    state: &AppState,
    query: &str,
) -> Result<Response<ResponseBody>, ApiError> {
    let oidc = &login.oidc;
    let refused = |reason: String| {
        ApiError::new(
            403,
            format!("company login failed: {reason}"),
            "start again from the panel's company login button",
        )
    };
    let (Some(login_state), Some(code)) = (
        read_query_parameter(query, "state"),
        read_query_parameter(query, "code"),
    ) else {
        return Err(refused("the provider sent no code and state".to_string()));
    };
    let pending = login
        .pending_logins
        .lock()
        .expect("the login map is never poisoned")
        .remove(&login_state);
    let Some(pending) = pending.filter(|login| login.started.elapsed() < LOGIN_VALIDITY) else {
        return Err(refused("the login state is unknown or expired".to_string()));
    };

    let (_, token_endpoint, _) = load_provider(login, false).await.map_err(&refused)?;
    let client_secret = std::env::var(&oidc.client_secret_env).map_err(|_| {
        ApiError::new(
            500,
            format!("{} is not set", oidc.client_secret_env),
            "the deployer sets the OIDC client secret in that environment variable",
        )
    })?;
    let form = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}&code_verifier={}",
        encode_query_component(&code),
        encode_query_component(&oidc.redirect_url),
        encode_query_component(&oidc.client_id),
        encode_query_component(&client_secret),
        pending.code_verifier
    );
    let request = HttpRequest {
        method: "POST",
        url: token_endpoint,
        headers: vec![
            (
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ),
            ("Accept".to_string(), "application/json".to_string()),
        ],
        body: form.into_bytes(),
        timeout: PROVIDER_TIMEOUT,
    };
    let response = send_http_request_on_blocking_thread(request)
        .await
        .map_err(&refused)?;
    if response.status != 200 {
        return Err(refused(format!(
            "the token endpoint answered HTTP {}",
            response.status
        )));
    }
    let tokens: Value = serde_json::from_slice(&response.body)
        .map_err(|_| refused("the token endpoint answered invalid JSON".to_string()))?;
    let Some(id_token) = tokens["id_token"].as_str() else {
        return Err(refused("the provider returned no id_token".to_string()));
    };

    let claims = verify_id_token(login, id_token, &pending.nonce)
        .await
        .map_err(refused)?;
    let email = claims["email"].as_str().unwrap_or_default().to_lowercase();
    let Some((operator_id, is_admin)) = find_operator_by_email(state, oidc.account_id, &email)
        .await
        .map_err(ApiError::from_database)?
    else {
        return Err(refused(format!(
            "{email} is not an operator of account {}; an admin adds it with set_operator_email",
            oidc.account_id
        )));
    };

    let session_token = generate_api_token();
    let scopes: Vec<String> = if is_admin {
        vec![SCOPE_REVIEWER.to_string(), SCOPE_ADMIN.to_string()]
    } else {
        vec![SCOPE_REVIEWER.to_string()]
    };
    let now_ms = read_unix_milliseconds();
    let token_hash = hash_api_token(&session_token);
    let label = format!("company login {email}");
    let session = NewSessionToken {
        token_hash: &token_hash,
        account_id: oidc.account_id,
        operator_id,
        scopes: &scopes,
        label: &label,
        now_ms,
        expires_at_ms: now_ms + oidc.session_hours * 3600 * 1000,
    };
    insert_session_token(state, &session)
        .await
        .map_err(ApiError::from_database)?;
    state
        .database
        .insert_audit(
            oidc.account_id,
            &format!("operator:{operator_id}"),
            "company_login",
            &json!({ "email": email }),
            now_ms,
        )
        .await
        .map_err(ApiError::from_database)?;
    // *SECURITY*  -  The session token travels in the URL fragment, which browsers never send to servers or proxies.
    Ok(respond_redirect(&format!("/#login={session_token}")))
}

struct NewSessionToken<'session> {
    token_hash: &'session [u8],
    account_id: i64,
    operator_id: i64,
    scopes: &'session [String],
    label: &'session str,
    now_ms: i64,
    expires_at_ms: i64,
}

async fn insert_session_token(
    state: &AppState,
    session: &NewSessionToken<'_>,
) -> Result<(), String> {
    let sql = "INSERT INTO api_tokens (token_hash, account_id, operator_id, scopes, label, created_at_ms, expires_at_ms) VALUES ($1, $2, $3, $4, $5, $6, $7)";
    state
        .database
        .client()
        .await?
        .execute(
            sql,
            &[
                &session.token_hash,
                &session.account_id,
                &session.operator_id,
                &session.scopes,
                &session.label,
                &session.now_ms,
                &session.expires_at_ms,
            ],
        )
        .await
        .map_err(describe_database_error)?;
    Ok(())
}

pub async fn set_operator_email(
    state: &AppState,
    account_id: i64,
    operator_id: i64,
    email: &str,
) -> Result<bool, String> {
    let changed = state
        .database
        .client()
        .await?
        .execute(
            "UPDATE operators SET email = lower($3) WHERE account_id = $1 AND operator_id = $2",
            &[&account_id, &operator_id, &email],
        )
        .await
        .map_err(describe_database_error)?;
    Ok(changed == 1)
}

async fn find_operator_by_email(
    state: &AppState,
    account_id: i64,
    email: &str,
) -> Result<Option<(i64, bool)>, String> {
    let row = state.database.client().await?.query_opt("SELECT operator_id, is_admin FROM operators WHERE account_id = $1 AND email = lower($2)", &[&account_id, &email]).await.map_err(describe_database_error)?;
    Ok(row.map(|found| (found.get("operator_id"), found.get("is_admin"))))
}

fn split_jwt(token: &str) -> Result<(Value, Value, String, Vec<u8>), String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err("the id_token is not a JWT".to_string());
    }
    let decode_json = |part: &str| {
        decode_base64url(part)
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .ok_or_else(|| "the id_token has an unreadable part".to_string())
    };
    let signature = decode_base64url(parts[2])
        .ok_or_else(|| "the id_token signature is not base64url".to_string())?;
    Ok((
        decode_json(parts[0])?,
        decode_json(parts[1])?,
        format!("{}.{}", parts[0], parts[1]),
        signature,
    ))
}

// *SECURITY*  -  Only RS256 and ES256 from the provider's published keys are accepted; "none" and symmetric algorithms never are.
pub fn verify_jwt_signature(
    keys: &[Value],
    header: &Value,
    signing_input: &str,
    signature: &[u8],
) -> Result<(), String> {
    let algorithm = header["alg"].as_str().unwrap_or_default();
    let kid = header["kid"].as_str();
    let candidates: Vec<&Value> = keys
        .iter()
        .filter(|key| kid.is_none() || key["kid"].as_str() == kid)
        .collect();
    let Some(key) = candidates.first() else {
        return Err(format!("no published key has kid {kid:?}"));
    };
    let read_component = |name: &str| {
        key[name]
            .as_str()
            .and_then(decode_base64url)
            .ok_or_else(|| format!("the key has no {name}"))
    };
    let is_valid = match (algorithm, key["kty"].as_str()) {
        ("RS256", Some("RSA")) => RsaPublicKeyComponents {
            n: read_component("n")?,
            e: read_component("e")?,
        }
        .verify(
            &RSA_PKCS1_2048_8192_SHA256,
            signing_input.as_bytes(),
            signature,
        )
        .is_ok(),
        ("ES256", Some("EC")) => {
            let mut point = vec![4u8];
            point.extend(read_component("x")?);
            point.extend(read_component("y")?);
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
                .verify(signing_input.as_bytes(), signature)
                .is_ok()
        }
        _ => {
            return Err(format!(
                "algorithm {algorithm} is not accepted; only RS256 and ES256 are"
            ));
        }
    };
    if !is_valid {
        return Err("the id_token signature does not verify".to_string());
    }
    Ok(())
}

pub fn check_id_token_claims(
    oidc: &OidcConfig,
    claims: &Value,
    expected_nonce: &str,
    now_seconds: i64,
) -> Result<(), String> {
    if claims["iss"].as_str() != Some(oidc.issuer.as_str()) {
        return Err("the id_token comes from another issuer".to_string());
    }
    let audience_matches = match &claims["aud"] {
        Value::String(audience) => *audience == oidc.client_id,
        Value::Array(audiences) => audiences
            .iter()
            .any(|audience| audience.as_str() == Some(oidc.client_id.as_str())),
        _ => false,
    };
    if !audience_matches {
        return Err("the id_token is for another client".to_string());
    }
    if claims["exp"].as_i64().unwrap_or(0) + CLOCK_SKEW_SECONDS < now_seconds {
        return Err("the id_token has expired".to_string());
    }
    if claims["nonce"].as_str() != Some(expected_nonce) {
        return Err("the id_token's nonce does not match this login".to_string());
    }
    // *SECURITY*  -  An operator is matched by email, so the provider must say the address is verified: a missing or
    // non-boolean claim is no evidence, and it is refused like false.
    if claims["email_verified"] != json!(true) {
        return Err(
            "the provider does not say the email is verified (email_verified must be true)"
                .to_string(),
        );
    }

    let email = claims["email"].as_str().unwrap_or_default().to_lowercase();
    let Some((_, domain)) = email.rsplit_once('@') else {
        return Err("the id_token carries no email".to_string());
    };
    let is_allowed_domain = oidc.allowed_email_domains.is_empty()
        || oidc
            .allowed_email_domains
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(domain));
    if !is_allowed_domain {
        return Err(format!("{domain} is not an allowed email domain"));
    }
    Ok(())
}

async fn verify_id_token(
    login: &CompanyLogin,
    id_token: &str,
    expected_nonce: &str,
) -> Result<Value, String> {
    let (header, claims, signing_input, signature) = split_jwt(id_token)?;
    let (_, _, keys) = load_provider(login, false).await?;
    let verified = match verify_jwt_signature(&keys, &header, &signing_input, &signature) {
        Ok(()) => Ok(()),
        Err(_) => {
            let (_, _, fresh_keys) = load_provider(login, true).await?;
            verify_jwt_signature(&fresh_keys, &header, &signing_input, &signature)
        }
    };
    verified?;
    check_id_token_claims(&login.oidc, &claims, expected_nonce, read_unix_seconds())?;
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    fn build_oidc() -> OidcConfig {
        OidcConfig {
            issuer: "https://login.example.com".to_string(),
            client_id: "gate0".to_string(),
            client_secret_env: "UNUSED".to_string(),
            redirect_url: "https://gate0.example.com/login/oidc/callback".to_string(),
            account_id: 1,
            allowed_email_domains: vec!["example.com".to_string()],
            session_hours: 12,
        }
    }

    #[test]
    fn es256_tokens_verify_and_other_algorithms_are_refused() {
        let random = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random)
            .expect("a test key");
        let key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
                .expect("the key loads");
        let point = key_pair.public_key().as_ref();
        let jwk = json!({ "kty": "EC", "kid": "k1", "crv": "P-256", "x": encode_base64url(&point[1..33]), "y": encode_base64url(&point[33..65]) });
        let signing_input = format!(
            "{}.{}",
            encode_base64url(br#"{"alg":"ES256","kid":"k1"}"#),
            encode_base64url(br#"{"sub":"1"}"#)
        );
        let signature = key_pair
            .sign(&random, signing_input.as_bytes())
            .expect("signing works");

        assert!(
            verify_jwt_signature(
                std::slice::from_ref(&jwk),
                &json!({ "alg": "ES256", "kid": "k1" }),
                &signing_input,
                signature.as_ref()
            )
            .is_ok(),
            "a token signed by a published key must verify"
        );
        assert!(
            verify_jwt_signature(
                std::slice::from_ref(&jwk),
                &json!({ "alg": "ES256", "kid": "k1" }),
                &format!("{signing_input}x"),
                signature.as_ref()
            )
            .is_err(),
            "a changed token must not verify"
        );
        assert!(
            verify_jwt_signature(
                std::slice::from_ref(&jwk),
                &json!({ "alg": "none", "kid": "k1" }),
                &signing_input,
                &[]
            )
            .is_err(),
            "alg none must be refused"
        );
        assert!(
            verify_jwt_signature(
                &[jwk],
                &json!({ "alg": "HS256", "kid": "k1" }),
                &signing_input,
                signature.as_ref()
            )
            .is_err(),
            "symmetric algorithms must be refused"
        );
    }

    // A generated test key, used only here (ee/src/testdata): RS256 is what most providers sign with.
    const RSA_TEST_KEY_PKCS8: &[u8] = include_bytes!("testdata/oidc-rs256-test-key.pk8");
    const RSA_TEST_KEY_JWK: &str = include_str!("testdata/oidc-rs256-test-key.jwk.json");

    #[test]
    fn rs256_tokens_verify_with_the_published_modulus_and_exponent() {
        let key_pair = ring::signature::RsaKeyPair::from_pkcs8(RSA_TEST_KEY_PKCS8)
            .expect("the test key loads");
        let jwk: Value = serde_json::from_str(RSA_TEST_KEY_JWK).expect("the test JWK is JSON");
        let signing_input = format!(
            "{}.{}",
            encode_base64url(br#"{"alg":"RS256","kid":"rsa-test"}"#),
            encode_base64url(br#"{"sub":"1"}"#)
        );
        let mut signature = vec![0u8; key_pair.public().modulus_len()];
        key_pair
            .sign(
                &ring::signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                signing_input.as_bytes(),
                &mut signature,
            )
            .expect("signing works");

        let header = json!({ "alg": "RS256", "kid": "rsa-test" });
        assert!(
            verify_jwt_signature(
                std::slice::from_ref(&jwk),
                &header,
                &signing_input,
                &signature
            )
            .is_ok(),
            "an RS256 token must verify with the published n and e"
        );
        signature[10] ^= 1;
        assert!(
            verify_jwt_signature(
                std::slice::from_ref(&jwk),
                &header,
                &signing_input,
                &signature
            )
            .is_err(),
            "a damaged RS256 signature must not verify"
        );
    }

    #[test]
    fn claims_must_match_issuer_audience_nonce_expiry_and_domain() {
        let oidc = build_oidc();
        let good = json!({ "iss": "https://login.example.com", "aud": ["gate0"], "exp": 2_000, "nonce": "n1", "email": "Maya@Example.com", "email_verified": true });
        assert!(
            check_id_token_claims(&oidc, &good, "n1", 1_000).is_ok(),
            "matching claims must pass"
        );
        let variants = [
            ("iss", json!("https://evil.example")),
            ("aud", json!("other")),
            ("exp", json!(100)),
            ("nonce", json!("n2")),
            ("email", json!("maya@other.org")),
            ("email_verified", json!(false)),
            ("email_verified", json!("true")),
        ];
        for (field, value) in variants {
            let mut changed = good.clone();
            changed[field] = value;
            assert!(
                check_id_token_claims(&oidc, &changed, "n1", 1_000).is_err(),
                "a wrong {field} must be refused"
            );
        }
        let mut unverified = good.clone();
        unverified
            .as_object_mut()
            .expect("the claims are an object")
            .remove("email_verified");
        assert!(
            check_id_token_claims(&oidc, &unverified, "n1", 1_000).is_err(),
            "a missing email_verified is no evidence and must be refused"
        );
    }

    #[test]
    fn query_parameters_decode_and_encode() {
        assert_eq!(
            read_query_parameter("code=a%2Fb%20c&state=xyz", "code"),
            Some("a/b c".to_string()),
            "percent-encoding must decode"
        );
        assert_eq!(
            encode_query_component("https://g.example/cb?x=1"),
            "https%3A%2F%2Fg.example%2Fcb%3Fx%3D1",
            "reserved characters must be encoded"
        );
    }
}
