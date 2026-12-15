use crate::app::AppState;
use crate::http::{ApiError, read_bearer_token};
use crate::store::TokenRecord;
use crate::util::{compute_sha256, generate_random_hex};
use hyper::header::HeaderMap;

pub const SCOPE_REVIEWER: &str = "reviewer";
pub const SCOPE_ADMIN: &str = "admin";

const TOKEN_PREFIX: &str = "g0_";

pub fn generate_api_token() -> String {
    format!("{TOKEN_PREFIX}{}", generate_random_hex::<32>())
}

// *SECURITY*  -  Only the SHA-256 of a token is stored; a database leak does not reveal usable tokens.
pub fn hash_api_token(token: &str) -> [u8; 32] {
    compute_sha256(token.as_bytes())
}

pub fn has_scope(token: &TokenRecord, scope: &str) -> bool {
    token
        .scopes
        .iter()
        .any(|granted_scope| granted_scope == scope)
}

pub async fn authenticate_any(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<TokenRecord, ApiError> {
    let Some(token) = read_bearer_token(headers) else {
        return Err(ApiError::new(
            401,
            "missing bearer token",
            "send the header Authorization: Bearer <token>; an admin creates human tokens with create_operator",
        ));
    };
    let token_record = state
        .database
        .find_token(&hash_api_token(&token))
        .await
        .map_err(ApiError::from_database)?;
    let Some(token_record) = token_record else {
        return Err(ApiError::new(
            401,
            "the token is unknown or revoked",
            "ask an admin of your account for a new token (create_operator)",
        ));
    };
    Ok(token_record)
}

pub async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    required_scope: &str,
) -> Result<TokenRecord, ApiError> {
    let token_record = authenticate_any(state, headers).await?;
    if !has_scope(&token_record, required_scope) {
        return Err(ApiError::new(
            403,
            format!(
                "this token has scopes [{}] but this endpoint needs \"{required_scope}\"",
                token_record.scopes.join(", ")
            ),
            format!("use a token with the \"{required_scope}\" scope"),
        ));
    }
    Ok(token_record)
}
