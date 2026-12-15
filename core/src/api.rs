use crate::app::AppState;
use crate::config::find_tool_destination;
use crate::crypto::{compose_associated_data, open};
use crate::http::{ApiError, ResponseBody, read_body_limited, read_json_object, respond_json};
use crate::manifest::ToolAction;
use crate::policy::{
    Decision, Ruling, Scores, compute_action_fingerprint, is_auto_allow_sampled_for_review,
    rule_before_scoring, rule_on_blocked_repeat, rule_on_scores, rule_on_scoring_failure,
    rule_on_tool_destination,
};
use crate::review::read_tool_name;
use crate::scorer::{
    EXAMPLE_CANDIDATE_POOL, ExampleCandidate, SESSION_TRAIL_LENGTH, ScoringInput, SessionStep,
    compose_scoring_view, score_action, select_examples,
};
use crate::sign::{
    ActionSignedFields, PollSignedFields, SignedFields, parse_executor_key, validate_tool_name,
    verify_action_signature_for_key_type, verify_poll_signature_for_key_type,
};
use crate::store::{
    Account, ActionIdentity, ActionRecord, ExecutorKeyRecord, NewAction, NewKeyClaim,
    PURPOSE_SIGNING_KEY, ScoringOutcome, prepare_stored_text, read_stored_text,
};
use crate::util::{
    compute_sha256_hex, generate_random_fraction, read_unix_milliseconds, read_unix_seconds,
};
use hyper::body::{Bytes, Incoming};
use hyper::header::HeaderMap;
use hyper::{Request, Response};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

const SHA256_HEX_LENGTH: usize = 64;
const MINIMUM_NONCE_CHARACTERS: usize = 32;
const MAXIMUM_NONCE_CHARACTERS: usize = 128;
const MAXIMUM_KID_CHARACTERS: usize = 80;
// The executor's signature is the body's first line: an SLH-DSA signature is too long for an HTTP header behind common
// proxies, and a body is not. The longest is SLH-DSA-SHA2-256s in base64url.
const MAXIMUM_SIGNATURE_LINE_CHARACTERS: usize =
    crate::slhdsa::MAXIMUM_SLH_DSA_SIGNATURE_CHARACTERS;
const SIGNED_BODY_FIX: &str = "send the executor's signature on the first line, a newline (\\n), then the action's exact JSON; the signature's message carries the SHA-256 of the JSON alone";
const MAXIMUM_PREVIOUS_CALLS: usize = 8;
const PUBLIC_KEY_RETENTION_MS: i64 = 24 * 3600 * 1000;
// The review deadline is 115 s; the sweeper denies overdue reviews every 2 s. The waiter adds this margin so it sees
// the sweeper's final deny, while the proxy's 120 s still outlasts the waiter.
const REVIEW_WAIT_MARGIN_SECONDS: u64 = 2;
// A delayed action released by its delay or by a person must be picked up within this long; after it, no approval is signed.
const DELAYED_ACTION_PICKUP_SECONDS: i64 = 3600;
const ALLOWED_ACTION_FIELDS: [&str; 6] =
    ["tool", "args", "context", "timestamp", "nonce", "previous"];

struct ValidatedBody {
    tool_name: String,
    nonce: String,
    previous_calls: Vec<PreviousCall>,
    timestamp_unix_seconds: i64,
}

// An earlier call this one follows, as the actor names it in "previous": its action identity and whether it failed.
pub struct PreviousCall {
    pub identity: ActionIdentity,
    pub is_error: bool,
}

struct ActionCredential {
    kid: String,
    signature: String,
}

struct InFlightScoring<'state> {
    state: &'state AppState,
    account_id: i64,
}

impl Drop for InFlightScoring<'_> {
    fn drop(&mut self) {
        let mut in_flight = self
            .state
            .scorings_in_flight
            .lock()
            .expect("the in-flight map is never poisoned");
        let count = in_flight.entry(self.account_id).or_insert(1);
        *count -= 1;
    }
}

fn claim_scoring_slot(state: &AppState, account_id: i64) -> Result<InFlightScoring<'_>, ApiError> {
    let mut in_flight = state
        .scorings_in_flight
        .lock()
        .expect("the in-flight map is never poisoned");
    let count = in_flight.entry(account_id).or_insert(0);
    let maximum = state.config.request.max_concurrent_scorings_per_account;
    if *count >= maximum {
        let mut error = ApiError::new(
            429,
            format!("this account already has {maximum} actions being scored"),
            "wait for earlier submissions to finish, then submit again with a fresh nonce and timestamp",
        );
        error.retry_ms = Some(500);
        return Err(error);
    }
    *count += 1;
    Ok(InFlightScoring { state, account_id })
}

fn read_required_header(
    headers: &HeaderMap,
    name: &str,
    purpose: &str,
) -> Result<String, ApiError> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            ApiError::new(
                401,
                format!("missing the {name} header"),
                format!("send the header {name}: <{purpose}>"),
            )
        })
}

// *SECURITY*  -  The key id is the credential: the server looks up the key material it already holds and verifies the
// executor's signature, which is the body's first line. No bearer token is accepted on the action path.
fn read_executor_kid(headers: &HeaderMap) -> Result<String, ApiError> {
    let kid = read_required_header(headers, "x-gate0-kid", "the executor key id")?;
    validate_kid(&kid)?;
    Ok(kid)
}

// Splits a signed body into the signature line and the bytes after the newline, which are the action's exact JSON (or
// nothing, for a poll). Only the first line is searched, so a long body is not scanned for it.
fn split_signed_body(body: &Bytes) -> Result<(String, Bytes), ApiError> {
    let Some(newline) = body
        .iter()
        .take(MAXIMUM_SIGNATURE_LINE_CHARACTERS + 1)
        .position(|byte| *byte == b'\n')
    else {
        return Err(ApiError::bad_request(
            format!(
                "the body has no signature line of at most {MAXIMUM_SIGNATURE_LINE_CHARACTERS} characters"
            ),
            SIGNED_BODY_FIX,
        ));
    };
    let signature = std::str::from_utf8(&body[..newline])
        .map_err(|_| ApiError::bad_request("the signature line is not text", SIGNED_BODY_FIX))?;
    validate_signature(signature)?;
    Ok((signature.to_string(), body.slice(newline + 1..)))
}

fn validate_kid(kid: &str) -> Result<(), ApiError> {
    let is_valid = !kid.is_empty()
        && kid.len() <= MAXIMUM_KID_CHARACTERS
        && kid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if !is_valid {
        return Err(ApiError::bad_request(
            format!("\"{kid}\" is not a key id"),
            "send the x-gate0-kid header with the kid the key table or the policy file gave you",
        ));
    }
    Ok(())
}

fn validate_nonce(nonce: &str) -> Result<(), ApiError> {
    let is_base64url = nonce
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    let has_valid_length =
        (MINIMUM_NONCE_CHARACTERS..=MAXIMUM_NONCE_CHARACTERS).contains(&nonce.len());
    if !is_base64url || !has_valid_length {
        return Err(ApiError::bad_request(
            format!(
                "the nonce has {} characters or characters outside hex/base64url",
                nonce.len()
            ),
            format!(
                "use {MINIMUM_NONCE_CHARACTERS} to {MAXIMUM_NONCE_CHARACTERS} hex or base64url characters from a secure random source (32 hex characters = 128 bits), new for every action"
            ),
        ));
    }
    Ok(())
}

fn validate_sha256(sha256: &str) -> Result<(), ApiError> {
    let is_lowercase_hex_sha256 = sha256.len() == SHA256_HEX_LENGTH
        && sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !is_lowercase_hex_sha256 {
        return Err(ApiError::bad_request(
            format!("\"{sha256}\" is not a lowercase hex SHA-256"),
            "put the 64-character lowercase hex SHA-256 of the exact body bytes in the path",
        ));
    }
    Ok(())
}

// The signature line carries the executor key's own form: base64url for SLH-DSA, the hybrid's 192-hex P-384 half, a dot
// and its base64url ML-DSA-87 half, or 128 lowercase hex for an opt-in Ed25519 key. The key type is checked when the key
// is loaded; this shape check only keeps an obviously malformed line from reaching it.
fn validate_signature(signature: &str) -> Result<(), ApiError> {
    let has_valid_length = (1..=MAXIMUM_SIGNATURE_LINE_CHARACTERS).contains(&signature.len());
    let has_valid_characters = signature
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'.');
    if has_valid_length && has_valid_characters {
        return Ok(());
    }
    Err(ApiError::bad_request(
        format!(
            "the signature line has {} characters, or characters other than base64url, hex and '.'",
            signature.len()
        ),
        "put the signature on the first line in the form its key type uses (base64url for SLH-DSA, with no padding), then a newline and the action's JSON",
    ))
}

fn validate_action_identity(sha256: &str, nonce: &str) -> Result<(), ApiError> {
    validate_sha256(sha256)?;
    validate_nonce(nonce)
}

// A caller that cannot hold a connection open sends "Prefer: respond-async" and polls with the same key. Everything else
// waits for the decision, which is the contract the proxy and the harness hook use.
fn request_prefers_wait(headers: &HeaderMap) -> bool {
    let preference = headers
        .get("prefer")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    preference
        .split(',')
        .all(|token| !token.trim().eq_ignore_ascii_case("respond-async"))
}

// *SECURITY*  -  JSON lets a member repeat; serde keeps the last copy, while a reader of the exact text may take the first. One
// action must have one meaning for the signature, the scorer and the person who reads it, so a member repeated at the top
// level or inside a `previous` entry is refused. Where the scan is: the body itself, the `previous` list, or one entry of it.
#[derive(Clone, Copy)]
enum MemberScan {
    Body,
    PreviousList,
    PreviousEntry,
}

struct MembersAreUnique;

impl<'de> serde::Deserialize<'de> for MembersAreUnique {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueMembersVisitor {
            scan: MemberScan::Body,
        })
    }
}

struct PreviousList;

impl<'de> serde::Deserialize<'de> for PreviousList {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_any(UniqueMembersVisitor {
                scan: MemberScan::PreviousList,
            })
            .map(|_| PreviousList)
    }
}

struct PreviousEntry;

impl<'de> serde::Deserialize<'de> for PreviousEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_any(UniqueMembersVisitor {
                scan: MemberScan::PreviousEntry,
            })
            .map(|_| PreviousEntry)
    }
}

struct UniqueMembersVisitor {
    scan: MemberScan,
}

impl<'de> serde::de::Visitor<'de> for UniqueMembersVisitor {
    type Value = MembersAreUnique;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("any JSON value")
    }

    // An object's names must be unique at the body and in a previous entry; its values are skipped, except the body's
    // `previous`, whose entries are scanned the same way.
    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut members: A,
    ) -> Result<MembersAreUnique, A::Error> {
        let mut names = std::collections::HashSet::new();
        while let Some(name) = members.next_key::<String>()? {
            let checks_names = matches!(self.scan, MemberScan::Body | MemberScan::PreviousEntry);
            if checks_names && !names.insert(name.clone()) {
                return Err(serde::de::Error::custom(format!(
                    "the member \"{name}\" appears twice"
                )));
            }
            if matches!(self.scan, MemberScan::Body) && name == "previous" {
                members.next_value::<PreviousList>()?;
            } else {
                members.next_value::<serde::de::IgnoredAny>()?;
            }
        }
        Ok(MembersAreUnique)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(
        self,
        mut items: A,
    ) -> Result<MembersAreUnique, A::Error> {
        if matches!(self.scan, MemberScan::PreviousList) {
            while items.next_element::<PreviousEntry>()?.is_some() {}
        } else {
            while items.next_element::<serde::de::IgnoredAny>()?.is_some() {}
        }
        Ok(MembersAreUnique)
    }

    fn visit_bool<E>(self, _: bool) -> Result<MembersAreUnique, E> {
        Ok(MembersAreUnique)
    }
    fn visit_i64<E>(self, _: i64) -> Result<MembersAreUnique, E> {
        Ok(MembersAreUnique)
    }
    fn visit_u64<E>(self, _: u64) -> Result<MembersAreUnique, E> {
        Ok(MembersAreUnique)
    }
    fn visit_f64<E>(self, _: f64) -> Result<MembersAreUnique, E> {
        Ok(MembersAreUnique)
    }
    fn visit_str<E>(self, _: &str) -> Result<MembersAreUnique, E> {
        Ok(MembersAreUnique)
    }
    fn visit_unit<E>(self) -> Result<MembersAreUnique, E> {
        Ok(MembersAreUnique)
    }
}

fn refuse_repeated_members(body: &[u8]) -> Result<(), ApiError> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    <MembersAreUnique as serde::Deserialize>::deserialize(&mut deserializer)
        .map(|_| ())
        .map_err(|error| {
            ApiError::bad_request(
                format!("the body is ambiguous: {error}"),
                "send each member once, at the top level and in every previous entry",
            )
        })
}

fn validate_action_body(state: &AppState, body: &[u8]) -> Result<ValidatedBody, ApiError> {
    let action: Value = serde_json::from_slice(body).map_err(|error| ApiError::bad_request(format!("the body is not valid JSON: {error}"), "send a JSON object such as {\"tool\":\"db.query\",\"args\":{},\"timestamp\":<unix seconds>}"))?;
    let Some(object) = action.as_object() else {
        return Err(ApiError::bad_request(
            "the body must be a JSON object",
            "send {\"tool\":\"db.query\",\"args\":{},\"timestamp\":<unix seconds>}",
        ));
    };
    refuse_repeated_members(body)?;

    // *SECURITY*  -  Identity comes from the signing key. An "actor", "executor" or "target" field in the body would be a
    // spoof candidate, so the body accepts only the five fields above.
    if let Some(unknown) = object
        .keys()
        .find(|field| !ALLOWED_ACTION_FIELDS.contains(&field.as_str()))
    {
        return Err(ApiError::bad_request(
            format!("\"{unknown}\" is not part of an action"),
            "send only tool, args, context, timestamp, nonce and previous; the actor and executor come from the signing key",
        ));
    }
    let Some(tool_name) = action["tool"].as_str() else {
        return Err(ApiError::bad_request(
            "the body needs a \"tool\" string",
            "name the tool the actor wants to call, for example \"tool\":\"db.query\"",
        ));
    };
    validate_tool_name(tool_name).map_err(|error| ApiError::bad_request(error, "name the tool with 1 to 64 ASCII letters, digits, '.' or '_', for example \"tool\":\"db.query\"; turn any other character into '_' (gate0 proxy does), because a human may sign the name on a wallet's screen"))?;
    // *SECURITY*  -  The nonce is inside the body, so the body's SHA-256 names one submission: the hash a human
    // approves can never match a second, identical call.
    let Some(nonce) = action["nonce"].as_str() else {
        return Err(ApiError::bad_request(
            "the body needs a \"nonce\" string",
            "add \"nonce\":\"<32 hex characters from a secure random source, new for every action>\" to the body, then hash and sign the body again",
        ));
    };
    validate_nonce(nonce)?;
    if let Some(context) = action.get("context")
        && !context.is_string()
    {
        return Err(ApiError::bad_request(
            "\"context\" must be a string",
            "put what led to this action in \"context\", or omit it",
        ));
    }

    let now_seconds = read_unix_seconds();
    let Some(timestamp) = action["timestamp"].as_i64() else {
        return Err(ApiError::bad_request(
            "the body needs a \"timestamp\" integer (unix seconds)",
            format!(
                "add \"timestamp\":{now_seconds} (the current unix time in seconds) to the body, then hash the body again"
            ),
        ));
    };

    // *SECURITY*  -  Nothing is recorded, scored or signed outside the clock window, so an old request cannot be replayed even after its nonce is forgotten.
    let skew_limit = state.config.request.max_clock_skew_seconds;
    if (timestamp - now_seconds).abs() > skew_limit {
        return Err(ApiError::bad_request(
            format!(
                "the timestamp {timestamp} is more than {skew_limit} s away from gate0's clock ({now_seconds})"
            ),
            format!(
                "set \"timestamp\" to the current unix time in seconds (gate0 reads {now_seconds}), sync your clock with NTP, and use a fresh nonce"
            ),
        ));
    }
    Ok(ValidatedBody {
        tool_name: tool_name.to_string(),
        nonce: nonce.to_string(),
        previous_calls: validate_previous_calls(&action["previous"])?,
        timestamp_unix_seconds: timestamp,
    })
}

async fn load_executor_key(state: &AppState, kid: &str) -> Result<ExecutorKeyRecord, ApiError> {
    let key = state
        .database
        .find_executor_key(kid)
        .await
        .map_err(ApiError::from_database)?;
    key.ok_or_else(|| ApiError::new(401, format!("no active executor key {kid}"), "add the key to the actor's executor_keys in the signed policy file, sign the file again and reload_config; the kid is derived from the key material"))
}

// *SECURITY*  -  The signed policy file, not the database, decides the actor's thresholds and tool rules. An action
// from an actor the file does not name is refused, never given a default.
fn load_effective_policy_account(
    state: &AppState,
    account: &Account,
    actor_id: &str,
) -> Result<Account, ApiError> {
    let loaded = state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .clone();
    let Some(loaded) = loaded else {
        return Err(ApiError::new(
            409,
            "no signed policy file is loaded",
            "load the owner-signed policy.toml with reload_config; the file names every actor and its executor keys",
        ));
    };
    if loaded.manifest.account.name != account.name {
        return Err(ApiError::new(
            409,
            format!(
                "the signed policy file belongs to account {:?}, not {:?}",
                loaded.manifest.account.name, account.name
            ),
            "reload the account's own policy file",
        ));
    }
    let policy = loaded.manifest.apply_actor_policy(&account.policy, actor_id).map_err(|error| ApiError::new(409, format!("the signed policy file cannot configure actor {actor_id}: {error}"), "add the actor and its executor key to the signed policy file, sign it again and reload_config"))?;
    let mut effective = account.clone();
    effective.policy = policy;
    Ok(effective)
}

fn load_effective_account(
    state: &AppState,
    account: &Account,
    actor_id: &str,
    tool_name: &str,
) -> Result<(Account, Option<ToolAction>), ApiError> {
    let loaded = state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .clone();
    let Some(loaded) = loaded else {
        return Err(ApiError::new(
            409,
            "no signed policy file is loaded",
            "load the owner-signed policy.toml with reload_config; the file names every actor and its executor keys",
        ));
    };
    if loaded.manifest.account.name != account.name {
        return Err(ApiError::new(
            409,
            format!(
                "the signed policy file belongs to account {:?}, not {:?}",
                loaded.manifest.account.name, account.name
            ),
            "reload the account's own policy file",
        ));
    }

    let policy = loaded.manifest.apply_actor_policy(&account.policy, actor_id).map_err(|error| ApiError::new(409, format!("the signed policy file cannot configure actor {actor_id}: {error}"), "add the actor and its executor key to the signed policy file, sign it again and reload_config"))?;
    let tool_action = loaded
        .manifest
        .tool_action(actor_id, tool_name)
        .map_err(|error| {
            ApiError::new(
                409,
                format!(
                    "the signed policy file cannot resolve the tools of actor {actor_id}: {error}"
                ),
                "fix the actor's tools map, sign the file again and reload_config",
            )
        })?;
    let mut effective = account.clone();
    effective.policy = policy;
    Ok((effective, Some(tool_action)))
}

fn prepare_decision_notification(state: &AppState, action_id: i64) -> Arc<Notify> {
    let mut notifications = state
        .pending_notifications
        .lock()
        .expect("the notification map is never poisoned");
    notifications
        .entry(action_id)
        .or_insert_with(|| Arc::new(Notify::new()))
        .clone()
}

fn finish_decision_notification(state: &AppState, action_id: i64) {
    state
        .pending_notifications
        .lock()
        .expect("the notification map is never poisoned")
        .remove(&action_id);
}

pub fn notify_action_decided(state: &AppState, action_id: i64) {
    if let Some(notification) = state
        .pending_notifications
        .lock()
        .expect("the notification map is never poisoned")
        .get(&action_id)
    {
        notification.notify_one();
    }
}

// `previous` names the earlier calls this one follows, each by its action identity, with only whether it failed. A tool's
// output is never sent, stored or shown to a model.
fn validate_previous_calls(previous: &Value) -> Result<Vec<PreviousCall>, ApiError> {
    if previous.is_null() {
        return Ok(Vec::new());
    }
    let shape_fix = "send \"previous\":[{\"action\":\"<sha256>/<nonce>\",\"is_error\":false}], one entry per earlier call this one follows: the identity it was submitted with and whether it failed, never its output";
    let Some(calls) = previous.as_array() else {
        return Err(ApiError::bad_request(
            "\"previous\" must be an array",
            shape_fix,
        ));
    };
    if calls.len() > MAXIMUM_PREVIOUS_CALLS {
        return Err(ApiError::bad_request(
            format!(
                "\"previous\" names {} calls; at most {MAXIMUM_PREVIOUS_CALLS} are accepted",
                calls.len()
            ),
            "keep only the most recent calls",
        ));
    }

    let mut previous_calls = Vec::with_capacity(calls.len());
    for (index, call) in calls.iter().enumerate() {
        // *SECURITY*  -  An output in the signed body would be stored and could reach a model, so it is refused, not stripped:
        // the stored bytes stay exactly the signed ones.
        if call.get("result").is_some() {
            return Err(ApiError::bad_request(
                format!(
                    "previous[{index}] carries a tool output in \"result\"; gate0 never stores a tool's output or shows it to a model"
                ),
                shape_fix,
            ));
        }
        let Some(fields) = call.as_object() else {
            return Err(ApiError::bad_request(
                format!("previous[{index}] must be an object"),
                shape_fix,
            ));
        };
        if let Some(unknown) = fields
            .keys()
            .find(|field| field.as_str() != "action" && field.as_str() != "is_error")
        {
            return Err(ApiError::bad_request(
                format!("previous[{index}] has a \"{unknown}\" field"),
                shape_fix,
            ));
        }
        let Some(action) = call["action"].as_str() else {
            return Err(ApiError::bad_request(
                format!("previous[{index}] needs an \"action\" string"),
                shape_fix,
            ));
        };
        let Some((sha256, nonce)) = action.split_once('/') else {
            return Err(ApiError::bad_request(
                format!("previous[{index}].action \"{action}\" is not <sha256>/<nonce>"),
                shape_fix,
            ));
        };
        let is_lowercase_hex_sha256 = sha256.len() == SHA256_HEX_LENGTH
            && sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        let is_base64url_nonce = nonce
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
        let has_valid_nonce_length =
            (MINIMUM_NONCE_CHARACTERS..=MAXIMUM_NONCE_CHARACTERS).contains(&nonce.len());
        if !is_lowercase_hex_sha256 || !is_base64url_nonce || !has_valid_nonce_length {
            return Err(ApiError::bad_request(
                format!(
                    "previous[{index}] needs <64 lowercase hex sha256>/<32 to 128 hex or base64url nonce>"
                ),
                shape_fix,
            ));
        }
        let Some(is_error) = call["is_error"].as_bool() else {
            return Err(ApiError::bad_request(
                format!("previous[{index}] needs \"is_error\": true or false"),
                shape_fix,
            ));
        };
        previous_calls.push(PreviousCall {
            identity: ActionIdentity {
                sha256: sha256.to_string(),
                nonce: nonce.to_string(),
            },
            is_error,
        });
    }
    Ok(previous_calls)
}

// The earlier calls a stored body names, read leniently: the body was validated when it was submitted.
pub fn read_previous_calls(body: &Value) -> Vec<PreviousCall> {
    body["previous"]
        .as_array()
        .map(|calls| {
            calls
                .iter()
                .filter_map(|call| {
                    let (sha256, nonce) = call["action"].as_str()?.split_once('/')?;
                    Some(PreviousCall {
                        identity: ActionIdentity {
                            sha256: sha256.to_string(),
                            nonce: nonce.to_string(),
                        },
                        is_error: call["is_error"] == json!(true),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

// *SECURITY*  -  A step whose stored body cannot be opened or parsed is an error, never a step with missing arguments: the
// scorer would otherwise judge a call by a session it cannot see.
pub fn compose_session_steps(
    account: &Account,
    trail: &[ActionRecord],
    previous_calls: &[PreviousCall],
) -> Result<Vec<SessionStep>, String> {
    trail
        .iter()
        .map(|record| {
            let body_text = read_stored_text(account, &record.body, record.body_is_sealed)
                .map_err(|error| {
                    format!(
                        "the body of session step {} is unreadable: {error}",
                        record.action_id
                    )
                })?;
            let body: Value = serde_json::from_str(&body_text).map_err(|_| {
                format!("the body of session step {} is not JSON", record.action_id)
            })?;
            let tool_name = body["tool"]
                .as_str()
                .map(str::to_string)
                .or_else(|| record.tool_name.clone())
                .unwrap_or_else(|| "(unknown tool)".to_string());
            let decision = if record.decision == "scoring" {
                "pending".to_string()
            } else {
                record.decision.clone()
            };
            let reported = previous_calls.iter().find(|call| {
                call.identity.sha256 == record.sha256 && call.identity.nonce == record.nonce
            });
            let status = reported.map(|call| {
                if call.is_error {
                    "error".to_string()
                } else {
                    "ok".to_string()
                }
            });
            Ok(SessionStep {
                tool_name,
                arguments_text: body["args"].to_string(),
                decision,
                status,
            })
        })
        .collect()
}

pub async fn handle_post_action(
    state: &AppState,
    request: Request<Incoming>,
) -> Result<Response<ResponseBody>, ApiError> {
    let kid = read_executor_kid(request.headers())?;
    let waits_for_decision = request_prefers_wait(request.headers());
    let signed_body = read_body_limited(
        request.into_body(),
        state.config.request.max_body_bytes + MAXIMUM_SIGNATURE_LINE_CHARACTERS + 1,
    )
    .await?;
    let (signature, body) = split_signed_body(&signed_body)?;
    let maximum_bytes = state.config.request.max_body_bytes;
    if body.len() > maximum_bytes {
        return Err(ApiError::new(
            413,
            format!("the action's JSON is larger than {maximum_bytes} bytes"),
            format!(
                "send at most {maximum_bytes} bytes of JSON after the signature line; move large context out of the action and send a summary instead"
            ),
        ));
    }
    let credential = ActionCredential { kid, signature };
    let sha256 = compute_sha256_hex(&body);
    let validated = validate_action_body(state, &body)?;
    let executor_key = load_executor_key(state, &credential.kid).await?;

    // *SECURITY*  -  The signature covers the whole identity and the exact body bytes, which carry the nonce. The kid
    // travels as a header but is inside the signed message below, so changing it invalidates the signature before the
    // nonce is claimed. A captured signed request therefore cannot be replayed under a new nonce or key id.
    let fields = ActionSignedFields {
        account_name: &executor_key.account_name,
        actor_id: &executor_key.actor_id,
        executor_id: &executor_key.executor_id,
        kid: &credential.kid,
        sha256: &sha256,
        nonce: &validated.nonce,
        timestamp_unix_seconds: validated.timestamp_unix_seconds,
    };
    if !verify_action_signature_for_key_type(
        &executor_key.key_type,
        &executor_key.public_key,
        &fields,
        &credential.signature,
    ) {
        return Err(ApiError::new(
            401,
            "the action signature does not verify",
            format!(
                "sign gate0-v1|{}|action|<actor>|<executor>|<kid>|<sha256>|<nonce>|<timestamp> with the executor key named by x-gate0-kid; the account name comes first",
                executor_key.account_name
            ),
        ));
    }

    let tool_name = validated.tool_name;
    let stored_account = state
        .database
        .load_account(executor_key.account_id, state.master_key.as_ref())
        .await
        .map_err(ApiError::from_database)?;
    let (account, actor_tool_action) =
        load_effective_account(state, &stored_account, &executor_key.actor_id, &tool_name)?;

    let previous_actions: Vec<ActionIdentity> = validated
        .previous_calls
        .iter()
        .map(|call| call.identity.clone())
        .collect();
    if !previous_actions.is_empty() {
        let found = state
            .database
            .list_identities_submitted_by_executor(
                account.account_id,
                &credential.kid,
                &previous_actions,
            )
            .await
            .map_err(ApiError::from_database)?;
        if let Some(unknown) = previous_actions
            .iter()
            .find(|identity| !found.contains(identity))
        {
            return Err(ApiError::bad_request(
                format!(
                    "previous names action {}/{}, which is not an action this executor key submitted",
                    unknown.sha256, unknown.nonce
                ),
                "reference only earlier actions submitted with this same key, by the action's <sha256>/<nonce>",
            ));
        }
    }

    let _scoring_slot = claim_scoring_slot(state, account.account_id)?;
    let now_ms = read_unix_milliseconds();
    let session_id = state
        .database
        .find_or_start_session_by_executor(
            &credential.kid,
            now_ms - account.policy.session_ends_after_idle_seconds * 1000,
        )
        .await
        .map_err(ApiError::from_database)?;
    let (stored_body, body_is_sealed) = prepare_stored_text(&account, &body);
    let stored_tool_name = if account.policy.keep_tool_names_unencrypted {
        Some(tool_name.as_str())
    } else {
        None
    };
    let fingerprint = serde_json::from_slice::<Value>(&body)
        .map(|parsed| compute_action_fingerprint(&parsed))
        .ok();
    let new_action = NewAction {
        account_id: account.account_id,
        sha256: &sha256,
        nonce: &validated.nonce,
        tool_name: stored_tool_name,
        body: &stored_body,
        body_is_sealed,
        created_at_ms: now_ms,
        token_id: None,
        session_id: Some(session_id),
        is_decoy: false,
        fingerprint: fingerprint.as_deref(),
        executor_kid: Some(&credential.kid),
        actor_id: Some(&executor_key.actor_id),
        executor_id: Some(&executor_key.executor_id),
    };
    let Some(action_id) = state
        .database
        .try_insert_action(&new_action)
        .await
        .map_err(ApiError::from_database)?
    else {
        return Err(describe_nonce_conflict(state, &account, &sha256, &validated.nonce).await);
    };

    let inserted = state
        .database
        .find_action(account.account_id, action_id)
        .await
        .map_err(ApiError::from_database)?
        .expect("the action was inserted above");
    let trail = state
        .database
        .list_session_trail(&inserted, &previous_actions, SESSION_TRAIL_LENGTH)
        .await
        .map_err(ApiError::from_database)?;
    let session_steps = compose_session_steps(&account, &trail, &validated.previous_calls);
    if let Err(error) = &session_steps {
        eprintln!(
            "gate0: account {} action {action_id}: {error}; it is ruled as a scoring failure",
            account.account_id
        );
    }
    // *SECURITY*  -  The model judges the calls, never an output, and an operator's decision keeps this same
    // view as its example.
    let parsed_body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let scoring_view = compose_scoring_view(&parsed_body, session_steps.as_deref().unwrap_or(&[]));
    let (stored_view, view_is_sealed) = prepare_stored_text(&account, scoring_view.as_bytes());
    state
        .database
        .save_scored_text(account.account_id, action_id, &stored_view, view_is_sealed)
        .await
        .map_err(ApiError::from_database)?;
    let (ruling, scores) = decide_action(
        state,
        &account,
        &tool_name,
        &scoring_view,
        session_steps.as_deref().ok(),
        Some(&executor_key.actor_id),
        actor_tool_action,
    )
    .await;
    let mut ruling = apply_machine_limit(state, &account, &tool_name, ruling).await;
    // The queue cap limits the human queue, not scoring: an action that would be auto-decided still runs. When the
    // executor's own queue is full, a would-be-pending action is denied fail-closed and the executor is told to back off.
    if ruling.decision == Decision::Pending {
        let waiting = state
            .database
            .count_pending_actions_for_executor(account.account_id, &credential.kid)
            .await
            .map_err(ApiError::from_database)?;
        if waiting >= account.policy.waiting_actions_limit {
            ruling = Ruling {
                decision: Decision::Block,
                decided_by: "policy:queue_full".to_string(),
            };
            record_ruling(
                state,
                &account,
                action_id,
                &ruling,
                scores,
                validated.timestamp_unix_seconds,
            )
            .await?;
            let mut error = ApiError::new(
                429,
                format!(
                    "this executor already has {waiting} actions waiting for review (limit {})",
                    account.policy.waiting_actions_limit
                ),
                "wait for operators to clear the queue, then submit a fresh action with a new nonce; actions the gate can decide automatically still run",
            );
            error.retry_ms = Some(account.policy.read_async_poll_milliseconds());
            return Err(error);
        }
    }
    let notification = if ruling.decision == Decision::Pending {
        Some(prepare_decision_notification(state, action_id))
    } else {
        None
    };
    record_ruling(
        state,
        &account,
        action_id,
        &ruling,
        scores,
        validated.timestamp_unix_seconds,
    )
    .await?;

    let record = state
        .database
        .find_action(account.account_id, action_id)
        .await
        .map_err(ApiError::from_database)?
        .expect("the action was inserted above");
    crate::review::emit_action_event(state, &account, &record);
    if ruling.decision == Decision::Delayed
        && let Err(error) =
            crate::push::notify_delayed_action(state, &account, &record, &tool_name).await
    {
        eprintln!("gate0: cannot push delayed action {action_id}: {error}");
    }

    if let (Some(notification), true) = (notification, waits_for_decision) {
        let decided = wait_for_final_decision(state, &account, action_id, notification).await?;
        let (status, answer) = compose_decision_response(state, &account, &decided).await?;
        return Ok(respond_json(status, &answer));
    }
    let (status, answer) = compose_decision_response(state, &account, &record).await?;
    Ok(respond_json(status, &answer))
}

// *SECURITY*  -  The wait ends at the review deadline. The sweeper denies an overdue review; this margin only lets the
// denial land. If no final decision is stored, the caller gets 504 and must not run the action.
async fn wait_for_final_decision(
    state: &AppState,
    account: &Account,
    action_id: i64,
    notification: Arc<Notify>,
) -> Result<ActionRecord, ApiError> {
    let wait_seconds =
        account.policy.human_review_lasts_seconds.max(1) as u64 + REVIEW_WAIT_MARGIN_SECONDS;
    let deadline = Instant::now() + Duration::from_secs(wait_seconds);
    loop {
        let record = load_action_or_error(state, account.account_id, action_id).await?;
        if is_decided(&record) {
            finish_decision_notification(state, action_id);
            return Ok(record);
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let _ = tokio::time::timeout(remaining, notification.notified()).await;
    }

    finish_decision_notification(state, action_id);
    let record = load_action_or_error(state, account.account_id, action_id).await?;
    if !is_decided(&record) {
        return Err(ApiError::new(
            504,
            format!("no decision for action {action_id} within {wait_seconds} s"),
            "do not run the action; an unanswered review is blocked. Submit it again later with a fresh nonce and timestamp",
        ));
    }
    Ok(record)
}

fn is_decided(record: &ActionRecord) -> bool {
    record.decision != "pending" && record.decision != "scoring"
}

async fn load_action_or_error(
    state: &AppState,
    account_id: i64,
    action_id: i64,
) -> Result<ActionRecord, ApiError> {
    state
        .database
        .find_action(account_id, action_id)
        .await
        .map_err(ApiError::from_database)?
        .ok_or_else(|| {
            ApiError::new(
                404,
                format!("no action {action_id} in this account"),
                "submit the action again",
            )
        })
}

async fn describe_nonce_conflict(
    state: &AppState,
    account: &Account,
    sha256: &str,
    nonce: &str,
) -> ApiError {
    let existing = state
        .database
        .find_action_by_nonce(account.account_id, nonce)
        .await
        .ok()
        .flatten();
    let is_same_action = existing
        .map(|record| record.sha256 == sha256)
        .unwrap_or(false);
    if is_same_action {
        return ApiError::new(
            409,
            "this (sha256, nonce) pair was already submitted",
            format!(
                "poll its decision with POST /v1/action/{sha256}/{nonce} and the signed poll line, or submit a new action with a fresh nonce"
            ),
        );
    }
    ApiError::new(
        409,
        "this nonce was already used by another action of this account",
        "generate a fresh random nonce (at least 128 bits) for every action",
    )
}

// The session trail is None when a step could not be read; a call that needs scoring is then a scoring failure.
pub async fn decide_action(
    state: &AppState,
    account: &Account,
    tool_name: &str,
    action_text: &str,
    session_trail: Option<&[SessionStep]>,
    actor_id: Option<&str>,
    actor_tool_action: Option<ToolAction>,
) -> (Ruling, Option<Scores>) {
    // *SECURITY*  -  The tool's destination comes first from the signed actor's tools_go_to. A tool no rule names goes where
    // incoming_actions_go_to sends it. Only an owner-signed actor may let a tool skip the scorer: a database rule that says
    // allow, which update_policy refuses, is scored anyway.
    let server_tool_action = || {
        find_tool_destination(&account.policy.tools_go_to, tool_name).map(|action| {
            if action == ToolAction::Allow {
                ToolAction::Gate
            } else {
                action
            }
        })
    };
    let tool_ruling = match actor_tool_action.or_else(server_tool_action) {
        Some(tool_action) => rule_on_tool_destination(&account.policy, tool_action),
        None => rule_before_scoring(&account.policy),
    };
    if let Some(ruling) = tool_ruling {
        return (ruling, None);
    }
    let Some(session_trail) = session_trail else {
        return (rule_on_scoring_failure(&account.policy), None);
    };

    let parsed_action = serde_json::from_str::<Value>(action_text).ok();
    let fingerprint = parsed_action
        .as_ref()
        .map(compute_action_fingerprint)
        .unwrap_or_default();
    match state
        .database
        .read_current_label_for_fingerprint(account.account_id, actor_id, &fingerprint)
        .await
    {
        Ok(Some(label)) if label == "blocked" => {
            return (rule_on_blocked_repeat(&account.policy), None);
        }
        Ok(_) => {}
        Err(error) => {
            eprintln!(
                "gate0: account {} blocked-repeat check failed: {error}",
                account.account_id
            );
            return (rule_on_scoring_failure(&account.policy), None);
        }
    }

    let arguments = parsed_action
        .as_ref()
        .map(|action| action["args"].clone())
        .unwrap_or(Value::Null);
    let examples = load_prompt_examples(state, account, actor_id, tool_name, &arguments).await;
    let (approved_examples, blocked_examples) = match examples {
        Ok(examples) => examples,
        Err(error) => {
            eprintln!(
                "gate0: account {} examples unavailable: {error}",
                account.account_id
            );
            return (rule_on_scoring_failure(&account.policy), None);
        }
    };

    let input = ScoringInput {
        policy: &account.policy,
        action_text,
        approved_examples: &approved_examples,
        blocked_examples: &blocked_examples,
        session_trail,
    };
    match score_action(&state.config, &input, &state.inference_slots).await {
        Ok(scores) => (rule_on_scores(&account.policy, &scores), Some(scores)),
        Err(error) => {
            eprintln!(
                "gate0: account {} scoring failed: {error}",
                account.account_id
            );
            (rule_on_scoring_failure(&account.policy), None)
        }
    }
}

// *SECURITY*  -  gate0's own key may auto-allow only the tools the signed policy file grants it; anything else, or any
// doubt about the file, goes to a human instead.
async fn apply_machine_limit(
    state: &AppState,
    account: &Account,
    tool_name: &str,
    ruling: Ruling,
) -> Ruling {
    // A delayed action ends in the machine's allow, so the same limit applies to it.
    if ruling.decision != Decision::Allow && ruling.decision != Decision::Delayed {
        return ruling;
    }
    let manifest = state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .clone();
    let Some(loaded) = manifest else {
        return Ruling {
            decision: Decision::Pending,
            decided_by: "policy:no_policy_file".to_string(),
        };
    };
    if loaded.manifest.account.name != account.name {
        return ruling;
    }
    if loaded.manifest.machine_may_approve(tool_name) {
        return ruling;
    }
    Ruling {
        decision: Decision::Pending,
        decided_by: "policy:machine_limit".to_string(),
    }
}

// The examples a call is compared with, per label: the actor's newest current examples, opened, then chosen by tool and by
// how close their arguments are to the call's (select_examples).
pub async fn load_prompt_examples(
    state: &AppState,
    account: &Account,
    actor_id: Option<&str>,
    tool_name: &str,
    arguments: &Value,
) -> Result<(Vec<String>, Vec<String>), String> {
    let limit = state.config.scoring.examples_per_label as usize;
    let mut texts_by_label = Vec::new();
    for label in ["approved", "blocked"] {
        let stored = state
            .database
            .list_current_examples(account.account_id, actor_id, label, EXAMPLE_CANDIDATE_POOL)
            .await?;
        let texts = stored
            .iter()
            .map(|example| read_stored_text(account, &example.body, example.body_is_sealed))
            .collect::<Result<Vec<String>, String>>()?;
        let candidates: Vec<ExampleCandidate> = stored
            .iter()
            .zip(&texts)
            .map(|(example, text)| ExampleCandidate {
                tool_name: example.tool_name.as_deref(),
                text,
            })
            .collect();
        let selected = select_examples(&candidates, tool_name, arguments, limit);
        texts_by_label.push(
            selected
                .into_iter()
                .map(|index| texts[index].clone())
                .collect::<Vec<String>>(),
        );
    }
    let blocked = texts_by_label.pop().expect("two labels were read");
    let approved = texts_by_label.pop().expect("two labels were read");
    Ok((approved, blocked))
}

pub async fn record_ruling(
    state: &AppState,
    account: &Account,
    action_id: i64,
    ruling: &Ruling,
    scores: Option<Scores>,
    call_timestamp: i64,
) -> Result<(), ApiError> {
    let now_ms = read_unix_milliseconds();
    let policy = &account.policy;
    let is_final = ruling.decision != Decision::Pending && ruling.decision != Decision::Delayed;
    let approval_expires_at_s = if ruling.decision == Decision::Allow {
        Some(now_ms / 1000 + policy.machine_approval_lasts_seconds)
    } else {
        None
    };
    // *SECURITY*  -  A card's countdown never outlives the approvals it can collect: an approval lasts until the call's own
    // timestamp plus the review window, so a slow scoring shortens the review rather than showing time nobody can use.
    let signable_until_ms = (call_timestamp + policy.human_review_lasts_seconds) * 1000;
    let review_deadline_ms = if ruling.decision == Decision::Pending {
        Some((now_ms + policy.human_review_lasts_seconds * 1000).min(signable_until_ms))
    } else {
        None
    };
    let delayed_until_ms = if ruling.decision == Decision::Delayed {
        Some(now_ms + policy.delayed_actions_run_after_seconds * 1000)
    } else {
        None
    };
    let is_auto_allow = ruling.decision == Decision::Allow || ruling.decision == Decision::Delayed;
    let is_sampled_allow = is_auto_allow
        && is_auto_allow_sampled_for_review(policy, scores, generate_random_fraction());
    let is_score_based_block =
        ruling.decision == Decision::Block && ruling.decided_by == "policy:thresholds";
    let is_sampled_block =
        is_score_based_block && generate_random_fraction() < policy.review_share_of_auto_blocks;
    let is_sampled_for_review = is_sampled_allow || is_sampled_block;

    let risk_level = scores.map(|scores| crate::policy::classify_risk_level(policy, scores.risk));
    let outcome = ScoringOutcome {
        action_id,
        scores,
        decision: ruling.decision.as_str(),
        decided_by: &ruling.decided_by,
        decided_at_ms: is_final.then_some(now_ms),
        approval_expires_at_s,
        review_deadline_ms,
        delayed_until_ms,
        is_sampled_for_review,
        risk_level,
    };
    state
        .database
        .complete_scoring(&outcome)
        .await
        .map_err(ApiError::from_database)?;
    if ruling.decision == Decision::Pending {
        crate::review::route_pending_action(state, account.account_id, action_id).await;
    }
    Ok(())
}

// *SECURITY*  -  Only an allow is signed: it is the one answer that lets a call run, and an executor runs nothing without
// verifying it. A block and a waiting answer carry no signature; a forged one could only stop or hold a call, which a
// server that does not answer can do anyway, and none costs a hash-based signature. A block is a final 200; a pending or
// delayed answer is 202, not decided yet: ask again after retry_ms.
pub async fn compose_decision_response(
    state: &AppState,
    account: &Account,
    record: &ActionRecord,
) -> Result<(u16, Value), ApiError> {
    let decision = Decision::parse(&record.decision).unwrap_or(Decision::Pending);
    let now_ms = read_unix_milliseconds();
    let now_seconds = now_ms / 1000;
    let poll_interval_ms = account.policy.read_async_poll_milliseconds();
    match decision {
        Decision::Block => {
            return Ok((
                200,
                json!({ "allow": false, "retry_ms": 0, "sha256": record.sha256, "nonce": record.nonce, "account": account.name }),
            ));
        }
        Decision::Pending => {
            let review_deadline_s = record
                .review_deadline_ms
                .map(|deadline| deadline / 1000)
                .unwrap_or(now_seconds + account.policy.human_review_lasts_seconds);
            return Ok((
                202,
                json!({ "allow": false, "retry_ms": poll_interval_ms, "sha256": record.sha256, "nonce": record.nonce, "exp": review_deadline_s, "account": account.name }),
            ));
        }
        Decision::Delayed => {
            let delayed_until_s = record
                .delayed_until_ms
                .map(|until| until / 1000)
                .unwrap_or(now_seconds);
            let retry_ms = record
                .delayed_until_ms
                .map(|until| (until - now_ms).max(poll_interval_ms))
                .unwrap_or(poll_interval_ms);
            return Ok((
                202,
                json!({ "allow": false, "retry_ms": retry_ms, "sha256": record.sha256, "nonce": record.nonce, "exp": delayed_until_s, "delayed_until": delayed_until_s, "account": account.name }),
            ));
        }
        Decision::Allow => {}
    }

    let expires_unix_seconds = match record.delayed_until_ms {
        Some(_) => read_delayed_approval_expiry(state, account, record, now_ms).await?,
        None => record.approval_expires_at_s.unwrap_or(now_seconds),
    };
    // *SECURITY*  -  An operators' allow carries the signature of every operator who approved, so the executor checks each one
    // and counts the actor's quorum itself instead of trusting gate0's count. A delayed action is a machine allow whose run
    // people may only stop or bring forward: its proof is always gate0's own, and the votes that released it early stay
    // with the record, out of the answer.
    let approvals = if record.delayed_until_ms.is_some() {
        Vec::new()
    } else {
        state
            .database
            .list_operator_approvals(account.account_id, record.action_id)
            .await
            .map_err(ApiError::from_database)?
    };
    if !approvals.is_empty() {
        let approvals: Vec<Value> = approvals
            .iter()
            .map(|(kid, signature)| json!({ "kid": kid, "sig": signature }))
            .collect();
        return Ok((
            200,
            json!({ "allow": true, "retry_ms": 0, "sha256": record.sha256, "nonce": record.nonce, "exp": expires_unix_seconds, "approvals": approvals, "account": account.name }),
        ));
    }
    // gate0's own allow, signed once, is what every later answer for this action carries.
    if let (Some(kid), Some(signature)) = (&record.approval_kid, &record.approval_signature) {
        return Ok((
            200,
            json!({ "allow": true, "retry_ms": 0, "sha256": record.sha256, "nonce": record.nonce, "exp": expires_unix_seconds, "kid": kid, "sig": signature, "account": account.name }),
        ));
    }

    // *SECURITY*  -  The tool name enters the signed text, so a stored name that cannot be read or fails the rule signs
    // nothing: the actor gets an error, never an unsigned or mislabeled decision.
    let tool_name = read_tool_name(account, record)
        .filter(|name| validate_tool_name(name).is_ok())
        .ok_or_else(|| {
            ApiError::from_database(format!(
                "action {} has no readable tool name to sign",
                record.action_id
            ))
        })?;
    let (kid, key_type, secret_bytes) = load_signing_secret(state, account.account_id).await?;
    let fields = SignedFields {
        tool_name: &tool_name,
        sha256: &record.sha256,
        expires_unix_seconds,
        account_name: &account.name,
    };
    let message = crate::sign::compose_signed_message(&fields);
    let signature = {
        let _signing_slot = state
            .signing_slots
            .acquire()
            .await
            .expect("the signing semaphore is never closed");
        crate::sign::sign_with_stored_secret_on_blocking_thread(key_type, secret_bytes, message)
            .await
            .map_err(ApiError::from_database)?
    };
    state
        .database
        .keep_machine_approval(account.account_id, record.action_id, &kid, &signature)
        .await
        .map_err(ApiError::from_database)?;
    Ok((
        200,
        json!({ "allow": true, "retry_ms": 0, "sha256": record.sha256, "nonce": record.nonce, "exp": expires_unix_seconds, "kid": kid, "sig": signature, "account": account.name }),
    ))
}

// *SECURITY*  -  A delayed action's approval is signed when the executor first picks it up after the delay, and lasts
// machine_approval_lasts_seconds from then, as any APPROVE. That first expiry is stored, so a later pickup gets the same
// one and never a fresh window. One not picked up within the pickup window is never signed.
async fn read_delayed_approval_expiry(
    state: &AppState,
    account: &Account,
    record: &ActionRecord,
    now_ms: i64,
) -> Result<i64, ApiError> {
    let released_at_ms = record.decided_at_ms.ok_or_else(|| {
        ApiError::from_database(format!(
            "delayed action {} is allowed but has no release time",
            record.action_id
        ))
    })?;
    let pickup_deadline_ms = released_at_ms + DELAYED_ACTION_PICKUP_SECONDS * 1000;
    if now_ms > pickup_deadline_ms {
        return Err(ApiError::new(
            410,
            format!(
                "action {} ran out of its delay at {} ms and was not picked up within {DELAYED_ACTION_PICKUP_SECONDS} s",
                record.action_id, released_at_ms
            ),
            "do not run it; submit the action again with a fresh nonce and timestamp",
        ));
    }
    let first_expiry_s = now_ms / 1000 + account.policy.machine_approval_lasts_seconds;
    state
        .database
        .fix_delayed_approval_expiry(account.account_id, record.action_id, first_expiry_s)
        .await
        .map_err(ApiError::from_database)
}

async fn load_signing_secret(
    state: &AppState,
    account_id: i64,
) -> Result<(String, String, Vec<u8>), ApiError> {
    let stored = state
        .database
        .load_active_signing_key(account_id)
        .await
        .map_err(ApiError::from_database)?;
    let secret_bytes = match (stored.secret_key_is_sealed, state.master_key.as_ref()) {
        (false, _) => stored.secret_key,
        (true, Some(master_key)) => open(
            master_key,
            &stored.secret_key,
            &compose_associated_data(PURPOSE_SIGNING_KEY, account_id),
        )
        .map_err(ApiError::from_database)?,
        (true, None) => {
            return Err(ApiError::from_database(format!(
                "account {account_id} signing key is sealed but no master key is configured"
            )));
        }
    };
    Ok((stored.kid, stored.key_type, secret_bytes))
}

// The explicit async mode: a caller that cannot hold the action request open signs a poll with the same executor key.
// *SECURITY*  -  The poll signature binds the key to the action's sha256 and nonce, and the record must have been submitted
// by that same executor key, so one executor cannot read another's decision.
pub async fn handle_post_poll(
    state: &AppState,
    request: Request<Incoming>,
    sha256: &str,
    nonce: &str,
) -> Result<Response<ResponseBody>, ApiError> {
    let kid = read_executor_kid(request.headers())?;
    let signed_body =
        read_body_limited(request.into_body(), MAXIMUM_SIGNATURE_LINE_CHARACTERS + 1).await?;
    let (signature, rest) = split_signed_body(&signed_body)?;
    if !rest.is_empty() {
        return Err(ApiError::bad_request(
            "a poll's body is only the signature line",
            "send the signature over the poll message and one newline, and nothing after it",
        ));
    }
    validate_action_identity(sha256, nonce)?;
    let executor_key = load_executor_key(state, &kid).await?;
    let fields = PollSignedFields {
        account_name: &executor_key.account_name,
        actor_id: &executor_key.actor_id,
        executor_id: &executor_key.executor_id,
        kid: &kid,
        sha256,
        nonce,
    };
    if !verify_poll_signature_for_key_type(
        &executor_key.key_type,
        &executor_key.public_key,
        &fields,
        &signature,
    ) {
        return Err(ApiError::new(
            401,
            "the poll signature does not verify",
            format!(
                "sign gate0-v1|{}|poll|<actor>|<executor>|<kid>|<sha256>|<nonce> with the executor key named by x-gate0-kid; the account name comes first",
                executor_key.account_name
            ),
        ));
    }

    // *SECURITY*  -  The poll answers under the same effective policy as the submission: the account's and then the
    // actor's own overrides, such as its approval lifetime and poll interval.
    let stored_account = state
        .database
        .load_account(executor_key.account_id, state.master_key.as_ref())
        .await
        .map_err(ApiError::from_database)?;
    let account = load_effective_policy_account(state, &stored_account, &executor_key.actor_id)?;
    let record = state
        .database
        .find_action_by_identity(account.account_id, sha256, nonce)
        .await
        .map_err(ApiError::from_database)?;
    let Some(record) = record else {
        return Err(ApiError::new(
            404,
            "no action with this (sha256, nonce) in your account",
            "submit it first with POST /v1/action",
        ));
    };
    if record.executor_kid.as_deref() != Some(kid.as_str()) {
        return Err(ApiError::new(
            404,
            "no action with this (sha256, nonce) was submitted by this executor key",
            "poll only the actions this key submitted",
        ));
    }

    let now_ms = read_unix_milliseconds();
    let minimum_interval_ms = account.policy.read_async_poll_milliseconds() / 2;
    {
        let mut last_poll = state
            .last_poll_ms
            .lock()
            .expect("the poll map is never poisoned");
        let previous_poll_ms = last_poll.insert(record.action_id, now_ms).unwrap_or(0);
        if now_ms - previous_poll_ms < minimum_interval_ms {
            let mut error = ApiError::new(
                429,
                "polling too fast",
                format!(
                    "wait retry_ms ({} ms) between polls",
                    account.policy.read_async_poll_milliseconds()
                ),
            );
            error.retry_ms = Some(account.policy.read_async_poll_milliseconds());
            return Err(error);
        }
    }
    let (status, answer) = compose_decision_response(state, &account, &record).await?;
    Ok(respond_json(status, &answer))
}

pub async fn handle_get_public_keys(state: &AppState) -> Result<Response<ResponseBody>, ApiError> {
    let retired_after_ms = read_unix_milliseconds() - PUBLIC_KEY_RETENTION_MS;
    let rows = state
        .database
        .list_public_keys(retired_after_ms)
        .await
        .map_err(ApiError::from_database)?;
    let keys: Vec<Value> = rows
        .iter()
        .map(|row| {
            let public_key: Vec<u8> = row.get("public_key");
            let retired_at_ms: Option<i64> = row.get("retired_at_ms");
            let status = if retired_at_ms.is_some() { "retired" } else { "active" };
            json!({ "kid": row.get::<_, String>("kid"), "account": row.get::<_, String>("account_name"), "alg": row.get::<_, String>("key_type"), "public_key": String::from_utf8(public_key).expect("a stored public key is UTF-8"), "status": status })
        })
        .collect();
    Ok(respond_json(
        200,
        &json!({ "keys": keys, "signed_message": "gate0 APPROVE <tool> (0x<sha256>) until <exp as YYYY-MM-DD HH:MM:SS> UTC [<account>]" }),
    ))
}

// The largest claim carries an SLH-DSA-SHA2-256s signature (39,723 characters) beside the key and the token.
const MAXIMUM_KEY_CLAIM_BODY_BYTES: usize = 64 * 1024;
const CLAIM_SIGNATURE_FIX: &str = "sign \"gate0 CLAIM KEY (<account>): <key_type> <token>\" with the private half of the key you send, and send the signature";

fn unknown_pending_token() -> ApiError {
    ApiError::new(
        401,
        "the pending token is unknown, expired or already used",
        "ask the owner for a new pending token; a token is single-use and expires",
    )
}

// *SECURITY*  -  This route has no bearer token: the pending token is the only credential, and it is a bearer secret the
// owner shared out of band. A claim grants nothing by itself; the owner names the key in the signed policy file. The route is
// deliberately narrow: one active claim per slot, and a conflict is quarantined and surfaced to the owner instead of being
// accepted. The key signs "gate0 CLAIM KEY (<account>): <key_type> <token>". No time is signed: the token is
// made with its slot, a resolved slot refuses every claim, and a replay with the same key changes nothing.
pub async fn handle_post_key_claim(
    state: &AppState,
    request: Request<Incoming>,
) -> Result<Response<ResponseBody>, ApiError> {
    let body = read_body_limited(request.into_body(), MAXIMUM_KEY_CLAIM_BODY_BYTES).await?;
    let claim = read_json_object(&body)?;
    let token = claim["token"]
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ApiError::bad_request(
                "the body needs a \"token\" string",
                "paste the pending token the owner shared with you",
            )
        })?;
    // *SECURITY*  -  The token enters the signed claim line, so it may hold only letters, digits, '-' and '_'.
    crate::sign::validate_pending_token(token).map_err(|error| ApiError::bad_request(error, "paste the token exactly as the owner shared it; a pending token is at most 256 letters, digits, '-' or '_'"))?;
    let key_type = claim["key_type"].as_str().ok_or_else(|| ApiError::bad_request("the body needs a \"key_type\" string", "send \"ssh-ed25519\", \"bip322\", \"eip191\", \"webauthn\" or \"sk-ssh-ed25519@openssh.com\"; nothing defaults"))?;
    let public_key_text = claim["public_key"].as_str().ok_or_else(|| {
        ApiError::bad_request(
            "the body needs a \"public_key\" string",
            "send \"ssh-ed25519:<64 hex>\", or the Bitcoin or Ethereum address of the wallet",
        )
    })?;
    let signature = claim["signature"].as_str().ok_or_else(|| {
        ApiError::bad_request("the body needs a \"signature\" string", CLAIM_SIGNATURE_FIX)
    })?;

    let (stored_material, wallet_address) = match key_type {
        crate::sign::KEY_TYPE_SSH_ED25519 => {
            let parsed = parse_executor_key(public_key_text).map_err(|error| {
                ApiError::bad_request(
                    format!("the public key is invalid: {error}"),
                    "send \"ssh-ed25519:<64 hex>\" or an OpenSSH ssh-ed25519 public key",
                )
            })?;
            (parsed.public_key, None)
        }
        crate::wallet::KEY_TYPE_BIP322 => {
            let address_hash = crate::wallet::compute_bip322_address_hash(public_key_text).map_err(|error| ApiError::bad_request(format!("the wallet address is invalid: {error}"), "send the Bitcoin address as the wallet app shows it; only its hash is stored"))?;
            (address_hash, Some(public_key_text.trim().to_string()))
        }
        crate::eip191::KEY_TYPE_EIP191 => {
            let address_text = public_key_text
                .trim()
                .strip_prefix("eip191:")
                .unwrap_or(public_key_text.trim());
            let address_hash = crate::eip191::compute_eip191_address_hash(address_text).map_err(|error| ApiError::bad_request(format!("the wallet address is invalid: {error}"), "send the Ethereum address (0x and 40 hex digits) as the wallet shows it; only its hash is stored"))?;
            (address_hash, Some(address_text.to_string()))
        }
        crate::webauthn::KEY_TYPE_WEBAUTHN => {
            let material = public_key_text
                .trim()
                .strip_prefix("webauthn:")
                .unwrap_or(public_key_text.trim());
            let parsed = crate::webauthn::parse_webauthn_key(material).map_err(|error| ApiError::bad_request(format!("the passkey is invalid: {error}"), "send \"webauthn:<site>:<the base64url SubjectPublicKeyInfo from getPublicKey()>\""))?;
            (parsed, None)
        }
        crate::fido::KEY_TYPE_FIDO_ED25519 => {
            let parsed = crate::fido::parse_pasted_fido_key(public_key_text).map_err(|error| {
                ApiError::bad_request(
                    format!("the FIDO key is invalid: {error}"),
                    "send the line from your id_ed25519_sk.pub file",
                )
            })?;
            (parsed, None)
        }
        crate::p384::KEY_TYPE_NISTP384 => {
            let material = public_key_text
                .trim()
                .strip_prefix("nistp384:")
                .unwrap_or(public_key_text.trim());
            let parsed = crate::p384::parse_p384_public_key(material).map_err(|error| {
                ApiError::bad_request(
                    format!("the P-384 key is invalid: {error}"),
                    "send the base64 OpenSSH ecdsa-sha2-nistp384 public key",
                )
            })?;
            (parsed, None)
        }
        crate::hybrid::KEY_TYPE_HYBRID => {
            let material = public_key_text
                .trim()
                .strip_prefix("nistp384+mldsa87:")
                .unwrap_or(public_key_text.trim());
            let (public_key, mldsa_public_key) = crate::hybrid::parse_hybrid_public_key(material)
                .map_err(|error| {
                ApiError::bad_request(
                    format!("the hybrid key is invalid: {error}"),
                    "send \"nistp384+mldsa87:<P-384 blob>.<ML-DSA-87 public key>\"",
                )
            })?;
            (
                crate::hybrid::compose_hybrid_public_key(&public_key, &mldsa_public_key),
                None,
            )
        }
        crate::slhdsa::KEY_TYPE_SLH_DSA_128S | crate::slhdsa::KEY_TYPE_SLH_DSA_256S => {
            let material = public_key_text
                .trim()
                .strip_prefix(&format!("{key_type}:"))
                .unwrap_or(public_key_text.trim());
            let parsed =
                crate::slhdsa::parse_slh_dsa_public_key(key_type, material).map_err(|error| {
                    ApiError::bad_request(
                        format!("the SLH-DSA key is invalid: {error}"),
                        format!("send \"{key_type}:<base64url public key>\""),
                    )
                })?;
            (parsed, None)
        }
        other => {
            return Err(ApiError::bad_request(
                format!("the key type {other:?} cannot enroll a human key"),
                "send \"nistp384\", \"slh-dsa-sha2-128s\", \"slh-dsa-sha2-256s\", \"nistp384+mldsa87\", \"ssh-ed25519\", \"bip322\", \"eip191\", \"webauthn\" or \"sk-ssh-ed25519@openssh.com\"",
            ));
        }
    };

    let token_hash = compute_sha256_hex(token.as_bytes());
    let Some(pending) = state
        .database
        .find_pending_key_by_token_hash(&token_hash)
        .await
        .map_err(ApiError::from_database)?
    else {
        return Err(unknown_pending_token());
    };
    let now_ms = read_unix_milliseconds();
    if pending.resolved_at_ms.is_some() || pending.expires_at_ms < now_ms {
        return Err(unknown_pending_token());
    }
    let mut account = state
        .database
        .load_account(pending.account_id, state.master_key.as_ref())
        .await
        .map_err(ApiError::from_database)?;
    // *SECURITY*  -  The signed file, not the database row, names the key types this account allows.
    let manifest = state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .clone();
    let Some(loaded) = manifest else {
        return Err(ApiError::new(
            409,
            "no signed policy file is loaded",
            "load the owner-signed policy.toml with reload_config",
        ));
    };
    if loaded.manifest.account.name != account.name {
        return Err(ApiError::new(
            409,
            "the signed policy file belongs to another account",
            "load the account's own policy file",
        ));
    }
    loaded
        .manifest
        .account
        .policy
        .apply_core_to(&mut account.policy);
    if !crate::sign::is_key_type_allowed(
        &account.policy.allowed_key_types_without_post_quantum,
        key_type,
    ) {
        return Err(ApiError::bad_request(
            format!("the key type {key_type:?} is not allowed in this account"),
            "ask the owner to name that type in allowed_key_types_without_post_quantum, or claim a P-384, SLH-DSA or hybrid key",
        ));
    }
    if crate::sign::validate_account_name(&account.name).is_err() {
        return Err(ApiError::new(
            409,
            format!(
                "the account {:?} has a name no signed line can carry",
                account.name
            ),
            "create the account again under a name of 1 to 10 letters, digits or '_'",
        ));
    }

    let message = crate::sign::compose_claim_message(&account.name, key_type, token);
    let is_verified = crate::sign::verify_operator_signature(
        key_type,
        &stored_material,
        &message,
        signature,
        wallet_address.as_deref(),
    );
    if !is_verified {
        return Err(ApiError::new(
            401,
            "the claim signature does not verify",
            CLAIM_SIGNATURE_FIX,
        ));
    }

    // *SECURITY*  -  A retired key is refused before anything is written, so a refused claim leaves the slot as it was.
    if state
        .database
        .is_operator_key_retired(pending.account_id, key_type, &stored_material)
        .await
        .map_err(ApiError::from_database)?
    {
        return Err(ApiError::new(
            403,
            "this key was retired and cannot be enrolled again",
            "create a fresh key on the device; a retired key stays retired",
        ));
    }
    let kid = crate::sign::derive_operator_key_id(key_type, &stored_material);
    let fingerprint = compute_sha256_hex(format!("{key_type}:{stored_material}").as_bytes());
    let new_claim = NewKeyClaim {
        pending_key_id: pending.pending_key_id,
        key_type,
        public_key: &stored_material,
        kid: &kid,
        fingerprint: &fingerprint,
        signature,
        claimed_at_ms: now_ms,
    };
    let is_quarantined = state
        .database
        .insert_key_claim(&new_claim)
        .await
        .map_err(|error| {
            ApiError::new(
                409,
                format!("the claim is refused: {error}"),
                "ask the owner for a new pending token",
            )
        })?;

    // The claim is the only enrollment door, so a key that wins the slot is registered as an enrolled key at once; a
    // quarantined second key never is. Being enrolled grants nothing: the owner still has to name it in the signed policy file.
    if !is_quarantined {
        let Some(operator_id) = state
            .database
            .find_operator_id_by_name(pending.account_id, &pending.operator_name)
            .await
            .map_err(ApiError::from_database)?
        else {
            return Err(ApiError::new(
                409,
                format!(
                    "the slot names the operator {:?}, who no longer exists",
                    pending.operator_name
                ),
                "ask the owner for a slot that names a current operator",
            ));
        };
        state
            .database
            .enroll_operator_key(operator_id, key_type, &stored_material)
            .await
            .map_err(ApiError::from_database)?;
    }
    state.database.insert_audit(pending.account_id, &format!("pending-key:{}", pending.pending_key_id), "claim_pending_key", &json!({ "kid": kid, "key_type": key_type, "fingerprint": fingerprint, "operator": pending.operator_name }), now_ms).await.map_err(ApiError::from_database)?;
    // The second claimer gets the same answer as the first: the conflict is shown to the owner, not to the caller.
    let advisory = crate::sign::is_key_type_without_post_quantum(key_type)
        .then_some(crate::sign::ADVISORY_NOT_COMPLIANT_LABEL);
    Ok(respond_json(
        200,
        &json!({ "kid": kid, "key_type": key_type, "fingerprint": fingerprint, "state": "claimed", "advisory": advisory }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_signature_line_accepts_each_executor_form() {
        assert!(
            validate_signature(&"A-_9".repeat(1964)).is_ok(),
            "an SLH-DSA-SHA2-128s signature is 10,475 base64url characters"
        );
        assert!(
            validate_signature(&"a".repeat(MAXIMUM_SIGNATURE_LINE_CHARACTERS)).is_ok(),
            "an SLH-DSA-SHA2-256s signature is the longest line"
        );
        assert!(
            validate_signature(&format!("{}.{}", "a".repeat(192), "A-_9")).is_ok(),
            "the hybrid signature is 192 hex, a dot and a base64url half"
        );
        assert!(
            validate_signature(&"a".repeat(128)).is_ok(),
            "an opt-in Ed25519 signature is 128 lowercase hex"
        );
    }

    #[test]
    fn a_malformed_signature_line_is_refused() {
        for refused in [
            String::new(),
            "a".repeat(MAXIMUM_SIGNATURE_LINE_CHARACTERS + 1),
            "abc=".to_string(),
            "ab+/".to_string(),
            "ab cd".to_string(),
            "abc\r".to_string(),
        ] {
            assert!(
                validate_signature(&refused).is_err(),
                "the malformed signature {refused:?} must be refused"
            );
        }
    }

    #[test]
    fn a_member_repeated_at_the_top_or_in_previous_is_refused() {
        assert!(
            refuse_repeated_members(br#"{"tool":"a","context":"x","context":"y"}"#).is_err(),
            "a repeated top-level member must be refused"
        );
        assert!(
            refuse_repeated_members(
                br#"{"tool":"a","previous":[{"action":"s/n","action":"t/m","is_error":false}]}"#
            )
            .is_err(),
            "a repeated member in a previous entry must be refused"
        );
        assert!(refuse_repeated_members(br#"{"tool":"a","args":{"x":1,"y":{"x":2}},"previous":[{"action":"s/n","is_error":false}]}"#).is_ok(), "the same name at different levels is not a repeat");
        assert!(
            refuse_repeated_members(br#"{"tool":"a","previous":"not a list"}"#).is_ok(),
            "a malformed previous is left to its own check"
        );
        let error = refuse_repeated_members(
            br#"{"previous":[{"action":"s/n","action":"t/m"}],"tool":"a"}"#,
        )
        .expect_err("a repeat inside previous is refused");
        assert!(
            error.error.contains("\"action\" appears twice"),
            "the error names the repeated member itself: {}",
            error.error
        );
    }

    #[test]
    fn a_signed_body_splits_at_the_first_newline_only() {
        let (signature, action) =
            split_signed_body(&Bytes::from_static(b"c2lnbmF0dXJl\n{\"tool\":\"a\\nb\"}\n"))
                .expect("a signed body splits");
        assert_eq!(signature, "c2lnbmF0dXJl", "the first line is the signature");
        assert_eq!(
            &action[..],
            b"{\"tool\":\"a\\nb\"}\n",
            "everything after the first newline is the action's exact bytes"
        );
        assert!(
            split_signed_body(&Bytes::from_static(b"{\"tool\":\"a\"}")).is_err(),
            "a body without a signature line must be refused"
        );
        let long_line = Bytes::from(format!(
            "{}\n{{}}",
            "a".repeat(MAXIMUM_SIGNATURE_LINE_CHARACTERS + 1)
        ));
        assert!(
            split_signed_body(&long_line).is_err(),
            "a first line longer than any signature must be refused"
        );
    }
}
