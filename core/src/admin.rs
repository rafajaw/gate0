use crate::api::compose_session_steps;
use crate::app::AppState;
use crate::auth::{
    SCOPE_ADMIN, SCOPE_REVIEWER, authenticate, authenticate_any, generate_api_token, has_scope,
    hash_api_token,
};
use crate::config::AccountPolicy;
use crate::crypto::{compose_associated_data, seal};
use crate::extension::{OperationCall, describe_edition};
use crate::http::{
    ApiError, ResponseBody, compose_event, read_body_limited, read_json_object,
    respond_event_stream, respond_json,
};
use crate::review::read_tool_name;
use crate::review::{OPERATOR_ONLINE_WINDOW_MS, summarize_action};
use crate::scorer::SESSION_TRAIL_LENGTH;
use crate::sign::{
    ApprovalLineFields, compose_approval_line, derive_operator_key_id, parse_operator_key,
    validate_signed_name, validate_tool_name,
};
use crate::store::{
    Account, ActionQuorumVote, ActionRecord, NewExample, NewSigningKey, OperatorVerdict,
    PURPOSE_SIGNING_KEY, TokenRecord, VoteOutcome, prepare_stored_text, read_stored_text,
};
use crate::util::{
    format_unix_seconds_as_utc, read_unix_milliseconds, read_unix_seconds, truncate_text,
};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

const MAXIMUM_ADMIN_BODY_BYTES: usize = 4 * 1024 * 1024;
pub const STATISTICS_WINDOW_MS: i64 = 24 * 3600 * 1000;
const EVENT_KEEPALIVE: Duration = Duration::from_secs(15);
const MAXIMUM_LIST_LIMIT: i64 = 2000;
const MAXIMUM_TRAIL_ARGUMENT_CHARACTERS: usize = 300;

pub struct Operation {
    pub name: &'static str,
    pub scope: &'static str,
    pub description: &'static str,
    pub input_schema: &'static str,
}

const NO_INPUT: &str = r#"{"type":"object","properties":{}}"#;
const LIMIT_INPUT: &str =
    r#"{"type":"object","properties":{"limit":{"type":"integer","minimum":1,"maximum":2000}}}"#;
const ACTION_VERDICT_INPUT: &str = r#"{"type":"object","properties":{"action_id":{"type":"integer"},"verdict":{"type":"string","enum":["approve","block"]},"kid":{"type":"string"},"exp":{"type":"integer"},"signature":{"type":"string"}},"required":["action_id","verdict"]}"#;
const APPROVAL_FIX: &str = "sign the approval line \"gate0 APPROVE until <the call's deadline as YYYY-MM-DD HH:MM:SS> UTC (<account>/<actor>): [*CHECK* 0x<sha256 of the exact body>] <tool> <the body's exact args>\", cut to longest_line_to_sign when it is longer, with an operator key the signed policy file names for you and this tool; the deadline is the body's timestamp plus the actor's human_review_lasts_seconds; pass kid and signature (hex, or base64 BIP-322 for a wallet, with the address)";

pub const OPERATIONS: &[Operation] = &[
    Operation {
        name: "get_session",
        scope: SCOPE_REVIEWER,
        description: "Show who this token belongs to: account, operator and scopes.",
        input_schema: NO_INPUT,
    },
    Operation {
        name: "get_edition",
        scope: SCOPE_REVIEWER,
        description: "Show this server's edition (core or enterprise), the state of its license, and which Enterprise features are active.",
        input_schema: NO_INPUT,
    },
    Operation {
        name: "list_queue",
        scope: SCOPE_REVIEWER,
        description: "List actions waiting for a human, each with its session trail. lane: mine (assigned to me), shared (unassigned), samples (auto-allowed, auto-blocked and delayed items picked for review, every medium-risk auto-allow among them, riskiest first) or pending (all).",
        input_schema: r#"{"type":"object","properties":{"lane":{"type":"string","enum":["mine","shared","samples","pending"]},"limit":{"type":"integer","minimum":1,"maximum":2000}}}"#,
    },
    Operation {
        name: "get_action",
        scope: SCOPE_REVIEWER,
        description: "Show one action with its body, scores, risk level, decision and session trail.",
        input_schema: r#"{"type":"object","properties":{"action_id":{"type":"integer"}},"required":["action_id"]}"#,
    },
    Operation {
        name: "decide_action",
        scope: SCOPE_REVIEWER,
        description: "Approve or block a pending action. An approval needs kid, exp and signature from an operator key the signed policy file names. An actor quorum returns a vote count and keeps the action pending until its threshold. On a delayed action, a signed approval runs it now, signed until its delayed_until. On a decided action this records a correction for future scoring. Every decision becomes an example.",
        input_schema: ACTION_VERDICT_INPUT,
    },
    Operation {
        name: "review_sample",
        scope: SCOPE_REVIEWER,
        description: "Give a verdict on an auto-decided action picked for sampled review. block on an auto-allow teaches the scorer and revokes the record; approve on an auto-block teaches it that such work is fine. On a delayed action, block stops it before it runs; approve is refused, since running it early is a signed decide_action.",
        input_schema: ACTION_VERDICT_INPUT,
    },
    Operation {
        name: "list_feed",
        scope: SCOPE_REVIEWER,
        description: "List the most recent actions of the account, newest first.",
        input_schema: LIMIT_INPUT,
    },
    Operation {
        name: "list_history",
        scope: SCOPE_REVIEWER,
        description: "List recent calls with their three scores, decision and who decided, without bodies, to see and preview threshold changes.",
        input_schema: LIMIT_INPUT,
    },
    Operation {
        name: "get_stats",
        scope: SCOPE_REVIEWER,
        description: "Counters for the last 24 hours. The Enterprise Edition adds per-operator statistics and inter-operator agreement; for admins also the decoy results per operator.",
        input_schema: NO_INPUT,
    },
    Operation {
        name: "list_operators",
        scope: SCOPE_REVIEWER,
        description: "List operators with their online state, open items, teams and the public keys their devices enrolled.",
        input_schema: NO_INPUT,
    },
    Operation {
        name: "get_signers",
        scope: SCOPE_REVIEWER,
        description: "Show the signed policy file's owner, machine key, operators, roles and actors. The file is the only source of truth; there are no authority or roster documents.",
        input_schema: NO_INPUT,
    },
    Operation {
        name: "retire_operator_key",
        scope: SCOPE_ADMIN,
        description: "Retire a key the signed policy file names. A retired key cannot approve, even if the file still lists it. The owner key cannot be retired.",
        input_schema: r#"{"type":"object","properties":{"kid":{"type":"string"}},"required":["kid"]}"#,
    },
    Operation {
        name: "create_pending_key",
        scope: SCOPE_ADMIN,
        description: "Create a pending slot for a human key. The owner sends only the SHA-256 of the token, shares the raw token out of band, and the operator claims the slot with a signed enrollment message.",
        input_schema: r#"{"type":"object","properties":{"operator":{"type":"string"},"token_hash":{"type":"string"},"ttl_seconds":{"type":"integer"}},"required":["operator","token_hash"]}"#,
    },
    Operation {
        name: "list_pending_keys",
        scope: SCOPE_ADMIN,
        description: "List the pending key slots and their claims, including a quarantined second claim. The owner alerts on a second claim and finalizes the signed policy file.",
        input_schema: NO_INPUT,
    },
    Operation {
        name: "resolve_key_claim",
        scope: SCOPE_ADMIN,
        description: "Resolve a pending key slot: accept its active claim, accept one exact claim by its kid (accept_claim), reject it, or reset the slot. The enrolled keys follow; the signed policy file stays the authority.",
        input_schema: r#"{"type":"object","properties":{"pending_key_id":{"type":"integer"},"action":{"type":"string","enum":["accept","accept_claim","reject","reset"]},"kid":{"type":"string"}},"required":["pending_key_id","action"]}"#,
    },
    Operation {
        name: "get_policy",
        scope: SCOPE_REVIEWER,
        description: "Show the account policy: thresholds, risk levels and categories, review-everything, tool rules, sampling, decoys, timeouts.",
        input_schema: NO_INPUT,
    },
    Operation {
        name: "reload_config",
        scope: SCOPE_ADMIN,
        description: "Reload the signed policy file from disk and verify it against the owner's key. The last-known-good config stays in memory if the new file is missing or invalid.",
        input_schema: NO_INPUT,
    },
    Operation {
        name: "update_policy",
        scope: SCOPE_ADMIN,
        description: "Change policy fields, for example {\"changes\":{\"incoming_actions_go_to\":\"human\"}}, thresholds such as allow_when_pattern_at_or_above and block_when_pattern_at_or_below, the risk edges delay_when_risk_at_or_above and ask_a_human_when_risk_at_or_above, delayed_actions_run_after_seconds, or decoy_share. Every change is logged with the old and new policy.",
        input_schema: r#"{"type":"object","properties":{"changes":{"type":"object"}},"required":["changes"]}"#,
    },
    Operation {
        name: "import_examples",
        scope: SCOPE_ADMIN,
        description: "Add labeled examples for one actor: {\"examples\":[{\"actor\":\"<actor id>\",\"label\":\"approved\"|\"blocked\",\"text\":\"<action JSON>\"}]}. Examples are never shared between actors.",
        input_schema: r#"{"type":"object","properties":{"examples":{"type":"array","items":{"type":"object","properties":{"actor":{"type":"string"},"label":{"type":"string","enum":["approved","blocked"]},"text":{"type":"string"}},"required":["actor","label","text"]}}},"required":["examples"]}"#,
    },
    Operation {
        name: "export_examples",
        scope: SCOPE_ADMIN,
        description: "Export every example, corrections included, oldest first.",
        input_schema: NO_INPUT,
    },
    Operation {
        name: "rotate_signing_key",
        scope: SCOPE_ADMIN,
        description: "Create a new Ed25519 signing key; the old one is retired but stays published for 24 hours.",
        input_schema: NO_INPUT,
    },
    Operation {
        name: "create_operator",
        scope: SCOPE_ADMIN,
        description: "Create a human operator and return their token (shown once). role: reviewer or admin.",
        input_schema: r#"{"type":"object","properties":{"name":{"type":"string"},"role":{"type":"string","enum":["reviewer","admin"]}},"required":["name","role"]}"#,
    },
    Operation {
        name: "get_push_settings",
        scope: SCOPE_REVIEWER,
        description: "Show whether Web Push is on and the VAPID public key (base64url) a browser subscribes with.",
        input_schema: NO_INPUT,
    },
    Operation {
        name: "subscribe_push",
        scope: SCOPE_REVIEWER,
        description: "Register this operator device's Web Push subscription: endpoint, p256dh and auth from PushSubscription.toJSON(). Waiting items assigned to the operator, or nobody, are pushed as risk level and tool only.",
        input_schema: r#"{"type":"object","properties":{"endpoint":{"type":"string"},"p256dh":{"type":"string"},"auth":{"type":"string"}},"required":["endpoint","p256dh","auth"]}"#,
    },
    Operation {
        name: "unsubscribe_push",
        scope: SCOPE_REVIEWER,
        description: "Remove a Web Push subscription by endpoint.",
        input_schema: r#"{"type":"object","properties":{"endpoint":{"type":"string"}},"required":["endpoint"]}"#,
    },
    Operation {
        name: "list_executor_keys",
        scope: SCOPE_ADMIN,
        description: "List the account's executor keys, active and retired. A retired key cannot submit an action.",
        input_schema: NO_INPUT,
    },
    Operation {
        name: "retire_executor_key",
        scope: SCOPE_ADMIN,
        description: "Retire an executor key. The key stops submitting actions immediately and stays retired through every reload, even while the signed file still names it; the owner names a fresh key to replace it.",
        input_schema: r#"{"type":"object","properties":{"kid":{"type":"string"}},"required":["kid"]}"#,
    },
    Operation {
        name: "list_tokens",
        scope: SCOPE_ADMIN,
        description: "List human tokens (never their values).",
        input_schema: NO_INPUT,
    },
    Operation {
        name: "revoke_token",
        scope: SCOPE_ADMIN,
        description: "Revoke a token by id.",
        input_schema: r#"{"type":"object","properties":{"token_id":{"type":"integer"}},"required":["token_id"]}"#,
    },
    Operation {
        name: "list_audit_log",
        scope: SCOPE_ADMIN,
        description: "List audit entries, newest first: who decided or changed what, and when.",
        input_schema: LIMIT_INPUT,
    },
    Operation {
        name: "shred_account",
        scope: SCOPE_ADMIN,
        description: "Crypto-shred the account: its data key is destroyed, every sealed body becomes unreadable and every token is revoked. Irreversible. confirm_account_name must equal the account name.",
        input_schema: r#"{"type":"object","properties":{"confirm_account_name":{"type":"string"}},"required":["confirm_account_name"]}"#,
    },
];

// The catalog of the admin API and the admin MCP server: the core's operations, then those of the edition.
pub fn list_operations(state: &AppState) -> impl Iterator<Item = &'static Operation> {
    OPERATIONS.iter().chain(state.extension.list_operations())
}

pub fn describe_actor(token: &TokenRecord) -> String {
    match token.operator_id {
        Some(operator_id) => format!("operator:{operator_id}"),
        None => format!("token:{}", token.token_id),
    }
}

pub fn read_integer(arguments: &Value, name: &str) -> Result<i64, ApiError> {
    arguments[name].as_i64().ok_or_else(|| {
        ApiError::bad_request(
            format!("\"{name}\" must be an integer"),
            format!("pass \"{name}\" as a number"),
        )
    })
}

pub fn read_text<'arguments>(
    arguments: &'arguments Value,
    name: &str,
) -> Result<&'arguments str, ApiError> {
    arguments[name]
        .as_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| {
            ApiError::bad_request(
                format!("\"{name}\" must be a non-empty string"),
                format!("pass \"{name}\" as a string"),
            )
        })
}

fn read_limit(arguments: &Value, default_limit: i64) -> i64 {
    arguments["limit"]
        .as_i64()
        .unwrap_or(default_limit)
        .clamp(1, MAXIMUM_LIST_LIMIT)
}

pub fn read_verdict(arguments: &Value) -> Result<&str, ApiError> {
    let verdict = read_text(arguments, "verdict")?;
    if verdict != "approve" && verdict != "block" {
        return Err(ApiError::bad_request(
            format!("verdict \"{verdict}\" is unknown"),
            "use \"approve\" or \"block\"",
        ));
    }
    Ok(verdict)
}

pub fn require_operator(token: &TokenRecord) -> Result<i64, ApiError> {
    token.operator_id.ok_or_else(|| {
        ApiError::new(
            403,
            "only a human operator's token can record decisions",
            "use a token created with create_operator",
        )
    })
}

pub async fn execute_operation(
    state: &AppState,
    token: &TokenRecord,
    operation_name: &str,
    arguments: &Value,
) -> Result<Value, ApiError> {
    let Some(operation) = list_operations(state).find(|operation| operation.name == operation_name)
    else {
        return Err(ApiError::new(
            404,
            format!("unknown operation \"{operation_name}\""),
            format!(
                "use one of: {}",
                list_operations(state)
                    .map(|operation| operation.name)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    };
    if !has_scope(token, operation.scope) {
        return Err(ApiError::new(
            403,
            format!(
                "{operation_name} needs the \"{}\" scope; this token has [{}]",
                operation.scope,
                token.scopes.join(", ")
            ),
            "use an admin operator's token for policy, examples, keys and tokens",
        ));
    }

    let now_ms = read_unix_milliseconds();
    // A client that polls in the background (the strip) passes "presence": "away", so only real engagement marks an operator online.
    let is_background_poll = arguments["presence"] == json!("away");
    if let (Some(operator_id), false) = (token.operator_id, is_background_poll) {
        state
            .database
            .touch_operator(operator_id, now_ms)
            .await
            .map_err(ApiError::from_database)?;
    }
    let account = state
        .database
        .load_account(token.account_id, state.master_key.as_ref())
        .await
        .map_err(ApiError::from_database)?;
    let database = &state.database;

    match operation_name {
        "get_session" => {
            let operator_name = match token.operator_id {
                Some(operator_id) => Some(
                    database
                        .find_operator_name(operator_id)
                        .await
                        .map_err(ApiError::from_database)?,
                ),
                None => None,
            };
            Ok(
                json!({ "account_id": account.account_id, "account_name": account.name, "operator_id": token.operator_id, "operator_name": operator_name, "scopes": token.scopes }),
            )
        }
        "list_queue" => {
            let lane = arguments["lane"].as_str().unwrap_or("pending");
            let records = database
                .list_actions_in_lane(
                    account.account_id,
                    token.operator_id,
                    lane,
                    read_limit(arguments, 200),
                )
                .await
                .map_err(ApiError::from_database)?;
            let operator_name = read_token_operator_name(state, token).await?;
            let mut actions = Vec::with_capacity(records.len());
            for record in &records {
                if !may_operator_see_actor(
                    state,
                    &account,
                    operator_name.as_deref(),
                    record.actor_id.as_deref(),
                ) {
                    continue;
                }
                actions.push(summarize_with_session_trail(state, &account, record).await?);
            }
            Ok(json!({ "lane": lane, "actions": actions }))
        }
        "get_action" => {
            let record = find_visible_action_or_reject(
                state,
                &account,
                token,
                read_integer(arguments, "action_id")?,
            )
            .await?;
            Ok(json!({ "action": summarize_with_session_trail(state, &account, &record).await? }))
        }
        "decide_action" => decide_action(state, &account, token, arguments).await,
        "review_sample" => review_sample(state, &account, token, arguments).await,
        "list_feed" => {
            let records = database
                .list_recent_actions(account.account_id, read_limit(arguments, 100))
                .await
                .map_err(ApiError::from_database)?;
            let operator_name = read_token_operator_name(state, token).await?;
            let visible = records.iter().filter(|record| {
                may_operator_see_actor(
                    state,
                    &account,
                    operator_name.as_deref(),
                    record.actor_id.as_deref(),
                )
            });
            Ok(
                json!({ "actions": visible.map(|record| summarize_action(&account, record)).collect::<Vec<_>>() }),
            )
        }
        "list_history" => {
            let records = database
                .list_recent_actions(account.account_id, read_limit(arguments, 1000))
                .await
                .map_err(ApiError::from_database)?;
            let operator_name = read_token_operator_name(state, token).await?;
            let history: Vec<Value> = records.iter().filter(|record| record.score_pattern.is_some() && !record.is_decoy && may_operator_see_actor(state, &account, operator_name.as_deref(), record.actor_id.as_deref())).map(|record| json!({ "action_id": record.action_id, "created_at_ms": record.created_at_ms, "pattern": record.score_pattern, "risk": record.score_risk, "decision": record.decision, "decided_by": record.decided_by, "tool": record.tool_name })).collect();
            Ok(json!({ "history": history }))
        }
        "get_stats" => {
            read_statistics(OperationCall {
                state,
                account: &account,
                token,
                operation_name,
                arguments,
                now_ms,
            })
            .await
        }
        "list_operators" => {
            let rows = database
                .list_operators(account.account_id)
                .await
                .map_err(ApiError::from_database)?;
            let operators: Vec<Value> = rows
                .iter()
                .map(|row| {
                    let last_seen_at_ms: i64 = row.get("last_seen_at_ms");
                    json!({ "operator_id": row.get::<_, i64>("operator_id"), "name": row.get::<_, String>("name"), "is_admin": row.get::<_, bool>("is_admin"), "online": now_ms - last_seen_at_ms < OPERATOR_ONLINE_WINDOW_MS, "open_items": row.get::<_, i64>("open_items"), "teams": row.get::<_, Vec<String>>("teams"), "enrolled_public_keys": row.get::<_, Vec<String>>("enrolled_public_keys") })
                })
                .collect();
            Ok(json!({ "operators": operators }))
        }
        "get_policy" => {
            // The signed file carries the core fields, so the answer applies them over the database's Enterprise fields.
            let mut policy = account.policy.clone();
            let manifest = state
                .manifest
                .read()
                .expect("the manifest lock is never poisoned")
                .clone();
            if let Some(loaded) = manifest
                && loaded.manifest.account.name == account.name
            {
                loaded.manifest.account.policy.apply_core_to(&mut policy);
            }
            Ok(
                json!({ "policy": policy, "backends": state.config.backends.keys().collect::<Vec<_>>(), "default_backends": { "pattern": state.config.scoring.pattern_backend, "risk": state.config.scoring.risk_backend, "ensemble": state.config.scoring.backends, "combine": state.config.scoring.combine_scores } }),
            )
        }
        "reload_config" => reload_config(state, &account, token).await,
        "update_policy" => update_policy(state, &account, token, arguments, now_ms).await,
        "import_examples" => import_examples(state, &account, token, arguments, now_ms).await,
        "export_examples" => {
            let examples = database
                .list_all_examples(account.account_id)
                .await
                .map_err(ApiError::from_database)?;
            let exported: Vec<Value> = examples.iter().map(|example| json!({ "example_id": example.example_id, "actor": example.actor_id, "label": example.label, "tool": example.tool_name, "text": read_stored_text(&account, &example.body, example.body_is_sealed).unwrap_or_else(|error| format!("(unreadable: {error})")), "source_action_id": example.source_action_id, "corrects_example_id": example.corrects_example_id, "created_by": example.created_by, "created_at_ms": example.created_at_ms })).collect();
            Ok(json!({ "examples": exported }))
        }
        "get_signers" => describe_signers(state, &account).await,
        "retire_operator_key" => {
            retire_operator_key(state, &account, token, arguments, now_ms).await
        }
        "create_pending_key" => create_pending_key(state, &account, token, arguments, now_ms).await,
        "list_pending_keys" => list_pending_keys(state, &account).await,
        "resolve_key_claim" => resolve_key_claim(state, &account, token, arguments, now_ms).await,
        "get_push_settings" => {
            let Some(_push) = state.config.push.as_ref() else {
                return Ok(json!({ "enabled": false }));
            };
            let public_key = crate::push::read_vapid_public_key(state)
                .await
                .map_err(ApiError::from_database)?;
            Ok(json!({ "enabled": true, "public_key": public_key }))
        }
        "subscribe_push" => {
            let operator_id = require_operator(token)?;
            let Some(push) = state.config.push.as_ref() else {
                return Err(ApiError::new(
                    409,
                    "Web Push is not configured on this gate0",
                    "the deployer adds a [push] section with a subject to the server config",
                ));
            };
            let endpoint = read_text(arguments, "endpoint")?;
            crate::push::check_push_endpoint(push, endpoint).map_err(|error| {
                ApiError::bad_request(
                    format!("the push endpoint is refused: {error}"),
                    "subscribe through the browser's own push service",
                )
            })?;
            let (p256dh, auth) = (
                read_text(arguments, "p256dh")?,
                read_text(arguments, "auth")?,
            );
            let has_valid_keys = crate::util::decode_base64url(p256dh)
                .is_some_and(|key| key.len() == crate::push::UNCOMPRESSED_P256_POINT_BYTES)
                && crate::util::decode_base64url(auth)
                    .is_some_and(|secret| secret.len() == crate::push::AUTH_SECRET_BYTES);
            if !has_valid_keys {
                return Err(ApiError::bad_request(
                    "p256dh must be a 65-byte P-256 point and auth 16 bytes, both base64url",
                    "send PushSubscription.toJSON().keys as they are",
                ));
            }
            database
                .upsert_push_subscription(
                    account.account_id,
                    operator_id,
                    endpoint,
                    p256dh,
                    auth,
                    now_ms,
                )
                .await
                .map_err(ApiError::from_database)?;
            Ok(json!({ "subscribed": true }))
        }
        "unsubscribe_push" => {
            let is_removed = database
                .delete_push_subscription(account.account_id, read_text(arguments, "endpoint")?)
                .await
                .map_err(ApiError::from_database)?;
            Ok(json!({ "removed": is_removed }))
        }
        "rotate_signing_key" => {
            // A rotation keeps the account's machine key type, so a hybrid account stays hybrid.
            let current = database
                .load_active_signing_key(account.account_id)
                .await
                .map_err(ApiError::from_database)?;
            let (kid, public_key) =
                insert_new_signing_key(state, account.account_id, &current.key_type, now_ms)
                    .await?;
            database
                .insert_audit(
                    account.account_id,
                    &describe_actor(token),
                    "rotate_signing_key",
                    &json!({ "kid": kid }),
                    now_ms,
                )
                .await
                .map_err(ApiError::from_database)?;
            Ok(json!({ "kid": kid, "public_key": public_key }))
        }
        "create_operator" => create_operator(state, &account, token, arguments, now_ms).await,
        "list_executor_keys" => {
            let rows = database
                .list_executor_keys(account.account_id)
                .await
                .map_err(ApiError::from_database)?;
            let keys: Vec<Value> = rows
                .iter()
                .map(|row| {
                    let key_type = row.get::<_, String>("key_type");
                    let advisory = crate::sign::is_key_type_without_post_quantum(&key_type).then_some(crate::sign::ADVISORY_NOT_COMPLIANT_LABEL);
                    json!({ "kid": row.get::<_, String>("kid"), "actor": row.get::<_, String>("actor_id"), "executor": row.get::<_, String>("executor_id"), "key_type": key_type, "public_key": row.get::<_, String>("public_key"), "created_at_ms": row.get::<_, i64>("created_at_ms"), "retired_at_ms": row.get::<_, Option<i64>>("retired_at_ms"), "advisory": advisory })
                })
                .collect();
            Ok(json!({ "keys": keys, "key_types": crate::sign::SUPPORTED_EXECUTOR_KEY_TYPES }))
        }
        "retire_executor_key" => {
            let kid = read_text(arguments, "kid")?;
            let is_retired = database
                .retire_executor_key(account.account_id, kid, now_ms)
                .await
                .map_err(ApiError::from_database)?;
            if !is_retired {
                return Err(ApiError::new(
                    404,
                    format!("no active executor key {kid} in this account"),
                    "list keys with list_executor_keys",
                ));
            }
            database
                .insert_audit(
                    account.account_id,
                    &describe_actor(token),
                    "retire_executor_key",
                    &json!({ "kid": kid }),
                    now_ms,
                )
                .await
                .map_err(ApiError::from_database)?;
            Ok(json!({ "retired": kid }))
        }
        "list_tokens" => {
            let rows = database
                .list_tokens(account.account_id)
                .await
                .map_err(ApiError::from_database)?;
            let tokens: Vec<Value> = rows.iter().map(|row| json!({ "token_id": row.get::<_, i64>("token_id"), "label": row.get::<_, String>("label"), "scopes": row.get::<_, Vec<String>>("scopes"), "operator": row.get::<_, Option<String>>("operator_name"), "created_at_ms": row.get::<_, i64>("created_at_ms"), "revoked_at_ms": row.get::<_, Option<i64>>("revoked_at_ms") })).collect();
            Ok(json!({ "tokens": tokens }))
        }
        "revoke_token" => {
            let token_id = read_integer(arguments, "token_id")?;
            let is_revoked = database
                .revoke_token(account.account_id, token_id, now_ms)
                .await
                .map_err(ApiError::from_database)?;
            if !is_revoked {
                return Err(ApiError::new(
                    404,
                    format!("no active token {token_id} in this account"),
                    "list tokens with list_tokens",
                ));
            }
            database
                .insert_audit(
                    account.account_id,
                    &describe_actor(token),
                    "revoke_token",
                    &json!({ "token_id": token_id }),
                    now_ms,
                )
                .await
                .map_err(ApiError::from_database)?;
            Ok(json!({ "revoked": token_id }))
        }
        "list_audit_log" => {
            let rows = database
                .list_audit(account.account_id, read_limit(arguments, 200))
                .await
                .map_err(ApiError::from_database)?;
            let entries: Vec<Value> = rows.iter().map(|row| json!({ "audit_id": row.get::<_, i64>("audit_id"), "actor": row.get::<_, String>("actor"), "event": row.get::<_, String>("event"), "detail": row.get::<_, Value>("detail"), "created_at_ms": row.get::<_, i64>("created_at_ms") })).collect();
            Ok(json!({ "entries": entries }))
        }
        "shred_account" => {
            let confirmation = read_text(arguments, "confirm_account_name")?;
            if confirmation != account.name {
                return Err(ApiError::bad_request(
                    "confirm_account_name does not match the account name",
                    format!(
                        "pass \"confirm_account_name\":\"{}\" to confirm this irreversible operation",
                        account.name
                    ),
                ));
            }
            if account.data_key.is_none() {
                return Err(ApiError::new(
                    409,
                    "this account is not encrypted at rest, so it cannot be crypto-shredded",
                    "accounts created while GATE0_MASTER_KEY is set are encrypted and can be shredded",
                ));
            }
            database
                .insert_audit(
                    account.account_id,
                    &describe_actor(token),
                    "shred_account",
                    &json!({}),
                    now_ms,
                )
                .await
                .map_err(ApiError::from_database)?;
            database
                .shred_account(account.account_id, now_ms)
                .await
                .map_err(ApiError::from_database)?;
            Ok(json!({ "shredded": true }))
        }
        "get_edition" => Ok(describe_edition(state.extension.as_ref())),
        _ => {
            state
                .extension
                .execute_operation(OperationCall {
                    state,
                    account: &account,
                    token,
                    operation_name,
                    arguments,
                    now_ms,
                })
                .await
        }
    }
}

pub async fn find_action_or_reject(
    state: &AppState,
    account: &Account,
    action_id: i64,
) -> Result<ActionRecord, ApiError> {
    let record = state
        .database
        .find_action(account.account_id, action_id)
        .await
        .map_err(ApiError::from_database)?;
    record.ok_or_else(|| {
        ApiError::new(
            404,
            format!("no action {action_id} in this account"),
            "list actions with list_queue or list_feed",
        )
    })
}

async fn read_token_operator_name(
    state: &AppState,
    token: &TokenRecord,
) -> Result<Option<String>, ApiError> {
    match token.operator_id {
        Some(operator_id) => Ok(Some(
            state
                .database
                .find_operator_name(operator_id)
                .await
                .map_err(ApiError::from_database)?,
        )),
        None => Ok(None),
    }
}

// *SECURITY*  -  One rule for every read and change of an action: when the action has an actor, only the operators the signed
// policy file lists for that actor may see it, decide it, correct it, review it as a sample or receive its events. A token
// without an operator, or a server without the account's own file, sees no actor's actions.
pub fn may_operator_see_actor(
    state: &AppState,
    account: &Account,
    operator_name: Option<&str>,
    actor_id: Option<&str>,
) -> bool {
    let Some(actor_id) = actor_id else {
        return true;
    };
    let manifest = state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .clone();
    let (Some(loaded), Some(operator_name)) = (manifest, operator_name) else {
        return false;
    };
    loaded.manifest.account.name == account.name
        && loaded
            .manifest
            .operator_may_decide(actor_id, operator_name)
            .unwrap_or(false)
}

async fn find_visible_action_or_reject(
    state: &AppState,
    account: &Account,
    token: &TokenRecord,
    action_id: i64,
) -> Result<ActionRecord, ApiError> {
    let record = find_action_or_reject(state, account, action_id).await?;
    let operator_name = read_token_operator_name(state, token).await?;
    if !may_operator_see_actor(
        state,
        account,
        operator_name.as_deref(),
        record.actor_id.as_deref(),
    ) {
        return Err(ApiError::new(
            403,
            format!(
                "action {action_id} belongs to actor {}, whose operators in the signed policy file do not include you",
                record.actor_id.as_deref().unwrap_or("(none)")
            ),
            "ask one of the operators the signed policy file names for this actor",
        ));
    }
    Ok(record)
}

async fn summarize_with_session_trail(
    state: &AppState,
    account: &Account,
    record: &ActionRecord,
) -> Result<Value, ApiError> {
    let mut summary = summarize_action(account, record);
    let trail = state
        .database
        .list_session_trail(record, &[], SESSION_TRAIL_LENGTH)
        .await
        .map_err(ApiError::from_database)?;
    let steps: Vec<Value> = compose_session_steps(account, &trail, &[]).map_err(ApiError::from_database)?.iter().map(|step| json!({ "tool": step.tool_name, "args": truncate_text(&step.arguments_text, MAXIMUM_TRAIL_ARGUMENT_CHARACTERS), "decision": step.decision })).collect();
    summary["session_trail"] = json!(steps);
    Ok(summary)
}

struct ActionQuorum {
    approvals_required: u32,
    blocks_required: u32,
    operator_may_decide: bool,
}

// *SECURITY*  -  The signed policy file names the actor's operators and its quorum. The database policy has no quorum.
async fn read_action_quorum(
    state: &AppState,
    account: &Account,
    record: &ActionRecord,
    operator_id: i64,
) -> Result<ActionQuorum, ApiError> {
    let loaded = state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .clone();
    let Some(loaded) = loaded else {
        return Err(ApiError::new(
            409,
            "no signed policy file is loaded",
            "load the owner-signed policy.toml with reload_config",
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
    let Some(actor_id) = record.actor_id.as_deref() else {
        return Ok(ActionQuorum {
            approvals_required: 1,
            blocks_required: 1,
            operator_may_decide: true,
        });
    };

    let resolved = loaded.manifest.resolve_actor(actor_id).map_err(|error| {
        ApiError::new(
            409,
            format!("the signed policy file cannot configure actor {actor_id}: {error}"),
            "fix the actor in the signed policy file and reload_config",
        )
    })?;
    let operator_name = state
        .database
        .find_operator_name(operator_id)
        .await
        .map_err(ApiError::from_database)?;
    let operator_may_decide = loaded.manifest.operator_may_decide(actor_id, &operator_name).map_err(|error| ApiError::new(409, format!("the signed policy file cannot select the operators of actor {actor_id}: {error}"), "fix include_operators or exclude_operators and reload_config"))?;
    Ok(ActionQuorum {
        approvals_required: resolved.approvals_required,
        blocks_required: resolved.blocks_required,
        operator_may_decide,
    })
}

async fn decide_action(
    state: &AppState,
    account: &Account,
    token: &TokenRecord,
    arguments: &Value,
) -> Result<Value, ApiError> {
    let operator_id = require_operator(token)?;
    let action_id = read_integer(arguments, "action_id")?;
    let verdict = read_verdict(arguments)?;
    let record = find_visible_action_or_reject(state, account, token, action_id).await?;
    let now_ms = read_unix_milliseconds();
    // *SECURITY*  -  A planted action never takes the path below, which signs approvals and writes examples.
    if record.is_decoy {
        return state
            .extension
            .decide_planted_action(
                OperationCall {
                    state,
                    account,
                    token,
                    operation_name: "decide_action",
                    arguments,
                    now_ms,
                },
                &record,
            )
            .await;
    }

    // *SECURITY*  -  Running a delayed action now ends the window in which a person could still stop it, so it needs an
    // operator's signature, exactly like approving a waiting action; a bearer token alone can only block.
    let is_approval =
        verdict == "approve" && (record.decision == "pending" || record.decision == "delayed");
    let operator_approval = if is_approval {
        Some(verify_operator_approval(state, account, operator_id, &record, arguments).await?)
    } else {
        None
    };
    let approval_expires_at_s = match &operator_approval {
        Some(approval) => Some(approval.exp),
        None => (verdict == "approve")
            .then_some(read_unix_seconds() + account.policy.machine_approval_lasts_seconds),
    };
    let operator_verdict = OperatorVerdict {
        account_id: account.account_id,
        action_id,
        operator_id,
        verdict,
        now_ms,
        approval_expires_at_s,
        approval_kid: operator_approval
            .as_ref()
            .map(|approval| approval.kid.as_str()),
        approval_signature: operator_approval
            .as_ref()
            .map(|approval| approval.signature.as_str()),
    };

    let note = match record.decision.as_str() {
        "scoring" => {
            return Err(ApiError::new(
                409,
                "this action is still being scored",
                "retry in a second",
            ));
        }
        "delayed" if verdict == "block" => {
            return Err(ApiError::new(
                409,
                format!(
                    "action {action_id} is delayed: it runs when its delay ends unless someone blocks it"
                ),
                "use review_sample with verdict block to stop it",
            ));
        }
        "delayed" => {
            let quorum = read_action_quorum(state, account, &record, operator_id).await?;
            if !quorum.operator_may_decide {
                return Err(ApiError::new(
                    403,
                    format!(
                        "operator {operator_id} is not one of actor {}'s operators",
                        record.actor_id.as_deref().unwrap_or("(unknown)")
                    ),
                    "the signed policy file limits this actor's human reviewers; ask one of the operators it names to run it now",
                ));
            }
            let vote = ActionQuorumVote {
                verdict: &operator_verdict,
                approvals_required: quorum.approvals_required,
                blocks_required: quorum.blocks_required,
            };
            match state.database.record_release_vote(&vote).await.map_err(ApiError::from_database)? {
                VoteOutcome::NotOpen => return Err(ApiError::new(409, "the delay ended, or someone blocked the action, first", "reload it with get_action")),
                VoteOutcome::Recorded { have, need } => {
                    state.database.insert_audit(account.account_id, &describe_actor(token), "release_early_vote", &json!({ "action_id": action_id, "have": have, "need": need }), now_ms).await.map_err(ApiError::from_database)?;
                    let updated = find_action_or_reject(state, account, action_id).await?;
                    crate::review::emit_action_event(state, account, &updated);
                    return Ok(json!({ "note": format!("release recorded: {have} of {need} operators; the action can still run at its time unless blocked, or early once {need} release it"), "action": summarize_action(account, &updated) }));
                }
                VoteOutcome::Decided => "released early: the executor can run it at its next poll, which for most executors is the agent's next try of the same call".to_string(),
            }
        }
        "pending" => {
            let quorum = read_action_quorum(state, account, &record, operator_id).await?;
            if !quorum.operator_may_decide {
                return Err(ApiError::new(
                    403,
                    format!(
                        "operator {operator_id} is not one of actor {}'s operators",
                        record.actor_id.as_deref().unwrap_or("(unknown)")
                    ),
                    "the signed policy file limits this actor's human reviewers; ask one of the operators it names to decide",
                ));
            }
            let vote = ActionQuorumVote {
                verdict: &operator_verdict,
                approvals_required: quorum.approvals_required,
                blocks_required: quorum.blocks_required,
            };
            match state
                .database
                .record_operator_vote(&vote)
                .await
                .map_err(ApiError::from_database)?
            {
                VoteOutcome::NotOpen => {
                    return Err(ApiError::new(
                        409,
                        "another operator or the review deadline decided this action first",
                        "reload it with get_action",
                    ));
                }
                VoteOutcome::Recorded { have, need } => {
                    state.database.insert_audit(account.account_id, &describe_actor(token), "decide_action_vote", &json!({ "action_id": action_id, "verdict": verdict, "have": have, "need": need }), now_ms).await.map_err(ApiError::from_database)?;
                    let updated = find_action_or_reject(state, account, action_id).await?;
                    crate::review::emit_action_event(state, account, &updated);
                    return Ok(
                        json!({ "note": format!("vote recorded: {have} of {need} {verdict}s; the action stays pending"), "action": summarize_action(account, &updated) }),
                    );
                }
                VoteOutcome::Decided => {
                    state.extension.observe_review(state, account);
                    "decided".to_string()
                }
            }
        }
        current_decision => {
            reject_unchanged_decision(verdict, current_decision)?;
            state
                .database
                .record_correction(&operator_verdict, "flip")
                .await
                .map_err(ApiError::from_database)?;
            if verdict == "block" {
                "corrected: future scoring learns this block; the record becomes a block, but an allow the executor already holds cannot be recalled".to_string()
            } else {
                "corrected: future scoring learns this approval; the actor already got a final block and must resubmit with a fresh nonce".to_string()
            }
        }
    };

    state.database.insert_audit(account.account_id, &describe_actor(token), "decide_action", &json!({ "action_id": action_id, "verdict": verdict, "previous_decision": record.decision }), now_ms).await.map_err(ApiError::from_database)?;
    let updated = find_action_or_reject(state, account, action_id).await?;
    crate::review::emit_action_event(state, account, &updated);
    crate::api::notify_action_decided(state, action_id);
    Ok(json!({ "note": note, "action": summarize_action(account, &updated) }))
}

struct OperatorApproval {
    kid: String,
    exp: i64,
    signature: String,
}

// The same check for a caller that keeps nothing of the approval, such as an edition deciding an action it planted.
pub async fn check_operator_approval(
    state: &AppState,
    account: &Account,
    operator_id: i64,
    record: &ActionRecord,
    arguments: &Value,
) -> Result<(), ApiError> {
    verify_operator_approval(state, account, operator_id, record, arguments)
        .await
        .map(|_| ())
}

// *SECURITY*  -  An approval needs the deciding operator's key, which the signed policy file names for this actor and
// tool. The key's operator must be the deciding operator, and the key must not be retired. The signature covers the
// approval line rebuilt from this action: its actor, its exact arguments (or its hash, when cut) and its own deadline.
async fn verify_operator_approval(
    state: &AppState,
    account: &Account,
    operator_id: i64,
    record: &ActionRecord,
    arguments: &Value,
) -> Result<OperatorApproval, ApiError> {
    let (Some(kid), Some(signature)) = (arguments["kid"].as_str(), arguments["signature"].as_str())
    else {
        return Err(ApiError::new(
            403,
            "an approval needs the operator's signature",
            APPROVAL_FIX,
        ));
    };
    let manifest = state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .clone();
    let Some(loaded) = manifest else {
        return Err(ApiError::new(
            409,
            "no signed policy file is loaded".to_string(),
            "load the owner-signed policy file with reload_config; an approval is verified against it",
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
    let Some(actor_id) = record
        .actor_id
        .as_deref()
        .filter(|actor_id| validate_signed_name("actor id", actor_id).is_ok())
    else {
        return Err(ApiError::new(
            409,
            "the action has no actor a signed line can name, so no signed key can approve it"
                .to_string(),
            "submit the action with an executor key the signed policy file names",
        ));
    };
    let tool_name = read_tool_name(account, record)
        .filter(|name| validate_tool_name(name).is_ok())
        .ok_or_else(|| {
            ApiError::new(
                409,
                format!(
                    "action {} has no readable tool name, so no approval can name it",
                    record.action_id
                ),
                "block the action; the actor may submit it again",
            )
        })?;
    let key = loaded
        .manifest
        .find_approval_key(actor_id, kid, &tool_name)
        .map_err(|error| {
            ApiError::new(
                403,
                error,
                "approve with a key the signed policy file lists for you and this tool",
            )
        })?;
    let operator_name = state
        .database
        .find_operator_name(operator_id)
        .await
        .map_err(ApiError::from_database)?;
    if key.operator != operator_name {
        return Err(ApiError::new(
            403,
            format!("key {kid} is not this operator's key"),
            "sign with your own enrolled key",
        ));
    }
    if state
        .database
        .is_operator_key_retired(account.account_id, &key.key_type, &key.public_key)
        .await
        .map_err(ApiError::from_database)?
    {
        return Err(ApiError::new(
            403,
            format!("key {kid} has been retired"),
            "sign with a key the owner has listed after the retirement, or ask the owner for a fresh one",
        ));
    }

    // *SECURITY*  -  The approval lasts until the call's own deadline, so the signer never chooses it and a signature fits only
    // this call. For a waiting call that is the body's timestamp plus the actor's review window in the signed file, which the
    // executor rebuilds from its own body. For running a delayed call now it is the time the call runs anyway, after which the
    // signature could change nothing.
    let body_text = read_stored_text(account, &record.body, record.body_is_sealed)
        .map_err(ApiError::from_database)?;
    let exp = match record
        .delayed_until_ms
        .filter(|_| record.decision == "delayed")
    {
        Some(delayed_until_ms) => delayed_until_ms / 1000,
        None => {
            let timestamp = serde_json::from_str::<Value>(&body_text)
                .ok()
                .and_then(|body| body["timestamp"].as_i64());
            let timestamp = timestamp.ok_or_else(|| {
                ApiError::new(
                    409,
                    format!(
                        "action {} has no readable timestamp, so no approval can name its deadline",
                        record.action_id
                    ),
                    "block the action; the actor may submit it again",
                )
            })?;
            let review_seconds =
                loaded
                    .manifest
                    .read_review_seconds(actor_id)
                    .map_err(|error| {
                        ApiError::new(
                            409,
                            error,
                            "name the actor in the signed policy file and reload_config",
                        )
                    })?;
            timestamp + review_seconds
        }
    };
    let now_seconds = read_unix_seconds();
    if exp <= now_seconds {
        return Err(ApiError::new(
            409,
            format!(
                "the call's deadline, {}, has passed",
                format_unix_seconds_as_utc(exp)
            ),
            "the actor must submit the action again",
        ));
    }
    if let Some(sent_exp) = arguments["exp"].as_i64()
        && sent_exp != exp
    {
        return Err(ApiError::bad_request(
            format!("exp {sent_exp} is not this call's deadline, {exp}"),
            "leave exp out: an approval lasts until the call's deadline, the body's timestamp plus the actor's human_review_lasts_seconds, or a delayed call's delayed_until",
        ));
    }

    let line_fields = ApprovalLineFields {
        account_name: &account.name,
        actor_id,
        tool_name: &tool_name,
        body: body_text.as_bytes(),
        expires_unix_seconds: exp,
        line_characters: loaded
            .manifest
            .read_longest_line_to_sign(actor_id)
            .map_err(|error| {
                ApiError::new(409, error, "add the actor to the signed policy file")
            })?,
    };
    let line = compose_approval_line(&line_fields).map_err(|error| {
        ApiError::new(
            409,
            format!(
                "action {} cannot carry an approval line: {error}",
                record.action_id
            ),
            "block the action; the actor may submit it again",
        )
    })?;
    let address = arguments["address"].as_str();
    if !crate::sign::verify_operator_signature(
        &key.key_type,
        &key.public_key,
        &line,
        signature,
        address,
    ) {
        let is_wallet = key.key_type == crate::wallet::KEY_TYPE_BIP322
            || key.key_type == crate::eip191::KEY_TYPE_EIP191;
        let fix = if is_wallet {
            "sign the message in your wallet and send the same address with the signature (\"address\" alongside kid and signature)"
        } else {
            APPROVAL_FIX
        };
        return Err(ApiError::new(
            403,
            format!(
                "the approval signature does not verify for a {} key",
                key.key_type
            ),
            fix,
        ));
    }
    Ok(OperatorApproval {
        kid: kid.to_string(),
        exp,
        signature: signature.to_string(),
    })
}

// *SECURITY*  -  Revocation needs no signature from the owner: an admin can end a key's authority immediately. An admin can
// therefore take authority away, never add it, and the owner's own key is refused.
async fn retire_operator_key(
    state: &AppState,
    account: &Account,
    token: &TokenRecord,
    arguments: &Value,
    now_ms: i64,
) -> Result<Value, ApiError> {
    let kid = read_text(arguments, "kid")?;
    let manifest = state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .clone();
    let Some(loaded) = manifest else {
        return Err(ApiError::new(
            409,
            "no signed policy file is loaded".to_string(),
            "load the owner-signed policy file with reload_config; only the keys it names can be retired",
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
    if loaded.manifest.is_machine_kid(kid) {
        return Err(ApiError::new(
            403,
            "gate0's own machine key cannot be retired".to_string(),
            "rotate it with rotate_signing_key; the signed policy file names operator keys",
        ));
    }
    let owner =
        crate::manifest::split_owner_key(&loaded.manifest.account.owner_key).map_err(|error| {
            ApiError::new(409, error, "fix the owner line in the signed policy file")
        })?;
    for (operator_name, operator) in &loaded.manifest.operators {
        for key in &operator.keys {
            let parsed = parse_operator_key(key).map_err(|error| {
                ApiError::new(409, error, "fix the key in the signed policy file")
            })?;
            if derive_operator_key_id(&parsed.key_type, &parsed.public_key) != kid {
                continue;
            }
            if crate::manifest::split_owner_key(key).map_err(|error| {
                ApiError::new(409, error, "fix the key in the signed policy file")
            })? == owner
            {
                return Err(ApiError::new(
                    403,
                    "the owner's key cannot be retired".to_string(),
                    "the owner signs the policy file; retire an operator key instead",
                ));
            }
            let inserted = state
                .database
                .retire_operator_key(
                    account.account_id,
                    &parsed.key_type,
                    &parsed.public_key,
                    &describe_actor(token),
                )
                .await
                .map_err(ApiError::from_database)?;
            if inserted {
                state
                    .database
                    .insert_audit(
                        account.account_id,
                        &describe_actor(token),
                        "retire_operator_key",
                        &json!({ "kid": kid, "key_type": parsed.key_type }),
                        now_ms,
                    )
                    .await
                    .map_err(ApiError::from_database)?;
            }
            return Ok(
                json!({ "kid": kid, "key_type": parsed.key_type, "operator": operator_name, "retired": true, "note": "from now on this key approves nothing, even while the signed policy file still lists it; the owner replaces it with a new key and a new file" }),
            );
        }
    }
    Err(ApiError::new(
        404,
        format!("the signed policy file does not list a key {kid}"),
        "list the current file with get_signers and retire a kid it names",
    ))
}

async fn describe_signers(state: &AppState, account: &Account) -> Result<Value, ApiError> {
    let (machine_kid, machine_key_type, machine_public_key) = state
        .database
        .load_active_public_key(account.account_id)
        .await
        .map_err(ApiError::from_database)?;
    let manifest = state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .clone();
    let Some(loaded) = manifest else {
        return Err(ApiError::new(
            409,
            "no signed policy file is loaded".to_string(),
            "load the owner-signed policy file with reload_config",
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
    // Each key comes with its type, its derived kid, whether an admin retired it and whether it is the owner's, so a client
    // shows the identity it signs under without deriving it, and never offers to retire what the server would refuse.
    let owner =
        crate::manifest::split_owner_key(&loaded.manifest.account.owner_key).map_err(|error| {
            ApiError::new(409, error, "fix the owner line in the signed policy file")
        })?;
    let owner_key = parse_operator_key(&loaded.manifest.account.owner_key).map_err(|error| {
        ApiError::new(409, error, "fix the owner line in the signed policy file")
    })?;
    let owner_advisory = crate::sign::is_key_type_without_post_quantum(&owner_key.key_type)
        .then_some(crate::sign::ADVISORY_NOT_COMPLIANT_LABEL);
    let mut operators = serde_json::Map::new();
    for (name, operator) in &loaded.manifest.operators {
        let mut keys = Vec::with_capacity(operator.keys.len());
        for key in &operator.keys {
            let parsed = parse_operator_key(key).map_err(|error| {
                ApiError::new(409, error, "fix the key in the signed policy file")
            })?;
            let is_retired = state
                .database
                .is_operator_key_retired(account.account_id, &parsed.key_type, &parsed.public_key)
                .await
                .map_err(ApiError::from_database)?;
            let is_owner = crate::manifest::split_owner_key(key).ok().as_ref() == Some(&owner);
            let advisory = crate::sign::is_key_type_without_post_quantum(&parsed.key_type)
                .then_some(crate::sign::ADVISORY_NOT_COMPLIANT_LABEL);
            keys.push(json!({ "key": key, "key_type": parsed.key_type, "kid": derive_operator_key_id(&parsed.key_type, &parsed.public_key), "retired": is_retired, "owner": is_owner, "advisory": advisory }));
        }
        operators.insert(name.clone(), json!({ "role": operator.role, "keys": keys }));
    }
    let roles: serde_json::Map<String, Value> = loaded.manifest.roles.iter().map(|(name, role)| (name.clone(), json!({ "may_approve_tools": role.may_approve_tools, "may_change": role.may_change }))).collect();
    // An approval line names the call's deadline (its timestamp plus the actor's review window) and is cut at the file's
    // limit, so a client composes the same line the server and the executors rebuild.
    let mut actors = serde_json::Map::new();
    for (name, actor) in &loaded.manifest.actors {
        let review_seconds = loaded.manifest.read_review_seconds(name).map_err(|error| {
            ApiError::new(409, error, "fix the actor in the signed policy file")
        })?;
        let line_characters = loaded
            .manifest
            .read_longest_line_to_sign(name)
            .map_err(|error| {
                ApiError::new(409, error, "fix the actor in the signed policy file")
            })?;
        actors.insert(name.clone(), json!({ "operators": actor.operators, "tools_go_to": actor.tools_go_to, "executor_keys": actor.executor_keys, "approvals_required": actor.approvals_required, "blocks_required": actor.blocks_required, "human_review_lasts_seconds": review_seconds, "longest_line_to_sign": line_characters }));
    }
    Ok(json!({
        "owner_public_key": loaded.manifest.account.owner_key.clone(),
        "owner_advisory": owner_advisory,
        "machine": { "kid": machine_kid, "key_type": machine_key_type, "public_key": format!("{machine_key_type}:{}", String::from_utf8(machine_public_key).expect("a stored public key is UTF-8")) },
        "policy_file": { "sha256": loaded.sha256.clone(), "signature": loaded.signature.clone(), "text": loaded.text.clone() },
        "operators": operators,
        "roles": roles,
        "actors": actors,
    }))
}

pub fn reject_unchanged_decision(verdict: &str, current_decision: &str) -> Result<(), ApiError> {
    let is_same_as_current = (verdict == "approve" && current_decision == "allow")
        || (verdict == "block" && current_decision == "block");
    if is_same_as_current {
        return Err(ApiError::new(
            409,
            format!("the action is already {current_decision}"),
            "nothing to correct",
        ));
    }
    Ok(())
}

async fn review_sample(
    state: &AppState,
    account: &Account,
    token: &TokenRecord,
    arguments: &Value,
) -> Result<Value, ApiError> {
    let operator_id = require_operator(token)?;
    let action_id = read_integer(arguments, "action_id")?;
    let verdict = read_verdict(arguments)?;
    let record = find_visible_action_or_reject(state, account, token, action_id).await?;
    let is_open_sample = record.is_sampled_for_review && record.sample_verdict.is_none();
    if !is_open_sample {
        return Err(ApiError::new(
            409,
            format!("action {action_id} is not an open sample"),
            "list open samples with list_queue lane \"samples\"",
        ));
    }
    // *SECURITY*  -  A sample verdict teaches the scorer; it never runs anything. Running a delayed action now is a signed
    // decision.
    if record.decision == "delayed" && verdict == "approve" {
        return Err(ApiError::new(
            409,
            format!("action {action_id} is delayed: a sample approval cannot release it early"),
            "to release it early, approve it with decide_action and your signature over its approval line, whose deadline is its delayed_until; otherwise it runs at that time",
        ));
    }

    let now_ms = read_unix_milliseconds();
    let operator_verdict = OperatorVerdict {
        account_id: account.account_id,
        action_id,
        operator_id,
        verdict,
        now_ms,
        approval_expires_at_s: None,
        approval_kid: None,
        approval_signature: None,
    };
    state
        .database
        .record_correction(&operator_verdict, "sample")
        .await
        .map_err(ApiError::from_database)?;
    state
        .database
        .insert_audit(
            account.account_id,
            &describe_actor(token),
            "review_sample",
            &json!({ "action_id": action_id, "verdict": verdict }),
            now_ms,
        )
        .await
        .map_err(ApiError::from_database)?;

    let updated = find_action_or_reject(state, account, action_id).await?;
    crate::review::emit_action_event(state, account, &updated);
    Ok(json!({ "action": summarize_action(account, &updated) }))
}

// The core counts decisions. Numbers per operator, agreement and decoy results are an edition's to add.
async fn read_statistics(call: OperationCall<'_>) -> Result<Value, ApiError> {
    let state = call.state;
    let counts = state
        .database
        .read_decision_counts(call.account.account_id, call.now_ms - STATISTICS_WINDOW_MS)
        .await
        .map_err(ApiError::from_database)?;
    let mut statistics = json!({
        "window_hours": 24,
        "passed": counts.get::<_, i64>("passed"),
        "blocked": counts.get::<_, i64>("blocked"),
        "pending": counts.get::<_, i64>("pending"),
        "average_wait_ms": counts.get::<_, Option<f64>>("average_wait_ms"),
        "samples_reviewed": counts.get::<_, i64>("samples_reviewed"),
        "samples_flagged": counts.get::<_, i64>("samples_flagged"),
        "operators": [],
        "agreement": null,
        "incoming_actions_go_to": call.account.policy.incoming_actions_go_to,
        "decoys": null,
    });
    state
        .extension
        .extend_statistics(call, &mut statistics)
        .await?;
    Ok(statistics)
}

async fn update_policy(
    state: &AppState,
    account: &Account,
    token: &TokenRecord,
    arguments: &Value,
    now_ms: i64,
) -> Result<Value, ApiError> {
    let Some(changes) = arguments["changes"].as_object() else {
        return Err(ApiError::bad_request(
            "\"changes\" must be an object of policy fields",
            "for example {\"changes\":{\"incoming_actions_go_to\":\"human\"}}; see get_policy for the fields",
        ));
    };
    // *SECURITY*  -  The signed file is the source of truth for the core policy. A role may change only the Enterprise
    // fields its permissions name; a core field needs a new owner-signed file. The role's grant is the whole permission
    // set, so a caller cannot reach a field the owner did not grant.
    let manifest = state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .clone();
    let Some(loaded) = manifest else {
        return Err(ApiError::new(
            409,
            "no signed policy file is loaded".to_string(),
            "load the owner-signed policy file with reload_config",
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
    let operator_id = token.operator_id.ok_or_else(|| {
        ApiError::new(
            403,
            "an operator token is required to change the policy".to_string(),
            "use an operator's token; a machine token has no role",
        )
    })?;
    let operator_name = state
        .database
        .find_operator_name(operator_id)
        .await
        .map_err(ApiError::from_database)?;
    let operator = loaded
        .manifest
        .operators
        .get(&operator_name)
        .ok_or_else(|| {
            ApiError::new(
                403,
                format!("the signed policy file does not name the operator {operator_name:?}"),
                "ask the owner to add you to the policy file's operators and sign a new file",
            )
        })?;
    let role = loaded.manifest.roles.get(&operator.role).ok_or_else(|| {
        ApiError::new(
            409,
            format!(
                "the operator's role {:?} is not in the signed policy file",
                operator.role
            ),
            "ask the owner to fix the role and sign a new file",
        )
    })?;
    for field_name in changes.keys() {
        if crate::manifest::is_core_policy_field(field_name) {
            return Err(ApiError::new(
                403,
                format!("the signed policy file carries {field_name:?}; an admin cannot change it"),
                "ask the owner to sign a new policy file with the change",
            ));
        }
        let permission = format!("policy.{field_name}");
        if !role
            .may_change
            .iter()
            .any(|granted| granted == "*" || granted == &permission)
        {
            return Err(ApiError::new(
                403,
                format!(
                    "the operator's role {:?} does not grant {permission:?}",
                    operator.role
                ),
                "ask the owner to grant policy.<field> in the role, or sign a new policy file",
            ));
        }
    }
    let mut merged = serde_json::to_value(&account.policy).expect("a policy always serializes");
    for (field_name, value) in changes {
        merged[field_name] = value.clone();
    }
    let new_policy: AccountPolicy = serde_json::from_value(merged).map_err(|error| {
        ApiError::bad_request(
            format!("the changed policy is invalid: {error}"),
            "use the field names and types shown by get_policy",
        )
    })?;
    new_policy.validate(&state.config).map_err(|error| {
        ApiError::bad_request(
            format!("the changed policy is invalid: {error}"),
            "fix that field and send the change again",
        )
    })?;

    let is_replaced = state
        .database
        .replace_policy(
            account.account_id,
            &account.policy_json,
            &new_policy,
            &describe_actor(token),
            now_ms,
        )
        .await
        .map_err(ApiError::from_database)?;
    if !is_replaced {
        return Err(ApiError::new(
            409,
            "the policy changed while this update was prepared",
            "read it again with get_policy and resend the change",
        ));
    }
    state
        .database
        .insert_audit(
            account.account_id,
            &describe_actor(token),
            "update_policy",
            &Value::Object(changes.clone()),
            now_ms,
        )
        .await
        .map_err(ApiError::from_database)?;
    state.emit(
        account.account_id,
        "policy",
        json!({ "policy": new_policy }),
    );
    Ok(json!({ "policy": new_policy }))
}

async fn import_examples(
    state: &AppState,
    account: &Account,
    token: &TokenRecord,
    arguments: &Value,
    now_ms: i64,
) -> Result<Value, ApiError> {
    let Some(examples) = arguments["examples"].as_array() else {
        return Err(ApiError::bad_request(
            "\"examples\" must be an array",
            "send {\"examples\":[{\"label\":\"approved\",\"text\":\"...\"}]}",
        ));
    };
    for (index, example) in examples.iter().enumerate() {
        let actor = example["actor"].as_str().unwrap_or_default();
        let label = example["label"].as_str().unwrap_or_default();
        let text = example["text"].as_str().unwrap_or_default();
        let is_valid = !actor.is_empty()
            && (label == "approved" || label == "blocked")
            && !text.is_empty()
            && text.len() <= state.config.request.max_body_bytes;
        if !is_valid {
            return Err(ApiError::bad_request(
                format!(
                    "example {index} needs an actor, label approved|blocked, and a non-empty text of at most {} bytes",
                    state.config.request.max_body_bytes
                ),
                "fix that example; nothing was imported",
            ));
        }
    }

    let actor = describe_actor(token);
    for example in examples {
        let (stored, is_sealed) = prepare_stored_text(
            account,
            example["text"].as_str().unwrap_or_default().as_bytes(),
        );
        let text = example["text"].as_str().unwrap_or_default();
        let parsed = serde_json::from_str::<Value>(text).ok();
        let tool_name = parsed
            .as_ref()
            .and_then(|body| body["tool"].as_str().map(str::to_string));
        let fingerprint = parsed
            .as_ref()
            .filter(|body| body["tool"].is_string())
            .map(crate::policy::compute_action_fingerprint);
        let new_example = NewExample {
            account_id: account.account_id,
            actor_id: example["actor"].as_str().unwrap_or_default(),
            label: example["label"].as_str().unwrap_or_default(),
            tool_name: tool_name.as_deref(),
            fingerprint: fingerprint.as_deref(),
            body: &stored,
            body_is_sealed: is_sealed,
            created_by: &actor,
            created_at_ms: now_ms,
        };
        state
            .database
            .insert_example(&new_example)
            .await
            .map_err(ApiError::from_database)?;
    }
    state
        .database
        .insert_audit(
            account.account_id,
            &actor,
            "import_examples",
            &json!({ "count": examples.len() }),
            now_ms,
        )
        .await
        .map_err(ApiError::from_database)?;
    Ok(json!({ "imported": examples.len() }))
}

pub async fn insert_new_signing_key(
    state: &AppState,
    account_id: i64,
    key_type: &str,
    now_ms: i64,
) -> Result<(String, String), ApiError> {
    let generated = crate::sign::generate_stored_key(key_type).map_err(|error| {
        ApiError::bad_request(
            error,
            format!(
                "create the account with the default {} machine key, or with {}",
                crate::sign::DEFAULT_PER_ACTION_KEY_TYPE,
                crate::hybrid::KEY_TYPE_HYBRID
            ),
        )
    })?;
    let (stored_secret, is_sealed) = match state.master_key.as_ref() {
        Some(master_key) => (
            seal(
                master_key,
                &generated.stored_secret,
                &compose_associated_data(PURPOSE_SIGNING_KEY, account_id),
            ),
            true,
        ),
        None => (generated.stored_secret.clone(), false),
    };
    let new_key = NewSigningKey {
        kid: &generated.kid,
        account_id,
        key_type: &generated.key_type,
        public_key: generated.public_key.as_bytes(),
        secret_key: &stored_secret,
        secret_key_is_sealed: is_sealed,
        created_at_ms: now_ms,
    };
    state
        .database
        .insert_signing_key(&new_key)
        .await
        .map_err(ApiError::from_database)?;
    Ok((generated.kid, generated.public_key))
}

async fn create_operator(
    state: &AppState,
    account: &Account,
    token: &TokenRecord,
    arguments: &Value,
    now_ms: i64,
) -> Result<Value, ApiError> {
    let name = read_text(arguments, "name")?;
    let role = read_text(arguments, "role")?;
    let scopes: Vec<String> = match role {
        "reviewer" => vec![SCOPE_REVIEWER.to_string()],
        "admin" => vec![SCOPE_REVIEWER.to_string(), SCOPE_ADMIN.to_string()],
        _ => {
            return Err(ApiError::bad_request(
                format!("role \"{role}\" is unknown"),
                "use \"reviewer\" or \"admin\"",
            ));
        }
    };
    let operator_id = state
        .database
        .insert_operator(account.account_id, name, role == "admin", now_ms)
        .await
        .map_err(|error| ApiError::new(409, error, "pick another operator name"))?;
    let new_token = generate_api_token();
    state
        .database
        .insert_token(
            &hash_api_token(&new_token),
            account.account_id,
            Some(operator_id),
            &scopes,
            &format!("operator {name}"),
            now_ms,
        )
        .await
        .map_err(ApiError::from_database)?;
    state
        .database
        .insert_audit(
            account.account_id,
            &describe_actor(token),
            "create_operator",
            &json!({ "operator_id": operator_id, "name": name, "role": role }),
            now_ms,
        )
        .await
        .map_err(ApiError::from_database)?;
    Ok(json!({ "operator_id": operator_id, "token": new_token, "scopes": scopes }))
}

// *SECURITY*  -  The owner creates a pending slot with only the token's hash. The raw token never reaches the server
// from the owner; the operator's claim carries it in the signed message, and the server hashes it and stores only that.
async fn create_pending_key(
    state: &AppState,
    account: &Account,
    token: &TokenRecord,
    arguments: &Value,
    now_ms: i64,
) -> Result<Value, ApiError> {
    let operator_name = read_text(arguments, "operator")?;
    let token_hash = read_text(arguments, "token_hash")?;
    let is_token_hash = token_hash.len() == 64
        && token_hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !is_token_hash {
        return Err(ApiError::bad_request(
            format!(
                "token_hash must be the 64 lowercase hex characters of SHA-256(token), not {:?}",
                truncate_text(token_hash, 24)
            ),
            "hash the raw token locally and send only the digest; never send the raw token",
        ));
    }
    let ttl_seconds = arguments["ttl_seconds"].as_i64().unwrap_or(24 * 3600);
    if !(60..=7 * 24 * 3600).contains(&ttl_seconds) {
        return Err(ApiError::bad_request(
            format!("ttl_seconds is {ttl_seconds}"),
            "use 60 to 604800 seconds (7 days)",
        ));
    }
    let expires_at_ms = now_ms + ttl_seconds * 1000;
    let pending_key_id = state
        .database
        .insert_pending_key(
            account.account_id,
            operator_name,
            token_hash,
            expires_at_ms,
            now_ms,
        )
        .await
        .map_err(|error| {
            ApiError::new(
                409,
                format!("the pending key is refused: {error}"),
                "generate a new token; the same hash cannot be used twice",
            )
        })?;
    state.database.insert_audit(account.account_id, &describe_actor(token), "create_pending_key", &json!({ "pending_key_id": pending_key_id, "operator": operator_name, "expires_at_ms": expires_at_ms }), now_ms).await.map_err(ApiError::from_database)?;
    Ok(
        json!({ "pending_key_id": pending_key_id, "operator": operator_name, "expires_at_ms": expires_at_ms, "note": "share the raw token out of band; the server stores only its hash" }),
    )
}

async fn list_pending_keys(state: &AppState, account: &Account) -> Result<Value, ApiError> {
    let slots = state
        .database
        .list_pending_keys(account.account_id)
        .await
        .map_err(ApiError::from_database)?;
    let mut pending_keys = Vec::with_capacity(slots.len());
    for slot in slots {
        let claims = state
            .database
            .list_key_claims(slot.pending_key_id)
            .await
            .map_err(ApiError::from_database)?;
        let claims_json: Vec<Value> = claims
            .iter()
            .map(|claim| {
                let advisory = crate::sign::is_key_type_without_post_quantum(&claim.key_type).then_some(crate::sign::ADVISORY_NOT_COMPLIANT_LABEL);
                json!({ "kid": claim.kid, "key_type": claim.key_type, "public_key": claim.public_key, "fingerprint": claim.fingerprint, "claimed_at_ms": claim.claimed_at_ms, "quarantined": claim.quarantined, "advisory": advisory })
            })
            .collect();
        let has_conflict = claims.iter().any(|claim| claim.quarantined);
        pending_keys.push(json!({ "pending_key_id": slot.pending_key_id, "operator": slot.operator_name, "expires_at_ms": slot.expires_at_ms, "resolved_at_ms": slot.resolved_at_ms, "conflict": has_conflict, "claims": claims_json }));
    }
    Ok(json!({ "pending_keys": pending_keys }))
}

async fn resolve_key_claim(
    state: &AppState,
    account: &Account,
    token: &TokenRecord,
    arguments: &Value,
    now_ms: i64,
) -> Result<Value, ApiError> {
    let pending_key_id = arguments["pending_key_id"].as_i64().ok_or_else(|| {
        ApiError::bad_request(
            "pending_key_id must be an integer",
            "use the id from list_pending_keys",
        )
    })?;
    let action = read_text(arguments, "action")?;
    let resolution = match action {
        "accept" => "accepted",
        "accept_claim" => "accepted_claim",
        "reject" => "rejected",
        "reset" => "reset",
        _ => {
            return Err(ApiError::bad_request(
                format!("action {action:?} is unknown"),
                "use \"accept\", \"accept_claim\" with the claim's kid, \"reject\" or \"reset\"",
            ));
        }
    };
    let accepted_kid = if action == "accept_claim" {
        Some(read_text(arguments, "kid")?)
    } else {
        None
    };
    let changed = state
        .database
        .resolve_pending_key(
            account.account_id,
            pending_key_id,
            resolution,
            accepted_kid,
            now_ms,
        )
        .await
        .map_err(ApiError::from_database)?;
    if !changed {
        return Err(ApiError::new(
            404,
            format!("no open pending key {pending_key_id} with that claim"),
            "list_pending_keys shows the account's pending keys and each claim's kid; a resolved slot cannot be resolved again",
        ));
    }
    state
        .database
        .insert_audit(
            account.account_id,
            &describe_actor(token),
            "resolve_key_claim",
            &json!({ "pending_key_id": pending_key_id, "action": action, "kid": accepted_kid }),
            now_ms,
        )
        .await
        .map_err(ApiError::from_database)?;
    Ok(json!({ "pending_key_id": pending_key_id, "action": action, "resolved": true }))
}

// The signed policy file carries no secret, but it is the account's policy: it is gated on a human token, and the token
// resolves the account, so one tenant cannot read another's file.
pub async fn handle_get_config(
    state: &AppState,
    request: Request<Incoming>,
) -> Result<Response<ResponseBody>, ApiError> {
    let token = authenticate_any(state, request.headers()).await?;
    let loaded = state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .clone();
    let Some(loaded) = loaded else {
        return Err(ApiError::new(
            409,
            "no signed policy file is loaded",
            "load the owner-signed policy.toml; the account runs only from it",
        ));
    };
    let account = state
        .database
        .load_account(token.account_id, state.master_key.as_ref())
        .await
        .map_err(ApiError::from_database)?;
    if loaded.manifest.account.name != account.name {
        return Err(ApiError::new(
            404,
            "this server's signed policy file belongs to another account",
            "use a token of the account that owns the policy file",
        ));
    }
    let actors: Vec<Value> = loaded.manifest.actors.keys().map(|actor_id| json!({ "id": actor_id, "config": loaded.manifest.resolve_actor(actor_id).ok() })).collect();
    Ok(respond_json(
        200,
        &json!({ "account_id": account.account_id, "account_name": loaded.manifest.account.name, "owner": loaded.manifest.account.owner_key, "sha256": loaded.sha256, "signature": loaded.signature, "manifest": loaded.text, "actors": actors }),
    ))
}

// *SECURITY*  -  The file is checked, and its account matched to the caller's, before anything is written.
async fn reload_config(
    state: &AppState,
    account: &Account,
    token: &TokenRecord,
) -> Result<Value, ApiError> {
    let _one_reload_at_a_time = state.policy_reload.lock().await;
    let verified = crate::app::verify_policy_file(state, &state.config.policy_file).await.map_err(|error| ApiError::new(409, error, "fix the policy file, its version, its signature or its executor keys; the last-known-good config stays in memory"))?;
    if verified.account.account_id != account.account_id {
        return Err(ApiError::new(
            409,
            format!(
                "the policy file belongs to account {:?}, not {:?}",
                verified.account.name, account.name
            ),
            "reload the account's own policy file",
        ));
    }

    let previous_sha256 = state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .as_ref()
        .map(|manifest| manifest.sha256.clone());
    let sha256 = verified.loaded.sha256.clone();
    let changed = previous_sha256.as_deref() != Some(sha256.as_str());
    let actors: Vec<String> = verified.loaded.manifest.actors.keys().cloned().collect();
    let executor_key_count = verified.executor_keys.len();
    let (audit_actor, audit_detail) = (
        describe_actor(token),
        json!({ "sha256": sha256, "changed": changed, "executor_keys": executor_key_count }),
    );
    let audit = crate::store::PolicyFileAudit {
        actor: &audit_actor,
        detail: &audit_detail,
    };
    crate::app::commit_policy_file(state, verified, Some(audit)).await.map_err(|error| ApiError::new(409, error, "fix the policy file and reload; nothing was written and the last-known-good config stays in memory"))?;
    Ok(
        json!({ "sha256": sha256, "changed": changed, "account_id": account.account_id, "actors": actors, "executor_keys": executor_key_count }),
    )
}

pub async fn handle_post_admin_operation(
    state: &AppState,
    request: Request<Incoming>,
    operation_name: &str,
) -> Result<Response<ResponseBody>, ApiError> {
    let token = authenticate(state, request.headers(), SCOPE_REVIEWER).await?;
    let body = read_body_limited(request.into_body(), MAXIMUM_ADMIN_BODY_BYTES).await?;
    let arguments = if body.is_empty() {
        json!({})
    } else {
        read_json_object(&body)?
    };
    Ok(respond_json(
        200,
        &execute_operation(state, &token, operation_name, &arguments).await?,
    ))
}

// *SECURITY*  -  The stream applies the same actor rule as every other read, to each action event as it is sent, and it ends
// at the next event or keepalive after its token is revoked or its account shredded.
pub async fn handle_get_admin_events(
    state: &Arc<AppState>,
    request: Request<Incoming>,
) -> Result<Response<ResponseBody>, ApiError> {
    let token = authenticate(state, request.headers(), SCOPE_REVIEWER).await?;
    let account = state
        .database
        .load_account(token.account_id, state.master_key.as_ref())
        .await
        .map_err(ApiError::from_database)?;
    let operator_name = read_token_operator_name(state, &token).await?;
    let stream_state = state.clone();
    let token_id = token.token_id;
    let mut events = state.events.subscribe();
    let (sender, receiver) = mpsc::channel::<Bytes>(64);
    let account_id = token.account_id;
    let operator_id = token.operator_id;
    let touch_client = state
        .database
        .client()
        .await
        .map_err(ApiError::from_database)?;

    let hello = compose_event(
        "hello",
        &json!({ "account_id": account_id, "operator_id": operator_id }),
    );
    if sender.send(hello).await.is_err() {
        return Err(ApiError::new(500, "event stream closed", "reconnect"));
    }

    tokio::spawn(async move {
        let mut keepalive = tokio::time::interval(EVENT_KEEPALIVE);
        loop {
            let chunk = tokio::select! {
                received = events.recv() => match received
                {
                    Ok(event) if event.account_id == account_id =>
                    {
                        if stream_state.database.is_token_active(token_id).await != Ok(true) { return; }
                        let actor_id = if event.event_name == "action" { event.data["actor"].as_str() } else { None };
                        if !may_operator_see_actor(&stream_state, &account, operator_name.as_deref(), actor_id) { continue; }
                        compose_event(event.event_name, &event.data)
                    }
                    Ok(_) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => compose_event("lagged", &json!({ "skipped": skipped })),
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                },
                _ = keepalive.tick() =>
                {
                    if stream_state.database.is_token_active(token_id).await != Ok(true) { return; }
                    if let Some(operator_id) = operator_id { let _offline_marking_is_best_effort = touch_client.execute("UPDATE operators SET last_seen_at_ms = $2 WHERE operator_id = $1", &[&operator_id, &read_unix_milliseconds()]).await; }
                    Bytes::from_static(b": keepalive\n\n")
                }
            };
            if sender.send(chunk).await.is_err() {
                return;
            }
        }
    });
    Ok(respond_event_stream(receiver))
}
