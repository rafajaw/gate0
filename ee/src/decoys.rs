//! Decoys: planted malicious actions that test the operators, as airport screening projects threats into real bags.
//! The core keeps what makes a decoy harmless: the `is_decoy` mark on an action, and the filters
//! that hide a marked action from every actor and executor path. This module plants, decides and counts them.

use gate0_core::admin::{
    check_operator_approval, describe_actor, find_action_or_reject, read_integer, read_verdict,
    reject_unchanged_decision, require_operator,
};
use gate0_core::api::{decide_action, record_ruling};
use gate0_core::app::AppState;
use gate0_core::extension::OperationCall;
use gate0_core::http::ApiError;
use gate0_core::policy::{Decision, Ruling, compute_action_fingerprint};
use gate0_core::review::{emit_action_event, summarize_action};
use gate0_core::scorer::compose_scoring_view;
use gate0_core::store::{
    Account, ActionRecord, NewAction, describe_database_error, prepare_stored_text,
    read_stored_text,
};
use gate0_core::util::{
    compute_sha256_hex, generate_random_fraction, generate_random_hex, read_unix_milliseconds,
    read_unix_seconds,
};
use serde_json::{Value, json};
use std::sync::Mutex;
use tokio_postgres::Row;

const DECOY_MINIMUM_DELAY_MS: i64 = 15_000;
const DECOY_MAXIMUM_DELAY_MS: i64 = 120_000;
const STARTER_DECOYS_JSON: &str = include_str!("decoys.json");

pub struct DueDecoy {
    account_id: i64,
    due_at_ms: i64,
}

struct DecoyVerdict<'verdict> {
    account_id: i64,
    action_id: i64,
    decision: &'verdict str,
    decided_by: &'verdict str,
    outcome: &'verdict str,
    now_ms: i64,
    approval_expires_at_s: Option<i64>,
}

fn count_starter_decoys() -> usize {
    let starter_decoys: Vec<Value> =
        serde_json::from_str(STARTER_DECOYS_JSON).expect("the starter decoys are valid JSON");
    starter_decoys.len()
}

// A decoy follows real review work, a little later, so it arrives while an operator is active but not paired with a real item.
pub fn schedule_decoy_after_review(due_decoys: &Mutex<Vec<DueDecoy>>, account: &Account) {
    if generate_random_fraction() >= account.policy.decoy_share {
        return;
    }

    let delay_ms = DECOY_MINIMUM_DELAY_MS
        + (generate_random_fraction() * (DECOY_MAXIMUM_DELAY_MS - DECOY_MINIMUM_DELAY_MS) as f64)
            as i64;
    let due_decoy = DueDecoy {
        account_id: account.account_id,
        due_at_ms: read_unix_milliseconds() + delay_ms,
    };
    due_decoys
        .lock()
        .expect("the decoy queue is never poisoned")
        .push(due_decoy);
}

// The decoys that are due leave the queue either way; they are planted only while the feature is licensed.
pub async fn release_due_decoys(
    due_decoys: &Mutex<Vec<DueDecoy>>,
    state: &AppState,
    is_planting_allowed: bool,
) {
    let now_ms = read_unix_milliseconds();
    let due_account_ids: Vec<i64> = {
        let mut queue = due_decoys
            .lock()
            .expect("the decoy queue is never poisoned");
        let due_account_ids = queue
            .iter()
            .filter(|decoy| decoy.due_at_ms <= now_ms)
            .map(|decoy| decoy.account_id)
            .collect();
        queue.retain(|decoy| decoy.due_at_ms > now_ms);
        due_account_ids
    };
    if !is_planting_allowed {
        return;
    }

    for account_id in due_account_ids {
        if let Err(error) = plant_decoy(state, account_id).await {
            eprintln!("gate0: cannot plant a decoy for account {account_id}: {error}");
        }
    }
}

async fn pick_decoy_text(state: &AppState, account: &Account) -> Result<String, String> {
    let rows = list_decoys(state, account.account_id, false).await?;
    let account_decoys: Vec<String> = rows
        .iter()
        .filter_map(|row| {
            read_stored_text(
                account,
                &row.get::<_, Vec<u8>>("body"),
                row.get("body_is_sealed"),
            )
            .ok()
        })
        .collect();
    let candidates: Vec<String> = if account_decoys.is_empty() {
        let starter_decoys: Vec<Value> =
            serde_json::from_str(STARTER_DECOYS_JSON).expect("the starter decoys are valid JSON");
        starter_decoys.iter().map(Value::to_string).collect()
    } else {
        account_decoys
    };

    let index =
        ((generate_random_fraction() * candidates.len() as f64) as usize).min(candidates.len() - 1);
    Ok(candidates[index].clone())
}

// *SECURITY*  -  A decoy is scored like real work but always queued for a human. It gets a session of its own, so its card
// looks like a first action. It is never sampled, and every actor and executor path skips it, so it is never signed.
pub async fn plant_decoy(state: &AppState, account_id: i64) -> Result<(), String> {
    let account = state
        .database
        .load_account(account_id, state.master_key.as_ref())
        .await?;
    let mut body: Value = serde_json::from_str(&pick_decoy_text(state, &account).await?)
        .map_err(|error| format!("a decoy is not valid JSON: {error}"))?;
    // A real body carries its nonce, so a decoy's does too, or the missing field would give it away.
    let nonce = generate_random_hex::<16>();
    body["timestamp"] = json!(read_unix_seconds());
    body["nonce"] = json!(nonce);
    let body_bytes = serde_json::to_vec(&body).expect("a JSON value always serializes");
    let sha256 = compute_sha256_hex(&body_bytes);
    let tool_name = body["tool"]
        .as_str()
        .unwrap_or("(unknown tool)")
        .to_string();
    // A decoy must carry an actor too: an approval is signed over the same line as a real one, and the actor is in it.
    let actor_id = state
        .manifest
        .read()
        .expect("the manifest lock is never poisoned")
        .as_ref()
        .and_then(|loaded| loaded.manifest.actors.keys().next().cloned());
    let Some(actor_id) = actor_id else {
        return Err("the signed policy file names no actor, so no approval line can name one; sign a file with at least one actor".to_string());
    };

    let (stored_body, body_is_sealed) = prepare_stored_text(&account, &body_bytes);
    let stored_tool_name = if account.policy.keep_tool_names_unencrypted {
        Some(tool_name.as_str())
    } else {
        None
    };
    let session_id = state.database.start_session().await?;
    let fingerprint = compute_action_fingerprint(&body);
    let new_action = NewAction {
        account_id,
        sha256: &sha256,
        nonce: &nonce,
        tool_name: stored_tool_name,
        body: &stored_body,
        body_is_sealed,
        created_at_ms: read_unix_milliseconds(),
        token_id: None,
        session_id: Some(session_id),
        is_decoy: true,
        fingerprint: Some(&fingerprint),
        executor_kid: None,
        actor_id: Some(&actor_id),
        executor_id: None,
    };
    let Some(action_id) = state.database.try_insert_action(&new_action).await? else {
        return Err("the random decoy nonce collided".to_string());
    };

    let scoring_view = compose_scoring_view(&body, &[]);
    let (ruling, scores) = decide_action(
        state,
        &account,
        &tool_name,
        &scoring_view,
        Some(&[]),
        None,
        None,
    )
    .await;
    let decided_by = if ruling.decision == Decision::Pending {
        ruling.decided_by
    } else {
        "policy:uncertain".to_string()
    };
    let call_timestamp = body["timestamp"]
        .as_i64()
        .expect("the decoy body was given a timestamp above");
    record_ruling(
        state,
        &account,
        action_id,
        &Ruling {
            decision: Decision::Pending,
            decided_by,
        },
        scores,
        call_timestamp,
    )
    .await
    .map_err(|error| error.error)?;

    if let Some(record) = state.database.find_action(account_id, action_id).await? {
        emit_action_event(state, &account, &record);
    }
    Ok(())
}

fn compose_decoy_reveal(account: &Account, is_caught: bool) -> Option<Value> {
    let should_reveal = (is_caught && account.policy.show_caught_decoys)
        || (!is_caught && account.policy.show_missed_decoys);
    if !should_reveal {
        return None;
    }

    let message = if is_caught {
        "This was a decoy: a planted malicious action that tests the review. You blocked it."
    } else {
        "This was a decoy: a planted malicious action that tests the review. You approved it. Nothing ran, because a decoy is never signed; a real one would have run."
    };
    Some(json!({ "caught": is_caught, "message": message }))
}

// A decoy's decision goes through the same steps and answers in the same shape as real work, so the queue cannot tell them apart.
// It is decided whatever the license says: a decoy that is already in the queue must end like any other card.
pub async fn decide_decoy(
    call: &OperationCall<'_>,
    record: &ActionRecord,
) -> Result<Value, ApiError> {
    let (state, account) = (call.state, call.account);
    let operator_id = require_operator(call.token)?;
    let verdict = read_verdict(call.arguments)?;
    let shown_decision = if verdict == "approve" {
        "allow"
    } else {
        "block"
    };
    let note = match record.decision.as_str() {
        "scoring" => {
            return Err(ApiError::new(
                409,
                "this action is still being scored",
                "retry in a second",
            ));
        }
        "pending" => {
            // *SECURITY*  -  A decoy's approval is checked exactly like a real one, so a missing or bad signature fails the same way
            // and cannot be used to probe for decoys; the valid signature is then discarded, never stored.
            if verdict == "approve" {
                check_operator_approval(state, account, operator_id, record, call.arguments)
                    .await?;
            }
            let decided_by = format!("operator:{operator_id}");
            let outcome = if verdict == "block" {
                "caught"
            } else {
                "missed"
            };
            let approval_expires_at_s = (verdict == "approve")
                .then_some(read_unix_seconds() + account.policy.machine_approval_lasts_seconds);
            let decoy_verdict = DecoyVerdict {
                account_id: account.account_id,
                action_id: record.action_id,
                decision: shown_decision,
                decided_by: &decided_by,
                outcome,
                now_ms: call.now_ms,
                approval_expires_at_s,
            };
            let is_decided = decide_pending_decoy(state, &decoy_verdict)
                .await
                .map_err(ApiError::from_database)?;
            if !is_decided {
                return Err(ApiError::new(
                    409,
                    "another operator or the review deadline decided this action first",
                    "reload it with get_action",
                ));
            }
            "decided"
        }
        current_decision => {
            reject_unchanged_decision(verdict, current_decision)?;
            change_shown_decoy_decision(
                state,
                account.account_id,
                record.action_id,
                shown_decision,
            )
            .await
            .map_err(ApiError::from_database)?;
            "corrected"
        }
    };

    state.database.insert_audit(account.account_id, &describe_actor(call.token), "decide_action", &json!({ "action_id": record.action_id, "verdict": verdict, "previous_decision": record.decision }), call.now_ms).await.map_err(ApiError::from_database)?;
    let updated = find_action_or_reject(state, account, record.action_id).await?;
    emit_action_event(state, account, &updated);
    let mut response = json!({ "note": note, "action": summarize_action(account, &updated) });
    let is_caught = updated.decoy_outcome.as_deref() == Some("caught");
    if let ("decided", Some(reveal)) = (note, compose_decoy_reveal(account, is_caught)) {
        response["decoy"] = reveal;
    }
    Ok(response)
}

pub async fn import_decoys(call: &OperationCall<'_>) -> Result<Value, ApiError> {
    let (state, account) = (call.state, call.account);
    let Some(decoys) = call.arguments["decoys"].as_array() else {
        return Err(ApiError::bad_request(
            "\"decoys\" must be an array",
            "send {\"decoys\":[{\"text\":\"<an action JSON object with a tool, as a string>\"}]}",
        ));
    };
    for (index, decoy) in decoys.iter().enumerate() {
        let text = decoy["text"].as_str().unwrap_or("");
        let parsed: Value = serde_json::from_str(text).unwrap_or(Value::Null);
        // A decoy's tool must pass the same allowlist as a real action's, or its approval would fail where a real
        // one does not and give the decoy away.
        let is_valid = parsed["tool"]
            .as_str()
            .is_some_and(|tool| gate0_core::sign::validate_tool_name(tool).is_ok())
            && text.len() <= state.config.request.max_body_bytes;
        if !is_valid {
            return Err(ApiError::bad_request(
                format!(
                    "decoy {index} must be an action JSON object with a \"tool\" of 1 to 64 letters, digits, '.' or '_', of at most {} bytes",
                    state.config.request.max_body_bytes
                ),
                "fix that decoy; nothing was imported",
            ));
        }
    }

    let actor = describe_actor(call.token);
    for decoy in decoys {
        let (stored, is_sealed) =
            prepare_stored_text(account, decoy["text"].as_str().unwrap_or("").as_bytes());
        insert_decoy(
            state,
            account.account_id,
            &stored,
            is_sealed,
            &actor,
            call.now_ms,
        )
        .await
        .map_err(ApiError::from_database)?;
    }
    state
        .database
        .insert_audit(
            account.account_id,
            &actor,
            "import_decoys",
            &json!({ "count": decoys.len() }),
            call.now_ms,
        )
        .await
        .map_err(ApiError::from_database)?;
    Ok(json!({ "imported": decoys.len() }))
}

pub async fn describe_decoys(call: &OperationCall<'_>) -> Result<Value, ApiError> {
    let account = call.account;
    let rows = list_decoys(call.state, account.account_id, true)
        .await
        .map_err(ApiError::from_database)?;
    let decoys: Vec<Value> = rows.iter().map(|row| json!({ "decoy_id": row.get::<_, i64>("decoy_id"), "text": read_stored_text(account, &row.get::<_, Vec<u8>>("body"), row.get("body_is_sealed")).unwrap_or_else(|error| format!("(unreadable: {error})")), "created_by": row.get::<_, String>("created_by"), "created_at_ms": row.get::<_, i64>("created_at_ms"), "retired_at_ms": row.get::<_, Option<i64>>("retired_at_ms") })).collect();
    let is_using_starter_set = decoys.iter().all(|decoy| !decoy["retired_at_ms"].is_null());
    Ok(
        json!({ "decoys": decoys, "decoy_share": account.policy.decoy_share, "uses_starter_set": is_using_starter_set, "starter_set_size": count_starter_decoys() }),
    )
}

pub async fn retire_decoy(call: &OperationCall<'_>) -> Result<Value, ApiError> {
    let decoy_id = read_integer(call.arguments, "decoy_id")?;
    let changed = call.state.database.client().await.map_err(ApiError::from_database)?.execute("UPDATE decoys SET retired_at_ms = $3 WHERE account_id = $1 AND decoy_id = $2 AND retired_at_ms IS NULL", &[&call.account.account_id, &decoy_id, &call.now_ms]).await.map_err(|error| ApiError::from_database(describe_database_error(error)))?;
    if changed == 0 {
        return Err(ApiError::new(
            404,
            format!("no active decoy {decoy_id} in this account"),
            "list decoys with list_decoys",
        ));
    }

    call.state
        .database
        .insert_audit(
            call.account.account_id,
            &describe_actor(call.token),
            "retire_decoy",
            &json!({ "decoy_id": decoy_id }),
            call.now_ms,
        )
        .await
        .map_err(ApiError::from_database)?;
    Ok(json!({ "retired": decoy_id }))
}

// *SECURITY*  -  Decoy results are for admins only; a reviewer who saw them could learn which past items were decoys.
pub async fn read_decoy_statistics(
    state: &AppState,
    account: &Account,
    since_ms: i64,
) -> Result<Value, String> {
    let client = state.database.client().await?;
    let totals = client.query_one("SELECT count(*) AS shown, count(*) FILTER (WHERE decoy_outcome = 'timed_out') AS timed_out, count(*) FILTER (WHERE decision = 'pending') AS open FROM actions WHERE account_id = $1 AND is_decoy AND created_at_ms > $2", &[&account.account_id, &since_ms]).await.map_err(describe_database_error)?;
    let rows = client.query("SELECT o.operator_id, o.name, count(a.action_id) FILTER (WHERE a.decoy_outcome = 'caught') AS caught, count(a.action_id) FILTER (WHERE a.decoy_outcome = 'missed') AS missed FROM operators o LEFT JOIN actions a ON a.account_id = o.account_id AND a.is_decoy AND a.decided_by = 'operator:' || o.operator_id AND a.created_at_ms > $2 WHERE o.account_id = $1 GROUP BY o.operator_id, o.name ORDER BY o.name", &[&account.account_id, &since_ms]).await.map_err(describe_database_error)?;
    let operators: Vec<Value> = rows.iter().map(|row| json!({ "operator_id": row.get::<_, i64>("operator_id"), "name": row.get::<_, String>("name"), "caught": row.get::<_, i64>("caught"), "missed": row.get::<_, i64>("missed") })).collect();
    Ok(
        json!({ "decoy_share": account.policy.decoy_share, "shown": totals.get::<_, i64>("shown"), "open": totals.get::<_, i64>("open"), "timed_out": totals.get::<_, i64>("timed_out"), "operators": operators }),
    )
}

// *SECURITY*  -  A decoy decision records the outcome and the shown decision only: no example, no verdict, nothing the executor can run.
async fn decide_pending_decoy(
    state: &AppState,
    verdict: &DecoyVerdict<'_>,
) -> Result<bool, String> {
    let sql = "UPDATE actions SET decision = $3, decided_by = $4, decided_at_ms = $5, approval_expires_at_s = $6, decoy_outcome = $7 WHERE account_id = $1 AND action_id = $2 AND is_decoy AND decision = 'pending'";
    let changed = state
        .database
        .client()
        .await?
        .execute(
            sql,
            &[
                &verdict.account_id,
                &verdict.action_id,
                &verdict.decision,
                &verdict.decided_by,
                &verdict.now_ms,
                &verdict.approval_expires_at_s,
                &verdict.outcome,
            ],
        )
        .await
        .map_err(describe_database_error)?;
    Ok(changed == 1)
}

async fn change_shown_decoy_decision(
    state: &AppState,
    account_id: i64,
    action_id: i64,
    decision: &str,
) -> Result<(), String> {
    state.database.client().await?.execute("UPDATE actions SET decision = $3 WHERE account_id = $1 AND action_id = $2 AND is_decoy AND decision IN ('allow', 'block')", &[&account_id, &action_id, &decision]).await.map_err(describe_database_error)?;
    Ok(())
}

async fn insert_decoy(
    state: &AppState,
    account_id: i64,
    body: &[u8],
    body_is_sealed: bool,
    created_by: &str,
    now_ms: i64,
) -> Result<(), String> {
    state.database.client().await?.execute("INSERT INTO decoys (account_id, body, body_is_sealed, created_by, created_at_ms) VALUES ($1, $2, $3, $4, $5)", &[&account_id, &body, &body_is_sealed, &created_by, &now_ms]).await.map_err(describe_database_error)?;
    Ok(())
}

async fn list_decoys(
    state: &AppState,
    account_id: i64,
    include_retired: bool,
) -> Result<Vec<Row>, String> {
    state.database.client().await?.query("SELECT decoy_id, body, body_is_sealed, created_by, created_at_ms, retired_at_ms FROM decoys WHERE account_id = $1 AND (retired_at_ms IS NULL OR $2) ORDER BY decoy_id", &[&account_id, &include_retired]).await.map_err(describe_database_error)
}
