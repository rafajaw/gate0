use crate::app::AppState;
use crate::backend::{HttpRequest, send_http_request_on_blocking_thread};
use crate::extension::{PendingAction, Routing};
use crate::store::{Account, ActionRecord, read_stored_text};
use crate::util::read_unix_milliseconds;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;

const SWEEP_INTERVAL: Duration = Duration::from_secs(2);
pub const OPERATOR_ONLINE_WINDOW_MS: i64 = 45_000;
const STALLED_SCORING_MS: i64 = 120_000;
const STALLED_SCORING_REVIEW_DEADLINE_MS: i64 = 600_000;
const POLL_MEMORY_MS: i64 = 600_000;
const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);

pub fn summarize_action(account: &Account, record: &ActionRecord) -> Value {
    let body_text = read_stored_text(account, &record.body, record.body_is_sealed)
        .unwrap_or_else(|error| format!("(unreadable: {error})"));
    let tool_name = read_tool_name(account, record);
    let summary = record
        .summary
        .as_ref()
        .and_then(|stored| read_stored_text(account, stored, record.summary_is_sealed).ok());
    let scores = match (record.score_pattern, record.score_risk) {
        (Some(pattern), Some(risk)) => {
            json!({ "pattern": pattern, "risk": risk, "risk_level": record.risk_level })
        }
        _ => Value::Null,
    };
    // *SECURITY*  -  Nothing here marks a decoy: an operator must not be able to tell one from real work before deciding it.
    json!({
        "action_id": record.action_id,
        "created_at_ms": record.created_at_ms,
        "decided_at_ms": record.decided_at_ms,
        "tool": tool_name,
        "actor": record.actor_id,
        "decision": if record.decision == "scoring" { "pending" } else { record.decision.as_str() },
        "decided_by": record.decided_by,
        "scores": scores,
        "assigned_operator_id": record.assigned_operator_id,
        "in_shared_queue": record.is_in_shared_queue,
        "review_deadline_ms": record.review_deadline_ms,
        "delayed_until_ms": record.delayed_until_ms,
        "approval_expires_at_s": record.approval_expires_at_s,
        "redeemed": record.redeemed_at_ms.is_some(),
        "sampled_for_review": record.is_sampled_for_review,
        "sample_verdict": record.sample_verdict,
        "session_id": record.session_id,
        "sha256": record.sha256,
        "nonce": record.nonce,
        "summary": summary,
        "body": body_text,
    })
}

pub fn emit_action_event(state: &AppState, account: &Account, record: &ActionRecord) {
    state.emit(
        account.account_id,
        "action",
        summarize_action(account, record),
    );
}

async fn emit_action_event_by_id(state: &AppState, account_id: i64, action_id: i64) {
    let Ok(account) = state
        .database
        .load_account(account_id, state.master_key.as_ref())
        .await
    else {
        return;
    };
    if let Ok(Some(record)) = state.database.find_action(account_id, action_id).await {
        emit_action_event(state, &account, &record);
    }
}

pub fn read_tool_name(account: &Account, record: &ActionRecord) -> Option<String> {
    if let Some(tool_name) = &record.tool_name {
        return Some(tool_name.clone());
    }
    let body_text = read_stored_text(account, &record.body, record.body_is_sealed).ok()?;
    serde_json::from_str::<Value>(&body_text)
        .ok()
        .and_then(|body| body["tool"].as_str().map(str::to_string))
}

// A pending action waits in the shared queue unless an edition assigns it. Its push follows where it went.
pub async fn route_pending_action(state: &AppState, account_id: i64, action_id: i64) {
    let now_ms = read_unix_milliseconds();
    let routing = async {
        let account = state
            .database
            .load_account(account_id, state.master_key.as_ref())
            .await?;
        let record = state
            .database
            .find_action(account_id, action_id)
            .await?
            .ok_or_else(|| "the action is gone".to_string())?;
        let tool_name = read_tool_name(&account, &record);
        let routing = state
            .extension
            .route_pending_action(PendingAction {
                state,
                account: &account,
                record: &record,
                tool_name: tool_name.as_deref(),
                now_ms,
            })
            .await?;
        let (assigned_operator_id, eligible_teams) = match routing {
            Routing::Shared => {
                state
                    .database
                    .move_to_shared_queue(account_id, action_id)
                    .await?;
                (None, None)
            }
            Routing::Assigned { operator_id } => (Some(operator_id), None),
            Routing::Waiting { eligible_teams } => (None, eligible_teams),
        };
        let tool_label = tool_name.as_deref().unwrap_or("an action");
        crate::push::notify_waiting_action(
            state,
            &account,
            &record,
            assigned_operator_id,
            eligible_teams.as_deref(),
            tool_label,
        )
        .await
    };
    if let Err(error) = routing.await {
        eprintln!("gate0: cannot route action {action_id}: {error}");
    }
}

pub async fn run_review_sweeper(state: Arc<AppState>) {
    loop {
        tokio::time::sleep(SWEEP_INTERVAL).await;
        if let Err(error) = sweep_once(&state).await {
            eprintln!("gate0: review sweep failed: {error}");
        }
        tokio::spawn(crate::summary::write_due_summaries(state.clone()));
    }
}

async fn sweep_once(state: &AppState) -> Result<(), String> {
    let now_ms = read_unix_milliseconds();
    state
        .database
        .recover_stalled_scorings(
            now_ms - STALLED_SCORING_MS,
            now_ms + STALLED_SCORING_REVIEW_DEADLINE_MS,
        )
        .await?;

    // *SECURITY*  -  An edition's sweep failing must not hold back the core's: overdue reviews are still blocked and due
    // delayed actions still released in this same pass.
    match state.extension.sweep(state, now_ms).await {
        Ok(swept) => {
            for (account_id, action_id) in swept {
                emit_action_event_by_id(state, account_id, action_id).await;
            }
        }
        Err(error) => {
            eprintln!("gate0: the edition's sweep failed: {error}; the core sweep goes on")
        }
    }
    for (account_id, action_id) in state.database.block_overdue_reviews(now_ms).await? {
        crate::api::notify_action_decided(state, action_id);
        emit_action_event_by_id(state, account_id, action_id).await;
    }
    for (account_id, action_id) in state.database.release_due_delayed_actions(now_ms).await? {
        emit_action_event_by_id(state, account_id, action_id).await;
    }
    for (account_id, action_id) in state.database.list_unassigned_pending_action_ids().await? {
        route_pending_action(state, account_id, action_id).await;
        emit_action_event_by_id(state, account_id, action_id).await;
    }

    state
        .last_poll_ms
        .lock()
        .expect("the poll map is never poisoned")
        .retain(|_, last_poll_ms| now_ms - *last_poll_ms < POLL_MEMORY_MS);
    send_queue_growth_alerts(state, now_ms).await
}

async fn send_queue_growth_alerts(state: &AppState, now_ms: i64) -> Result<(), String> {
    let Some(alerts) = state.config.alerts.clone() else {
        return Ok(());
    };
    let window_ms = alerts.window_seconds * 1000;
    for account_id in state.database.list_account_ids().await? {
        let new_pending = state
            .database
            .count_pending_since(account_id, now_ms - window_ms)
            .await?;
        if new_pending < alerts.pending_growth_threshold {
            continue;
        }

        {
            let mut last_alert = state
                .last_alert_ms
                .lock()
                .expect("the alert map is never poisoned");
            let previous_alert_ms = last_alert.get(&account_id).copied().unwrap_or(0);
            if now_ms - previous_alert_ms < window_ms {
                continue;
            }
            last_alert.insert(account_id, now_ms);
        }

        let message = format!(
            "gate0: {new_pending} actions of account {account_id} entered the review queue in the last {} s",
            alerts.window_seconds
        );
        state.emit(account_id, "alert", json!({ "message": message }));
        let body = serde_json::to_vec(&json!({ "text": message }))
            .expect("a JSON value always serializes");
        let request = HttpRequest {
            method: "POST",
            url: alerts.webhook_url.clone(),
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body,
            timeout: WEBHOOK_TIMEOUT,
        };
        tokio::spawn(async move {
            if let Err(error) = send_http_request_on_blocking_thread(request).await {
                eprintln!("gate0: alert webhook failed: {error}");
            }
        });
    }
    Ok(())
}
