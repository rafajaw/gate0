//! Team routing: policy `routes` send tool families to teams, the queue is spread over the operators who are online, and
//! an item its operator did not take in time goes back to the shared queue.

use gate0_core::app::AppState;
use gate0_core::extension::{PendingAction, Routing};
use gate0_core::manifest::matches_tool_pattern;
use gate0_core::review::OPERATOR_ONLINE_WINDOW_MS;
use gate0_core::store::{Account, describe_database_error};

// The first route whose tools match names the teams that may take the item; with no match, every operator may.
fn find_route_teams<'policy>(
    account: &'policy Account,
    tool_name: Option<&str>,
) -> Option<&'policy [String]> {
    let tool_name = tool_name?;
    account
        .policy
        .routes
        .iter()
        .find(|route| matches_tool_pattern(&route.tools, tool_name))
        .map(|route| route.teams.as_slice())
}

pub async fn route_pending_action(pending: &PendingAction<'_>) -> Result<Routing, String> {
    let eligible_teams =
        find_route_teams(pending.account, pending.tool_name).map(<[String]>::to_vec);
    let assigned_operator_id = assign_to_least_loaded_operator(
        pending,
        eligible_teams.as_ref(),
        pending.now_ms - OPERATOR_ONLINE_WINDOW_MS,
    )
    .await?;
    Ok(match assigned_operator_id {
        Some(operator_id) => Routing::Assigned { operator_id },
        None => Routing::Waiting { eligible_teams },
    })
}

async fn assign_to_least_loaded_operator(
    pending: &PendingAction<'_>,
    eligible_teams: Option<&Vec<String>>,
    online_since_ms: i64,
) -> Result<Option<i64>, String> {
    let sql = "WITH candidate AS (SELECT o.operator_id FROM operators o LEFT JOIN actions open_action ON open_action.assigned_operator_id = o.operator_id AND open_action.decision = 'pending' WHERE o.account_id = $1 AND o.last_seen_at_ms > $3 AND ($5::text[] IS NULL OR o.teams && $5::text[]) GROUP BY o.operator_id ORDER BY count(open_action.action_id), o.operator_id LIMIT 1) UPDATE actions SET assigned_operator_id = candidate.operator_id, assigned_at_ms = $4 FROM candidate WHERE actions.action_id = $2 AND actions.account_id = $1 AND actions.decision = 'pending' AND actions.assigned_operator_id IS NULL AND actions.is_in_shared_queue = false RETURNING candidate.operator_id";
    let row = pending
        .state
        .database
        .client()
        .await?
        .query_opt(
            sql,
            &[
                &pending.account.account_id,
                &pending.record.action_id,
                &online_since_ms,
                &pending.now_ms,
                &eligible_teams,
            ],
        )
        .await
        .map_err(describe_database_error)?;
    Ok(row.map(|assigned| assigned.get("operator_id")))
}

// It only releases: an item whose operator did not decide in time becomes everyone's. So it also runs without a license,
// and an account whose license ran out is left with no item held by one operator.
pub async fn return_expired_assignments(
    state: &AppState,
    now_ms: i64,
) -> Result<Vec<(i64, i64)>, String> {
    let sql = "UPDATE actions SET assigned_operator_id = NULL, is_in_shared_queue = true FROM accounts WHERE actions.account_id = accounts.account_id AND actions.decision = 'pending' AND actions.assigned_operator_id IS NOT NULL AND actions.assigned_at_ms + COALESCE((accounts.policy->>'reassign_after_seconds')::bigint, (accounts.policy->>'assignment_timeout_seconds')::bigint) * 1000 < $1 RETURNING actions.account_id, actions.action_id";
    let rows = state
        .database
        .client()
        .await?
        .query(sql, &[&now_ms])
        .await
        .map_err(describe_database_error)?;
    Ok(rows
        .iter()
        .map(|row| (row.get("account_id"), row.get("action_id")))
        .collect())
}

pub async fn set_operator_teams(
    state: &AppState,
    account_id: i64,
    operator_id: i64,
    teams: &[String],
) -> Result<bool, String> {
    let changed = state
        .database
        .client()
        .await?
        .execute(
            "UPDATE operators SET teams = $3 WHERE account_id = $1 AND operator_id = $2",
            &[&account_id, &operator_id, &teams],
        )
        .await
        .map_err(describe_database_error)?;
    Ok(changed == 1)
}
