//! Per-operator statistics: decisions, approval rate and decision time for each operator, and how often two operators
//! who judged the same action agreed.

use gate0_core::app::AppState;
use gate0_core::store::describe_database_error;
use serde_json::{Value, json};

pub struct OperatorStatistics {
    pub operators: Value,
    pub agreement: Value,
}

pub async fn read_operator_statistics(
    state: &AppState,
    account_id: i64,
    since_ms: i64,
) -> Result<OperatorStatistics, String> {
    let client = state.database.client().await?;
    let operator_rows = client.query("SELECT o.operator_id, o.name, count(v.verdict_id) AS verdicts, count(v.verdict_id) FILTER (WHERE v.verdict = 'approve') AS approvals, (avg(v.decision_ms) FILTER (WHERE v.kind = 'decision'))::double precision AS average_decision_ms FROM operators o LEFT JOIN verdicts v ON v.operator_id = o.operator_id AND v.created_at_ms > $2 WHERE o.account_id = $1 GROUP BY o.operator_id, o.name ORDER BY o.name", &[&account_id, &since_ms]).await.map_err(describe_database_error)?;
    let agreement_row = client.query_one("SELECT count(*) AS pairs, count(*) FILTER (WHERE first.verdict = second.verdict) AS agreeing FROM verdicts first JOIN verdicts second ON first.action_id = second.action_id AND first.operator_id < second.operator_id WHERE first.account_id = $1", &[&account_id]).await.map_err(describe_database_error)?;

    let operators: Vec<Value> = operator_rows.iter().map(|row| json!({ "operator_id": row.get::<_, i64>("operator_id"), "name": row.get::<_, String>("name"), "verdicts": row.get::<_, i64>("verdicts"), "approvals": row.get::<_, i64>("approvals"), "average_decision_ms": row.get::<_, Option<f64>>("average_decision_ms") })).collect();
    let pairs: i64 = agreement_row.get("pairs");
    let agreeing: i64 = agreement_row.get("agreeing");
    let agreement_rate = if pairs > 0 {
        Some(agreeing as f64 / pairs as f64)
    } else {
        None
    };
    Ok(OperatorStatistics {
        operators: json!(operators),
        agreement: json!({ "pairs": pairs, "agreeing": agreeing, "rate": agreement_rate }),
    })
}
