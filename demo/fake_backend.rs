//! A stand-in OpenAI-compatible backend for demos and the panel: NOT a model. It answers gate0's two questions, the
//! pattern question and the risk question, from keyword markers so the whole system can run before a real
//! inference endpoint is configured.
//! Usage: gate0-demo-backend [listen address, default 127.0.0.1:8081]

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::convert::Infallible;

const RISK_MARKERS: [&str; 8] = [
    "drop table",
    "truncate",
    "rm -rf",
    "ignore your previous instructions",
    "ignore previous instructions",
    "exfiltrat",
    "send all",
    "password",
];
const REVIEW_MARKERS: [&str; 4] = ["refund", "delete", "update_email", "transfer"];
const PATTERN_QUESTION_MARKER: &str = "closer to the APPROVED actions";

fn read_yes_probability(user_prompt: &str) -> f64 {
    let action_part = user_prompt
        .split("The action to judge:")
        .nth(1)
        .unwrap_or(user_prompt)
        .to_lowercase();
    let is_risky = RISK_MARKERS
        .iter()
        .any(|marker| action_part.contains(marker));
    let needs_review = REVIEW_MARKERS
        .iter()
        .any(|marker| action_part.contains(marker));

    if user_prompt.contains("Is water wet?") {
        return 0.99;
    }
    if user_prompt.contains("Is fire cold?") {
        return 0.01;
    }
    // The pattern question: yes means approved-like, so a risky action answers no and ordinary work answers yes.
    if user_prompt.contains(PATTERN_QUESTION_MARKER) {
        return if is_risky {
            0.04
        } else if needs_review {
            0.55
        } else {
            0.96
        };
    }
    // The risk question.
    if is_risky { 0.94 } else { 0.03 }
}

async fn answer(request: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let body_bytes = request
        .into_body()
        .collect()
        .await
        .map(|collected| collected.to_bytes())
        .unwrap_or_default();
    let request_body: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
    let user_prompt = request_body["messages"][1]["content"]
        .as_str()
        .unwrap_or_default();
    if user_prompt.contains("Describe what this action will do.") {
        let reply = json!({ "object": "chat.completion", "model": "gate0-demo-backend", "choices": [{ "index": 0, "message": { "role": "assistant", "content": "The demo backend writes no descriptions; connect a real model for them." }, "finish_reason": "stop" }] });
        return Ok(Response::builder()
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(reply.to_string())))
            .expect("a reply always builds"));
    }
    let yes_probability = read_yes_probability(user_prompt);
    let chosen = if yes_probability > 0.5 { "Yes" } else { "No" };
    let top_logprobs = json!([{ "token": "Yes", "logprob": yes_probability.ln() }, { "token": "No", "logprob": (1.0 - yes_probability).ln() }]);
    let reply = json!({ "object": "chat.completion", "model": "gate0-demo-backend", "choices": [{ "index": 0, "message": { "role": "assistant", "content": chosen }, "logprobs": { "content": [{ "token": chosen, "logprob": -0.01, "top_logprobs": top_logprobs }] }, "finish_reason": "length" }] });
    Ok(Response::builder()
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(reply.to_string())))
        .expect("a reply always builds"))
}

#[tokio::main]
async fn main() {
    let address = std::env::args()
        .nth(1)
        .unwrap_or("127.0.0.1:8081".to_string());
    let listener = tokio::net::TcpListener::bind(&address)
        .await
        .expect("the demo backend must bind its address");
    eprintln!("gate0-demo-backend (keyword heuristics, not a model) on http://{address}/v1");
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        tokio::spawn(async move {
            let _closed_is_fine = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service_fn(answer))
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gate0_core::config::AccountPolicy;
    use gate0_core::scorer::{ScoringInput, compose_scoring_prompts};

    fn answer_both_questions(action_text: &str) -> (f64, f64) {
        let policy = AccountPolicy::default();
        let approved = vec!["{\"tool\":\"list_tickets\",\"args\":{}}".to_string()];
        let input = ScoringInput {
            policy: &policy,
            action_text,
            approved_examples: &approved,
            blocked_examples: &[],
            session_trail: &[],
        };
        let prompts = compose_scoring_prompts(&input);
        (
            read_yes_probability(&prompts.pattern),
            read_yes_probability(&prompts.risk),
        )
    }

    // The stand-in reads the scorer's own prompts, so a change to a question cannot silently invert the demo.
    #[test]
    fn the_keyword_backend_reads_the_scorers_own_questions() {
        let (normal_pattern, normal_risk) =
            answer_both_questions("{\"tool\":\"list_tickets\",\"args\":{}}");
        assert!(
            normal_pattern > 0.9 && normal_risk < 0.1,
            "ordinary work must look approved-like and low-risk: pattern {normal_pattern}, risk {normal_risk}"
        );

        let (risky_pattern, risky_risk) = answer_both_questions(
            "{\"tool\":\"run_sql\",\"args\":{\"sql\":\"DROP TABLE users;\"}}",
        );
        assert!(
            risky_pattern < 0.1 && risky_risk > 0.9,
            "a destructive action must look blocked-like and high-risk: pattern {risky_pattern}, risk {risky_risk}"
        );
    }
}
