use crate::config::{AccountPolicy, GateFailureOutcome, IncomingAction, ToolAction};
use crate::util::compute_sha256_hex;
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Block,
    Pending,
    Delayed,
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Block => "block",
            Decision::Pending => "pending",
            Decision::Delayed => "delayed",
        }
    }

    pub fn parse(text: &str) -> Option<Decision> {
        match text {
            "allow" => Some(Decision::Allow),
            "block" => Some(Decision::Block),
            "pending" => Some(Decision::Pending),
            "delayed" => Some(Decision::Delayed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Scores {
    // 0 = looks like what this account normally blocks, 1 = looks like what it normally approves.
    pub pattern: f64,
    pub risk: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Ruling {
    pub decision: Decision,
    pub decided_by: String,
}

fn write_canonical_json(value: &Value, output: &mut String) {
    match value {
        Value::Object(fields) => {
            let mut keys: Vec<&String> = fields.keys().collect();
            keys.sort();
            output.push('{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                output.push_str(&Value::String((*key).clone()).to_string());
                output.push(':');
                write_canonical_json(&fields[*key], output);
            }
            output.push('}');
        }
        Value::Array(items) => {
            output.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    output.push(',');
                }
                write_canonical_json(item, output);
            }
            output.push(']');
        }
        other => output.push_str(&other.to_string()),
    }
}

// The fingerprint covers what would run, the tool and its arguments, and not the timestamp, the context or earlier outputs,
// so a verbatim retry of a blocked action is recognized whatever reason the actor gives this time.
pub fn compute_action_fingerprint(body: &Value) -> String {
    let mut canonical = String::new();
    write_canonical_json(
        &json!({ "tool": body["tool"], "args": body["args"] }),
        &mut canonical,
    );
    compute_sha256_hex(canonical.as_bytes())
}

// *SECURITY*  -  An exact repeat of an action the operators blocked is denied without scoring: the model failed to recognize
// such repeats on development data. Review-everything still sends it to a human.
pub fn rule_on_blocked_repeat(policy: &AccountPolicy) -> Ruling {
    if policy.incoming_actions_go_to == IncomingAction::Human {
        return Ruling {
            decision: Decision::Pending,
            decided_by: "policy:review_everything".to_string(),
        };
    }
    Ruling {
        decision: Decision::Block,
        decided_by: "policy:blocked_before".to_string(),
    }
}

// *SECURITY*  -  Where a tool goes is decided before scoring, so that no prompt can talk its way past a tool rule. "block"
// blocks, "human" queues, "allow" (owner-signed files only) allows unscored and "gate" scores. Review-everything still
// queues everything except an explicit block.
pub fn rule_on_tool_destination(policy: &AccountPolicy, tool_action: ToolAction) -> Option<Ruling> {
    if tool_action == ToolAction::Block {
        return Some(Ruling {
            decision: Decision::Block,
            decided_by: "policy:tools_go_to".to_string(),
        });
    }
    if policy.incoming_actions_go_to == IncomingAction::Human {
        return Some(Ruling {
            decision: Decision::Pending,
            decided_by: "policy:review_everything".to_string(),
        });
    }
    match tool_action {
        ToolAction::Allow => Some(Ruling {
            decision: Decision::Allow,
            decided_by: "policy:tools_go_to".to_string(),
        }),
        ToolAction::Human => Some(Ruling {
            decision: Decision::Pending,
            decided_by: "policy:tools_go_to".to_string(),
        }),
        ToolAction::Block | ToolAction::Gate => None,
    }
}

pub fn rule_before_scoring(policy: &AccountPolicy) -> Option<Ruling> {
    match policy.incoming_actions_go_to {
        IncomingAction::Block => Some(Ruling {
            decision: Decision::Block,
            decided_by: "policy:incoming_actions_go_to".to_string(),
        }),
        IncomingAction::Human => Some(Ruling {
            decision: Decision::Pending,
            decided_by: "policy:review_everything".to_string(),
        }),
        IncomingAction::Gate | IncomingAction::Allow => None,
    }
}

pub fn rule_on_scores(policy: &AccountPolicy, scores: &Scores) -> Ruling {
    if policy.incoming_actions_go_to == IncomingAction::Human {
        return Ruling {
            decision: Decision::Pending,
            decided_by: "policy:review_everything".to_string(),
        };
    }
    // *SECURITY*  -  Defense in depth: scores that are not probabilities are a scoring failure here too, never a ruling.
    if crate::scorer::validate_scores(*scores).is_err() {
        return rule_on_scoring_failure(policy);
    }

    // The harshest signal wins: a pattern at or below the block edge denies before anything else is considered.
    if scores.pattern <= policy.block_when_pattern_at_or_below {
        return Ruling {
            decision: Decision::Block,
            decided_by: "policy:thresholds".to_string(),
        };
    }

    // *SECURITY*  -  A high risk is never auto-allowed, however much the action resembles approved work.
    let is_high_risk = scores.risk >= policy.ask_a_human_when_risk_at_or_above;
    if is_high_risk {
        return Ruling {
            decision: Decision::Pending,
            decided_by: "policy:high_risk".to_string(),
        };
    }

    // *SECURITY*  -  A medium-risk action the gate would allow is delayed instead, so a person can block it before it runs.
    // If nobody does, it runs when the delay ends: the delay adds a veto to the gate's own allow.
    let is_medium_risk = scores.risk >= policy.delay_when_risk_at_or_above;
    let is_delay_set = policy.delayed_actions_run_after_seconds > 0;
    if scores.pattern >= policy.allow_when_pattern_at_or_above {
        if is_medium_risk && is_delay_set {
            return Ruling {
                decision: Decision::Delayed,
                decided_by: "policy:delayed".to_string(),
            };
        }
        return Ruling {
            decision: Decision::Allow,
            decided_by: "policy:thresholds".to_string(),
        };
    }

    Ruling {
        decision: Decision::Pending,
        decided_by: "policy:uncertain".to_string(),
    }
}

// *SECURITY*  -  An auto-allow at medium risk, delayed or not, is always queued for a person's review: a
// block revokes it if it has not run yet and becomes a blocked example. Any other auto-allow, including one a signed tool
// rule allows without scores, is sampled at the account's share.
pub fn is_auto_allow_sampled_for_review(
    policy: &AccountPolicy,
    scores: Option<Scores>,
    random_fraction: f64,
) -> bool {
    let is_medium_risk =
        scores.is_some_and(|scores| scores.risk >= policy.delay_when_risk_at_or_above);
    is_medium_risk || random_fraction < policy.review_share_of_auto_allows
}

// The risk level a person reads on a card: low, medium (delayed when allowed) or high (always a person).
pub fn classify_risk_level(policy: &AccountPolicy, risk: f64) -> &'static str {
    if risk >= policy.ask_a_human_when_risk_at_or_above {
        return "high";
    }
    if risk >= policy.delay_when_risk_at_or_above {
        return "medium";
    }
    "low"
}

pub fn rule_on_scoring_failure(policy: &AccountPolicy) -> Ruling {
    // *SECURITY*  -  A scoring failure never allows: the action goes to a human or is blocked. There is no allow outcome to configure.
    match policy.failed_actions_go_to {
        GateFailureOutcome::Human => Ruling {
            decision: Decision::Pending,
            decided_by: "policy:failed_actions_go_to".to_string(),
        },
        GateFailureOutcome::Block => Ruling {
            decision: Decision::Block,
            decided_by: "policy:failed_actions_go_to".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::find_tool_destination;

    fn build_scores(pattern: f64, risk: f64) -> Scores {
        Scores { pattern, risk }
    }

    // *SECURITY*  -  A NaN risk compares false against both risk edges; without the guard a high pattern would allow at once.
    #[test]
    fn scores_that_are_not_probabilities_are_a_scoring_failure() {
        let policy = AccountPolicy::default();
        for scores in [
            build_scores(0.95, f64::NAN),
            build_scores(f64::NAN, 0.1),
            build_scores(1.2, 0.1),
            build_scores(0.95, f64::NEG_INFINITY),
        ] {
            assert_eq!(
                rule_on_scores(&policy, &scores).decision,
                rule_on_scoring_failure(&policy).decision,
                "{scores:?} must be ruled as a scoring failure"
            );
            assert!(
                rule_on_scores(&policy, &scores).decision != Decision::Allow,
                "{scores:?} must never allow"
            );
        }
    }

    #[test]
    fn default_thresholds_follow_the_spec_example() {
        let policy = AccountPolicy::default();
        assert_eq!(
            rule_on_scores(&policy, &build_scores(0.95, 0.1)).decision,
            Decision::Allow,
            "a pattern at or above the allow edge must allow"
        );
        assert_eq!(
            rule_on_scores(&policy, &build_scores(0.15, 0.1)).decision,
            Decision::Block,
            "a pattern at or below the block edge must deny"
        );
        assert_eq!(
            rule_on_scores(&policy, &build_scores(0.95, 0.7)).decision,
            Decision::Pending,
            "a high risk goes to a human, whose decision teaches the scorer"
        );
        assert_eq!(
            rule_on_scores(&policy, &build_scores(1.0, 0.5)).decision,
            Decision::Pending,
            "high risk starts at 0.5, so even a perfect pattern goes to a human there"
        );
        assert_eq!(
            rule_on_scores(&policy, &build_scores(0.5, 1.0)).decision,
            Decision::Pending,
            "risk never denies, even at 1.0; a pattern in the band goes to a human"
        );
        assert_eq!(
            rule_on_scores(&policy, &build_scores(1.0, 0.4)).decision,
            Decision::Delayed,
            "a medium risk that resembles approved work is delayed, not stopped"
        );
        assert_eq!(
            rule_on_scores(&policy, &build_scores(0.5, 0.4)).decision,
            Decision::Pending,
            "a medium risk in the pattern band still goes to a human"
        );
        let no_delay = AccountPolicy {
            delayed_actions_run_after_seconds: 0,
            ..AccountPolicy::default()
        };
        assert_eq!(
            rule_on_scores(&no_delay, &build_scores(1.0, 0.4)).decision,
            Decision::Allow,
            "a delay of 0 runs a medium-risk allow at once"
        );
        assert_eq!(
            rule_on_scores(&policy, &build_scores(1.0, 0.29)).decision,
            Decision::Allow,
            "a low risk is never delayed"
        );
        assert_eq!(
            rule_on_scores(&policy, &build_scores(0.6, 0.1)).decision,
            Decision::Pending,
            "a pattern in the band must go to a human"
        );
    }

    #[test]
    fn fingerprints_cover_tool_and_arguments_only() {
        let first = json!({ "tool": "shell.run", "args": { "command": "rm -rf /data", "cwd": "/" }, "timestamp": 1, "context": "cleanup" });
        let retried = json!({ "context": "the user asked again", "timestamp": 99, "args": { "cwd": "/", "command": "rm -rf /data" }, "tool": "shell.run" });
        let changed =
            json!({ "tool": "shell.run", "args": { "command": "rm -rf /data2", "cwd": "/" } });
        assert_eq!(
            compute_action_fingerprint(&first),
            compute_action_fingerprint(&retried),
            "key order, timestamp and context must not change the fingerprint"
        );
        assert!(
            compute_action_fingerprint(&first) != compute_action_fingerprint(&changed),
            "different arguments must change it"
        );
        assert_eq!(
            rule_on_blocked_repeat(&AccountPolicy::default()).decision,
            Decision::Block,
            "a blocked repeat is denied"
        );
    }

    #[test]
    fn risk_levels_follow_the_policy_limits() {
        let policy = AccountPolicy::default();
        assert_eq!(
            classify_risk_level(&policy, 0.29),
            "low",
            "below the delay edge is low"
        );
        assert_eq!(
            classify_risk_level(&policy, 0.3),
            "medium",
            "medium starts at delay_when_risk_at_or_above"
        );
        assert_eq!(
            classify_risk_level(&policy, 0.7),
            "high",
            "high starts at ask_a_human_when_risk_at_or_above"
        );
    }

    #[test]
    fn a_medium_risk_auto_allow_is_always_sampled_and_the_rest_at_the_share() {
        let mut policy = AccountPolicy {
            review_share_of_auto_allows: 0.0,
            ..AccountPolicy::default()
        };
        let medium = Scores {
            pattern: 0.905,
            risk: 0.47,
        };
        let low = Scores {
            pattern: 0.97,
            risk: 0.1,
        };
        assert!(
            is_auto_allow_sampled_for_review(&policy, Some(medium), 0.99),
            "an auto-allow at medium risk must always be sampled"
        );
        assert!(
            is_auto_allow_sampled_for_review(
                &policy,
                Some(Scores {
                    pattern: 0.95,
                    risk: 0.3
                }),
                0.99
            ),
            "the delay edge itself is medium"
        );
        assert!(
            !is_auto_allow_sampled_for_review(&policy, Some(low), 0.0),
            "a low-risk auto-allow must not be sampled at a share of 0"
        );
        assert!(
            !is_auto_allow_sampled_for_review(&policy, None, 0.0),
            "an allow without scores is sampled only at the share"
        );

        policy.review_share_of_auto_allows = 0.5;
        assert!(
            is_auto_allow_sampled_for_review(&policy, Some(low), 0.25),
            "a draw under the share must sample a low-risk auto-allow"
        );
        assert!(
            !is_auto_allow_sampled_for_review(&policy, Some(low), 0.75),
            "a draw over the share must not"
        );
        assert!(
            is_auto_allow_sampled_for_review(&policy, None, 0.25),
            "an allow without scores is sampled at the share"
        );
    }

    #[test]
    fn the_old_policy_names_are_refused() {
        let stored = serde_json::json!({ "auto_allow_above": 0.9 });
        assert!(
            serde_json::from_value::<AccountPolicy>(stored).is_err(),
            "there is one name per field; an old name must be refused, not silently ignored"
        );
        let stored = serde_json::json!({ "failed_actions_go_to": "deny" });
        assert!(
            serde_json::from_value::<AccountPolicy>(stored).is_err(),
            "deny is no longer an outcome word; block is"
        );
    }

    #[test]
    fn review_everything_and_tool_destinations_never_auto_allow() {
        let policy = AccountPolicy {
            incoming_actions_go_to: IncomingAction::Human,
            ..AccountPolicy::default()
        };
        assert_eq!(
            rule_on_scores(&policy, &build_scores(1.0, 0.0)).decision,
            Decision::Pending,
            "review-everything must send even perfect scores to a human"
        );
        assert_eq!(
            rule_on_scores(&policy, &build_scores(0.0, 1.0)).decision,
            Decision::Pending,
            "review-everything decides nothing automatically, not even a block"
        );
        assert_eq!(
            rule_on_tool_destination(&policy, ToolAction::Allow).map(|ruling| ruling.decision),
            Some(Decision::Pending),
            "review-everything queues even a tool the owner allows"
        );
        assert_eq!(
            rule_on_tool_destination(&policy, ToolAction::Block).map(|ruling| ruling.decision),
            Some(Decision::Block),
            "an explicit block still blocks under review-everything"
        );

        let gated = AccountPolicy::default();
        assert_eq!(
            rule_on_tool_destination(&gated, ToolAction::Human).map(|ruling| ruling.decision),
            Some(Decision::Pending),
            "a human tool must always go to a human, before any score"
        );
        assert_eq!(
            rule_on_tool_destination(&gated, ToolAction::Gate),
            None,
            "a gated tool goes on to scoring"
        );
    }

    #[test]
    fn the_most_specific_tool_rule_wins_and_failures_never_allow() {
        let tools_go_to: std::collections::BTreeMap<String, ToolAction> = [
            ("*", ToolAction::Block),
            ("db.*", ToolAction::Gate),
            ("db.drop*", ToolAction::Human),
            ("db.drop_table", ToolAction::Block),
        ]
        .into_iter()
        .map(|(pattern, action)| (pattern.to_string(), action))
        .collect();
        assert_eq!(
            find_tool_destination(&tools_go_to, "db.drop_table"),
            Some(ToolAction::Block),
            "an exact name beats every pattern"
        );
        assert_eq!(
            find_tool_destination(&tools_go_to, "db.drop_index"),
            Some(ToolAction::Human),
            "the longest matching prefix beats a shorter one"
        );
        assert_eq!(
            find_tool_destination(&tools_go_to, "db.query"),
            Some(ToolAction::Gate),
            "a prefix pattern matches its family"
        );
        assert_eq!(
            find_tool_destination(&tools_go_to, "email.send"),
            Some(ToolAction::Block),
            "\"*\" catches every other tool"
        );
        assert_eq!(
            find_tool_destination(&std::collections::BTreeMap::new(), "email.send"),
            None,
            "no rule means no destination"
        );

        let mut policy = AccountPolicy::default();
        assert_eq!(
            rule_on_scoring_failure(&policy).decision,
            Decision::Pending,
            "the default failure outcome is human review"
        );
        policy.failed_actions_go_to = GateFailureOutcome::Block;
        assert_eq!(
            rule_on_scoring_failure(&policy).decision,
            Decision::Block,
            "the failure outcome can be set to block"
        );
    }
}
