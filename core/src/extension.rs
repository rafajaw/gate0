//! The hooks an edition outside the core plugs into. The core never imports such an edition: the binary hands the server
//! one `Extension`. Every default below does nothing, and that is the complete core.

use crate::admin::Operation;
use crate::app::AppState;
use crate::http::{ApiError, ResponseBody};
use crate::store::{Account, ActionRecord, TokenRecord};
use hyper::{Method, Response};
use serde_json::{Value, json};
use std::future::Future;
use std::pin::Pin;

pub type HookFuture<'hook, Output> = Pin<Box<dyn Future<Output = Output> + Send + 'hook>>;

pub const FEATURE_COMPANY_LOGIN: &str = "company_login";
pub const FEATURE_TEAM_ROUTING: &str = "team_routing";
pub const FEATURE_DECOYS: &str = "decoys";
pub const FEATURE_OPERATOR_STATISTICS: &str = "operator_statistics";

pub struct EnterpriseFeature {
    pub name: &'static str,
    pub title: &'static str,
    pub explanation: &'static str,
}

// The Enterprise Edition's features, named here so that the panel can say what each one is while it is off.
pub const ENTERPRISE_FEATURES: &[EnterpriseFeature] = &[
    EnterpriseFeature {
        name: FEATURE_COMPANY_LOGIN,
        title: "Company login",
        explanation: "Operators sign in through your identity provider (OIDC).",
    },
    EnterpriseFeature {
        name: FEATURE_TEAM_ROUTING,
        title: "Team routing",
        explanation: "Routes send tool families to teams, spread the queue over the operators who are online, and hand on an item nobody took.",
    },
    EnterpriseFeature {
        name: FEATURE_DECOYS,
        title: "Decoys",
        explanation: "Planted malicious actions test that operators do not approve by default.",
    },
    EnterpriseFeature {
        name: FEATURE_OPERATOR_STATISTICS,
        title: "Operator statistics",
        explanation: "Decisions, approval rate and decision time per operator, and how often operators agree.",
    },
];

pub struct OperationCall<'call> {
    pub state: &'call AppState,
    pub account: &'call Account,
    pub token: &'call TokenRecord,
    pub operation_name: &'call str,
    pub arguments: &'call Value,
    pub now_ms: i64,
}

pub struct ExtensionRequest<'request> {
    pub state: &'request AppState,
    pub method: &'request Method,
    pub segments: &'request [&'request str],
    pub query: &'request str,
}

pub struct PendingAction<'pending> {
    pub state: &'pending AppState,
    pub account: &'pending Account,
    pub record: &'pending ActionRecord,
    pub tool_name: Option<&'pending str>,
    pub now_ms: i64,
}

// Where an action waits for a human. The core's answer is always the shared queue.
pub enum Routing {
    // Any operator takes it, and every operator is notified.
    Shared,
    // One operator has it, and only that operator is notified.
    Assigned { operator_id: i64 },
    // No operator who may take it is online: those teams are notified, and the core asks again at the next sweep.
    Waiting { eligible_teams: Option<Vec<String>> },
}

pub trait Extension: Send + Sync {
    fn read_edition_name(&self) -> &'static str {
        "core"
    }

    fn describe_license(&self) -> Value {
        json!({ "state": "not_built", "explanation": "This build is gate0's open-source core. The Enterprise Edition is a separate build, with the ee feature." })
    }

    // *SECURITY*  -  A feature that is off only removes enterprise behavior. No allow or deny depends on this answer.
    fn is_feature_active(&self, _feature_name: &str) -> bool {
        false
    }

    // DDL for the tables only this edition uses. The core applies it once per content hash, under the schema lock.
    fn read_schema_sql(&self) -> Option<&'static str> {
        None
    }

    // What the panel's sign-in screen offers besides the operator token.
    fn describe_login_options(&self) -> Value {
        json!({ "oidc": false })
    }

    // Routes this edition adds. The core asks only for a request that none of its own routes matched.
    fn handle_request<'hook>(
        &'hook self,
        _request: ExtensionRequest<'hook>,
    ) -> HookFuture<'hook, Option<Result<Response<ResponseBody>, ApiError>>> {
        Box::pin(async { None })
    }

    fn route_pending_action<'hook>(
        &'hook self,
        _pending: PendingAction<'hook>,
    ) -> HookFuture<'hook, Result<Routing, String>> {
        Box::pin(async { Ok(Routing::Shared) })
    }

    // Runs at every sweep of the review queue. It returns the (account, action) ids it changed, so that their cards refresh.
    fn sweep<'hook>(
        &'hook self,
        _state: &'hook AppState,
        _now_ms: i64,
    ) -> HookFuture<'hook, Result<Vec<(i64, i64)>, String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    // An operator decided a real action that was waiting.
    fn observe_review(&self, _state: &AppState, _account: &Account) {}

    // An operator decides an action that an edition planted in the queue to test the review. The core plants none.
    // *SECURITY*  -  The core's own decision path, which signs approvals and writes examples, never sees a planted action.
    fn decide_planted_action<'hook>(
        &'hook self,
        _call: OperationCall<'hook>,
        _record: &'hook ActionRecord,
    ) -> HookFuture<'hook, Result<Value, ApiError>> {
        Box::pin(async {
            Err(ApiError::new(
                409,
                "this item was planted by the Enterprise Edition's decoys, and this build cannot decide it",
                "nothing can run from it: it is never signed, and it is blocked at its review deadline",
            ))
        })
    }

    // Adds to what get_stats returns.
    fn extend_statistics<'hook>(
        &'hook self,
        _call: OperationCall<'hook>,
        _statistics: &'hook mut Value,
    ) -> HookFuture<'hook, Result<(), ApiError>> {
        Box::pin(async { Ok(()) })
    }

    // Admin operations this edition adds to the catalog of the admin API and the admin MCP server.
    fn list_operations(&self) -> &'static [Operation] {
        &[]
    }

    fn execute_operation<'hook>(
        &'hook self,
        call: OperationCall<'hook>,
    ) -> HookFuture<'hook, Result<Value, ApiError>> {
        Box::pin(async move {
            Err(ApiError::new(
                404,
                format!("unknown operation \"{}\"", call.operation_name),
                "list the operations with the admin MCP server's tools/list",
            ))
        })
    }
}

pub struct CoreEdition;

impl Extension for CoreEdition {}

pub fn describe_edition(extension: &dyn Extension) -> Value {
    let features: Vec<Value> = ENTERPRISE_FEATURES.iter().map(|feature| json!({ "name": feature.name, "title": feature.title, "explanation": feature.explanation, "active": extension.is_feature_active(feature.name) })).collect();
    json!({ "edition": extension.read_edition_name(), "license": extension.describe_license(), "enterprise_features": features })
}
