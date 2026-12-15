//! gate0's Enterprise Edition: what a company with many operators needs to run gate0 at scale.
//! This crate is under the Elastic License 2.0 (ee/LICENSE). It plugs into the core through `gate0_core::extension`;
//! the core never imports it. Its features are on only with a valid license file (see `license`).

pub mod company_login;
pub mod decoys;
pub mod license;
pub mod operator_statistics;
pub mod team_routing;

use crate::company_login::{CompanyLogin, handle_get_oidc_callback, handle_get_oidc_start};
use crate::decoys::DueDecoy;
use crate::license::{LICENSE_FILE_ENV, License, load_license_from_environment};
use gate0_core::admin::{Operation, STATISTICS_WINDOW_MS, describe_actor, read_integer, read_text};
use gate0_core::app::AppState;
use gate0_core::auth::{SCOPE_ADMIN, has_scope};
use gate0_core::config::Config;
use gate0_core::extension::{
    ENTERPRISE_FEATURES, Extension, ExtensionRequest, FEATURE_COMPANY_LOGIN, FEATURE_DECOYS,
    FEATURE_OPERATOR_STATISTICS, FEATURE_TEAM_ROUTING, HookFuture, OperationCall, PendingAction,
    Routing,
};
use gate0_core::http::{ApiError, ResponseBody};
use gate0_core::store::{Account, ActionRecord};
use gate0_core::util::read_unix_seconds;
use hyper::{Method, Response};
use serde_json::{Value, json};
use std::sync::Mutex;

const SCHEMA_SQL: &str = include_str!("schema.sql");

const OPERATIONS: &[Operation] = &[
    Operation {
        name: "set_operator_email",
        scope: SCOPE_ADMIN,
        description: "Enterprise (company login): set the email an operator signs in with through your identity provider (OIDC).",
        input_schema: r#"{"type":"object","properties":{"operator_id":{"type":"integer"},"email":{"type":"string"}},"required":["operator_id","email"]}"#,
    },
    Operation {
        name: "set_operator_teams",
        scope: SCOPE_ADMIN,
        description: "Enterprise (team routing): set an operator's teams; the policy's routes send matching tools to the operators of these teams.",
        input_schema: r#"{"type":"object","properties":{"operator_id":{"type":"integer"},"teams":{"type":"array","items":{"type":"string"}}},"required":["operator_id","teams"]}"#,
    },
    Operation {
        name: "import_decoys",
        scope: SCOPE_ADMIN,
        description: "Enterprise (decoys): add decoys, which are planted malicious actions shown to operators at decoy_share, to test that they do not approve by default. Write them to look like this account's real traffic.",
        input_schema: r#"{"type":"object","properties":{"decoys":{"type":"array","items":{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}}},"required":["decoys"]}"#,
    },
    Operation {
        name: "list_decoys",
        scope: SCOPE_ADMIN,
        description: "Enterprise (decoys): list this account's decoys; with none, gate0 uses its starter set.",
        input_schema: r#"{"type":"object","properties":{}}"#,
    },
    Operation {
        name: "retire_decoy",
        scope: SCOPE_ADMIN,
        description: "Enterprise (decoys): stop using a decoy, by id.",
        input_schema: r#"{"type":"object","properties":{"decoy_id":{"type":"integer"}},"required":["decoy_id"]}"#,
    },
];

pub struct EnterpriseEdition {
    license: License,
    company_login: Option<CompanyLogin>,
    due_decoys: Mutex<Vec<DueDecoy>>,
}

impl EnterpriseEdition {
    pub fn load(config: &Config) -> Result<EnterpriseEdition, String> {
        let edition = EnterpriseEdition::build(config, load_license_from_environment())?;
        let license = edition.describe_license();
        eprintln!(
            "gate0: Enterprise Edition, license {}: {}",
            license["state"].as_str().unwrap_or("unknown"),
            license["explanation"].as_str().unwrap_or("")
        );
        Ok(edition)
    }

    fn build(config: &Config, license: License) -> Result<EnterpriseEdition, String> {
        Ok(EnterpriseEdition {
            license,
            company_login: CompanyLogin::load(config)?,
            due_decoys: Mutex::new(Vec::new()),
        })
    }

    // An enterprise feature that is off answers with what it is and how to turn it on.
    fn require_feature(&self, feature_name: &str) -> Result<(), ApiError> {
        if self.is_feature_active(feature_name) {
            return Ok(());
        }

        let title = ENTERPRISE_FEATURES
            .iter()
            .find(|feature| feature.name == feature_name)
            .map(|feature| feature.title)
            .unwrap_or(feature_name);
        let license_state = self.describe_license()["state"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();
        Err(ApiError::new(
            403,
            format!(
                "{title} is part of gate0's Enterprise Edition, and this server's license is {license_state}"
            ),
            format!(
                "the deployer sets {LICENSE_FILE_ENV} to a license file that names \"{feature_name}\"; the core works without it"
            ),
        ))
    }

    fn require_company_login(&self) -> Result<&CompanyLogin, ApiError> {
        self.require_feature(FEATURE_COMPANY_LOGIN)?;
        self.company_login.as_ref().ok_or_else(|| {
            ApiError::new(
                404,
                "company login is not configured on this gate0",
                "the deployer adds an [oidc] section to the server config",
            )
        })
    }

    async fn set_operator_email(&self, call: &OperationCall<'_>) -> Result<Value, ApiError> {
        self.require_feature(FEATURE_COMPANY_LOGIN)?;
        let operator_id = read_integer(call.arguments, "operator_id")?;
        let email = read_text(call.arguments, "email")?;
        if !email.contains('@') {
            return Err(ApiError::bad_request(
                format!("\"{email}\" is not an email address"),
                "pass the address the identity provider reports for this operator",
            ));
        }

        let is_set = company_login::set_operator_email(
            call.state,
            call.account.account_id,
            operator_id,
            email,
        )
        .await
        .map_err(ApiError::from_database)?;
        if !is_set {
            return Err(ApiError::new(
                404,
                format!("no operator {operator_id} in this account"),
                "list operators with list_operators",
            ));
        }
        call.state
            .database
            .insert_audit(
                call.account.account_id,
                &describe_actor(call.token),
                "set_operator_email",
                &json!({ "operator_id": operator_id, "email": email }),
                call.now_ms,
            )
            .await
            .map_err(ApiError::from_database)?;
        Ok(json!({ "operator_id": operator_id, "email": email.to_lowercase() }))
    }
}

impl EnterpriseEdition {
    async fn set_operator_teams(&self, call: &OperationCall<'_>) -> Result<Value, ApiError> {
        self.require_feature(FEATURE_TEAM_ROUTING)?;
        let operator_id = read_integer(call.arguments, "operator_id")?;
        let teams: Vec<String> = call.arguments["teams"]
            .as_array()
            .map(|teams| {
                teams
                    .iter()
                    .filter_map(|team| team.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();

        let is_set = team_routing::set_operator_teams(
            call.state,
            call.account.account_id,
            operator_id,
            &teams,
        )
        .await
        .map_err(ApiError::from_database)?;
        if !is_set {
            return Err(ApiError::new(
                404,
                format!("no operator {operator_id} in this account"),
                "list operators with list_operators",
            ));
        }
        call.state
            .database
            .insert_audit(
                call.account.account_id,
                &describe_actor(call.token),
                "set_operator_teams",
                &json!({ "operator_id": operator_id, "teams": teams }),
                call.now_ms,
            )
            .await
            .map_err(ApiError::from_database)?;
        Ok(json!({ "operator_id": operator_id, "teams": teams }))
    }
}

impl Extension for EnterpriseEdition {
    fn read_edition_name(&self) -> &'static str {
        "enterprise"
    }

    fn describe_license(&self) -> Value {
        self.license.describe(read_unix_seconds())
    }

    fn is_feature_active(&self, feature_name: &str) -> bool {
        self.license
            .is_feature_licensed(feature_name, read_unix_seconds())
    }

    fn read_schema_sql(&self) -> Option<&'static str> {
        Some(SCHEMA_SQL)
    }

    fn describe_login_options(&self) -> Value {
        json!({ "oidc": self.company_login.is_some() && self.is_feature_active(FEATURE_COMPANY_LOGIN) })
    }

    // *SECURITY*  -  This table is every route the Enterprise Edition adds to the server's network-facing surface.
    fn handle_request<'hook>(
        &'hook self,
        request: ExtensionRequest<'hook>,
    ) -> HookFuture<'hook, Option<Result<Response<ResponseBody>, ApiError>>> {
        Box::pin(async move {
            match (request.method, request.segments) {
                (&Method::GET, ["login", "oidc"]) => Some(match self.require_company_login() {
                    Ok(login) => handle_get_oidc_start(login).await,
                    Err(refusal) => Err(refusal),
                }),
                (&Method::GET, ["login", "oidc", "callback"]) => {
                    Some(match self.require_company_login() {
                        Ok(login) => {
                            handle_get_oidc_callback(login, request.state, request.query).await
                        }
                        Err(refusal) => Err(refusal),
                    })
                }
                _ => None,
            }
        })
    }

    // Without a license the queue is the core's: every pending action waits in the shared queue.
    fn route_pending_action<'hook>(
        &'hook self,
        pending: PendingAction<'hook>,
    ) -> HookFuture<'hook, Result<Routing, String>> {
        Box::pin(async move {
            if !self.is_feature_active(FEATURE_TEAM_ROUTING) {
                return Ok(Routing::Shared);
            }
            team_routing::route_pending_action(&pending).await
        })
    }

    fn sweep<'hook>(
        &'hook self,
        state: &'hook AppState,
        now_ms: i64,
    ) -> HookFuture<'hook, Result<Vec<(i64, i64)>, String>> {
        Box::pin(async move {
            let returned_to_the_shared_queue =
                team_routing::return_expired_assignments(state, now_ms).await?;
            decoys::release_due_decoys(
                &self.due_decoys,
                state,
                self.is_feature_active(FEATURE_DECOYS),
            )
            .await;
            Ok(returned_to_the_shared_queue)
        })
    }

    fn observe_review(&self, _state: &AppState, account: &Account) {
        if self.is_feature_active(FEATURE_DECOYS) {
            decoys::schedule_decoy_after_review(&self.due_decoys, account);
        }
    }

    fn decide_planted_action<'hook>(
        &'hook self,
        call: OperationCall<'hook>,
        record: &'hook ActionRecord,
    ) -> HookFuture<'hook, Result<Value, ApiError>> {
        Box::pin(async move { decoys::decide_decoy(&call, record).await })
    }

    fn extend_statistics<'hook>(
        &'hook self,
        call: OperationCall<'hook>,
        statistics: &'hook mut Value,
    ) -> HookFuture<'hook, Result<(), ApiError>> {
        Box::pin(async move {
            let since_ms = call.now_ms - STATISTICS_WINDOW_MS;
            if self.is_feature_active(FEATURE_OPERATOR_STATISTICS) {
                let per_operator = operator_statistics::read_operator_statistics(
                    call.state,
                    call.account.account_id,
                    since_ms,
                )
                .await
                .map_err(ApiError::from_database)?;
                statistics["operators"] = per_operator.operators;
                statistics["agreement"] = per_operator.agreement;
            }
            if self.is_feature_active(FEATURE_DECOYS) && has_scope(call.token, SCOPE_ADMIN) {
                statistics["decoys"] =
                    decoys::read_decoy_statistics(call.state, call.account, since_ms)
                        .await
                        .map_err(ApiError::from_database)?;
            }
            Ok(())
        })
    }

    fn list_operations(&self) -> &'static [Operation] {
        OPERATIONS
    }

    fn execute_operation<'hook>(
        &'hook self,
        call: OperationCall<'hook>,
    ) -> HookFuture<'hook, Result<Value, ApiError>> {
        Box::pin(async move {
            match call.operation_name {
                "set_operator_email" => self.set_operator_email(&call).await,
                "set_operator_teams" => self.set_operator_teams(&call).await,
                "import_decoys" => match self.require_feature(FEATURE_DECOYS) {
                    Ok(()) => decoys::import_decoys(&call).await,
                    Err(refusal) => Err(refusal),
                },
                "list_decoys" => match self.require_feature(FEATURE_DECOYS) {
                    Ok(()) => decoys::describe_decoys(&call).await,
                    Err(refusal) => Err(refusal),
                },
                "retire_decoy" => match self.require_feature(FEATURE_DECOYS) {
                    Ok(()) => decoys::retire_decoy(&call).await,
                    Err(refusal) => Err(refusal),
                },
                unknown_operation => Err(ApiError::new(
                    404,
                    format!("unknown operation \"{unknown_operation}\""),
                    "list the operations with the admin MCP server's tools/list",
                )),
            }
        })
    }
}

#[cfg(test)]
mod server_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::license::{EVERY_FEATURE, LicenseTerms};
    use gate0_core::extension::{CoreEdition, describe_edition};

    #[test]
    fn the_edition_reports_each_enterprise_feature_as_on_only_with_a_license() {
        let unlicensed = describe_edition(&EnterpriseEdition {
            license: License::Missing,
            company_login: None,
            due_decoys: Mutex::new(Vec::new()),
        });
        assert_eq!(
            unlicensed["edition"], "enterprise",
            "the enterprise build must name its edition"
        );
        assert_eq!(
            unlicensed["license"]["state"], "missing",
            "a build without a license file must say the license is missing"
        );
        assert!(
            unlicensed["enterprise_features"]
                .as_array()
                .expect("a feature list")
                .iter()
                .all(|feature| feature["active"] == false),
            "without a license every enterprise feature must be off"
        );

        let terms = LicenseTerms {
            license_id: "lic-test".to_string(),
            kid: "license-test".to_string(),
            customer: "Example GmbH".to_string(),
            features: vec![EVERY_FEATURE.to_string()],
            issued_at: 0,
            expires_at: read_unix_seconds() + 3600,
        };
        let licensed = EnterpriseEdition {
            license: License::Signed(terms),
            company_login: None,
            due_decoys: Mutex::new(Vec::new()),
        };
        assert!(
            licensed.is_feature_active(FEATURE_DECOYS),
            "a valid license must turn its features on"
        );

        let core = describe_edition(&CoreEdition);
        assert_eq!(
            (&core["edition"], &core["license"]["state"]),
            (&json!("core"), &json!("not_built")),
            "the core build must say the Enterprise Edition is not built in"
        );
    }
}
