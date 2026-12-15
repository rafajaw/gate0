pub mod admin;
pub mod api;
pub mod app;
pub mod auth;
pub mod backend;
pub mod bench;
pub mod config;
pub mod crypto;
pub mod eip191;
pub mod executor;
pub mod extension;
pub mod fido;
pub mod http;
pub mod hybrid;
pub mod manifest;
pub mod mcp;
pub mod mldsa;
pub mod p384;
pub mod policy;
pub mod proxy;
pub mod push;
pub mod review;
pub mod scorer;
pub mod sign;
pub mod slhdsa;
pub mod store;
pub mod summary;
pub mod util;
pub mod wallet;
pub mod webauthn;

use crate::auth::{SCOPE_ADMIN, SCOPE_REVIEWER, generate_api_token, hash_api_token};
use crate::config::{AccountPolicy, Config};
use crate::crypto::{compose_associated_data, generate_symmetric_key, seal};
use crate::extension::CoreEdition;
use crate::store::PURPOSE_DATA_KEY;
use serde_json::{Value, json};
use std::sync::Arc;

// The account a deployment serves. The machine key is gate0's decision key: SLH-DSA-SHA2-128s by default, or the hybrid
// for a deployment that needs ML-DSA-87.
pub struct NewAccount<'account> {
    pub account_name: &'account str,
    pub operator_name: &'account str,
    pub machine_key_type: &'account str,
}

pub async fn create_account(config: Config, new_account: &NewAccount<'_>) -> Result<Value, String> {
    let (account_name, operator_name) = (new_account.account_name, new_account.operator_name);
    sign::validate_account_name(account_name)?;
    let is_held_machine_key_type = slhdsa::is_slh_dsa_key_type(new_account.machine_key_type)
        || new_account.machine_key_type == hybrid::KEY_TYPE_HYBRID;
    if !is_held_machine_key_type {
        return Err(format!(
            "the machine key type {:?} is not one gate0 holds; use {} (the default), {} or {}",
            new_account.machine_key_type,
            sign::DEFAULT_PER_ACTION_KEY_TYPE,
            slhdsa::KEY_TYPE_SLH_DSA_256S,
            hybrid::KEY_TYPE_HYBRID
        ));
    }
    let state = app::build_state(config, Arc::new(CoreEdition)).await?;
    if state
        .database
        .find_account_id_by_name(account_name)
        .await?
        .is_some()
    {
        return Err(format!("an account named {account_name} already exists"));
    }

    let now_ms = util::read_unix_milliseconds();
    let policy = AccountPolicy::default();
    policy.validate(&state.config)?;
    let account_id = state
        .database
        .insert_account(account_name, &policy, None, now_ms)
        .await?;
    if let Some(master_key) = state.master_key.as_ref() {
        let wrapped_data_key = seal(
            master_key,
            &generate_symmetric_key(),
            &compose_associated_data(PURPOSE_DATA_KEY, account_id),
        );
        state
            .database
            .client()
            .await?
            .execute(
                "UPDATE accounts SET wrapped_data_key = $2 WHERE account_id = $1",
                &[&account_id, &wrapped_data_key],
            )
            .await
            .map_err(store::describe_database_error)?;
    }

    let (kid, public_key) =
        admin::insert_new_signing_key(&state, account_id, new_account.machine_key_type, now_ms)
            .await
            .map_err(|error| error.error)?;
    let operator_id = state
        .database
        .insert_operator(account_id, operator_name, true, now_ms)
        .await?;
    let token = generate_api_token();
    let scopes = vec![SCOPE_REVIEWER.to_string(), SCOPE_ADMIN.to_string()];
    state
        .database
        .insert_token(
            &hash_api_token(&token),
            account_id,
            Some(operator_id),
            &scopes,
            &format!("operator {operator_name}"),
            now_ms,
        )
        .await?;
    state
        .database
        .insert_audit(
            account_id,
            "cli",
            "create_account",
            &json!({ "operator": operator_name }),
            now_ms,
        )
        .await?;
    let machine_key = format!("{}:{public_key}", new_account.machine_key_type);
    Ok(json!({
        "account_id": account_id,
        "account_name": account_name,
        "encrypted_at_rest": state.master_key.is_some(),
        "kid": kid,
        "public_key": public_key,
        "machine_key": machine_key,
        "operator": operator_name,
        "admin_token": token,
        "policy_file": {
            "first_line": "#! gate0 spec v0.5",
            "account": { "name": account_name, "owner_key": "<run gate0 owner-key --out owner.key and paste its owner_key line>", "owner_kid": "<paste the owner_kid line gate0 owner-key printed>", "version": 1 },
            "machine": { "keys": [machine_key], "may_approve_tools": ["<the tools gate0 may approve without a person>"] }
        },
        "next": "run gate0 owner-key on the owner's machine, fill [account] and [machine] in policy.toml from policy.example.toml, sign it with gate0 sign-policy --file policy.toml --key-file owner.key, then set policy_file in the server config to it"
    }))
}
