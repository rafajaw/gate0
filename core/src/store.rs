use crate::config::AccountPolicy;
use crate::crypto::{SymmetricKey, compose_associated_data, open};
use crate::util::compute_sha256_hex;
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio_postgres::{Client, NoTls, Row};

pub const PURPOSE_BODY: &str = "body";
pub const PURPOSE_DATA_KEY: &str = "data_key";
pub const PURPOSE_SIGNING_KEY: &str = "signing_key";

const SCHEMA_SQL: &str = include_str!("schema.sql");
const SCHEMA_LOCK_KEY: i64 = 4207400001;
// The names schemas are recorded under: the core's, and an edition's own tables.
pub const CORE_SCHEMA_NAME: &str = "core";
pub const EXTENSION_SCHEMA_NAME: &str = "extension";

const ACTION_COLUMNS: &str = "action_id, account_id, sha256, nonce, tool_name, body, body_is_sealed, score_pattern, score_risk, risk_level, decision, decided_by, assigned_operator_id, is_in_shared_queue, review_deadline_ms, delayed_until_ms, approval_expires_at_s, redeemed_at_ms, is_sampled_for_review, sample_verdict, created_at_ms, decided_at_ms, token_id, session_id, is_decoy, decoy_outcome, approval_kid, approval_signature, summary, summary_is_sealed, summary_state, executor_kid, actor_id, executor_id";

pub struct Database {
    url: String,
    client: RwLock<Arc<Client>>,
}

#[derive(Clone)]
pub struct Account {
    pub account_id: i64,
    pub name: String,
    pub policy: AccountPolicy,
    pub policy_json: serde_json::Value,
    pub data_key: Option<SymmetricKey>,
    pub is_shredded: bool,
    pub owner_public_key: Option<String>,
}

pub struct AcceptedPolicyFile {
    pub version: i64,
    pub sha256: String,
    pub signer: String,
}

// What accepting one policy file writes. accepted is None when the file is the version already accepted, loaded again.
pub struct PolicyFileCommit<'commit> {
    pub account_id: i64,
    pub accepted: Option<&'commit AcceptedPolicyFile>,
    pub named_owner: &'commit str,
    pub bound_owner: Option<&'commit str>,
    pub is_owner_moving: bool,
    pub executor_keys: &'commit [crate::manifest::ExecutorKeyEntry],
    pub now_ms: i64,
    // The audit record of a reload, written in the same transaction, so an accepted file always has its record.
    pub audit: Option<PolicyFileAudit<'commit>>,
}

pub struct PolicyFileAudit<'audit> {
    pub actor: &'audit str,
    pub detail: &'audit Value,
}

pub struct PendingKeyRecord {
    pub pending_key_id: i64,
    pub account_id: i64,
    pub operator_name: String,
    pub expires_at_ms: i64,
    pub created_at_ms: i64,
    pub resolved_at_ms: Option<i64>,
}

pub struct NewKeyClaim<'a> {
    pub pending_key_id: i64,
    pub key_type: &'a str,
    pub public_key: &'a str,
    pub kid: &'a str,
    pub fingerprint: &'a str,
    pub signature: &'a str,
    pub claimed_at_ms: i64,
}

pub struct KeyClaimRecord {
    pub key_claim_id: i64,
    pub key_type: String,
    pub public_key: String,
    pub kid: String,
    pub fingerprint: String,
    pub claimed_at_ms: i64,
    pub quarantined: bool,
}

pub struct TokenRecord {
    pub token_id: i64,
    pub account_id: i64,
    pub operator_id: Option<i64>,
    pub scopes: Vec<String>,
}

pub struct ExecutorKeyRecord {
    pub kid: String,
    pub account_id: i64,
    pub account_name: String,
    pub actor_id: String,
    pub executor_id: String,
    pub key_type: String,
    pub public_key: String,
}

pub struct NewExecutorKey<'key> {
    pub kid: &'key str,
    pub account_id: i64,
    pub actor_id: &'key str,
    pub executor_id: &'key str,
    pub key_type: &'key str,
    pub public_key: &'key str,
    pub created_at_ms: i64,
}

// gate0's own decision key for the account. The type decides how it signs: SLH-DSA-SHA2-128s by default, or the
// hybrid when the account was created with it.
pub struct NewSigningKey<'key> {
    pub kid: &'key str,
    pub account_id: i64,
    pub key_type: &'key str,
    pub public_key: &'key [u8],
    pub secret_key: &'key [u8],
    pub secret_key_is_sealed: bool,
    pub created_at_ms: i64,
}

pub struct StoredSigningKey {
    pub kid: String,
    pub key_type: String,
    pub secret_key: Vec<u8>,
    pub secret_key_is_sealed: bool,
}

// The identity of one action: the hash of its exact body bytes and its nonce. `previous` references this pair, because
// the same body can be submitted under two different nonces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionIdentity {
    pub sha256: String,
    pub nonce: String,
}

pub struct ActionRecord {
    pub action_id: i64,
    pub account_id: i64,
    pub sha256: String,
    pub nonce: String,
    pub tool_name: Option<String>,
    pub body: Vec<u8>,
    pub body_is_sealed: bool,
    pub score_pattern: Option<f64>,
    pub score_risk: Option<f64>,
    // The risk band under the thresholds the action was ruled with, the actor's own: shown as it was decided, never
    // recomputed under other thresholds.
    pub risk_level: Option<String>,
    pub decision: String,
    pub decided_by: Option<String>,
    pub assigned_operator_id: Option<i64>,
    pub is_in_shared_queue: bool,
    pub review_deadline_ms: Option<i64>,
    pub delayed_until_ms: Option<i64>,
    pub approval_expires_at_s: Option<i64>,
    pub redeemed_at_ms: Option<i64>,
    pub is_sampled_for_review: bool,
    pub sample_verdict: Option<String>,
    pub created_at_ms: i64,
    pub decided_at_ms: Option<i64>,
    pub token_id: Option<i64>,
    pub session_id: Option<i64>,
    pub is_decoy: bool,
    pub decoy_outcome: Option<String>,
    pub approval_kid: Option<String>,
    pub approval_signature: Option<String>,
    pub summary: Option<Vec<u8>>,
    pub summary_is_sealed: bool,
    pub summary_state: Option<String>,
    pub executor_kid: Option<String>,
    pub actor_id: Option<String>,
    pub executor_id: Option<String>,
}

pub struct NewAction<'action> {
    pub account_id: i64,
    pub sha256: &'action str,
    pub nonce: &'action str,
    pub tool_name: Option<&'action str>,
    pub body: &'action [u8],
    pub body_is_sealed: bool,
    pub created_at_ms: i64,
    pub token_id: Option<i64>,
    pub session_id: Option<i64>,
    pub is_decoy: bool,
    pub fingerprint: Option<&'action str>,
    pub executor_kid: Option<&'action str>,
    pub actor_id: Option<&'action str>,
    pub executor_id: Option<&'action str>,
}

pub struct NewExample<'example> {
    pub account_id: i64,
    pub actor_id: &'example str,
    pub label: &'example str,
    pub tool_name: Option<&'example str>,
    pub fingerprint: Option<&'example str>,
    pub body: &'example [u8],
    pub body_is_sealed: bool,
    pub created_by: &'example str,
    pub created_at_ms: i64,
}

pub struct ScoringOutcome<'outcome> {
    pub action_id: i64,
    pub scores: Option<crate::policy::Scores>,
    pub decision: &'outcome str,
    pub decided_by: &'outcome str,
    pub decided_at_ms: Option<i64>,
    pub approval_expires_at_s: Option<i64>,
    pub review_deadline_ms: Option<i64>,
    pub delayed_until_ms: Option<i64>,
    pub is_sampled_for_review: bool,
    pub risk_level: Option<&'outcome str>,
}

// One operator's vote on a pending action, with the actor's thresholds from the signed policy file.
pub struct ActionQuorumVote<'vote> {
    pub verdict: &'vote OperatorVerdict<'vote>,
    pub approvals_required: u32,
    pub blocks_required: u32,
}

pub enum VoteOutcome {
    // The vote reached its threshold and decided the action.
    Decided,
    // The vote is kept; the action stays pending, or delayed until its time.
    Recorded { have: u32, need: u32 },
    // The action was no longer pending (or, for an early release, still delayed), or an approval came after its deadline.
    NotOpen,
}

// The latest vote of each operator counts; an operator who votes again replaces their own vote.
const LATEST_VOTES_SQL: &str = "SELECT DISTINCT ON (operator_id) operator_id, verdict, approval_kid, approval_signature FROM action_votes WHERE account_id = $1 AND action_id = $2 ORDER BY operator_id, created_at_ms DESC, vote_id DESC";

pub struct OperatorVerdict<'verdict> {
    pub account_id: i64,
    pub action_id: i64,
    pub operator_id: i64,
    pub verdict: &'verdict str,
    pub now_ms: i64,
    pub approval_expires_at_s: Option<i64>,
    pub approval_kid: Option<&'verdict str>,
    pub approval_signature: Option<&'verdict str>,
}

pub struct ExampleRecord {
    pub example_id: i64,
    pub actor_id: Option<String>,
    pub label: String,
    pub tool_name: Option<String>,
    pub body: Vec<u8>,
    pub body_is_sealed: bool,
    pub source_action_id: Option<i64>,
    pub corrects_example_id: Option<i64>,
    pub created_by: String,
    pub created_at_ms: i64,
}

pub fn describe_database_error(error: tokio_postgres::Error) -> String {
    match error.as_db_error() {
        Some(database_error) => format!("database error: {}", database_error.message()),
        None => format!("database error: {error}"),
    }
}

impl Database {
    pub async fn connect(url: &str) -> Result<Database, String> {
        let client = Database::open_client(url).await?;
        Ok(Database {
            url: url.to_string(),
            client: RwLock::new(Arc::new(client)),
        })
    }

    async fn open_client(url: &str) -> Result<Client, String> {
        let (client, connection) = tokio_postgres::connect(url, NoTls)
            .await
            .map_err(|error| format!("cannot connect to Postgres: {error}"))?;
        tokio::spawn(async move {
            if let Err(error) = connection.await {
                eprintln!("gate0: Postgres connection closed: {error}");
            }
        });
        Ok(client)
    }

    pub async fn client(&self) -> Result<Arc<Client>, String> {
        let current_client = self.client.read().await.clone();
        if !current_client.is_closed() {
            return Ok(current_client);
        }

        let mut client_slot = self.client.write().await;
        if client_slot.is_closed() {
            *client_slot = Arc::new(Database::open_client(&self.url).await?);
        }
        Ok(client_slot.clone())
    }

    // `ALTER TABLE ... IF NOT EXISTS` still takes an exclusive table lock, so re-applying the schema at every start blocked and
    // deadlocked live queries. It is applied once per content hash, checked again under the lock.
    pub async fn apply_schema(&self) -> Result<(), String> {
        self.apply_schema_text(CORE_SCHEMA_NAME, SCHEMA_SQL).await
    }

    pub async fn apply_schema_text(
        &self,
        schema_name: &str,
        schema_sql: &str,
    ) -> Result<(), String> {
        let client = self.client().await?;
        let schema_sha256 = compute_sha256_hex(schema_sql.as_bytes());
        client
            .execute("SELECT pg_advisory_lock($1)", &[&SCHEMA_LOCK_KEY])
            .await
            .map_err(describe_database_error)?;
        let applied =
            Database::apply_schema_unless_current(&client, schema_name, schema_sql, &schema_sha256)
                .await;
        let unlocked = client
            .execute("SELECT pg_advisory_unlock($1)", &[&SCHEMA_LOCK_KEY])
            .await
            .map_err(describe_database_error);
        applied.and(unlocked.map(|_| ()))
    }

    // *SECURITY*  -  gate0 has no migrations: every table is created in its final form. A database made by another version of
    // a schema, or before versions were recorded, would run with missing columns, so it is refused at startup with the fix.
    async fn apply_schema_unless_current(
        client: &Client,
        schema_name: &str,
        schema_sql: &str,
        schema_sha256: &str,
    ) -> Result<(), String> {
        client.batch_execute("CREATE TABLE IF NOT EXISTS gate0_schema_versions (schema_name TEXT PRIMARY KEY, schema_sha256 TEXT NOT NULL, applied_at_ms BIGINT NOT NULL)").await.map_err(describe_database_error)?;
        let recorded = client
            .query_opt(
                "SELECT schema_sha256 FROM gate0_schema_versions WHERE schema_name = $1",
                &[&schema_name],
            )
            .await
            .map_err(describe_database_error)?;
        let wipe_fix = "gate0 has no migrations: wipe this database (or point gate0 at a new one) and start again";
        match recorded.map(|row| row.get::<_, String>("schema_sha256")) {
            Some(recorded_sha256) if recorded_sha256 == schema_sha256 => return Ok(()),
            Some(recorded_sha256) => {
                return Err(format!(
                    "this database holds gate0's {schema_name} schema {}, not this build's {}; {wipe_fix}",
                    &recorded_sha256[..12],
                    &schema_sha256[..12]
                ));
            }
            None => {}
        }
        let is_older_database = client
            .query_one(
                "SELECT to_regclass('gate0_schema_applied') IS NOT NULL AS is_older",
                &[],
            )
            .await
            .map_err(describe_database_error)?
            .get::<_, bool>("is_older");
        if is_older_database {
            return Err(format!(
                "this database was made by a gate0 that did not record its schema version; {wipe_fix}"
            ));
        }

        let now_ms = crate::util::read_unix_milliseconds();
        let schema_transaction = format!(
            "BEGIN;\n{schema_sql}\nINSERT INTO gate0_schema_versions (schema_name, schema_sha256, applied_at_ms) VALUES ('{schema_name}', '{schema_sha256}', {now_ms});\nCOMMIT;"
        );
        let applied = client
            .batch_execute(&schema_transaction)
            .await
            .map_err(describe_database_error);
        if applied.is_err() {
            let _connection_may_already_be_gone = client.batch_execute("ROLLBACK").await;
        }
        applied
    }

    async fn query(
        &self,
        sql: &str,
        parameters: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<Vec<Row>, String> {
        self.client()
            .await?
            .query(sql, parameters)
            .await
            .map_err(describe_database_error)
    }

    async fn query_optional(
        &self,
        sql: &str,
        parameters: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<Option<Row>, String> {
        self.client()
            .await?
            .query_opt(sql, parameters)
            .await
            .map_err(describe_database_error)
    }

    async fn query_one(
        &self,
        sql: &str,
        parameters: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<Row, String> {
        self.client()
            .await?
            .query_one(sql, parameters)
            .await
            .map_err(describe_database_error)
    }

    async fn execute(
        &self,
        sql: &str,
        parameters: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<u64, String> {
        self.client()
            .await?
            .execute(sql, parameters)
            .await
            .map_err(describe_database_error)
    }

    pub async fn insert_account(
        &self,
        name: &str,
        policy: &AccountPolicy,
        wrapped_data_key: Option<Vec<u8>>,
        now_ms: i64,
    ) -> Result<i64, String> {
        let policy_json = serde_json::to_value(policy).expect("a policy always serializes");
        let row = self.query_one("INSERT INTO accounts (name, policy, wrapped_data_key, created_at_ms) VALUES ($1, $2, $3, $4) RETURNING account_id", &[&name, &policy_json, &wrapped_data_key, &now_ms]).await?;
        Ok(row.get("account_id"))
    }

    pub async fn load_account(
        &self,
        account_id: i64,
        master_key: Option<&SymmetricKey>,
    ) -> Result<Account, String> {
        let row = self.query_one("SELECT account_id, name, policy, wrapped_data_key, is_shredded, owner_public_key FROM accounts WHERE account_id = $1", &[&account_id]).await?;
        let policy_json: Value = row.get("policy");
        let policy: AccountPolicy = serde_json::from_value(policy_json.clone())
            .map_err(|error| format!("account {account_id} has an unreadable policy: {error}"))?;
        let wrapped_data_key: Option<Vec<u8>> = row.get("wrapped_data_key");

        let data_key = match (wrapped_data_key, master_key) {
            (Some(wrapped), Some(master)) => Some(unwrap_data_key(master, &wrapped, account_id)?),
            (Some(_), None) => {
                return Err(format!(
                    "account {account_id} is encrypted at rest but no master key is configured"
                ));
            }
            (None, _) => None,
        };
        Ok(Account {
            account_id,
            name: row.get("name"),
            policy,
            policy_json,
            data_key,
            is_shredded: row.get("is_shredded"),
            owner_public_key: row.get("owner_public_key"),
        })
    }

    pub async fn load_account_by_name(
        &self,
        name: &str,
        master_key: Option<&SymmetricKey>,
    ) -> Result<Account, String> {
        let row = self.query_one("SELECT account_id, name, policy, wrapped_data_key, is_shredded, owner_public_key FROM accounts WHERE name = $1", &[&name]).await?;
        let account_id: i64 = row.get("account_id");
        let policy_json: Value = row.get("policy");
        let policy: AccountPolicy = serde_json::from_value(policy_json.clone())
            .map_err(|error| format!("account {name} has an unreadable policy: {error}"))?;
        let wrapped_data_key: Option<Vec<u8>> = row.get("wrapped_data_key");
        let data_key = match (wrapped_data_key, master_key) {
            (Some(wrapped), Some(master)) => Some(unwrap_data_key(master, &wrapped, account_id)?),
            (Some(_), None) => {
                return Err(format!(
                    "account {name} is encrypted at rest but no master key is configured"
                ));
            }
            (None, _) => None,
        };
        Ok(Account {
            account_id,
            name: row.get("name"),
            policy,
            policy_json,
            data_key,
            is_shredded: row.get("is_shredded"),
            owner_public_key: row.get("owner_public_key"),
        })
    }

    // *SECURITY*  -  The owner key is bound once, by the first signed policy file; it never changes afterwards.
    pub async fn enroll_operator_key(
        &self,
        operator_id: i64,
        key_type: &str,
        public_key: &str,
    ) -> Result<(), String> {
        let now_ms = crate::util::read_unix_milliseconds();
        self.execute("INSERT INTO operator_keys (operator_id, key_type, public_key, created_at_ms) VALUES ($1, $2, $3, $4) ON CONFLICT (operator_id, public_key) DO UPDATE SET key_type = EXCLUDED.key_type", &[&operator_id, &key_type, &public_key, &now_ms]).await.map(|_| ())
    }

    pub async fn retire_operator_key(
        &self,
        account_id: i64,
        key_type: &str,
        public_key: &str,
        retired_by: &str,
    ) -> Result<bool, String> {
        let now_ms = crate::util::read_unix_milliseconds();
        let row = self.query_optional("INSERT INTO retired_operator_keys (account_id, key_type, public_key, retired_by, retired_at_ms) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (account_id, key_type, public_key) DO NOTHING RETURNING retirement_id", &[&account_id, &key_type, &public_key, &retired_by, &now_ms]).await?;
        Ok(row.is_some())
    }

    pub async fn is_operator_key_retired(
        &self,
        account_id: i64,
        key_type: &str,
        public_key: &str,
    ) -> Result<bool, String> {
        let row = self.query_optional("SELECT retirement_id FROM retired_operator_keys WHERE account_id = $1 AND key_type = $2 AND public_key = $3", &[&account_id, &key_type, &public_key]).await?;
        Ok(row.is_some())
    }

    pub async fn find_account_id_by_name(&self, name: &str) -> Result<Option<i64>, String> {
        let row = self
            .query_optional("SELECT account_id FROM accounts WHERE name = $1", &[&name])
            .await?;
        Ok(row.map(|found| found.get("account_id")))
    }

    pub async fn insert_signing_key(&self, key: &NewSigningKey<'_>) -> Result<(), String> {
        self.execute("UPDATE signing_keys SET retired_at_ms = $2 WHERE account_id = $1 AND retired_at_ms IS NULL", &[&key.account_id, &key.created_at_ms]).await?;
        self.execute("INSERT INTO signing_keys (kid, account_id, key_type, public_key, secret_key, secret_key_is_sealed, created_at_ms) VALUES ($1, $2, $3, $4, $5, $6, $7)", &[&key.kid, &key.account_id, &key.key_type, &key.public_key, &key.secret_key, &key.secret_key_is_sealed, &key.created_at_ms]).await?;
        Ok(())
    }

    pub async fn load_active_signing_key(
        &self,
        account_id: i64,
    ) -> Result<StoredSigningKey, String> {
        let row = self.query_optional("SELECT kid, key_type, secret_key, secret_key_is_sealed FROM signing_keys WHERE account_id = $1 AND retired_at_ms IS NULL ORDER BY created_at_ms DESC LIMIT 1", &[&account_id]).await?;
        let Some(row) = row else {
            return Err(format!("account {account_id} has no active signing key"));
        };
        Ok(StoredSigningKey {
            kid: row.get("kid"),
            key_type: row.get("key_type"),
            secret_key: row.get("secret_key"),
            secret_key_is_sealed: row.get("secret_key_is_sealed"),
        })
    }

    pub async fn load_active_public_key(
        &self,
        account_id: i64,
    ) -> Result<(String, String, Vec<u8>), String> {
        let row = self.query_optional("SELECT kid, key_type, public_key FROM signing_keys WHERE account_id = $1 AND retired_at_ms IS NULL ORDER BY created_at_ms DESC LIMIT 1", &[&account_id]).await?;
        let Some(row) = row else {
            return Err(format!("account {account_id} has no active signing key"));
        };
        Ok((row.get("kid"), row.get("key_type"), row.get("public_key")))
    }

    pub async fn list_public_keys(&self, retired_after_ms: i64) -> Result<Vec<Row>, String> {
        self.query("SELECT k.kid, a.name AS account_name, k.key_type, k.public_key, k.retired_at_ms FROM signing_keys k JOIN accounts a ON a.account_id = k.account_id WHERE k.retired_at_ms IS NULL OR k.retired_at_ms > $1 ORDER BY k.account_id, k.created_at_ms", &[&retired_after_ms]).await
    }

    // *SECURITY*  -  A key material belongs to one executor on the whole server; a second account cannot register it.
    async fn check_executor_key_owner(&self, key: &NewExecutorKey<'_>) -> Result<(), String> {
        let existing_material = self.query_optional("SELECT kid, account_id, actor_id, executor_id FROM executor_keys WHERE key_type = $1 AND public_key = $2", &[&key.key_type, &key.public_key]).await?;
        if let Some(row) = existing_material {
            let existing_kid: String = row.get("kid");
            let existing_account_id: i64 = row.get("account_id");
            let existing_actor_id: String = row.get("actor_id");
            let existing_executor_id: String = row.get("executor_id");
            // *SECURITY*  -  The same key material may be re-enrolled idempotently for the same executor, but it may never
            // move to another executor or account, even when its derived kid necessarily collides.
            let is_same_owner = existing_kid == key.kid
                && existing_account_id == key.account_id
                && existing_actor_id == key.actor_id
                && existing_executor_id == key.executor_id;
            if !is_same_owner {
                return Err(format!(
                    "the key material is already registered as {existing_kid} for account {existing_account_id} actor {existing_actor_id} executor {existing_executor_id}; one key belongs to one executor on the whole server"
                ));
            }
        }
        let existing_executor = self.query_optional("SELECT kid FROM executor_keys WHERE account_id = $1 AND executor_id = $2 AND retired_at_ms IS NULL", &[&key.account_id, &key.executor_id]).await?;
        if let Some(row) = existing_executor {
            let existing_kid: String = row.get("kid");
            if existing_kid != key.kid {
                return Err(format!(
                    "executor {} already has active key {existing_kid}; retire it before registering {}",
                    key.executor_id, key.kid
                ));
            }
        }
        Ok(())
    }

    pub async fn insert_executor_key(&self, key: &NewExecutorKey<'_>) -> Result<(), String> {
        self.check_executor_key_owner(key).await?;
        let changed = self.execute("INSERT INTO executor_keys (kid, account_id, actor_id, executor_id, key_type, public_key, created_at_ms, retired_at_ms, retired_by_admin) VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, false) ON CONFLICT (kid) DO UPDATE SET actor_id = EXCLUDED.actor_id, executor_id = EXCLUDED.executor_id, retired_at_ms = CASE WHEN executor_keys.retired_by_admin THEN executor_keys.retired_at_ms ELSE NULL END WHERE executor_keys.account_id = $2", &[&key.kid, &key.account_id, &key.actor_id, &key.executor_id, &key.key_type, &key.public_key, &key.created_at_ms]).await?;
        if changed != 1 {
            return Err(format!("key {} belongs to another account", key.kid));
        }
        Ok(())
    }

    // *SECURITY*  -  Accepting a policy file writes its version and hash, the owner it names and its whole executor-key
    // set in one transaction, or nothing: a bad key, a lost race on the version or the owner, or a crash leaves the previous
    // generation. The pre-checks read the current table. A key an admin retired stays retired even when the file still
    // names it: the emergency stop outlasts every reload and restart.
    pub async fn commit_policy_file(&self, commit: &PolicyFileCommit<'_>) -> Result<(), String> {
        for key in commit.executor_keys {
            let new_key = NewExecutorKey {
                kid: &key.kid,
                account_id: key.account_id,
                actor_id: &key.actor_id,
                executor_id: &key.executor_id,
                key_type: &key.key_type,
                public_key: &key.public_key,
                created_at_ms: commit.now_ms,
            };
            self.check_executor_key_owner(&new_key).await?;
        }

        // A dedicated connection: a transaction needs `&mut Client`, and the pool hands out a shared `Arc`. Dropping the
        // transaction on any early return rolls it back.
        let mut transaction_client = Database::open_client(&self.url).await?;
        let transaction = transaction_client
            .transaction()
            .await
            .map_err(describe_database_error)?;
        if let Some(accepted) = commit.accepted {
            transaction.execute("INSERT INTO accepted_policy_files (account_id, version, sha256, signer, owner, accepted_at_ms) VALUES ($1, $2, $3, $4, $5, $6)", &[&commit.account_id, &accepted.version, &accepted.sha256, &accepted.signer, &commit.named_owner, &commit.now_ms]).await.map_err(|error| format!("cannot record the accepted policy file: {}", describe_database_error(error)))?;
        }
        if commit.is_owner_moving {
            // *SECURITY*  -  The owner key moves only from the key the loader trusted, so two processes cannot both move it.
            let moved = transaction.execute("UPDATE accounts SET owner_public_key = $3 WHERE account_id = $1 AND owner_public_key IS NOT DISTINCT FROM $2", &[&commit.account_id, &commit.bound_owner, &commit.named_owner]).await.map_err(describe_database_error)?;
            if moved != 1 {
                return Err(
                    "another process changed the account's owner key while the policy file loaded"
                        .to_string(),
                );
            }
        }

        let kids: Vec<String> = commit
            .executor_keys
            .iter()
            .map(|key| key.kid.clone())
            .collect();
        transaction.execute("UPDATE executor_keys SET retired_at_ms = $2 WHERE account_id = $1 AND retired_at_ms IS NULL AND NOT (kid = ANY($3))", &[&commit.account_id, &commit.now_ms, &kids]).await.map_err(describe_database_error)?;
        for key in commit.executor_keys {
            let changed = transaction.execute("INSERT INTO executor_keys (kid, account_id, actor_id, executor_id, key_type, public_key, created_at_ms, retired_at_ms, retired_by_admin) VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, false) ON CONFLICT (kid) DO UPDATE SET actor_id = EXCLUDED.actor_id, executor_id = EXCLUDED.executor_id, retired_at_ms = CASE WHEN executor_keys.retired_by_admin THEN executor_keys.retired_at_ms ELSE NULL END WHERE executor_keys.account_id = $2", &[&key.kid, &key.account_id, &key.actor_id, &key.executor_id, &key.key_type, &key.public_key, &commit.now_ms]).await.map_err(describe_database_error)?;
            if changed != 1 {
                return Err(format!("key {} belongs to another account", key.kid));
            }
        }
        if let Some(audit) = &commit.audit {
            transaction.execute("INSERT INTO audit_log (account_id, actor, event, detail, created_at_ms) VALUES ($1, $2, 'reload_config', $3, $4)", &[&commit.account_id, &audit.actor, audit.detail, &commit.now_ms]).await.map_err(describe_database_error)?;
        }
        transaction
            .commit()
            .await
            .map_err(describe_database_error)?;
        Ok(())
    }

    pub async fn find_executor_key(&self, kid: &str) -> Result<Option<ExecutorKeyRecord>, String> {
        let row = self.query_optional("SELECT k.kid, k.account_id, a.name AS account_name, k.actor_id, k.executor_id, k.key_type, k.public_key FROM executor_keys k JOIN accounts a ON a.account_id = k.account_id WHERE k.kid = $1 AND k.retired_at_ms IS NULL AND a.is_shredded = false", &[&kid]).await?;
        Ok(row.map(|found| ExecutorKeyRecord {
            kid: found.get("kid"),
            account_id: found.get("account_id"),
            account_name: found.get("account_name"),
            actor_id: found.get("actor_id"),
            executor_id: found.get("executor_id"),
            key_type: found.get("key_type"),
            public_key: found.get("public_key"),
        }))
    }

    pub async fn list_executor_keys(&self, account_id: i64) -> Result<Vec<Row>, String> {
        self.query("SELECT kid, account_id, actor_id, executor_id, key_type, public_key, created_at_ms, retired_at_ms FROM executor_keys WHERE account_id = $1 ORDER BY created_at_ms, kid", &[&account_id]).await
    }

    // An admin's retirement is permanent for that key material: the owner names a fresh key to bring the executor back.
    pub async fn retire_executor_key(
        &self,
        account_id: i64,
        kid: &str,
        now_ms: i64,
    ) -> Result<bool, String> {
        let changed = self.execute("UPDATE executor_keys SET retired_at_ms = COALESCE( retired_at_ms, $3 ), retired_by_admin = true WHERE account_id = $1 AND kid = $2 AND retired_by_admin = false", &[&account_id, &kid, &now_ms]).await?;
        Ok(changed == 1)
    }

    pub async fn insert_operator(
        &self,
        account_id: i64,
        name: &str,
        is_admin: bool,
        now_ms: i64,
    ) -> Result<i64, String> {
        let row = self.query_one("INSERT INTO operators (account_id, name, is_admin, created_at_ms) VALUES ($1, $2, $3, $4) RETURNING operator_id", &[&account_id, &name, &is_admin, &now_ms]).await?;
        Ok(row.get("operator_id"))
    }

    pub async fn touch_operator(&self, operator_id: i64, now_ms: i64) -> Result<(), String> {
        self.execute(
            "UPDATE operators SET last_seen_at_ms = $2 WHERE operator_id = $1",
            &[&operator_id, &now_ms],
        )
        .await
        .map(|_| ())
    }

    pub async fn find_operator_id_by_name(
        &self,
        account_id: i64,
        name: &str,
    ) -> Result<Option<i64>, String> {
        let row = self
            .query_optional(
                "SELECT operator_id FROM operators WHERE account_id = $1 AND name = $2",
                &[&account_id, &name],
            )
            .await?;
        Ok(row.map(|found| found.get("operator_id")))
    }

    pub async fn find_operator_name(&self, operator_id: i64) -> Result<String, String> {
        let row = self
            .query_one(
                "SELECT name FROM operators WHERE operator_id = $1",
                &[&operator_id],
            )
            .await?;
        Ok(row.get("name"))
    }

    pub async fn insert_token(
        &self,
        token_hash: &[u8],
        account_id: i64,
        operator_id: Option<i64>,
        scopes: &[String],
        label: &str,
        now_ms: i64,
    ) -> Result<i64, String> {
        let row = self.query_one("INSERT INTO api_tokens (token_hash, account_id, operator_id, scopes, label, created_at_ms) VALUES ($1, $2, $3, $4, $5, $6) RETURNING token_id", &[&token_hash, &account_id, &operator_id, &scopes, &label, &now_ms]).await?;
        Ok(row.get("token_id"))
    }

    pub async fn find_token(&self, token_hash: &[u8]) -> Result<Option<TokenRecord>, String> {
        let now_ms = crate::util::read_unix_milliseconds();
        let row = self.query_optional("SELECT t.token_id, t.account_id, t.operator_id, t.scopes FROM api_tokens t JOIN accounts a ON a.account_id = t.account_id WHERE t.token_hash = $1 AND t.revoked_at_ms IS NULL AND (t.expires_at_ms IS NULL OR t.expires_at_ms > $2) AND a.is_shredded = false", &[&token_hash, &now_ms]).await?;
        Ok(row.map(|found| TokenRecord {
            token_id: found.get("token_id"),
            account_id: found.get("account_id"),
            operator_id: found.get("operator_id"),
            scopes: found.get("scopes"),
        }))
    }

    pub async fn list_tokens(&self, account_id: i64) -> Result<Vec<Row>, String> {
        self.query("SELECT t.token_id, t.label, t.scopes, t.created_at_ms, t.revoked_at_ms, o.name AS operator_name FROM api_tokens t LEFT JOIN operators o ON o.operator_id = t.operator_id WHERE t.account_id = $1 ORDER BY t.token_id", &[&account_id]).await
    }

    // A live stream asks again before each event and keepalive: a revoked or expired token, or a shredded account, ends it.
    pub async fn is_token_active(&self, token_id: i64) -> Result<bool, String> {
        let now_ms = crate::util::read_unix_milliseconds();
        let row = self.query_optional("SELECT 1 AS active FROM api_tokens t JOIN accounts a ON a.account_id = t.account_id WHERE t.token_id = $1 AND t.revoked_at_ms IS NULL AND (t.expires_at_ms IS NULL OR t.expires_at_ms > $2) AND a.is_shredded = false", &[&token_id, &now_ms]).await?;
        Ok(row.is_some())
    }

    pub async fn revoke_token(
        &self,
        account_id: i64,
        token_id: i64,
        now_ms: i64,
    ) -> Result<bool, String> {
        let changed = self.execute("UPDATE api_tokens SET revoked_at_ms = $3 WHERE account_id = $1 AND token_id = $2 AND revoked_at_ms IS NULL", &[&account_id, &token_id, &now_ms]).await?;
        Ok(changed == 1)
    }

    pub async fn list_operators(&self, account_id: i64) -> Result<Vec<Row>, String> {
        self.query("SELECT o.operator_id, o.name, o.is_admin, o.last_seen_at_ms, ARRAY(SELECT k.key_type || ':' || k.public_key FROM operator_keys k WHERE k.operator_id = o.operator_id ORDER BY k.key_id) AS enrolled_public_keys, o.teams, (SELECT count(*) FROM actions a WHERE a.assigned_operator_id = o.operator_id AND a.decision = 'pending') AS open_items FROM operators o WHERE o.account_id = $1 ORDER BY o.name", &[&account_id]).await
    }

    // *SECURITY*  -  The unique (account_id, nonce) key makes the nonce check and its claim one atomic step, before any inference is spent.
    pub async fn try_insert_action(&self, action: &NewAction<'_>) -> Result<Option<i64>, String> {
        let sql = "INSERT INTO actions (account_id, sha256, nonce, tool_name, body, body_is_sealed, decision, created_at_ms, token_id, session_id, is_decoy, fingerprint, executor_kid, actor_id, executor_id) VALUES ($1, $2, $3, $4, $5, $6, 'scoring', $7, $8, $9, $10, $11, $12, $13, $14) ON CONFLICT (account_id, nonce) DO NOTHING RETURNING action_id";
        let row = self
            .query_optional(
                sql,
                &[
                    &action.account_id,
                    &action.sha256,
                    &action.nonce,
                    &action.tool_name,
                    &action.body,
                    &action.body_is_sealed,
                    &action.created_at_ms,
                    &action.token_id,
                    &action.session_id,
                    &action.is_decoy,
                    &action.fingerprint,
                    &action.executor_kid,
                    &action.actor_id,
                    &action.executor_id,
                ],
            )
            .await?;
        Ok(row.map(|inserted| inserted.get("action_id")))
    }

    // *SECURITY*  -  The session comes from the token and the clock only; nothing in the request can choose it.
    // Two concurrent first actions of a token may start two sessions, which only splits a session at its very start.
    pub async fn find_or_start_session(
        &self,
        token_id: i64,
        active_since_ms: i64,
    ) -> Result<i64, String> {
        let row = self.query_one("SELECT COALESCE((SELECT session_id FROM actions WHERE token_id = $1 AND created_at_ms > $2 AND session_id IS NOT NULL ORDER BY created_at_ms DESC LIMIT 1), nextval('gate0_session_ids')) AS session_id", &[&token_id, &active_since_ms]).await?;
        Ok(row.get("session_id"))
    }

    // The signed action path has no token: the executor key is the session's identity.
    pub async fn find_or_start_session_by_executor(
        &self,
        executor_kid: &str,
        active_since_ms: i64,
    ) -> Result<i64, String> {
        let row = self.query_one("SELECT COALESCE((SELECT session_id FROM actions WHERE executor_kid = $1 AND created_at_ms > $2 AND session_id IS NOT NULL ORDER BY created_at_ms DESC LIMIT 1), nextval('gate0_session_ids')) AS session_id", &[&executor_kid, &active_since_ms]).await?;
        Ok(row.get("session_id"))
    }

    // One account per process: a summary worker only ever claims its own account's pending actions.
    pub async fn claim_actions_needing_summary(
        &self,
        account_id: i64,
        limit: i64,
    ) -> Result<Vec<(i64, i64)>, String> {
        let rows = self.query("UPDATE actions SET summary_state = 'writing' WHERE action_id IN (SELECT action_id FROM actions WHERE account_id = $2 AND decision = 'pending' AND summary_state IS NULL ORDER BY created_at_ms LIMIT $1 FOR UPDATE SKIP LOCKED) RETURNING account_id, action_id", &[&limit, &account_id]).await?;
        Ok(rows
            .iter()
            .map(|row| (row.get("account_id"), row.get("action_id")))
            .collect())
    }

    pub async fn store_summary(
        &self,
        action_id: i64,
        summary: Option<&[u8]>,
        summary_is_sealed: bool,
        summary_state: &str,
    ) -> Result<(), String> {
        self.execute("UPDATE actions SET summary = $2, summary_is_sealed = $3, summary_state = $4 WHERE action_id = $1", &[&action_id, &summary, &summary_is_sealed, &summary_state]).await.map(|_| ())
    }

    pub async fn load_or_insert_server_key(
        &self,
        name: &str,
        secret: &[u8],
        is_sealed: bool,
        now_ms: i64,
    ) -> Result<(Vec<u8>, bool), String> {
        self.execute("INSERT INTO server_keys (name, secret, is_sealed, created_at_ms) VALUES ($1, $2, $3, $4) ON CONFLICT (name) DO NOTHING", &[&name, &secret, &is_sealed, &now_ms]).await?;
        let row = self
            .query_one(
                "SELECT secret, is_sealed FROM server_keys WHERE name = $1",
                &[&name],
            )
            .await?;
        Ok((row.get("secret"), row.get("is_sealed")))
    }

    pub async fn load_server_key(&self, name: &str) -> Result<Option<(Vec<u8>, bool)>, String> {
        let row = self
            .query_optional(
                "SELECT secret, is_sealed FROM server_keys WHERE name = $1",
                &[&name],
            )
            .await?;
        Ok(row.map(|found| (found.get("secret"), found.get("is_sealed"))))
    }

    pub async fn upsert_push_subscription(
        &self,
        account_id: i64,
        operator_id: i64,
        endpoint: &str,
        p256dh: &str,
        auth: &str,
        now_ms: i64,
    ) -> Result<(), String> {
        self.execute("INSERT INTO push_subscriptions (account_id, operator_id, endpoint, p256dh, auth, created_at_ms) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (endpoint) DO UPDATE SET account_id = $1, operator_id = $2, p256dh = $4, auth = $5, created_at_ms = $6", &[&account_id, &operator_id, &endpoint, &p256dh, &auth, &now_ms]).await.map(|_| ())
    }

    pub async fn delete_push_subscription(
        &self,
        account_id: i64,
        endpoint: &str,
    ) -> Result<bool, String> {
        let changed = self
            .execute(
                "DELETE FROM push_subscriptions WHERE account_id = $1 AND endpoint = $2",
                &[&account_id, &endpoint],
            )
            .await?;
        Ok(changed == 1)
    }

    // The subscriptions of one operator, or, for an item nobody online could take, of every operator the routes allow.
    // *SECURITY*  -  Only the operators the signed policy file names for the action's actor are pushed: an operator who may
    // not see an actor's actions learns nothing of them, not even their tool and time.
    pub async fn list_push_subscriptions(
        &self,
        account_id: i64,
        actor_operators: &[String],
        operator_id: Option<i64>,
        eligible_teams: Option<&[String]>,
    ) -> Result<Vec<(String, String, String)>, String> {
        let eligible_teams: Option<Vec<String>> = eligible_teams.map(<[String]>::to_vec);
        let actor_operators = actor_operators.to_vec();
        let rows = self.query("SELECT s.endpoint, s.p256dh, s.auth FROM push_subscriptions s JOIN operators o ON o.operator_id = s.operator_id WHERE s.account_id = $1 AND o.name = ANY($4::text[]) AND ($2::bigint IS NULL OR s.operator_id = $2) AND ($3::text[] IS NULL OR o.teams && $3::text[])", &[&account_id, &operator_id, &eligible_teams, &actor_operators]).await?;
        Ok(rows
            .iter()
            .map(|row| (row.get("endpoint"), row.get("p256dh"), row.get("auth")))
            .collect())
    }

    pub async fn claim_push(&self, action_id: i64, now_ms: i64) -> Result<bool, String> {
        let changed = self.execute("UPDATE actions SET push_sent_at_ms = $2 WHERE action_id = $1 AND push_sent_at_ms IS NULL", &[&action_id, &now_ms]).await?;
        Ok(changed == 1)
    }

    pub async fn start_session(&self) -> Result<i64, String> {
        let row = self
            .query_one("SELECT nextval('gate0_session_ids') AS session_id", &[])
            .await?;
        Ok(row.get("session_id"))
    }

    pub async fn list_hashes_submitted_by_token(
        &self,
        account_id: i64,
        token_id: i64,
        hashes: &[String],
    ) -> Result<Vec<String>, String> {
        let rows = self.query("SELECT DISTINCT sha256 FROM actions WHERE account_id = $1 AND token_id = $2 AND sha256 = ANY($3)", &[&account_id, &token_id, &hashes]).await?;
        Ok(rows.iter().map(|row| row.get("sha256")).collect())
    }

    // Only the exact (sha256, nonce) pair counts. The same body bytes under another nonce are another action.
    pub async fn list_identities_submitted_by_executor(
        &self,
        account_id: i64,
        executor_kid: &str,
        identities: &[ActionIdentity],
    ) -> Result<Vec<ActionIdentity>, String> {
        if identities.is_empty() {
            return Ok(Vec::new());
        }
        let sha256s: Vec<String> = identities
            .iter()
            .map(|identity| identity.sha256.clone())
            .collect();
        let nonces: Vec<String> = identities
            .iter()
            .map(|identity| identity.nonce.clone())
            .collect();
        let rows = self.query("SELECT DISTINCT a.sha256, a.nonce FROM actions a JOIN unnest($3::text[], $4::text[]) AS reference(sha256, nonce) ON a.sha256 = reference.sha256 AND a.nonce = reference.nonce WHERE a.account_id = $1 AND a.executor_kid = $2 AND a.is_decoy = false", &[&account_id, &executor_kid, &sha256s, &nonces]).await?;
        Ok(rows
            .iter()
            .map(|row| ActionIdentity {
                sha256: row.get("sha256"),
                nonce: row.get("nonce"),
            })
            .collect())
    }

    pub async fn list_session_trail(
        &self,
        record: &ActionRecord,
        referenced_actions: &[ActionIdentity],
        limit: i64,
    ) -> Result<Vec<ActionRecord>, String> {
        let sha256s: Vec<String> = referenced_actions
            .iter()
            .map(|identity| identity.sha256.clone())
            .collect();
        let nonces: Vec<String> = referenced_actions
            .iter()
            .map(|identity| identity.nonce.clone())
            .collect();
        let reference_clause = "EXISTS (SELECT 1 FROM unnest($5::text[], $6::text[]) AS reference(sha256, nonce) WHERE reference.sha256 = actions.sha256 AND reference.nonce = actions.nonce)";
        let rows = match &record.executor_kid {
            Some(executor_kid) => {
                let sql = format!(
                    "SELECT {ACTION_COLUMNS} FROM actions WHERE account_id = $1 AND action_id < $2 AND is_decoy = false AND (session_id = $3 OR (executor_kid = $4 AND {reference_clause})) ORDER BY action_id DESC LIMIT $7"
                );
                self.query(
                    &sql,
                    &[
                        &record.account_id,
                        &record.action_id,
                        &record.session_id,
                        executor_kid,
                        &sha256s,
                        &nonces,
                        &limit,
                    ],
                )
                .await?
            }
            None => {
                let token_id = record.token_id.unwrap_or(0);
                let sql = format!(
                    "SELECT {ACTION_COLUMNS} FROM actions WHERE account_id = $1 AND action_id < $2 AND is_decoy = false AND (session_id = $3 OR (token_id = $4 AND {reference_clause})) ORDER BY action_id DESC LIMIT $7"
                );
                self.query(
                    &sql,
                    &[
                        &record.account_id,
                        &record.action_id,
                        &record.session_id,
                        &token_id,
                        &sha256s,
                        &nonces,
                        &limit,
                    ],
                )
                .await?
            }
        };
        let mut trail: Vec<ActionRecord> = rows.iter().map(read_action_row).collect();
        trail.reverse();
        Ok(trail)
    }

    // *SECURITY*  -  Actors and executors never see a decoy: polling, redeeming and the nonce lookup all skip them.
    pub async fn find_action_by_identity(
        &self,
        account_id: i64,
        sha256: &str,
        nonce: &str,
    ) -> Result<Option<ActionRecord>, String> {
        let sql = format!(
            "SELECT {ACTION_COLUMNS} FROM actions WHERE account_id = $1 AND nonce = $2 AND sha256 = $3 AND is_decoy = false"
        );
        Ok(self
            .query_optional(&sql, &[&account_id, &nonce, &sha256])
            .await?
            .map(|row| read_action_row(&row)))
    }

    pub async fn find_action_by_nonce(
        &self,
        account_id: i64,
        nonce: &str,
    ) -> Result<Option<ActionRecord>, String> {
        let sql = format!(
            "SELECT {ACTION_COLUMNS} FROM actions WHERE account_id = $1 AND nonce = $2 AND is_decoy = false"
        );
        Ok(self
            .query_optional(&sql, &[&account_id, &nonce])
            .await?
            .map(|row| read_action_row(&row)))
    }

    pub async fn find_action(
        &self,
        account_id: i64,
        action_id: i64,
    ) -> Result<Option<ActionRecord>, String> {
        let sql = format!(
            "SELECT {ACTION_COLUMNS} FROM actions WHERE account_id = $1 AND action_id = $2"
        );
        Ok(self
            .query_optional(&sql, &[&account_id, &action_id])
            .await?
            .map(|row| read_action_row(&row)))
    }

    // The human queue is per executor (the token): an executor's own waiting actions, not the whole account's.
    pub async fn count_pending_actions_for_token(
        &self,
        account_id: i64,
        token_id: i64,
    ) -> Result<i64, String> {
        let row = self.query_one("SELECT count(*) AS pending_count FROM actions WHERE account_id = $1 AND token_id = $2 AND decision = 'pending' AND is_decoy = false", &[&account_id, &token_id]).await?;
        Ok(row.get("pending_count"))
    }

    pub async fn count_pending_actions_for_executor(
        &self,
        account_id: i64,
        executor_kid: &str,
    ) -> Result<i64, String> {
        let row = self.query_one("SELECT count(*) AS pending_count FROM actions WHERE account_id = $1 AND executor_kid = $2 AND decision = 'pending' AND is_decoy = false", &[&account_id, &executor_kid]).await?;
        Ok(row.get("pending_count"))
    }

    pub async fn complete_scoring(&self, outcome: &ScoringOutcome<'_>) -> Result<(), String> {
        let (score_pattern, score_risk) = match outcome.scores {
            Some(scores) => (Some(scores.pattern), Some(scores.risk)),
            None => (None, None),
        };
        self.execute("UPDATE actions SET score_pattern = $2, score_risk = $3, decision = $4, decided_by = $5, decided_at_ms = $6, approval_expires_at_s = $7, review_deadline_ms = $8, is_sampled_for_review = $9, delayed_until_ms = $10, risk_level = $11 WHERE action_id = $1 AND decision = 'scoring'", &[&outcome.action_id, &score_pattern, &score_risk, &outcome.decision, &outcome.decided_by, &outcome.decided_at_ms, &outcome.approval_expires_at_s, &outcome.review_deadline_ms, &outcome.is_sampled_for_review, &outcome.delayed_until_ms, &outcome.risk_level]).await?;
        Ok(())
    }

    // An action in the shared queue is taken by whichever operator gets to it, and is not routed again.
    pub async fn move_to_shared_queue(
        &self,
        account_id: i64,
        action_id: i64,
    ) -> Result<(), String> {
        self.execute("UPDATE actions SET is_in_shared_queue = true WHERE account_id = $1 AND action_id = $2 AND decision = 'pending' AND assigned_operator_id IS NULL", &[&account_id, &action_id]).await.map(|_| ())
    }

    pub async fn list_unassigned_pending_action_ids(&self) -> Result<Vec<(i64, i64)>, String> {
        let rows = self.query("SELECT account_id, action_id FROM actions WHERE decision = 'pending' AND assigned_operator_id IS NULL AND is_in_shared_queue = false ORDER BY created_at_ms LIMIT 500", &[]).await?;
        Ok(rows
            .iter()
            .map(|row| (row.get("account_id"), row.get("action_id")))
            .collect())
    }

    // *SECURITY*  -  An unanswered review ends in block, never in allow.
    pub async fn block_overdue_reviews(&self, now_ms: i64) -> Result<Vec<(i64, i64)>, String> {
        let rows = self.query("UPDATE actions SET decision = 'block', decided_by = 'review_timeout', decided_at_ms = $1, decoy_outcome = CASE WHEN is_decoy THEN 'timed_out' ELSE decoy_outcome END WHERE decision = 'pending' AND review_deadline_ms < $1 RETURNING account_id, action_id", &[&now_ms]).await?;
        Ok(rows
            .iter()
            .map(|row| (row.get("account_id"), row.get("action_id")))
            .collect())
    }

    // The calls-only view the model judged; an operator's decision on the action keeps it as the example.
    pub async fn save_scored_text(
        &self,
        account_id: i64,
        action_id: i64,
        scored_text: &[u8],
        is_sealed: bool,
    ) -> Result<(), String> {
        self.execute("UPDATE actions SET scored_text = $3, scored_text_is_sealed = $4 WHERE account_id = $1 AND action_id = $2", &[&account_id, &action_id, &scored_text, &is_sealed]).await.map(|_| ())
    }

    // A delayed action nobody blocked runs when its delay ends: it becomes the gate's allow, and its approval is
    // signed when the executor picks it up (compose_decision_response).
    pub async fn release_due_delayed_actions(
        &self,
        now_ms: i64,
    ) -> Result<Vec<(i64, i64)>, String> {
        let rows = self.query("UPDATE actions SET decision = 'allow', decided_at_ms = $1 WHERE decision = 'delayed' AND delayed_until_ms <= $1 RETURNING account_id, action_id", &[&now_ms]).await?;
        Ok(rows
            .iter()
            .map(|row| (row.get("account_id"), row.get("action_id")))
            .collect())
    }

    // The first pickup of a released delayed action fixes its approval's expiry in one statement; every later pickup reads
    // the same value back.
    pub async fn fix_delayed_approval_expiry(
        &self,
        account_id: i64,
        action_id: i64,
        expires_at_s: i64,
    ) -> Result<i64, String> {
        let row = self.query_one("UPDATE actions SET approval_expires_at_s = COALESCE( approval_expires_at_s, $3 ) WHERE account_id = $1 AND action_id = $2 RETURNING approval_expires_at_s", &[&account_id, &action_id, &expires_at_s]).await?;
        Ok(row.get("approval_expires_at_s"))
    }

    pub async fn recover_stalled_scorings(
        &self,
        stalled_before_ms: i64,
        review_deadline_ms: i64,
    ) -> Result<u64, String> {
        self.execute("UPDATE actions SET decision = 'pending', decided_by = 'scoring_interrupted', review_deadline_ms = $2 WHERE decision = 'scoring' AND created_at_ms < $1", &[&stalled_before_ms, &review_deadline_ms]).await
    }

    // *SECURITY*  -  An approval decides a pending action only before its stored review deadline, whatever the sweeper has done
    // yet; a block is always taken.
    // *SECURITY*  -  A vote is kept, counted and, at its threshold, decides the action in one transaction on the locked
    // action row, so two operators voting at once can neither both decide it nor both miss the threshold. An approval
    // after the review deadline is refused; a block is not. Each approval keeps its operator's key id and signature, which
    // every answer for the action then carries, so the executor counts the quorum itself.
    pub async fn record_operator_vote(
        &self,
        vote: &ActionQuorumVote<'_>,
    ) -> Result<VoteOutcome, String> {
        let verdict = vote.verdict;
        let mut transaction_client = Database::open_client(&self.url).await?;
        let transaction = transaction_client
            .transaction()
            .await
            .map_err(describe_database_error)?;
        let pending = transaction.query_opt("SELECT review_deadline_ms FROM actions WHERE account_id = $1 AND action_id = $2 AND decision = 'pending' AND is_decoy = false FOR UPDATE", &[&verdict.account_id, &verdict.action_id]).await.map_err(describe_database_error)?;
        let Some(pending) = pending else {
            return Ok(VoteOutcome::NotOpen);
        };
        let review_deadline_ms: Option<i64> = pending.get("review_deadline_ms");
        let is_late_approval = verdict.verdict == "approve"
            && review_deadline_ms.is_none_or(|deadline_ms| deadline_ms <= verdict.now_ms);
        if is_late_approval {
            return Ok(VoteOutcome::NotOpen);
        }

        transaction.execute("INSERT INTO action_votes (account_id, action_id, operator_id, verdict, approval_kid, approval_signature, created_at_ms) VALUES ($1, $2, $3, $4, $5, $6, $7)", &[&verdict.account_id, &verdict.action_id, &verdict.operator_id, &verdict.verdict, &verdict.approval_kid, &verdict.approval_signature, &verdict.now_ms]).await.map_err(describe_database_error)?;
        let latest = transaction
            .query(LATEST_VOTES_SQL, &[&verdict.account_id, &verdict.action_id])
            .await
            .map_err(describe_database_error)?;
        let approvals = latest
            .iter()
            .filter(|row| row.get::<_, String>("verdict") == "approve")
            .count() as u32;
        let blocks = latest
            .iter()
            .filter(|row| row.get::<_, String>("verdict") == "block")
            .count() as u32;
        let decision = if approvals >= vote.approvals_required {
            "allow"
        } else if blocks >= vote.blocks_required {
            "block"
        } else {
            ""
        };
        if decision.is_empty() {
            transaction
                .commit()
                .await
                .map_err(describe_database_error)?;
            let (have, need) = if verdict.verdict == "approve" {
                (approvals, vote.approvals_required)
            } else {
                (blocks, vote.blocks_required)
            };
            return Ok(VoteOutcome::Recorded { have, need });
        }

        let label = if decision == "allow" {
            "approved"
        } else {
            "blocked"
        };
        let decided_by = format!("operator:{}", verdict.operator_id);
        let approval_expires_at_s = if decision == "allow" {
            verdict.approval_expires_at_s
        } else {
            None
        };
        let sql = "WITH decided AS (UPDATE actions SET decision = $4, decided_by = $5, decided_at_ms = $6, approval_expires_at_s = $7 WHERE action_id = $2 AND account_id = $1 AND decision = 'pending' RETURNING action_id, account_id, tool_name, actor_id, COALESCE(scored_text, body) AS example_body, CASE WHEN scored_text IS NULL THEN body_is_sealed ELSE scored_text_is_sealed END AS example_body_is_sealed, created_at_ms, fingerprint), example AS (INSERT INTO examples (account_id, actor_id, label, tool_name, body, body_is_sealed, source_action_id, created_by, created_at_ms, fingerprint) SELECT account_id, actor_id, $8, tool_name, example_body, example_body_is_sealed, action_id, $5, $6, fingerprint FROM decided), verdict AS (INSERT INTO verdicts (account_id, action_id, operator_id, verdict, kind, decision_ms, created_at_ms) SELECT account_id, action_id, $3, $9, 'decision', $6 - created_at_ms, $6 FROM decided) SELECT action_id FROM decided";
        let decided = transaction
            .query_opt(
                sql,
                &[
                    &verdict.account_id,
                    &verdict.action_id,
                    &verdict.operator_id,
                    &decision,
                    &decided_by,
                    &verdict.now_ms,
                    &approval_expires_at_s,
                    &label,
                    &verdict.verdict,
                ],
            )
            .await
            .map_err(describe_database_error)?;
        assert!(
            decided.is_some(),
            "the action row is locked as pending in this transaction"
        );
        transaction
            .commit()
            .await
            .map_err(describe_database_error)?;
        Ok(VoteOutcome::Decided)
    }

    // The proof of an operators' allow: the latest approval of each operator who approved, as (key id, signature).
    pub async fn list_operator_approvals(
        &self,
        account_id: i64,
        action_id: i64,
    ) -> Result<Vec<(String, String)>, String> {
        let rows = self
            .query(LATEST_VOTES_SQL, &[&account_id, &action_id])
            .await?;
        let approvals = rows
            .iter()
            .filter(|row| row.get::<_, String>("verdict") == "approve");
        Ok(approvals
            .map(|row| {
                (
                    row.get::<_, String>("approval_kid"),
                    row.get::<_, String>("approval_signature"),
                )
            })
            .collect())
    }

    // gate0's signed allow is kept with the action, so a repeated poll returns it instead of signing again. The first one
    // kept stays: a concurrent poll's own signature is equally valid for the same expiry.
    pub async fn keep_machine_approval(
        &self,
        account_id: i64,
        action_id: i64,
        kid: &str,
        signature: &str,
    ) -> Result<(), String> {
        self.execute("UPDATE actions SET approval_kid = $3, approval_signature = $4 WHERE account_id = $1 AND action_id = $2 AND decision = 'allow' AND approval_signature IS NULL", &[&account_id, &action_id, &kid, &signature]).await.map(|_| ())
    }

    // *SECURITY*  -  Releases a delayed action early, on the verified signatures of as many distinct operators as the actor
    // needs to approve any call: one operator can end the veto window only for a one-approval actor. Each operator's latest
    // vote counts, kept with its proof. At the threshold the action becomes an allow, which the executor's next poll picks
    // up with the machine's approval, as at the end of the delay. Only a still-delayed action whose time has not come is
    // released, so a block or the sweeper that came first wins. Like any decision, the release teaches.
    pub async fn record_release_vote(
        &self,
        vote: &ActionQuorumVote<'_>,
    ) -> Result<VoteOutcome, String> {
        let verdict = vote.verdict;
        let mut transaction_client = Database::open_client(&self.url).await?;
        let transaction = transaction_client
            .transaction()
            .await
            .map_err(describe_database_error)?;
        let delayed = transaction.query_opt("SELECT action_id FROM actions WHERE account_id = $1 AND action_id = $2 AND decision = 'delayed' AND is_decoy = false AND delayed_until_ms > $3 FOR UPDATE", &[&verdict.account_id, &verdict.action_id, &verdict.now_ms]).await.map_err(describe_database_error)?;
        if delayed.is_none() {
            return Ok(VoteOutcome::NotOpen);
        }

        transaction.execute("INSERT INTO action_votes (account_id, action_id, operator_id, verdict, approval_kid, approval_signature, created_at_ms) VALUES ($1, $2, $3, 'approve', $4, $5, $6)", &[&verdict.account_id, &verdict.action_id, &verdict.operator_id, &verdict.approval_kid, &verdict.approval_signature, &verdict.now_ms]).await.map_err(describe_database_error)?;
        let latest = transaction
            .query(LATEST_VOTES_SQL, &[&verdict.account_id, &verdict.action_id])
            .await
            .map_err(describe_database_error)?;
        let approvals = latest
            .iter()
            .filter(|row| row.get::<_, String>("verdict") == "approve")
            .count() as u32;
        if approvals < vote.approvals_required {
            transaction
                .commit()
                .await
                .map_err(describe_database_error)?;
            return Ok(VoteOutcome::Recorded {
                have: approvals,
                need: vote.approvals_required,
            });
        }

        let decided_by = format!("operator:{}", verdict.operator_id);
        let sql = "WITH released AS (UPDATE actions SET decision = 'allow', decided_by = $4, decided_at_ms = $5, sample_verdict = 'approve' WHERE action_id = $2 AND account_id = $1 AND decision = 'delayed' RETURNING action_id, account_id, tool_name, actor_id, COALESCE(scored_text, body) AS example_body, CASE WHEN scored_text IS NULL THEN body_is_sealed ELSE scored_text_is_sealed END AS example_body_is_sealed, created_at_ms, fingerprint), example AS (INSERT INTO examples (account_id, actor_id, label, tool_name, body, body_is_sealed, source_action_id, created_by, created_at_ms, fingerprint) SELECT account_id, actor_id, 'approved', tool_name, example_body, example_body_is_sealed, action_id, $4, $5, fingerprint FROM released), verdict AS (INSERT INTO verdicts (account_id, action_id, operator_id, verdict, kind, decision_ms, created_at_ms) SELECT account_id, action_id, $3, 'approve', 'decision', $5 - created_at_ms, $5 FROM released) SELECT action_id FROM released";
        let released = transaction
            .query_opt(
                sql,
                &[
                    &verdict.account_id,
                    &verdict.action_id,
                    &verdict.operator_id,
                    &decided_by,
                    &verdict.now_ms,
                ],
            )
            .await
            .map_err(describe_database_error)?;
        assert!(
            released.is_some(),
            "the action row is locked as delayed in this transaction"
        );
        transaction
            .commit()
            .await
            .map_err(describe_database_error)?;
        Ok(VoteOutcome::Decided)
    }

    // *SECURITY*  -  A correction never edits an old example; it appends one, and revokes an approval that has not been redeemed yet.
    // On a delayed action, block stops it before it runs, and approve runs it now.
    pub async fn record_correction(
        &self,
        verdict: &OperatorVerdict<'_>,
        kind: &str,
    ) -> Result<bool, String> {
        let label = if verdict.verdict == "approve" {
            "approved"
        } else {
            "blocked"
        };
        let created_by = format!("operator:{}", verdict.operator_id);
        let sql = "WITH target AS (SELECT action_id, account_id, tool_name, actor_id, COALESCE(scored_text, body) AS example_body, CASE WHEN scored_text IS NULL THEN body_is_sealed ELSE scored_text_is_sealed END AS example_body_is_sealed, created_at_ms, fingerprint FROM actions WHERE action_id = $2 AND account_id = $1 AND decision IN ('allow', 'block', 'delayed') AND is_decoy = false), previous AS (SELECT max(example_id) AS example_id FROM examples WHERE source_action_id = $2 AND account_id = $1), example AS (INSERT INTO examples (account_id, actor_id, label, tool_name, body, body_is_sealed, source_action_id, corrects_example_id, created_by, created_at_ms, fingerprint) SELECT target.account_id, target.actor_id, $4, target.tool_name, target.example_body, target.example_body_is_sealed, target.action_id, previous.example_id, $5, $6, target.fingerprint FROM target, previous), verdict AS (INSERT INTO verdicts (account_id, action_id, operator_id, verdict, kind, decision_ms, created_at_ms) SELECT account_id, action_id, $3, $7, $8, $6 - created_at_ms, $6 FROM target), updated AS (UPDATE actions SET sample_verdict = CASE WHEN $8 = 'sample' THEN $7 ELSE sample_verdict END, decision = CASE WHEN $7 = 'block' AND decision IN ('allow', 'delayed') AND redeemed_at_ms IS NULL THEN 'block' ELSE decision END, decided_by = CASE WHEN $7 = 'block' AND decision IN ('allow', 'delayed') AND redeemed_at_ms IS NULL THEN $5 ELSE decided_by END, decided_at_ms = CASE WHEN $7 = 'block' AND decision = 'delayed' THEN $6 ELSE decided_at_ms END WHERE action_id = $2 AND account_id = $1 AND decision IN ('allow', 'block', 'delayed')) SELECT action_id FROM target";
        let row = self
            .query_optional(
                sql,
                &[
                    &verdict.account_id,
                    &verdict.action_id,
                    &verdict.operator_id,
                    &label,
                    &created_by,
                    &verdict.now_ms,
                    &verdict.verdict,
                    &kind,
                ],
            )
            .await?;
        Ok(row.is_some())
    }

    pub async fn list_actions_in_lane(
        &self,
        account_id: i64,
        operator_id: Option<i64>,
        lane: &str,
        limit: i64,
    ) -> Result<Vec<ActionRecord>, String> {
        let condition = match lane {
            "mine" => "decision = 'pending' AND assigned_operator_id = $3",
            "shared" => "decision = 'pending' AND assigned_operator_id IS NULL",
            "samples" => {
                "decision IN ('allow', 'block', 'delayed') AND is_sampled_for_review AND sample_verdict IS NULL"
            }
            _ => "decision = 'pending'",
        };
        // Samples are read after the fact, so the riskiest comes first; a waiting action keeps arrival order, by its deadline.
        let order = if lane == "samples" {
            "score_risk DESC NULLS LAST, created_at_ms"
        } else {
            "created_at_ms"
        };
        let sql = format!(
            "SELECT {ACTION_COLUMNS} FROM actions WHERE account_id = $1 AND {condition} ORDER BY {order} LIMIT $2"
        );
        let rows = match lane {
            "mine" => {
                self.query(&sql, &[&account_id, &limit, &operator_id])
                    .await?
            }
            _ => self.query(&sql, &[&account_id, &limit]).await?,
        };
        Ok(rows.iter().map(read_action_row).collect())
    }

    pub async fn list_recent_actions(
        &self,
        account_id: i64,
        limit: i64,
    ) -> Result<Vec<ActionRecord>, String> {
        let sql = format!(
            "SELECT {ACTION_COLUMNS} FROM actions WHERE account_id = $1 ORDER BY created_at_ms DESC LIMIT $2"
        );
        let rows = self.query(&sql, &[&account_id, &limit]).await?;
        Ok(rows.iter().map(read_action_row).collect())
    }

    pub async fn insert_example(&self, example: &NewExample<'_>) -> Result<i64, String> {
        let row = self.query_one("INSERT INTO examples (account_id, actor_id, label, tool_name, body, body_is_sealed, created_by, created_at_ms, fingerprint) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING example_id", &[&example.account_id, &example.actor_id, &example.label, &example.tool_name, &example.body, &example.body_is_sealed, &example.created_by, &example.created_at_ms, &example.fingerprint]).await?;
        Ok(row.get("example_id"))
    }

    // The operators' current word on this exact tool and arguments for this actor: the newest example with the
    // fingerprint that no correction replaced. Null actor examples are never shared with a real actor.
    pub async fn read_current_label_for_fingerprint(
        &self,
        account_id: i64,
        actor_id: Option<&str>,
        fingerprint: &str,
    ) -> Result<Option<String>, String> {
        let row = self.query_optional("SELECT e.label FROM examples e WHERE e.account_id = $1 AND e.actor_id IS NOT DISTINCT FROM $2 AND e.fingerprint = $3 AND NOT EXISTS (SELECT 1 FROM examples newer WHERE newer.corrects_example_id = e.example_id) ORDER BY e.created_at_ms DESC, e.example_id DESC LIMIT 1", &[&account_id, &actor_id, &fingerprint]).await?;
        Ok(row.map(|found| found.get("label")))
    }

    pub async fn list_current_examples(
        &self,
        account_id: i64,
        actor_id: Option<&str>,
        label: &str,
        limit: i64,
    ) -> Result<Vec<ExampleRecord>, String> {
        let rows = self.query("SELECT e.example_id, e.actor_id, e.label, e.tool_name, e.body, e.body_is_sealed, e.source_action_id, e.corrects_example_id, e.created_by, e.created_at_ms FROM examples e WHERE e.account_id = $1 AND e.actor_id IS NOT DISTINCT FROM $2 AND e.label = $3 AND NOT EXISTS (SELECT 1 FROM examples newer WHERE newer.corrects_example_id = e.example_id) ORDER BY e.created_at_ms DESC LIMIT $4", &[&account_id, &actor_id, &label, &limit]).await?;
        Ok(rows.iter().map(read_example_row).collect())
    }

    pub async fn list_all_examples(&self, account_id: i64) -> Result<Vec<ExampleRecord>, String> {
        let rows = self.query("SELECT example_id, actor_id, label, tool_name, body, body_is_sealed, source_action_id, corrects_example_id, created_by, created_at_ms FROM examples WHERE account_id = $1 ORDER BY example_id", &[&account_id]).await?;
        Ok(rows.iter().map(read_example_row).collect())
    }

    pub async fn replace_policy(
        &self,
        account_id: i64,
        old_policy_json: &Value,
        new_policy: &AccountPolicy,
        changed_by: &str,
        now_ms: i64,
    ) -> Result<bool, String> {
        let new_json = serde_json::to_value(new_policy).expect("a policy always serializes");
        let sql = "WITH updated AS (UPDATE accounts SET policy = $3 WHERE account_id = $1 AND policy = $2 RETURNING account_id) INSERT INTO policy_changes (account_id, changed_by, old_policy, new_policy, created_at_ms) SELECT account_id, $4, $2, $3, $5 FROM updated RETURNING change_id";
        let row = self
            .query_optional(
                sql,
                &[
                    &account_id,
                    old_policy_json,
                    &new_json,
                    &changed_by,
                    &now_ms,
                ],
            )
            .await?;
        Ok(row.is_some())
    }

    pub async fn find_highest_accepted_policy(
        &self,
        account_id: i64,
    ) -> Result<Option<AcceptedPolicyFile>, String> {
        let row = self.query_optional("SELECT version, sha256, signer FROM accepted_policy_files WHERE account_id = $1 ORDER BY version DESC LIMIT 1", &[&account_id]).await?;
        Ok(row.map(|row| AcceptedPolicyFile {
            version: row.get("version"),
            sha256: row.get("sha256"),
            signer: row.get("signer"),
        }))
    }

    pub async fn insert_audit(
        &self,
        account_id: i64,
        actor: &str,
        event: &str,
        detail: &Value,
        now_ms: i64,
    ) -> Result<(), String> {
        self.execute("INSERT INTO audit_log (account_id, actor, event, detail, created_at_ms) VALUES ($1, $2, $3, $4, $5)", &[&account_id, &actor, &event, detail, &now_ms]).await.map(|_| ())
    }

    pub async fn list_audit(&self, account_id: i64, limit: i64) -> Result<Vec<Row>, String> {
        self.query("SELECT audit_id, actor, event, detail, created_at_ms FROM audit_log WHERE account_id = $1 ORDER BY audit_id DESC LIMIT $2", &[&account_id, &limit]).await
    }

    pub async fn read_decision_counts(
        &self,
        account_id: i64,
        since_ms: i64,
    ) -> Result<Row, String> {
        self.query_one(
            "SELECT count(*) FILTER (WHERE decision = 'allow') AS passed, count(*) FILTER (WHERE decision = 'block') AS blocked, count(*) FILTER (WHERE decision IN ('pending', 'scoring')) AS pending, (avg(decided_at_ms - created_at_ms) FILTER (WHERE decided_by LIKE 'operator:%'))::double precision AS average_wait_ms, count(*) FILTER (WHERE is_sampled_for_review AND sample_verdict IS NOT NULL) AS samples_reviewed, count(*) FILTER (WHERE sample_verdict = 'block' OR (sample_verdict = 'approve' AND decision = 'block')) AS samples_flagged FROM actions WHERE account_id = $1 AND created_at_ms > $2 AND is_decoy = false",
            &[&account_id, &since_ms],
        )
        .await
    }

    pub async fn count_pending_since(&self, account_id: i64, since_ms: i64) -> Result<i64, String> {
        let row = self.query_one("SELECT count(*) AS created FROM actions WHERE account_id = $1 AND decision = 'pending' AND created_at_ms > $2 AND is_decoy = false", &[&account_id, &since_ms]).await?;
        Ok(row.get("created"))
    }

    pub async fn list_account_ids(&self) -> Result<Vec<i64>, String> {
        let rows = self
            .query(
                "SELECT account_id FROM accounts WHERE is_shredded = false ORDER BY account_id",
                &[],
            )
            .await?;
        Ok(rows.iter().map(|row| row.get("account_id")).collect())
    }

    // *SECURITY*  -  Crypto-shredding drops the only copy of the wrapped data key; every sealed blob of the account becomes unreadable.
    pub async fn shred_account(&self, account_id: i64, now_ms: i64) -> Result<(), String> {
        self.execute(
            "UPDATE accounts SET wrapped_data_key = NULL, is_shredded = true WHERE account_id = $1",
            &[&account_id],
        )
        .await?;
        self.execute("UPDATE api_tokens SET revoked_at_ms = $2 WHERE account_id = $1 AND revoked_at_ms IS NULL", &[&account_id, &now_ms]).await?;
        Ok(())
    }

    // A pending human key: the owner creates the slot with only the token's hash. The raw token never reaches
    // the server from the owner and is never stored; the claim carries it in the signed message and the server hashes it.
    pub async fn insert_pending_key(
        &self,
        account_id: i64,
        operator_name: &str,
        token_hash: &str,
        expires_at_ms: i64,
        now_ms: i64,
    ) -> Result<i64, String> {
        let row = self.query_one("INSERT INTO pending_keys (account_id, operator_name, token_hash, expires_at_ms, created_at_ms) VALUES ($1, $2, $3, $4, $5) RETURNING pending_key_id", &[&account_id, &operator_name, &token_hash, &expires_at_ms, &now_ms]).await?;
        Ok(row.get("pending_key_id"))
    }

    pub async fn find_pending_key_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<PendingKeyRecord>, String> {
        let row = self.query_optional("SELECT pending_key_id, account_id, operator_name, expires_at_ms, created_at_ms, resolved_at_ms FROM pending_keys WHERE token_hash = $1", &[&token_hash]).await?;
        Ok(row.map(|found| PendingKeyRecord {
            pending_key_id: found.get("pending_key_id"),
            account_id: found.get("account_id"),
            operator_name: found.get("operator_name"),
            expires_at_ms: found.get("expires_at_ms"),
            created_at_ms: found.get("created_at_ms"),
            resolved_at_ms: found.get("resolved_at_ms"),
        }))
    }

    pub async fn list_pending_keys(
        &self,
        account_id: i64,
    ) -> Result<Vec<PendingKeyRecord>, String> {
        let rows = self.query("SELECT pending_key_id, account_id, operator_name, expires_at_ms, created_at_ms, resolved_at_ms FROM pending_keys WHERE account_id = $1 ORDER BY pending_key_id DESC", &[&account_id]).await?;
        Ok(rows
            .iter()
            .map(|found| PendingKeyRecord {
                pending_key_id: found.get("pending_key_id"),
                account_id: found.get("account_id"),
                operator_name: found.get("operator_name"),
                expires_at_ms: found.get("expires_at_ms"),
                created_at_ms: found.get("created_at_ms"),
                resolved_at_ms: found.get("resolved_at_ms"),
            })
            .collect())
    }

    pub async fn list_key_claims(
        &self,
        pending_key_id: i64,
    ) -> Result<Vec<KeyClaimRecord>, String> {
        let rows = self.query("SELECT key_claim_id, key_type, public_key, kid, fingerprint, claimed_at_ms, quarantined FROM key_claims WHERE pending_key_id = $1 ORDER BY key_claim_id", &[&pending_key_id]).await?;
        Ok(rows
            .iter()
            .map(|found| KeyClaimRecord {
                key_claim_id: found.get("key_claim_id"),
                key_type: found.get("key_type"),
                public_key: found.get("public_key"),
                kid: found.get("kid"),
                fingerprint: found.get("fingerprint"),
                claimed_at_ms: found.get("claimed_at_ms"),
                quarantined: found.get("quarantined"),
            })
            .collect())
    }

    // *SECURITY*  -  One active claim per slot. The slot row is locked, so two simultaneous claims cannot both be first;
    // a claim with a different key is quarantined and the owner is alerted through list_pending_keys. A repeated claim with
    // the same key keeps the state its first claim got: a quarantined key stays quarantined however often it retries.
    pub async fn insert_key_claim(&self, claim: &NewKeyClaim<'_>) -> Result<bool, String> {
        let pending_key_id = claim.pending_key_id;
        let kid = claim.kid;
        let mut transaction_client = Database::open_client(&self.url).await?;
        let transaction = transaction_client
            .transaction()
            .await
            .map_err(describe_database_error)?;
        let slot = transaction.query_opt("SELECT pending_key_id FROM pending_keys WHERE pending_key_id = $1 AND resolved_at_ms IS NULL FOR UPDATE", &[&pending_key_id]).await.map_err(describe_database_error)?;
        if slot.is_none() {
            let _ = transaction.rollback().await;
            return Err("this pending key is already resolved".to_string());
        }
        let existing_parameters: [&(dyn tokio_postgres::types::ToSql + Sync); 2] =
            [&pending_key_id, &kid];
        let existing = transaction.query_opt("SELECT quarantined FROM key_claims WHERE pending_key_id = $1 AND kid = $2 ORDER BY key_claim_id LIMIT 1", &existing_parameters).await.map_err(describe_database_error)?;
        if let Some(existing) = existing {
            transaction
                .commit()
                .await
                .map_err(describe_database_error)?;
            return Ok(existing.get("quarantined"));
        }
        let active = transaction.query_opt("SELECT key_claim_id FROM key_claims WHERE pending_key_id = $1 AND quarantined = false", &[&pending_key_id]).await.map_err(describe_database_error)?;
        let is_quarantined = active.is_some();
        let insert_parameters: [&(dyn tokio_postgres::types::ToSql + Sync); 8] = [
            &pending_key_id,
            &claim.key_type,
            &claim.public_key,
            &claim.kid,
            &claim.fingerprint,
            &claim.signature,
            &claim.claimed_at_ms,
            &is_quarantined,
        ];
        transaction.execute("INSERT INTO key_claims (pending_key_id, key_type, public_key, kid, fingerprint, signature, claimed_at_ms, quarantined) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)", &insert_parameters).await.map_err(describe_database_error)?;
        transaction
            .commit()
            .await
            .map_err(describe_database_error)?;
        Ok(is_quarantined)
    }

    // *SECURITY*  -  Resolving a slot keeps the enrolled keys in step with it, in the same transaction: accepting names one
    // exact claim by its kid and enrolls only that key; rejecting or resetting the slot enrolls none of its keys. Enrolled
    // or not, a key grants nothing until the owner names it in the signed policy file.
    pub async fn resolve_pending_key(
        &self,
        account_id: i64,
        pending_key_id: i64,
        resolution: &str,
        accepted_kid: Option<&str>,
        now_ms: i64,
    ) -> Result<bool, String> {
        let mut transaction_client = Database::open_client(&self.url).await?;
        let transaction = transaction_client
            .transaction()
            .await
            .map_err(describe_database_error)?;
        // *SECURITY*  -  The slot is locked first, and only this account's open slot is touched: an unknown, foreign or
        // already resolved slot rolls back with every claim on it unchanged.
        let slot = transaction.query_opt("SELECT pending_key_id FROM pending_keys WHERE account_id = $1 AND pending_key_id = $2 AND resolved_at_ms IS NULL FOR UPDATE", &[&account_id, &pending_key_id]).await.map_err(describe_database_error)?;
        if slot.is_none() {
            transaction
                .rollback()
                .await
                .map_err(describe_database_error)?;
            return Ok(false);
        }
        if let Some(kid) = accepted_kid {
            let chosen = transaction.execute("UPDATE key_claims SET quarantined = false WHERE pending_key_id = $1 AND kid = $2", &[&pending_key_id, &kid]).await.map_err(describe_database_error)?;
            if chosen == 0 {
                transaction
                    .rollback()
                    .await
                    .map_err(describe_database_error)?;
                return Ok(false);
            }
            transaction.execute("UPDATE key_claims SET quarantined = true WHERE pending_key_id = $1 AND kid <> $2", &[&pending_key_id, &kid]).await.map_err(describe_database_error)?;
        }
        let slot_operator = "(SELECT o.operator_id FROM operators o JOIN pending_keys p ON p.account_id = o.account_id AND p.operator_name = o.name WHERE p.pending_key_id = $1)";
        let keeps_active_claim = resolution == "accepted" || resolution == "accepted_claim";
        let unenroll = if keeps_active_claim {
            "AND c.quarantined = true"
        } else {
            ""
        };
        transaction.execute(&format!("DELETE FROM operator_keys k USING key_claims c WHERE c.pending_key_id = $1 AND k.operator_id = {slot_operator} AND k.public_key = c.public_key {unenroll}"), &[&pending_key_id]).await.map_err(describe_database_error)?;
        if keeps_active_claim {
            transaction.execute(&format!("INSERT INTO operator_keys (operator_id, key_type, public_key, created_at_ms) SELECT {slot_operator}, c.key_type, c.public_key, $2 FROM key_claims c WHERE c.pending_key_id = $1 AND c.quarantined = false AND {slot_operator} IS NOT NULL ON CONFLICT (operator_id, public_key) DO NOTHING"), &[&pending_key_id, &now_ms]).await.map_err(describe_database_error)?;
        }
        let resolve_parameters: [&(dyn tokio_postgres::types::ToSql + Sync); 4] =
            [&account_id, &pending_key_id, &now_ms, &resolution];
        let changed = transaction.execute("UPDATE pending_keys SET resolved_at_ms = $3, resolution = $4 WHERE account_id = $1 AND pending_key_id = $2 AND resolved_at_ms IS NULL", &resolve_parameters).await.map_err(describe_database_error)?;
        if changed != 1 {
            transaction
                .rollback()
                .await
                .map_err(describe_database_error)?;
            return Ok(false);
        }
        transaction
            .commit()
            .await
            .map_err(describe_database_error)?;
        Ok(true)
    }
}

fn read_action_row(row: &Row) -> ActionRecord {
    ActionRecord {
        action_id: row.get("action_id"),
        account_id: row.get("account_id"),
        sha256: row.get("sha256"),
        nonce: row.get("nonce"),
        tool_name: row.get("tool_name"),
        body: row.get("body"),
        body_is_sealed: row.get("body_is_sealed"),
        score_pattern: row.get("score_pattern"),
        score_risk: row.get("score_risk"),
        risk_level: row.get("risk_level"),
        decision: row.get("decision"),
        decided_by: row.get("decided_by"),
        assigned_operator_id: row.get("assigned_operator_id"),
        is_in_shared_queue: row.get("is_in_shared_queue"),
        review_deadline_ms: row.get("review_deadline_ms"),
        delayed_until_ms: row.get("delayed_until_ms"),
        approval_expires_at_s: row.get("approval_expires_at_s"),
        redeemed_at_ms: row.get("redeemed_at_ms"),
        is_sampled_for_review: row.get("is_sampled_for_review"),
        sample_verdict: row.get("sample_verdict"),
        created_at_ms: row.get("created_at_ms"),
        decided_at_ms: row.get("decided_at_ms"),
        token_id: row.get("token_id"),
        session_id: row.get("session_id"),
        is_decoy: row.get("is_decoy"),
        decoy_outcome: row.get("decoy_outcome"),
        approval_kid: row.get("approval_kid"),
        approval_signature: row.get("approval_signature"),
        summary: row.get("summary"),
        summary_is_sealed: row.get("summary_is_sealed"),
        summary_state: row.get("summary_state"),
        executor_kid: row.get("executor_kid"),
        actor_id: row.get("actor_id"),
        executor_id: row.get("executor_id"),
    }
}

fn read_example_row(row: &Row) -> ExampleRecord {
    ExampleRecord {
        example_id: row.get("example_id"),
        actor_id: row.get("actor_id"),
        label: row.get("label"),
        tool_name: row.get("tool_name"),
        body: row.get("body"),
        body_is_sealed: row.get("body_is_sealed"),
        source_action_id: row.get("source_action_id"),
        corrects_example_id: row.get("corrects_example_id"),
        created_by: row.get("created_by"),
        created_at_ms: row.get("created_at_ms"),
    }
}

fn unwrap_data_key(
    master_key: &SymmetricKey,
    wrapped: &[u8],
    account_id: i64,
) -> Result<SymmetricKey, String> {
    let data_key = open(
        master_key,
        wrapped,
        &compose_associated_data(PURPOSE_DATA_KEY, account_id),
    )
    .map_err(|error| format!("account {account_id} data key: {error}"))?;
    data_key
        .try_into()
        .map_err(|_| format!("account {account_id} data key has the wrong length"))
}

pub fn read_stored_text(
    account: &Account,
    stored: &[u8],
    is_sealed: bool,
) -> Result<String, String> {
    let plaintext = match (is_sealed, account.data_key) {
        (false, _) => stored.to_vec(),
        (true, Some(data_key)) => open(
            &data_key,
            stored,
            &compose_associated_data(PURPOSE_BODY, account.account_id),
        )?,
        (true, None) => {
            return Err(format!(
                "account {} has no data key; its sealed data is unreadable",
                account.account_id
            ));
        }
    };
    String::from_utf8(plaintext).map_err(|_| "stored text is not UTF-8".to_string())
}

pub fn prepare_stored_text(account: &Account, plaintext: &[u8]) -> (Vec<u8>, bool) {
    match account.data_key {
        Some(data_key) => (
            crate::crypto::seal(
                &data_key,
                plaintext,
                &compose_associated_data(PURPOSE_BODY, account.account_id),
            ),
            true,
        ),
        None => (plaintext.to_vec(), false),
    }
}
