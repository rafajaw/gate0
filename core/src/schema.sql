-- gate0 schema: the whole database, created from scratch. There are no migrations: nothing here alters a table that
-- exists, and the file is applied once per content hash under an advisory lock. A new column is a new CREATE TABLE.

CREATE TABLE IF NOT EXISTS accounts (
    account_id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    policy JSONB NOT NULL,
    wrapped_data_key BYTEA,
    is_shredded BOOLEAN NOT NULL DEFAULT false,
    owner_public_key TEXT,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS signing_keys (
    kid TEXT PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts,
    key_type TEXT NOT NULL,
    public_key BYTEA NOT NULL,
    secret_key BYTEA NOT NULL,
    secret_key_is_sealed BOOLEAN NOT NULL,
    created_at_ms BIGINT NOT NULL,
    retired_at_ms BIGINT
);

-- Executor keys are the action credential. The key material is unique across the whole server, so an admin or
-- operator cannot reuse it in another account; an executor has at most one active key per account. A retired key stays
-- in the table for history and is refused by the action path.
CREATE TABLE IF NOT EXISTS executor_keys (
    kid TEXT PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts,
    actor_id TEXT NOT NULL,
    executor_id TEXT NOT NULL,
    key_type TEXT NOT NULL,
    public_key TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    retired_at_ms BIGINT,
    -- An admin's retirement is an emergency stop: no policy reload brings the key back. A key retired only because the
    -- signed file no longer names it comes back when a file names it again.
    retired_by_admin BOOLEAN NOT NULL,
    UNIQUE (key_type, public_key)
);
CREATE UNIQUE INDEX IF NOT EXISTS executor_keys_one_active_per_executor ON executor_keys (account_id, executor_id) WHERE retired_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS executor_keys_by_account ON executor_keys (account_id, actor_id);

CREATE TABLE IF NOT EXISTS operators (
    operator_id BIGSERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts,
    name TEXT NOT NULL,
    is_admin BOOLEAN NOT NULL,
    email TEXT,
    teams TEXT[] NOT NULL DEFAULT '{}',
    last_seen_at_ms BIGINT NOT NULL DEFAULT 0,
    created_at_ms BIGINT NOT NULL,
    UNIQUE (account_id, name)
);

-- One operator may use several devices (the web panel, the strip), each with its own key.
-- A human key is software Ed25519 or a Bitcoin wallet; for a wallet the material is the domain-separated hash of its
-- address, never the address. The type is always written, never defaulted.
CREATE TABLE IF NOT EXISTS operator_keys (
    key_id BIGSERIAL PRIMARY KEY,
    operator_id BIGINT NOT NULL REFERENCES operators,
    key_type TEXT NOT NULL,
    public_key TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    UNIQUE (operator_id, public_key)
);

-- A retired human key approves nothing from then on, whether or not the signed roster still lists it. An admin
-- may retire any rostered key, including their own; the owner's key is never retirable.
CREATE TABLE IF NOT EXISTS retired_operator_keys (
    retirement_id BIGSERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts,
    key_type TEXT NOT NULL,
    public_key TEXT NOT NULL,
    retired_by TEXT NOT NULL,
    retired_at_ms BIGINT NOT NULL,
    UNIQUE (account_id, key_type, public_key)
);

CREATE TABLE IF NOT EXISTS api_tokens (
    token_id BIGSERIAL PRIMARY KEY,
    token_hash BYTEA NOT NULL UNIQUE,
    account_id BIGINT NOT NULL REFERENCES accounts,
    operator_id BIGINT REFERENCES operators,
    scopes TEXT[] NOT NULL,
    label TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    revoked_at_ms BIGINT,
    expires_at_ms BIGINT
);

-- The unique (account_id, nonce) key is the nonce store: a nonce is never accepted twice for one account.
-- Sessions come from the submitting executor key and time, never from the request.
-- A decoy is a planted action that tests the operators; the core keeps the mark because every
-- actor and executor path must skip a marked action whichever edition is running.
CREATE TABLE IF NOT EXISTS actions (
    action_id BIGSERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts,
    sha256 TEXT NOT NULL,
    nonce TEXT NOT NULL,
    tool_name TEXT,
    body BYTEA NOT NULL,
    body_is_sealed BOOLEAN NOT NULL,
    score_pattern DOUBLE PRECISION,
    score_risk DOUBLE PRECISION,
    risk_level TEXT CHECK (risk_level IN ('low', 'medium', 'high')),
    decision TEXT NOT NULL CHECK (decision IN ('scoring', 'pending', 'delayed', 'allow', 'block')),
    decided_by TEXT,
    assigned_operator_id BIGINT REFERENCES operators,
    assigned_at_ms BIGINT,
    is_in_shared_queue BOOLEAN NOT NULL DEFAULT false,
    review_deadline_ms BIGINT,
    delayed_until_ms BIGINT,
    scored_text BYTEA,
    scored_text_is_sealed BOOLEAN NOT NULL DEFAULT false,
    approval_expires_at_s BIGINT,
    approval_kid TEXT,
    approval_signature TEXT,
    redeemed_at_ms BIGINT,
    is_sampled_for_review BOOLEAN NOT NULL DEFAULT false,
    sample_verdict TEXT,
    is_decoy BOOLEAN NOT NULL DEFAULT false,
    decoy_outcome TEXT CHECK (decoy_outcome IN ('caught', 'missed', 'timed_out')),
    summary BYTEA,
    summary_is_sealed BOOLEAN NOT NULL DEFAULT false,
    summary_state TEXT CHECK (summary_state IN ('writing', 'done', 'failed', 'off')),
    push_sent_at_ms BIGINT,
    fingerprint TEXT,
    token_id BIGINT REFERENCES api_tokens,
    session_id BIGINT,
    executor_kid TEXT,
    actor_id TEXT,
    executor_id TEXT,
    created_at_ms BIGINT NOT NULL,
    decided_at_ms BIGINT,
    UNIQUE (account_id, nonce)
);
CREATE SEQUENCE IF NOT EXISTS gate0_session_ids;
CREATE INDEX IF NOT EXISTS actions_by_account_and_decision ON actions (account_id, decision);
CREATE INDEX IF NOT EXISTS actions_by_account_and_time ON actions (account_id, created_at_ms);
CREATE INDEX IF NOT EXISTS actions_by_token_and_time ON actions (token_id, created_at_ms);
CREATE INDEX IF NOT EXISTS actions_by_executor_and_time ON actions (executor_kid, created_at_ms);
CREATE INDEX IF NOT EXISTS actions_by_session ON actions (account_id, session_id, action_id);

-- An example belongs to the actor whose action produced it or to the actor named on import; one actor's decisions never
-- teach another. The tool and the fingerprint let the scorer show the closest examples.
CREATE TABLE IF NOT EXISTS examples (
    example_id BIGSERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts,
    actor_id TEXT,
    label TEXT NOT NULL CHECK (label IN ('approved', 'blocked')),
    tool_name TEXT,
    fingerprint TEXT,
    body BYTEA NOT NULL,
    body_is_sealed BOOLEAN NOT NULL,
    source_action_id BIGINT REFERENCES actions,
    corrects_example_id BIGINT REFERENCES examples,
    created_by TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS examples_by_account_and_label ON examples (account_id, label, created_at_ms);
CREATE INDEX IF NOT EXISTS examples_by_fingerprint ON examples (account_id, fingerprint);
CREATE INDEX IF NOT EXISTS examples_by_actor_and_label ON examples (account_id, actor_id, label, created_at_ms);

CREATE TABLE IF NOT EXISTS verdicts (
    verdict_id BIGSERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts,
    action_id BIGINT NOT NULL REFERENCES actions,
    operator_id BIGINT NOT NULL REFERENCES operators,
    verdict TEXT NOT NULL CHECK (verdict IN ('approve', 'block')),
    kind TEXT NOT NULL CHECK (kind IN ('decision', 'flip', 'sample')),
    decision_ms BIGINT,
    created_at_ms BIGINT NOT NULL
);

-- A quorum vote on a pending action. The latest vote of each operator counts; the action stays pending until one side
-- reaches its threshold (approvals_required or blocks_required, from the signed policy file).
-- Every vote is kept with its proof: an approval carries the operator's key id and signature over the action's approval
-- line, which the executor receives and verifies itself. A person signs only approvals, never a block.
CREATE TABLE IF NOT EXISTS action_votes (
    vote_id BIGSERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts,
    action_id BIGINT NOT NULL REFERENCES actions,
    operator_id BIGINT NOT NULL REFERENCES operators,
    verdict TEXT NOT NULL CHECK (verdict IN ('approve', 'block')),
    approval_kid TEXT,
    approval_signature TEXT,
    created_at_ms BIGINT NOT NULL,
    CHECK (verdict = 'block' OR (approval_kid IS NOT NULL AND approval_signature IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS action_votes_by_action ON action_votes (account_id, action_id, operator_id, created_at_ms);

CREATE TABLE IF NOT EXISTS policy_changes (
    change_id BIGSERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts,
    changed_by TEXT NOT NULL,
    old_policy JSONB NOT NULL,
    new_policy JSONB NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    audit_id BIGSERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts,
    actor TEXT NOT NULL,
    event TEXT NOT NULL,
    detail JSONB NOT NULL,
    created_at_ms BIGINT NOT NULL
);

-- Web Push: the server's VAPID key and each operator device's subscription.
CREATE TABLE IF NOT EXISTS server_keys (
    name TEXT PRIMARY KEY,
    secret BYTEA NOT NULL,
    is_sealed BOOLEAN NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
    subscription_id BIGSERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts,
    operator_id BIGINT NOT NULL REFERENCES operators,
    endpoint TEXT NOT NULL UNIQUE,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

-- Examples, verdicts, policy changes, votes and the audit log are append-only: a correction is a new row.
CREATE OR REPLACE FUNCTION gate0_reject_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'gate0: table % is append-only', TG_TABLE_NAME;
END;
$$;

CREATE OR REPLACE TRIGGER examples_append_only BEFORE UPDATE OR DELETE ON examples FOR EACH ROW EXECUTE FUNCTION gate0_reject_change();
CREATE OR REPLACE TRIGGER verdicts_append_only BEFORE UPDATE OR DELETE ON verdicts FOR EACH ROW EXECUTE FUNCTION gate0_reject_change();
CREATE OR REPLACE TRIGGER action_votes_append_only BEFORE UPDATE OR DELETE ON action_votes FOR EACH ROW EXECUTE FUNCTION gate0_reject_change();
CREATE OR REPLACE TRIGGER policy_changes_append_only BEFORE UPDATE OR DELETE ON policy_changes FOR EACH ROW EXECUTE FUNCTION gate0_reject_change();
CREATE OR REPLACE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION gate0_reject_change();

-- Every signed policy file the server accepted, with the key that signed it. A version is accepted once, with
-- one hash, and only the highest one may load again, so an older signed file never comes back.
CREATE TABLE IF NOT EXISTS accepted_policy_files (
    account_id BIGINT NOT NULL REFERENCES accounts,
    version BIGINT NOT NULL,
    sha256 TEXT NOT NULL,
    signer TEXT NOT NULL,
    owner TEXT NOT NULL,
    accepted_at_ms BIGINT NOT NULL,
    PRIMARY KEY (account_id, version)
);
CREATE OR REPLACE TRIGGER accepted_policy_files_append_only BEFORE UPDATE OR DELETE ON accepted_policy_files FOR EACH ROW EXECUTE FUNCTION gate0_reject_change();

-- Pending human keys: the owner creates a slot with only the token's hash; the operator's client
-- claims it with a signed enrollment message; the owner finalizes the signed policy file. The server never stores
-- or logs the raw token, and a claim row is staging only: it grants nothing until the owner-signed file names it.
CREATE TABLE IF NOT EXISTS pending_keys (
    pending_key_id BIGSERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts,
    operator_name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at_ms BIGINT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    resolved_at_ms BIGINT,
    resolution TEXT
);

CREATE TABLE IF NOT EXISTS key_claims (
    key_claim_id BIGSERIAL PRIMARY KEY,
    pending_key_id BIGINT NOT NULL REFERENCES pending_keys,
    key_type TEXT NOT NULL,
    public_key TEXT NOT NULL,
    kid TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    signature TEXT NOT NULL,
    claimed_at_ms BIGINT NOT NULL,
    quarantined BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS pending_keys_by_account ON pending_keys (account_id, created_at_ms);
CREATE INDEX IF NOT EXISTS key_claims_by_pending_key ON key_claims (pending_key_id, key_claim_id);
