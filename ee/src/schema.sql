-- Tables that only the Enterprise Edition uses. The core applies this file once per content hash, under its schema lock.

-- The decoys an account's admin wrote. With none, the starter set in decoys.json is used.
CREATE TABLE IF NOT EXISTS decoys (
    decoy_id BIGSERIAL PRIMARY KEY,
    account_id BIGINT NOT NULL REFERENCES accounts,
    body BYTEA NOT NULL,
    body_is_sealed BOOLEAN NOT NULL,
    created_by TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    retired_at_ms BIGINT
);
