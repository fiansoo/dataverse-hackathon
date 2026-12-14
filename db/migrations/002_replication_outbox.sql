-- Encrypted, cleaned archive bytes awaiting durable replication.
-- The outbox is written in the same transaction as events and custody.
CREATE TABLE IF NOT EXISTS replication_outbox (
    batch_id uuid PRIMARY KEY REFERENCES custody(batch_id),
    archive bytea NOT NULL,
    manifest bytea NOT NULL,
    object_hash text NOT NULL,
    completed jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_attempt_at timestamptz
);
