-- Every index on events is paid on every ingested row. Nothing reads these three: searches use
-- log_id, batch_id, the two pseudonymised IPs and leaf_hash. Recreate one here if a query needs it.
DROP INDEX IF EXISTS events_subject;
DROP INDEX IF EXISTS events_action;
DROP INDEX IF EXISTS events_event_type;
