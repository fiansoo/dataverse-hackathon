-- The custody link is inserted last, so that its lock is held as briefly as possible:
-- the outbox row now comes first and its foreign key is checked at commit.
ALTER TABLE replication_outbox
    ALTER CONSTRAINT replication_outbox_batch_id_fkey DEFERRABLE INITIALLY DEFERRED;
-- Ciphertext does not compress: do not spend database CPU trying.
ALTER TABLE replication_outbox ALTER COLUMN archive SET STORAGE EXTERNAL;

-- Mounting this folder hides the image's own tuning script, which leaves PostgreSQL on its
-- defaults. Sized for the 1536 MB of the hot container; applied by the restart that ends the
-- first start. Commits still wait for the disk (synchronous_commit stays on).
ALTER SYSTEM SET shared_buffers = '512MB';
ALTER SYSTEM SET effective_cache_size = '1GB';
ALTER SYSTEM SET wal_buffers = '16MB';
ALTER SYSTEM SET max_wal_size = '4GB';
-- One slow vacuum at a time, so that it does not use the CPU quota ingestion needs.
ALTER SYSTEM SET autovacuum_max_workers = 1;
ALTER SYSTEM SET autovacuum_vacuum_cost_delay = '10ms';
-- Automatic ANALYZE of the events table stalled ingestion for a second; a small sample is enough
-- for our equality searches.
ALTER SYSTEM SET default_statistics_target = 10;
-- Do not write each new 16 MB log file twice (zeros first): commits had to wait for it.
ALTER SYSTEM SET wal_init_zero = off;
