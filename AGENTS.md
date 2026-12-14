# AGENTS.md — HK 2026 Dataverse, Phase 1 "Chronique de confiance"

You are helping a 2-person team build a log ingestion API for a timed hackathon.
Deadline: today 20:00. Working beats clever. Small, tested steps only.

## Source of truth (read before coding, re-read when unsure)
- docs/SUJET.md: the full spec (routes, check order, status codes, metrics)
- docs/REGLEMENT.md: rules and what gets a team excluded
- docs/KIT/contracts/: JSON schemas and required metric lists
- docs/KIT/socle/api/app/hklib.py: verified crypto helpers. USE THEM, do not rewrite them.
- docs/KIT/test-vectors/ and docs/KIT/sample-corpus/: expected values. Your code must match them.
If this file and SUJET.md disagree, SUJET.md wins. Never invent a route, header, status code, metric name or env var: copy it from the spec.

## Hard limits (breaking these can disqualify us)
1. Fully offline. No network calls at runtime or build time. No pip install from the internet.
2. Python deps come ONLY from docs/KIT/socle/vendor/wheels (Dockerfile uses --no-index). If a package is not in that folder, you cannot use it. Ask the human instead.
3. Allowed images only: those in the kit (Python 3.12, TimescaleDB, MinIO, Prometheus, Grafana, cAdvisor, node-exporter, postgres-exporter, blackbox). Do not add services or images.
4. Do not remove or change the hk2026.role labels (gateway, hot, warm-n1, cold-n2, cold-n3).
5. Only the API (8080) and Grafana (3000) are published. Never expose the DB or MinIO ports.
6. Never modify the jury dashboards (monitoring/grafana/jury/).
7. Never write code that detects the jury, its corpus or its machine, or behaves differently for them.
8. Never log or store in clear: IPs, subject_id, actor, secrets, or the raw batch. This includes print/logging (the jury reads docker compose logs).
9. Machine budget: 4 vCPU, 6 GB RAM for everything. No heavy in-memory caches.
10. All config comes from env vars (HK_HMAC_KEY, HK_MASTER_KEY, HK_GENERATOR_KEY_FINGERPRINT, HK_JURY_TOKEN, HK_APPROVAL_A, HK_APPROVAL_B, HK_INTEGRITY_INTERVAL_SECONDS…). Never hardcode a key or token.

## Existing database
Tables already exist in docs/KIT/socle/db/migrations/001_socle.sql: events, custody, rejections, audit_log, integrity_incidents, subject_keys. Do not redesign them. If a change is truly needed, add a new numbered migration and tell the human.

## Team boundaries
- Person A (ingestion): app/ingest/: POST /ingest/batch, the 7 checks, PoW window, rejections, part 2 metrics.
- Person B (storage): app/storage/: cleaning, per-subject encryption, hot/N1/N2/N3 writes, Merkle, custody chain, /storage/status, part 3 metrics.
- Shared contract between them: store_batch(batch) in app/storage/__init__.py. Person A calls it after check 7 passes. Do not change its signature without both humans agreeing.
- main.py and docker-compose.yml have ONE owner each (agreed by the humans). If you need a change there, propose it to your human and don't make it.
- Stay inside your folder. Do not "fix" the other person's code.

## Spec facts you must not get wrong
- 7 checks in this exact order: structure (1–500 events) 422 → PoW on the ANNOUNCED payload_hash 429 → hash of canonical logs 422 → key fingerprint = HK_GENERATOR_KEY_FINGERPRINT 403 → ECDSA signature with that key 403 → created_at within ±120 s 422 → batch_id never accepted 409. Accepted = 202.
- The key inside the envelope is not trusted. Only the fingerprint from the env var counts.
- PoW difficulty: 6 bits while ≤ 20,000 events in a sliding 1000 ms window (current batch included), 8 bits above. Publish it in hk_pow_difficulty.
- A rejection writes ONLY one row in rejections (date, batch_id, cause, code, hklib.pseudonym of source_module|connection IP). Never the batch content.
- Merkle leaves and payload_hash are computed on the batch AS RECEIVED. The archived-object hash is computed on the exact bytes written to N1/N2/N3.
- Custody chain: one row per accepted batch, one batch at a time. The UNIQUE previous_hash constraint must never be hit by concurrent batches. First previous_hash = 64 zeros.
- Archived object = cleaned batch with personal data encrypted per subject, never the raw batch. Name: batches/<batch_id>.json. N1/N2/N3 writes done in < 5 s.
- Metric names and labels: copy them exactly from SUJET.md and docs/KIT/contracts/metrics-required.txt.

## How to work
1. Before coding, restate the feature in 3 lines and name how it will be checked (test vector, sample batch, expected status code). Wait for the human's OK.
2. Build the smallest working version first, then harden it.
3. After each change: docker compose build --pull=false && docker compose up -d --pull never, then send the sample corpus and confirm the expected codes.
4. Write tests for crypto and check-order logic against docs/KIT/test-vectors.
5. Keep commits small, with clear messages. Commit only on your own branch.
6. If you are unsure about a spec detail, quote the line from SUJET.md and ask. Do not guess.
7. Never give up a hard limit above for speed.
8. Never add yourself (or any AI assistant) as a co-author or contributor: no "Co-Authored-By" trailers, no "Generated with" lines, no AI attribution in commit messages, PR descriptions or code comments. Branch names must not mention claude, ai, gpt, copilot or any assistant (use names like feat/ingest-checks). AI usage is declared only in the README (see below).

## AI declaration
The README must list every AI assistant the team used (REGLEMENT §6). Keep that section up to date.
