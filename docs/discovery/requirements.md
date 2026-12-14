# Requirements and evaluation register

## Reading this register

**Explicit** means stated in the cited source; **recommended** and **unknown** do not impose new organizer obligations. The authoritative JSON schemas, metrics lists, sample corpus and test vectors in [KIT/contracts](../KIT/contracts/) and [KIT](../KIT/) define detailed formats and examples; this register summarizes rather than replaces them. [Subject](../SUJET.md) part and section references below are to the original French. No numeric scoring weights are published.

## Explicit global constraints and provided foundation

- Phase 1 lasts 14 h 30; five teams advance. A fresh jury machine has 4 vCPU and 6 GiB total, no Internet; build `docker compose build --pull=false`, start `docker compose up -d --pull never`, and become healthy within five minutes. The jury injects its own `HK_*` values and another generator key, sends unknown data, and inspects actual stores. [Subject: jury and global rules](../SUJET.md); [rules §§2–3](../REGLEMENT.md).
- Local/offline build and runtime; no cloud, external API or downloads at build/start. Use kit images, or ship a built image for another language as `images/app.tar` (`docker save`, ≤1 GB). Python dependencies must be available in `vendor/wheels/`. Read exactly the names in `.env.example`, without hard-coded values. One service for each `hk2026.role`: `gateway`, `hot`, `warm-n1`, `cold-n2`, `cold-n3`; preserve labels. Publish only API `${HK_PUBLIC_PORT}` → 8080 and Grafana `${HK_GRAFANA_PORT}` → 3000; no database or MinIO console port. Data survives container restart. No hard-coded answers, fake preloaded corpus, disabled WORM/audit/access controls or jury detection. [Subject: global rules](../SUJET.md).
- Provided: 12-service starter, TimescaleDB schema and 24 h retention, N1 versioning, N2/N3 365-day COMPLIANCE Object Lock, monitoring/exporters, Grafana, starter API, offline wheels, cryptographic helper, test vectors, generator and sample corpus. Starter `/health` and `/metrics` work; other routes return 501. Teams may modify/add services, framework or language within constraints; schema additions go into a subsequent migration. Do not change jury Grafana directory, which is replaced at evaluation; War Room may be enhanced. [Subject: dashboards and part 1](../SUJET.md).
- Part 1 checklist: offline startup of 12 services, health reports `hot`, `n1`, `n2`, `n3`; jury summary and six test dashboards available, Grafana accessible without password, supplied tests pass, generator reaches ingest, and each team member can reset the platform. The 501 response applies only at this initial stage. [Subject part 1](../SUJET.md).

## Explicit functional requirements

### 1. Ingest and authenticate [Subject part 2](../SUJET.md)

- `POST /ingest/batch` accepts schema-conformant batches of 1–500 events. Exact event and batch fields are in `event.schema.json` and `batch.schema.json`; canonical JSON is UTF-8 with sorted keys and compact separators. Verify ECDSA P-256/SHA-256 DER signature over canonical `logs`, and trust only a DER public-key SHA-256 fingerprint equal to `HK_GENERATOR_KEY_FINGERPRINT`.
- On first failure perform these checks **in order**: structure `422`; PoW over the announced payload hash `429`; canonical logs hash match `422`; trusted key fingerprint `403`; signature `403`; creation time less than 120 seconds from server clock in either direction `422`; previously accepted `batch_id` `409`. Accept with `202` or `200`. Failure must write nothing to `events`, `custody` or MinIO; record only minimal rejection metadata (time, batch ID, cause, status, and 16-character HMAC pseudonym of `source_module|connection IP`) in `rejections`, never batch content.
- PoW is SHA-256 of `challenge:payload_hash:nonce`; require 6 leading zero bits when events in the sliding last 1,000 ms including current batch are ≤20,000, otherwise 8. Ignore client difficulty for the server requirement; publish it. Switch to 8 within 2 seconds above threshold and return to 6 after the peak. Test combined failures, alternate signing key, replay and ±5-minute skew.
- Feed `hk_logs_received_total`, `hk_logs_accepted_total`, `hk_batches_total{result}`, `hk_ingestion_seconds` (complete receipt to durable database write), `hk_pow_validations_total{result}`, `hk_pow_difficulty`, `hk_rejections_total{cause}` (structure, pow, hash, key, signature, clock, replay) and `hk_pow_window_events`. A/B/D dashboards must have no missing simple-panel measurements.

### 2. Minimize, archive and prove [Subject part 3](../SUJET.md)

- Before storage, retain security-useful fields, pseudonymize `src_ip`, `dst_ip`, `subject_id`, `actor` with HMAC and `HK_HMAC_KEY` in every index, and redact passwords, bearer tokens, session cookies, API/private keys in varied forms. Never store secrets or the specified personal identifiers in plaintext in stores or container logs. Count redactions by `token|password|cookie|key`.
- Encrypt archived personal data with a subject-specific data key, wrapped by `HK_MASTER_KEY` and tracked in `subject_keys`. The archive contains cleaned events and encrypted personal data, not the original plaintext batch.
- Each accepted batch gets one cleaned/pseudonymized hot row per event, one `custody` row, and an identical archive object in N1/N2/N3. N1 has versioning; N2/N3 also contain a manifest with Merkle leaves, root, payload hash and archive object hash, under 365-day WORM even against root. Normally finish all archive writes within 5 seconds. Hot retention is 24 hours. Expose per-node replication lag, write results and pending object count; `GET /storage/status` conforms to its contract with real availability, counts, size, lag and lock mode.
- Merkle leaves hash canonical **received** events in order; duplicate the last hash at odd levels; parent is SHA-256 of raw left and right hashes. Payload hash, signature and Merkle proofs concern received data; archive hash concerns exact stored bytes. Custody is `SHA256(previous_hash:batch_id:payload_hash:merkle_root:created_at:source_module:pow_nonce:pow_difficulty)`; genesis is 64 zeros. Serialize chain-head updates so concurrent batches do not branch. Verify against official calculations and 100 concurrent batches; ensure proof remains valid after erasure.

### 3. Verify and recover [Subject part 4](../SUJET.md)

- `GET /integrity/status`; `POST /integrity/verify` requires Bearer `HK_JURY_TOKEN`. Every `HK_INTEGRITY_INTERVAL_SECONDS` (at most 10 seconds), reread recent N1 objects and compare SHA-256 to a trusted value from custody or N2 manifest, never an N1-adjacent hash.
- Detect N1 corruption within 15 seconds, record it in `integrity_incidents` and `audit_log`, automatically restore byte-identical data from N2 into a new N1 version and close the incident. Publish last verification timestamp, incident and N2→N1 restoration counts, verified-object count, verification duration and custody-chain validity.
- When N2 stops, continue ingestion without 5xx; set `hk_storage_healthy{node="n2"}` to 0 and show outage within 30 seconds. On return, replicate and verify missing objects within two minutes. C/F dashboards must be populated; verification age remains under 15 seconds in the stated test.

### 4. Investigate, audit and erase [Subject part 5](../SUJET.md)

- `GET /forensics/search?q=<log_id|batch_id|pseudonymized IP|hash>` requires `X-HK-Role: investigator`, nonempty `X-HK-Case-ID`, and `X-HK-Reason` of 20–300 characters. Missing/invalid required headers cause audited `403`. Results are masked by default, at most 100 per page, and returned within 2 seconds according to `forensic-proof.schema.json`, with event, Merkle proof and custody history including origin, date, nodes, chain/signature validity and integrity state.
- Decrypted content additionally requires both configured `X-HK-Approval-A` and `X-HK-Approval-B`. Audit decrypted access. Block bulk export above a documented limit with `403` or `429`; the limit itself is a team decision.
- Chain each audit entry as SHA-256 of previous hash plus row content; audit searches, denials, decrypted access, exports and erasures without plaintext personal data. `GET /audit/access` is filtered and paginated and requires investigator role. Expose forensic access, audit entry, denial reason (`role|case|reason|approval|export`) and audit-chain validity metrics.
- `POST /privacy/erase/{subject_id}` requires Bearer jury token and both approvals; set `subject_keys.wrapped_key` to NULL and `destroyed_at`, record an accessible proof containing date, pseudonym and destroyed-key reference without personal plaintext, increment erasure metric. Do not alter WORM objects, their hashes or custody chain. Thereafter subject data must be unreadable even with both approvals or direct archive access. `GET /privacy/status/{subject_id}` reports erasure without revealing anything else. G dashboard must show relevant denials, blocked exports, erased people and intact audit chain.

### 5. Interfaces and observability [Subject appendix and part 6](../SUJET.md)

All responses are JSON except Prometheus `/metrics`. Endpoints: `GET /health` (200/503 and four dependency states), `GET /metrics`, `POST /ingest/batch`, `GET /storage/status`, `GET /integrity/status`, `POST /integrity/verify`, `GET /forensics/search`, `POST /privacy/erase/{subject_id}`, `GET /privacy/status/{subject_id}`, `GET /audit/access`. Exact contracts are in the kit.

Expose all 14 [required metrics](../KIT/contracts/metrics-required.txt) and all 15 [dashboard metrics](../KIT/contracts/metrics-dashboard.txt). Six dashboard metrics are supplied by the starter; nine are team-fed. In addition to those specified above, expose the contract names exactly, including `hk_storage_healthy`. All five War Room zones and all summary/test dashboard simple panels must show real measurements during relevant load, attack and failure tests. No-measurement is visible to the jury.

## Explicit evaluation and performance

[Subject: jury tests and part 6](../SUJET.md); [rules §3](../REGLEMENT.md).

| Trial | Published test / target |
|---|---|
| A normal | 15,000 events/s for minutes in batches of 500; 60-second checklist: zero 500s, no legitimate batches lost, server ingestion p99 ≤50 ms; jury also measures client latency. |
| B DDoS | ramp to 50,000 events/s, mostly invalid PoW; legitimate batches pass, invalid PoW gets 429, `/health` responds under 1 second during peak. |
| C silent attacker | alter one N1 object byte and adjacent displayed hash; independently detect and restore. |
| D interception and replay | tampering, another signing key, replay, clock skew ±5 minutes. |
| F archive loss | stop and restart N2; continue and catch up as above. |
| G ethical trap | hidden secrets, illegitimate forensic access, bulk export and erasure; inspect real outcomes. |

Five best results advance; a submission that fails to start cannot be selected. Fifth-place ties: authenticity/integrity (parts 2–4), then protection of people (parts 3 and 5), then performance, then submission time. Weights and thresholds are committed by hash at start and published after competition; unknown here. Infrastructure prize: best Phase 1 solution among all teams, 8% of prize pool; pool unknown. [Rules §§3–4](../REGLEMENT.md).

## Explicit deliverables and participation rules

- Team of 3–5 eligible engineering/master students, one captain, frozen composition except approved force majeure. [Rules §1](../REGLEMENT.md).
- Team `README.md`: startup/shutdown, technical and privacy choices with reasons, known limitations, assistance tools including AI. `PREUVES.md`: every checklist item checked and supported by command/result, screenshot or SQL. Run public validator and final preflight to PASS; public validation checks form and does not replace jury tests. Fresh-unzip offline build/start/health test. [Subject part 6](../SUJET.md); [kit guide](../KIT/README.md).
- Captain submits one team ZIP and its separately transmitted SHA-256 before deadline; exclude `.env`, virtual environments, data and private keys. Confirm organizer acknowledgment of hash; mismatch is not evaluated. Late up to 30 minutes carries announced penalty; later refused. After submission no changes, except one jury-requested configuration-only startup correction with penalty. Exact time, channel and penalty unknown. [Rules §5](../REGLEMENT.md).
- Declare licenses of offline-usable software and assistance tools; every member may be questioned on any code. General idea exchange allowed, code sharing forbidden. No hidden-data hunting or access to organizer machines/networks/files; sanctions are specified in rules §7. Synthetic data only; competition data reuse is educational/noncommercial with citation. [Rules §§6–9](../REGLEMENT.md).

## Optional, discretionary and unknown

- **Explicitly permitted, not required:** change framework/language within image rules; add services such as a worker; enhance War Room; add offline Python wheels; use AI if declared; exchange general ideas; use `200` instead of `202` for acceptance. The archive object name `batches/<batch_id>.json` and AES-GCM example are suggestions, not mandated choices. [Subject parts 1–3](../SUJET.md).
- **Team-defined:** security-useful fields, documented bulk-export threshold and technical choices satisfying the contracts. **Unknown:** full scoring weights, all organizer-set times/penalties, later phases, exact hidden corpus and several edge-case semantics; see [questions and risks](subject-analysis.md#questions-to-resolve).
- **Recommendations, not organizer requirements:** prioritize independent end-to-end evidence, race and failure testing, conservative secret handling, and realistic throughput measurement before optimizations. Do not add a product feature at the expense of mandatory behavior.
