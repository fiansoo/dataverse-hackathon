# Phase 1 subject analysis

## Source and scope

The requested `docs/source/` directory is empty. This analysis uses the complete available [Phase 1 subject](../SUJET.md), including its tables, text diagrams, six parts, checklists and API appendix, plus the [competition rules](../REGLEMENT.md), [introduction](../README.md), and referenced [kit guide](../KIT/README.md) and contracts. If a separate original document was intended, it has not been supplied; this analysis cannot verify material outside these sources. References below identify sections in those files. Phase 2 and later documents, jury weights, exact times and some organizational details are unknown.

## The subject in plain English

A public service needs logs that investigators can trust after an attack. Those logs can contain IP addresses, user identifiers and accidentally captured credentials. The challenge is to preserve evidence that cannot be silently changed while limiting access to personal information and allowing a person's archived personal data to become unreadable on request. This is an engineering exercise with synthetic data, not a request to build a general surveillance platform. [Subject: introduction and conclusion](../SUJET.md).

The team must extend the provided local infrastructure to receive signed batches, reject tampered, untrusted, stale, repeated or insufficiently worked batches in a prescribed order, clean and pseudonymize the records, and protect per-person archive data with individual encryption keys. It must keep a short-lived fast copy and three archives, establish independently verifiable proofs of origin and integrity, detect and automatically repair damage, support restricted forensic investigation, and destroy a person's key on an authorized erasure request. The immutable evidence and its hashes must survive that erasure. All of this must run offline for the jury, handle load and storage failure, and expose truthful operational evidence. [Subject: overview and parts 2–6](../SUJET.md).

The kit already supplies much of the infrastructure, common cryptographic calculations, generator, test data, contracts, dashboards and validation tools. The starter API has health and metrics endpoints; core routes remain to be implemented. Teams may modify the starter and use another framework or language within the stated rules. Development may use the Internet; builds, startup and jury operation must not depend on it. [Subject: global rules and part 1](../SUJET.md); [rules §2, §6](../REGLEMENT.md).

## People and value

- **Operational owner (explicit scenario):** a public service responsible for security logs and evidence. Value: more dependable, recoverable evidence without retaining readable personal information indefinitely.
- **Investigator (explicit role):** searches evidence with a case and reason; receives masked results and verifiable proofs, with two approvals required for decrypted content.
- **Data subject (explicit):** a person represented in logs who can benefit from restricted access and authorized crypto-erasure. The subject does not necessarily operate the system; the request channel is unspecified.
- **Security and operations personnel (inferred):** monitor health, attacks, replication and recovery. Dashboards and audit records give them observable evidence of failures and actions.
- **Approvers (explicit credentials, human process unspecified):** provide two distinct configured approvals for decrypted access and erasure.
- **Organizers and jury (explicit):** supply the kit, hidden tests and evaluation environment, and independently verify actual behavior. The team captain is the official liaison.

Business value is inferred from the stated scenario: reduced risk of unreliable evidence, accidental secret disclosure and excessive personal-data exposure; improved continuity during archive failure; and faster, accountable investigations. The subject does not quantify financial returns or certify legal compliance.

## What the jury expects to see

A working, reproducible offline submission, not just a presentation or an API claiming success. On a fresh resource-constrained machine, the jury builds and starts it, sends unknown signed batches, performs real attacks and container failures, checks dashboards, and directly inspects the database and three stores. The six published trials cover normal load, DDoS, silent tampering, man-in-the-middle/replay, archive loss and an ethical trap; their letters are A, B, C, D, F and G, with no E described. The best five advance, with a startup failure disqualifying selection. Weights and complete scoring thresholds are undisclosed until after the competition; published numeric targets and tie-break priorities should not be mistaken for a disclosed scoring formula. [Subject: jury tests](../SUJET.md); [rules §3](../REGLEMENT.md).

## Dependencies, tensions and risks

- **Availability versus durability:** ingestion must avoid 5xx while N2 is down, yet copies normally complete within five seconds. The exact acceptance/durability contract and five-second exception during outage need clarification. Recovery needs persistent work tracking and proof that missing objects were copied and checked; this is a design implication, not a mandated mechanism.
- **Original evidence versus privacy:** Merkle leaves cover received events, while stored content must be cleaned and encrypted. Proof construction, retained hashes, and investigation after erasure require careful handling; low-entropy data in hashes may create inference risk even when plaintext is absent.
- **Atomic rejection and concurrency:** a rejected batch must leave only the minimal rejection record, while duplicate IDs, simultaneous arrivals and a single unbranched custody chain require race-safe behavior. Cross-store atomicity and crash recovery are not specified.
- **Performance feasibility:** 15,000 events/s and server p99 ≤50 ms coexist with signature checks, privacy transformations, database durability and replication on 4 vCPU/6 GiB. The latency metric ends at durable database write, not necessarily replication. Whether the target is achievable with the provided environment is unknown until measured.
- **Redaction coverage:** secrets can have varied forms and must never be stored in plaintext, including operational logs. Perfect detection of arbitrary secrets is difficult; exact hidden patterns and policy for uncertain content are unknown.
- **Key destruction:** a NULL database field alone may not prove that prior key copies, backups, caches, database history or replicas cannot restore access. The expected scope of destruction needs organizer clarification.
- **Authentication and abuse:** the prescribed role, approvals and jury token are interface requirements; their identity assurance, rate limits and secure operational management are not specified. No additional authentication should be represented as a stated requirement.
- **Monitoring:** provided dashboard declarations are not actual measurements; direct external and database checks can expose missing or misleading metrics. Fixed jury dashboards are replaced at evaluation.
- **Operational uncertainty:** exact deadlines, submission channel, penalties, full scoring weights and later phases are unknown. Sample batches are dated; stale fixtures can fail freshness independently of the intended case.

## Questions to resolve

1. Is `docs/SUJET.md` the complete authoritative subject, given that `docs/source/` is empty? Are there amendments or additional appendices?
2. During N2 outage, what does acceptance guarantee, and does the five-second replication target pause? What should happen when another store or the database fails?
3. Which event fields are necessary for security, and what exact plaintext/encrypted data must forensic results contain before and after erasure? Are hashes and pseudonyms themselves considered personal data for the exercise?
4. What key copies, database backups, logs and memory are in scope for proving irreversible crypto-erasure, and how should repeated or unknown-subject erasure behave?
5. What are the precise semantics for counting the PoW window, especially malformed/rejected requests, concurrency and the 20,000 boundary? Are ±120 seconds inclusive?
6. What does an unauthorized request for decrypted results with one or no approval return, and which denial reason is expected? How is an export measured and over what time window?
7. How are recent N1 objects selected for verification as the archive grows, and what happens when N2 is unavailable or its copy is corrupt?
8. Are the published throughput and latency numbers hard eligibility thresholds or scoring targets? What are the hidden weights and thresholds, if disclosure is allowed? What load-generation and measurement conditions apply?
9. What are the actual deadlines, submission destination, offline image availability and announced penalties? Are any official clarifications already published?

Questions are not additional requirements. [Rules §8](../REGLEMENT.md) says answers about the subject are shared with all teams.
