# Solution directions for investigation

All three directions aim to satisfy the **same** mandatory subject and use the supplied foundation; none is a substitute for the required APIs, privacy protections, proof, recovery or offline operation. These are product and delivery strategies, not final architecture or a technology-stack decision. Feasibility and effort are estimates pending a measured prototype and organizer answers.

| Direction | Concept | Feasibility in 14 h 30 | Innovation | Impact | Relative effort | Demo potential |
|---|---|---|---|---|---|---|
| 1. Evidence-first reliable pipeline | Complete the smallest compliant end-to-end path, then harden concurrency, privacy, recovery and load; use the existing jury dashboards to demonstrate actual outcomes. | Highest relative confidence, though 15k/s and 50 ms are unproven. | Moderate: innovation comes from combining trustworthy evidence, repair and privacy. | High: directly addresses every published trial. | High, but least additional scope. | High: demonstrate accepted evidence, tampering and automatic repair, then controlled erasure. |
| 2. Investigation-led experience | Complete the same foundation, emphasizing an investigator's case workflow, clear proof and access/erasure journey, potentially improving the permitted War Room. | Medium: extra interaction work competes with core correctness and performance. | Moderate to high in usability and explainability. | High for investigators; value depends on meeting backend tests. | Very high. | Very high visually, but only if actual controls and proofs work. |
| 3. Resilience and load-led system | Complete the same foundation, emphasizing continuous operation, failure recovery, load handling and measurable replication behavior. | Medium: performance engineering and consistency under failure are hard within the resource/time limit. | High in operational resilience if substantiated. | High for service continuity; privacy and forensic obligations remain equally necessary. | Very high and technically uncertain. | High: live N2 outage, backlog catch-up and independent corruption detection. |

## Recommendation

Investigate **direction 1** first. The jury independently checks the full system, a non-starting submission cannot advance, and tie-breaks favor authenticity/integrity and then protection of people. A minimal end-to-end evidence path gives the team a common baseline for proving those outcomes while exposing throughput and recovery risks early. This does not imply that performance or the other mandatory requirements can be dropped. If early measurements justify it, incorporate selected ideas from directions 2 or 3 without expanding scope ahead of required behavior. The relative rankings are our judgment, not published jury weights.

## Decisions to defer and discovery questions

Do not choose a final architecture or stack yet. Resolve the authoritative source discrepancy, outage acceptance and replication timing, erasure proof scope, PoW window semantics, forensic approval/export behavior, hidden scoring disclosure and measurement conditions in [subject analysis](subject-analysis.md#questions-to-resolve). Establish team skills, available time, machine and offline image access as practical unknowns. A subsequent approved phase can evaluate feasible designs and measurement plans against these answers.
