# Demo Script — under 5 minutes (target 4:45)

Title: **Agents That Remember Why They Said No** · Speaker/title card: **PeaceMindLab**
Fictional data only. No real names, emails, accounts, or wallets on screen.
Record against the Meko-backed build once live proof exists; until then the
local build is labelled on screen as local-mock. Metrics slot stays empty
unless measured — never borrow vendor numbers.

| Time | On screen | Narration (exact) |
|---|---|---|
| 0:00–0:20 | Title card; seven gear names fade in | "Multi-agent teams forget. One agent learns a quest is expired; the next agent chases it again. Context silos cost time, tokens, and trust." |
| 0:20–0:45 | Architecture diagram; highlight Meko datapack, then agents | "We give seven agents one governed memory on Meko. Private scratch stays private. Shared lessons carry provenance, dated evidence, and confidence — not anonymous prompt stuffing." |
| 0:45–1:30 | Terminal `python3 src/contextcon.py`; pause on seeded lessons; zoom one record's provenance/evidence/confidence | "Here are lessons the team already paid for: an expired quest displayed as live, a regional listing found too late, deposit-to-earn dressed as a reward. Each record says who learned it, from what evidence, and how sure we are." |
| 1:30–2:10 | Conflict segment: aggregator deadline (0.5) vs official deadline (0.95); flag, then resolution | "Two agents disagree on the deadline. The system flags the conflict instead of silently picking one. Commander resolves with evidence; the loser is superseded, not deleted. 'Why this deadline?' is answerable in seconds." |
| 2:10–3:20 | Three verdicts: Expired Quest → reject; Regional Bounty → reject; ContextCon → proceed-to-gate; lessons_reused growing | "The Cross-Examiner checks eligibility, deadline, payer, payout — in that order. Unknown eligibility never counts as eligible. Cross-Examiner proposes each verdict and Memory Keeper, the only promoter, promotes it to shared memory, so the next agent inherits the 'no' instead of re-researching the trap." |
| 3:20–3:50 | Builder search "northstar double-book audit human" → rule, score 0.95, why-line; `audit_chain_valid: true` | "Builder retrieves the shared audit rule with a relevance score and a plain-language why. And the whole history sits in a hash-chained audit log — tamper with one event and verification breaks." |
| 3:50–4:25 | Terminal `python3 src/contextcon.py --ingest examples/coinbase-rumor-root-snapshot.json --meko-dry-run`; zoom `evidence_tier: rumor`, decision `quarantine`, credit `points: 0` | "Root-first law: mirror, time, credit. An unverified eighty-million-dollar hack post is frozen as rumor — observation versus claim versus who benefits. Eligibility unknown means quarantine, never proceed. And credit awards zero reputation points — not money — until the conflict is proven and the action is blocked. False positives earn zero. No proof, no clap." |
| 4:25–4:45 | Test suite 62 passed; close card: mini architecture + measured-metrics slot (real numbers only) | "Guardrails run on every write — one-time codes are secret-shaped and never stored. One agent's learning becomes every agent's advantage, with receipts. Agents that remember why they said no." |

Claims discipline: no Meko-usage claim until live adapter runs; no token
savings until measured; no revenue/clients/prize odds; fictional replay data.

## 90-second cut (one spine, two domains)

| Time | On screen | Narration (exact) |
|---|---|---|
| 0:00–0:15 | Rumor post card; terminal ingest command | "An unverified eighty-million-dollar hack post. Most agents would chase it. Ours freezes it first: observation versus claim versus who benefits." |
| 0:15–0:35 | Root Snapshot JSON; `evidence_tier: rumor`; hash seal | "Root Snapshot, hash-sealed before interpretation. Raw capture stays private. Evidence tier: rumor — not fact." |
| 0:35–0:55 | Verdict `quarantine`, credit `points: 0`, shared search why | "Eligibility unknown means quarantine. Memory Keeper — the only promoter — promotes the no and why to shared memory. Credit: zero. No proof, no clap." |
| 0:55–1:10 | Later agent `context_search` returns the quarantine + why | "A later agent inherits the rejection instead of re-researching the trap. Negative memory, with provenance." |
| 1:10–1:25 | Terminal `python3 src/chefs_kiss_test.py`: wallet unlimited approval → `hard_reject`, credit 10, audit valid | "Same spine, second domain: an unsigned wallet intent with unlimited approval hard-rejects before signing. Watch-only, simulated, no custody." |
| 1:25–1:30 | Close card: 62 + 20 tests, audit chains valid | "One audit spine. Agents that remember why they said no." |
