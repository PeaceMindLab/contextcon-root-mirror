# Submission Form Answers — DRAFT (not submitted)

ContextCon: Remember Everything (HackerEarth). Internal submit target
**Jan 16, 2027 (Toronto)**. Hard safe close **Jan 17, 2027, 12:30 PM Toronto**
(9:30 AM PST platform end per registration email; official timeline page says
11:59 PM PT — plan to the earlier clock, never the later one).

Public name everywhere: **PeaceMindLab**. Legal name only where the form asks
for account-owner/participant legal name. No email in public fields.

## Project title
Agents That Remember Why They Said No

## Tagline
A governed shared memory for multi-agent teams — every lesson, conflict, and
rejection kept with provenance, so one agent's learning protects every later
agent, with receipts.

## Theme
07 Best auditability ("Show Your Work") + Best use of shared memory.

## Description / abstract
Multi-agent teams forget in expensive ways. One agent learns a quest is expired;
the next agent chases it again. One learns a listing is regional; the next drafts
a submission for a country that cannot enter. One spots deposit-to-earn dressed
as a reward; the next re-researches the same trap from zero. Context silos cost
time, tokens, and trust.

Agents That Remember Why They Said No gives a seven-agent team (Commander,
Cross-Examiner, Builder, Browser Operator, Market Hunter, Security Auditor,
Memory Keeper) one governed memory on Meko. Private scratch memory stays private
until the Memory Keeper promotes it to shared. Every shared record carries who
wrote it, dated evidence, and confidence — not anonymous prompt stuffing. When
two agents write different values for the same fact, the system flags the
conflict instead of silently picking one; resolution supersedes the loser
without deleting history, so "why this deadline?" is answerable in seconds.

The Cross-Examiner checks every opportunity in a fixed order — eligibility,
deadline, payer, payout — and writes each verdict back to shared memory. Unknown
eligibility never counts as eligible. Expired, region-locked, deposit-to-unlock,
and private-key patterns hard-reject. Builder and Market Hunter inherit those
verdicts instead of re-deriving them. A hash-chained audit log makes every
write, promotion, conflict, and decision tamper-evident, and pattern redaction
blocks secret-shaped strings before they can enter shared memory.

## How Meko is used
Meko is the context layer: one governed datapack per project; memory
(private → shared promotion), knowledge, `context_search` with relevance +
plain-language why, decision traces for every verdict, versioned audit rule —
via the MCP endpoint behind a small adapter interface
(`memory_write` / `context_search` / `traces`), so agents and tests are
identical local vs Meko. [Update this paragraph with live-proof details and
measured memory-on vs memory-off numbers before submitting; do not claim
unmeasured efficiency.]

## Tech stack
Python 3 standard library only. MCP streamable-HTTP JSON-RPC client
(initialize, session-id echo, JSON + SSE parsing). 57 unit tests
(17 core + 10 adapter mock/dry-run + 23 root-first + 7 unified spine);
Wallet Lab enforcement surface 20/20 on the same root_spine module.
Fictional demo data.

## What was built / accomplishments (honest)
Shared/private memory with promotion, provenance + evidence + confidence,
conflict detection/resolution with retained history, redaction before storage,
hash-chained audit, anti-trick cross-examiner with verdict write-back,
Meko adapter with dry-run mode. Local demo: conflict resolved, verdicts
reject/reject/proceed-to-gate, shared rule retrieved at 0.95, audit valid.

## Challenges
Deadline sources conflicted (platform email vs timeline page) — caught by
cross-examining our own registration against official pages; we plan to the
earlier close. Promotion on Meko is one-way/team-visible, so shared scope
never auto-promotes. Free quotas are one-time, so demo runs are budgeted.

## Root-first law (🪞⌛️👏) — added 2026-12-25

Before any verdict, action, or credit, intake freezes a hash-sealed Root
Snapshot (observation vs claim vs who benefits; evidence tier
confirmed/inferred/rumor; provenance + confidence) in private scratch.
Cross-Examiner runs eligibility → deadline → payer → payout; unknown
quarantines, hard patterns reject, verdict + why write back to shared
memory/Meko (Cross-Examiner proposes; Memory Keeper, only promoter,
promotes) so later agents inherit the frozen "no" and why. Credit ledger
(reputation points only, not money/tokens/securities, not redeemable;
false positives earn 0) is append-only
and hash-chained: points only if root hash valid + conflict/exploit proven
+ action blocked + audit chain valid, else 0. Demo: unverified "$80M
Coinbase hack" post ingested as rumor → quarantine, credit 0
(`python3 src/contextcon.py --ingest examples/coinbase-rumor-root-snapshot.json --meko-dry-run`).
One-time codes are secret-shaped and never stored raw.

## Links (fill at gates)
- Repository: [public repo URL — Peace gate]
- Demo video (under 5 min): [video URL — Peace gate]

## Honest limits (include in form if space)
Local adapter is a labelled mock; Meko adapter mock/dry-run tested, live proof
stated only once run. Keyword retrieval locally. Deterministic agents.
No revenue/prize claim.

## Pre-submit checklist
- [ ] Meko live verify + one fictional write/search done, numbers measured
- [ ] Repo public, hygiene sweep clean (no env values/emails/account IDs)
- [ ] Video under 5:00, no private data in frame
- [ ] Full form screenshot cross-checked before Submit
- [ ] Submit by Jan 16, 2027 Toronto; confirmation screen saved


Claim-safety notes: Yugabyte is not called directly in the prototype; Meko
is the context layer. Retroactive credit only to the original catcher when
later confirmed evidence proves the exploit, chain valid, no downstream
action. Public 0x…40 addresses are evidence; private keys are secrets.
Equal tier/confidence supersede ties stay flagged.
## Wallet Lab note — runs today vs future
Runs today: local simulated/watch-only Wallet Lab audit spine (Root Snapshot verdicts, shared no+why, dry-run planned memory_write (Meko tool memory_add), credit points). Future payer routes (audit/service/product fees) are planned and payer-required only — not current revenue, clients, signing, mainnet, or live balances.

## Unified spine story (lead with this)
Rejection-aware multi-agent memory + watch-only anti-drain intent gate
with proof-gated credit. Negative memory with provenance: stores why an
agent said no, flags conflicts, supersedes without deleting, later
agents inherit the rejection. One shared contract
(`to_root_snapshot` / `commit_verdict` in `src/root_spine.py`) across
`contextcon_opportunity` and `wallet_intent`; Cross-Examiner proposes,
Memory Keeper only promoter; dry-run planned `memory_write` (Meko tool
`memory_add`), zero network, live Meko not claimed until run. Proof:
57/57 + 20/20 tests, Coinbase $80M rumor quarantined with 0 credit
("no proof, no clap"), both audit chains valid. Honest limits: credit
= reputation points only, not money/tokens/securities, not redeemable;
IceRoot registry-only; no live RPC/mainnet/signing/custody; simulated
wallet prices/balances; no revenue/clients/prize claim. Future payer
routes (hackathon sponsor, flat-fee non-custodial audit) are planned
and payer-required, separate from what runs today.
