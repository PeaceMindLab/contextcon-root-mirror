# Agents That Remember Why They Said No

**PeaceMindLab** · ContextCon: Remember Everything (Yugabyte / Meko on HackerEarth)
Theme: Best auditability ("Show Your Work") + Best use of shared memory

> Multi-agent teams forget in expensive ways. One agent learns a quest is expired;
> the next agent chases it again. One learns a listing is regional; the next drafts
> a submission for a country that cannot enter. Context silos cost time, tokens, and trust.

This project gives a seven-agent team — Commander, Cross-Examiner, Builder,
Browser Operator, Market Hunter, Security Auditor, Memory Keeper — one governed
shared memory on **Meko**, so lessons, conflicts, and *rejections* are kept with
provenance. Every decision can answer: **"Why did the agent do that?"**

![Architecture](assets/architecture.svg)

## What it does

- **Private vs shared memory** — private scratch stays private until the Memory
  Keeper promotes it to shared.
- **Provenance on every record** — author agent, dated evidence, confidence 0–1.
  Not anonymous prompt stuffing.
- **Conflict detection** — same fact, different values = flagged, never silently
  merged. Resolution supersedes the loser; history is retained, never deleted.
- **`context_search` with a "why"** — relevance score plus a plain-language
  explanation per hit, so an agent can justify what it trusted.
- **Cross-Examiner verdicts** — every opportunity checked in fixed order:
  eligibility → deadline → payer → payout. Unknown eligibility never counts as
  eligible. Expired / region-locked / deposit-to-unlock / private-key patterns
  hard-reject. Cross-Examiner proposes verdicts; Memory Keeper (only
  promoter) promotes them to shared memory so later agents inherit the "no".
- **Guardrails on every write** — secret-shaped strings redacted before storage;
  hash-chained, tamper-evident audit log (`verify_audit_chain()`). One-time
  codes are secret-shaped: only a redacted event ("one-time code shared once
  for session") is ever recorded, never the code.
- **Root-first law (🪞⌛️👏)** — before any verdict, action, or credit:
  🪞 *Mirror* freezes a Root Snapshot (observation vs claim vs
  `who_benefits`, `evidence_tier` confirmed/inferred/rumor, provenance +
  confidence); ⌛️ *Time* hash-seals it before any interpretation. Raw capture stays in
  private scratch; Memory Keeper promotes a governed snapshot record (or
  hash-linked verdict) to shared memory so later agents inherit the frozen
  "no" and why. The Cross-Examiner runs eligibility → deadline → payer →
  payout (unknown = quarantine; expired / region-locked / deposit-to-unlock /
  private-key / exploit-chase = hard reject), proposes the verdict, and
  Memory Keeper — the only promoter — promotes the verdict + why to shared
  memory. 👏 *Credit* fires only if root hash
  valid + conflict/exploit proven + action blocked + audit chain valid —
  otherwise 0 points in the append-only, hash-chained credit ledger.
  False positives earn 0. No proof, no clap. If new confirmed evidence
  later proves the exploit, credit may be issued then to the original
  catcher whose quarantine blocked action — provided the chain is valid
  and no downstream action occurred. Conflicting snapshots are both
  retained; supersede requires confirmed, newer, at-least-as-confident
  evidence; equal tier/confidence ties stay flagged, not auto-resolved.

## Meko integration

Meko is the context layer: one governed datapack per project, memory
(private → shared), knowledge, `context_search`, decision traces, and versioned
artifacts over one MCP endpoint (`https://mcp.mekodata.ai/mcp`, datapack selected
per tool call).

The code talks to Meko through a small adapter interface
(`memory_write` / `context_search` / `traces`), so agents and tests do not change
when the backend does:

| Adapter | Backend label | Network |
|---|---|---|
| `LocalMekoAdapter` | `local-mock-not-meko` | none — offline development |
| `MekoAdapter` (dry-run) | `meko-dry-run` | none — planned calls recorded |
| `MekoAdapter` (live) | `meko` | MCP streamable-HTTP JSON-RPC |

Configuration is by environment variable **names only** — values are never
committed (see `.env.example`): `MEKO_MCP_URL`, `MEKO_API_KEY`, `MEKO_DATAPACK_ID`.

## Run it (Python 3, standard library only, fictional data)

```bash
python3 src/contextcon.py                  # local demo, no network
python3 src/meko_adapter.py                # Meko dry-run smoke, no network
python3 src/contextcon.py --ingest examples/coinbase-rumor-root-snapshot.json --meko-dry-run
python3 src/contextcon.py --sample-coinbase  # same $80M rumor, built-in sample
python3 src/chefs_kiss_test.py            # 🪞🕳🪞 rumor quarantine 0 + wallet hard-reject 10
python3 -m unittest discover -s tests -v   # 62 tests
```

Demo output: deadline conflict detected then resolved, verdicts
reject / reject / proceed-to-gate, Builder reuses the shared audit rule
(score 0.95), audit chain valid, 14 records / 22 audit events (counts
asserted by tests; proposal + promotion records included).

Root ingest output (Coinbase sample): the unverified "$80M withdrawal"
post is frozen as `evidence_tier=rumor`, eligibility/deadline/payer/payout
all unknown → **quarantine**, Cross-Examiner proposes and Memory Keeper
promotes verdict + why to shared memory (planned `memory_write` (Meko tool
`memory_add`), zero network), credit **0 points** because the conflict is
not proven. False positives earn 0. No proof, no clap.

## Repo layout

```text
src/contextcon.py     shared memory, conflicts, redaction, audit, cross-examine, CLI
src/root_spine.py     ONE shared audit spine: unified Root Snapshot schema,
                      to_root_snapshot() + commit_verdict(), hash-chained
                      audit + credit ledger (🪞⌛️👏), dry-run Meko seam
src/root_snapshot.py  ContextCon opportunity Cross-Examiner + ingest engine
                      on root_spine (domain=contextcon_opportunity)
src/meko_adapter.py   Meko MCP adapter (dry-run + live), env-names-only config
src/chefs_kiss_test.py 🪞🕳🪞 chefs-kiss: rumor→quarantine/0, wallet drain→hard_reject/10,
                      inherit search, HMAC seal (demo-only key unless PEACE_SEAL_KEY env set),
                      state locker state/chefs_kiss.json (gitignored)
examples/             sealed Coinbase $80M rumor Root Snapshot (quarantine demo)
tests/                62 unit tests (17 core + 10 adapter + 23 root-first + 7 unified spine + 5 chefs-kiss)
docs/                 architecture, demo script, video shot list, test report,
                      submission answers draft
assets/               architecture diagram (SVG)
```

## One audit spine, two domains (negative memory with provenance)

Every other agent memory stores what to do. This one stores **why an agent
said no**, flags same-fact/different-value conflicts, supersedes without
deleting, and makes later agents inherit the rejection. The same
enforcement runs in two domains through one shared module,
`src/root_spine.py`:

```python
to_root_snapshot(domain, observation, claim, evidence_tier,
                 who_benefits, provenance) -> dict   # 🪞 freeze + redact
commit_verdict(snapshot, verdict, why, memory_keeper, spine=...)
    # ⌛️ validate/hash-seal, append audit event, Memory Keeper (only
    # promoter) promotes blocked no+why to shared memory / planned
    # memory_write (Meko tool memory_add) dry-run, 👏 credit only if
    # root hash valid + conflict/drain proven + action blocked +
    # audit chain valid, else 0
```

- `domain="contextcon_opportunity"` — opportunity/quest claims (this repo).
- `domain="wallet_intent"` — unsigned wallet transaction intents
  (Universal Wallet Lab imports the same `root_spine.py`; watch-only,
  simulated, no signing/mainnet/custody, IceRoot registry-only).

Unified snapshot: `snapshot_id, timestamp, domain, trigger_source,
observation{raw_facts_only, chain, public_addresses,
amount_smallest_unit, spender, allowance exact|unlimited|none|unknown},
claim, evidence_tier, who_benefits, conflicting_claims,
provenance{author, captured_by, date, confidence}, redactions_applied,
verdict, why, promoted_by, prev_hash, hash`. Legacy string observations
still validate. Secrets (private keys, seeds, one-time codes) are
rejected/redacted by kind; public `0x…`40 addresses stay as watch-only
evidence. Dry-run is the default (`meko-dry-run`, zero network); live
Meko only via env var names `MEKO_MCP_URL` / `MEKO_API_KEY` /
`MEKO_DATAPACK_ID`, never pasted into chat/memory/git.

Verified 2026-12-25: ContextCon **62/62 tests**, Wallet Lab **20/20
tests**, both audit chains valid, Coinbase $80M rumor → quarantine,
0 credit, shared "no" + why searchable. See `docs/test-report.md`.
90-second demo: `docs/demo-script.md`. Flat-fee audit offer (planned,
payer-required, non-custodial): `docs/audit-offer-one-page.md`.


## Honest limits

- The local adapter is a Meko-shaped mock for offline development, honestly
  labelled. The Meko adapter is mock/dry-run tested. Live status
  2026-12-25: MCP `initialize` succeeded through the secure custom
  connector (HTTP 200, protocol `2025-03-26`); `list-tools`, datapack
  read, and memory write/search live proof are **not** yet claimed.
- Local retrieval is keyword overlap, not embeddings. Scores are illustrative.
- Redaction is pattern-based defence-in-depth, not a guarantee. Fictional data first.
- Agents are deterministic functions, not LLM calls. No token savings are claimed
  until measured memory-on vs memory-off on this workload.
- Hackathon prototype: no revenue, client, or prize claim.
- Credit ledger records reputation points / loss-avoided receipts only —
  not money, tokens, or securities; no real payouts. Points are
  illustrative and not redeemable.
- Yugabyte is not called directly in the prototype; Meko is the context layer.
- Public wallet `0x…` addresses (40 hex) are evidence, not secrets, and are
  preserved; private keys (64 hex) are secrets and are redacted/rejected.
- Example snapshot hash: sha256 over canonical JSON (sorted keys, compact
  separators) of the body excluding `hash`; `prev_hash: "GENESIS"` marks
  the first/genesis snapshot in its chain.
- Chefs-kiss verified output: `shared: 2 | audit: 8 | credit_points: [0, 10]`,
  demo-only HMAC key (`PEACE_SEAL_KEY` not set), zero network.

## License

MIT — see `LICENSE`.
