# Architecture — Agents That Remember Why They Said No

![Architecture](../assets/architecture.svg)

```text
                         ┌─────────────────────────────────────────────┐
                         │              MEKO CONTEXT LAYER              │
                         │  one governed datapack per project           │
                         │  memory (private → shared) · knowledge       │
                         │  context_search · decision traces            │
                         │  versioned artifacts                         │
                         └──────────────▲──────────────────────────────┘
                                        │ MCP / REST (one endpoint)
                         ┌──────────────┴──────────────────────────────┐
                         │           ContextAdapter interface           │
                         │  memory_write · context_search · traces      │
                         │  promote · resolve_conflict · audit_verify   │
                         │  LocalMekoAdapter (offline) ⇄ MekoAdapter    │
                         └──────────────▲──────────────────────────────┘
        ┌───────────────┬───────────────┼───────────────┬───────────────┐
   Commander      Cross-Examiner     Builder      Market Hunter   Memory Keeper
   resolves       eligibility →     reuses shared  writes demand   promotes
   conflicts      deadline →        rules          signals         private →
                  payer → payout                                   shared
                                │
                  ┌─────────────▼──────────────┐
                  │  Guardrails on every write  │
                  │  provenance + evidence +    │
                  │  confidence required        │
                  │  redaction before storage   │
                  │  hash-chained audit log     │
                  │  unknown ≠ eligible         │
                  └─────────────────────────────┘
```

## Components

- **SharedMemoryStore** (`src/contextcon.py`) — private vs shared scope,
  provenance, evidence, confidence, tags, supersede history, private→shared
  promotion. Private memory is invisible to other agents until promoted (tested).
- **context_search** — relevance-scored retrieval with a plain-language "why"
  per hit (matched terms + confidence).
- **Conflict detection/resolution** — same shared key, different active values =
  flagged conflict. Commander resolves with evidence; losers superseded, history
  retained.
- **Redaction before storage** — email, phone, account-SID shape, wallet shape,
  password/token/secret assignments, secret-named dict keys, Meko key shape.
  Defence-in-depth, not a guarantee.
- **Hash-chained audit log** — every write/promotion/conflict/decision chained;
  tampering breaks `verify_audit_chain()` (tested).
- **cross_examine** — eligibility → deadline → payer → payout, in that order.
  Unknown eligibility blocks "proceed"; expired / regional / deposit /
  private-key patterns reject. Cross-Examiner proposes; Memory Keeper promotes decision to shared memory.
- **MekoAdapter** (`src/meko_adapter.py`) — MCP streamable-HTTP JSON-RPC client
  (initialize, session-id echo, JSON + SSE parsing), stdlib only. Dry-run mode
  records planned calls with zero network. Shared scope never auto-promotes;
  `memory_promote` is explicit opt-in only (one-way, team-visible).

## Data model (per memory record)

`key · value · scope (private|shared) · author agent · provenance · evidence
(dated source) · confidence 0–1 · tags · created_at · superseded_by · audit hash`

## Meko mapping

| Local surface | Meko surface | Notes |
|---|---|---|
| `memory_write` | `memory_add` | provenance/evidence/confidence in text + metadata |
| `context_search(query, agent)` | `context_search` | keep plain-language "why" wrapper |
| `traces()` / audit chain | decision traces + local hash chain | traces = judging-visible audit story |
| seeded lessons / audit rule | knowledge + versioned artifacts | agents cite the version used |
| in-memory store | governed datapack | persistence: restart no longer forgets |

Verified Meko facts (docs.mekodata.ai, checked 2026-12-25): MCP endpoint
`https://mcp.mekodata.ai/mcp` for every datapack, `datapack_id` per tool call;
API key from portal Settings > API Keys, `Authorization: Bearer` + `User-Agent`;
free quotas one-time (10,000 memory adds, 1,000 context searches).

## Root-first law (🪞⌛️👏)

`src/root_snapshot.py` implements the intake law before any verdict, action,
or credit:

1. 🪞 **Mirror** — a Root Snapshot freezes `observation` vs `claim` vs
   `who_benefits`, with `evidence_tier` (confirmed | inferred | rumor),
   provenance (author, captured_by, date, confidence 0–1), and
   `conflicting_claims`. Schema validation rejects missing gate fields.
2. ⌛️ **Time** — the snapshot is redacted and hash-sealed (`prev_hash` chain)
   into **private scratch only**. Promotion to shared/Meko requires the full
   field set, a valid hash, `redactions_applied`, and zero secret-shaped
   values. One-time codes are secret-shaped: detected by kind only, stored
   only as a redacted event, never raw in memory/audit/credit logs.
3. **Cross-Examiner** — fixed order eligibility → deadline → payer → payout.
   Unknown = **quarantine** (unknown eligibility != eligible). Expired /
   region-locked / deposit-to-unlock / private-key / exploit-chase =
   hard reject. Rumor quarantines on its own. Verdict + why are written to
   shared memory (planned `memory_write` (Meko tool `memory_add`) via
   adapter; dry-run records planned calls) so later agents inherit the
   frozen "no" and why via `context_search`. Cross-Examiner proposes;
   Memory Keeper is the only promoter.
4. **Conflicts** — same `topic_key`, different claims: both retained,
   flagged, and supersede is allowed only with confirmed, newer,
   at-least-as-confident evidence.
5. 👏 **Credit** — append-only, hash-chained ledger. Points fire only if
   root hash valid + conflict/exploit proven + action blocked + audit chain
   valid; otherwise a 0-point denial receipt is recorded. No proof, no clap.

Ingest paths: Meko MCP direct (adapter), or scheduled task + script —
`python3 src/contextcon.py --ingest root_snapshot.json [--meko-dry-run]`.
Sample: `examples/coinbase-rumor-root-snapshot.json` (unverified $80M post →
quarantine, credit 0).

## Honest limits

Local mock labelled `local-mock-not-meko`; adapter mock/dry-run tested, live
proof pending; keyword retrieval locally; deterministic agents; no token
savings claimed until measured memory-on vs memory-off.


## Governance and claim safety

- Raw captures stay in private scratch. Memory Keeper is the only promoter
  to shared memory; Cross-Examiner proposes verdicts.
- Credit ledger = reputation points / loss-avoided receipts only, not
  money, tokens, or securities; no real payouts; not redeemable.
  False positives earn 0. No proof, no clap. Retroactive credit may go to
  the original catcher only when later confirmed evidence proves the
  exploit, the chain is valid, and no downstream action occurred.
- Yugabyte is not called directly in the prototype; Meko is the context layer.
- Public `0x…`40 addresses are evidence; `0x…`64 private keys are secrets.
- Supersede ties (equal tier/confidence/time) stay flagged, not auto-resolved.
- Example snapshot: canonical JSON (sorted keys, compact separators),
  sha256 excluding `hash`, `prev_hash: "GENESIS"` = genesis snapshot.
## Wallet Lab enforcement surface (local dry-run)
Universal Wallet Lab is the enforcement surface of the same Root Mirror: 🪞 freeze wallet intent observation vs claim vs beneficiary → ⌛️ validate/simulate/hard-reject dangerous approvals before signing, Memory Keeper promotes blocked no+why to shared memory (planned memory_write (Meko tool memory_add) dry-run, zero network) → 👏 credit points only proven+blocked+chain-valid. Simulated/watch-only; no signing/mainnet/live balances. Future payer routes are planned/payer-required, separate from what runs today.

## Unified Root Spine (one contract, two domains)

`src/root_spine.py` is imported by both entry points — ContextCon
(`domain="contextcon_opportunity"`) and Universal Wallet Lab
(`domain="wallet_intent"`, sibling import, same file). Bridge:

```python
to_root_snapshot(domain, observation, claim, evidence_tier,
                 who_benefits, provenance) -> dict
commit_verdict(snapshot, verdict, why, memory_keeper, spine=...)
    # validates hash, appends hash-chained audit event, Memory Keeper
    # (only promoter) promotes blocked no+why via adapter seam
    # (dry-run: planned memory_write (Meko tool memory_add), zero
    # network), issue credit only on the four proofs, else 0
```

Unified observation object: `{raw_facts_only, chain, public_addresses,
amount_smallest_unit, spender, allowance exact|unlimited|none|unknown}`;
legacy string observations still validate. Verdicts:
`pass | gate | quarantine | hard_reject | proceed_to_gate` (legacy
`reject` / `proceed-to-gate` retained). Secrets never stored; public
0x…40 kept as evidence. One RootSpine instance = one audit chain +
one credit ledger across both domains (tested). Live Meko only when
env var names are set by the human; never in chat/memory/git.
