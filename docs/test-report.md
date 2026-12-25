# Test report — 2026-12-25 (real outputs, local dry-run only, no network)

Unified spine: `src/root_spine.py` (`to_root_snapshot` / `commit_verdict`)
imported by ContextCon (`domain="contextcon_opportunity"`) and Universal
Wallet Lab (`domain="wallet_intent"`, sibling import of the same file).
Cross-Examiner proposes; Memory Keeper is the only promoter. Dry-run
records planned `memory_write` (Meko tool `memory_add`), zero network.
No accounts, secrets, signing, mainnet, spend, contact, publishing, or
submission in any run below.

## ContextCon — every README command exactly, from repo root

| Command | Exit | Key verified output |
|---|---|---|
| `python3 src/contextcon.py` | 0 | verdicts reject / reject / proceed-to-gate; Builder reused northstar:audit-rule score 0.95; `audit_chain_valid: true`; **14 records / 22 audit events** (asserted by tests) |
| `python3 src/meko_adapter.py` | 0 | backend `meko-dry-run`, planned calls recorded, zero network, `audit_chain_valid: true` |
| `python3 src/contextcon.py --ingest examples/coinbase-rumor-root-snapshot.json --meko-dry-run` | 0 | `decision: quarantine`, credit `points: 0`, `audit_chain_valid: true`, planned `memory_write (Meko tool memory_add)`, proposed_by Cross-Examiner, promoted_by Memory Keeper, shared_search hit `decision:root:root_2026-12-25t09_57z_001` why "7 query terms matched; confidence 0.2" |
| `python3 src/contextcon.py --sample-coinbase` | 0 | `decision: quarantine`, credit `points: 0`, `audit_chain_valid: true`, shared_search why present |
| `python3 -m unittest discover -s tests -v` | 0 | **Ran 62 tests — OK** (17 core + 10 adapter + 23 root-first + 7 unified spine + 5 chefs-kiss) |

Chefs-kiss (🪞🕳🪞, unified spine): `python3 src/chefs_kiss_test.py`
→ exit 0; rumor mirror quarantine, proof False, credit 0; wallet mirror
hard_reject, proof True, credit 10; inherit search returns both verdicts
+ why; HMAC seal labelled demo-only key (PEACE_SEAL_KEY not set; env
name only, value never printed); audit_valid True, shared 2, audit 8,
credit_points [0, 10]; fictional 0x64 secret shape redacted, public
0x40 address preserved; state locker `state/chefs_kiss.json` gitignored
and path-fenced under `state/`.
Exact line: `shared: 2 | audit: 8 | credit_points: [0, 10]`, demo-only
HMAC key, zero network.

## Wallet Lab — same spine, second domain

| Command | Exit | Key verified output |
|---|---|---|
| `python3 wallet_lab.py` | 0 | unlimited approval → `hard_reject`, credit 10 points (four proofs), `audit_chain_valid: true`, simulated portfolio $1420.0 simulated (simulated prices, not live balances), unsigned intent, zero network |
| `python3 -m unittest test_wallet_lab -v` | 0 | **Ran 20 tests — OK** (11 core + 7 audit spine + 2 unified spine) |

## Unified-spine verification (new tests)

- Both domains validate under the unified schema; unknown domain and
  bad allowance rejected. Structured observation
  `{raw_facts_only, chain, public_addresses, amount_smallest_unit,
  spender, allowance}`; legacy string observation still validates.
- One RootSpine instance commits `wallet_intent` hard_reject (10 points)
  + `contextcon_opportunity` quarantine (0 points, unproven/false
  positive) on **one** audit chain + one credit ledger; both verify.
- Memory Keeper only promoter: `commit_verdict(...,
  memory_keeper="Cross-Examiner")` and `spine.promote("Builder", ...)`
  raise `PermissionError`.
- Blocked no+why promoted to shared memory; `context_search` returns it
  with plain-language why naming verdict + reason (both domains).
- Secrets redacted before sealing/promotion (private-key shape,
  one-time code); public `0x…`40 address preserved as evidence.
- Credit fires only on root hash valid + conflict/drain proven +
  action blocked + audit chain valid; otherwise 0. Points/receipts
  only — not money, tokens, or securities; not redeemable.
- Example snapshot hash: sha256 canonical JSON (sorted keys, compact
  separators) excluding `hash`; `prev_hash: "GENESIS"` = genesis.
- `LICENSE` exists (MIT). Architecture SVG valid XML, now shows the
  Root Mirror audit spine + Wallet Lab enforcement surface.
- Hygiene: no email / real name / real key in repo-ready or Wallet Lab
  (grep clean; only TESTONLY fixtures and `mko_tkn_` prefix mentions).

## Honest limits (unchanged)

Local mock labelled `local-mock-not-meko`; Meko adapter dry-run tested,
live proof not claimed until run with human-set env var names. Keyword
retrieval locally; deterministic agents; no token savings claimed.
IceRoot registry-only/testnet format, no live RPC. Wallet simulated /
watch-only; no signing, mainnet, custody, live balances, revenue, or
clients. Yugabyte not called directly; Meko is the context layer.
