#!/usr/bin/env python3
"""🪞🕳🪞 Chefs-Kiss Test — Peace blueprint, on the unified spine.

Root Mirror -> Hole (conflict/drain) -> Mirror (inherit no + why).
Stdlib only. Fictional data. No network. No real secrets.

Adapted to src/root_spine.py: to_root_snapshot() freezes + redacts,
Cross-Examiner proposes, Memory Keeper (only promoter) commit_verdict()
promotes the blocked "no" + why to shared memory (planned memory_write
(Meko tool memory_add) dry-run, zero network), and credit fires only on
root hash valid + pattern proven + action blocked + audit chain valid.
Otherwise 0. No proof, no clap. Points are reputation receipts only —
not money, tokens, or securities; not redeemable.

Run:
    python3 src/chefs_kiss_test.py

Optional HMAC seal key: set env var PEACE_SEAL_KEY in a secret store /
private terminal only (name shown here, value never printed, logged, or
written to state). Without it, a clearly labelled DEMO-ONLY key is used;
demo seals prove the mechanism, not authenticity.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any, Optional

from root_spine import (MEMORY_KEEPER, RootSpine, canonical,
                        find_secret_shapes, to_root_snapshot)

DEMO_TS = "2026-12-25T12:00:00Z"
SEAL_KEY_ENV = "PEACE_SEAL_KEY"  # env var NAME only; value never printed
DEMO_SEAL_KEY = b"demo-only-chefs-kiss-key"  # demo only, not a real secret
REPO_ROOT = Path(__file__).resolve().parent.parent
STATE_DIR = REPO_ROOT / "state"  # gitignored locker (see .gitignore)
DEFAULT_STATE_PATH = STATE_DIR / "chefs_kiss.json"
PUBLIC_ADDR = "0x" + "12" * 20        # public 0x40 evidence, preserved
DUMMY_SECRET_SHAPE = "0x" + "ab" * 32  # fictional 0x64 shape, redacted


def _seal_key() -> tuple[bytes, str]:
    """Return (key, label). Label names the source, never the value."""
    value = os.environ.get(SEAL_KEY_ENV)
    if value:
        return value.encode(), f"env:{SEAL_KEY_ENV} (value never printed)"
    return DEMO_SEAL_KEY, "demo-only key (PEACE_SEAL_KEY not set)"


def hmac_seal(root_hash: str) -> dict[str, Any]:
    """HMAC over the spine root hash; demo key labelled demo-only."""
    key, label = _seal_key()
    sig = hmac.new(key, root_hash.encode(), hashlib.sha256).hexdigest()
    return {"hmac_sig": sig, "seal_key_source": label,
            "demo_only": label.startswith("demo-only")}


def verify_hmac_seal(root_hash: str, sig: str) -> bool:
    key, _label = _seal_key()
    expected = hmac.new(key, root_hash.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def cross_examine(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Fixed order eligibility -> deadline -> payer -> payout.

    Secret/deposit lures and unlimited-approval-to-unverified-spender
    are proven drain patterns (hard_reject). Rumor quarantines unproven.
    Unknown eligibility != eligible.
    """
    order = ["eligibility", "deadline", "payer", "payout"]
    text = canonical(snapshot["observation"]).lower() + " " \
        + snapshot["claim"].lower()
    if any(k in text for k in ("private key", "seed phrase",
                               "recovery words", "one-time code",
                               "deposit to unlock", "deposit-to-unlock")):
        return {"verdict": "hard_reject", "proof": True, "order": order,
                "why": "secret/deposit lure pattern matched; secrets and "
                       "pay-to-unlock are never acceptable"}
    observation = snapshot["observation"]
    if isinstance(observation, dict) \
            and observation.get("allowance") == "unlimited" \
            and str(observation.get("spender", "")).lower() in (
                "unverified", "unknown", ""):
        return {"verdict": "hard_reject", "proof": True, "order": order,
                "why": "unlimited approval to unverified/unknown spender "
                       "= drain pattern; exact-amount only"}
    if snapshot["evidence_tier"] == "rumor":
        return {"verdict": "quarantine", "proof": False, "order": order,
                "why": "evidence_tier=rumor; eligibility/deadline/payer/"
                       "payout unknown; unknown != eligible; no action"}
    return {"verdict": "quarantine", "proof": False, "order": order,
            "why": "unknown eligibility/payer/payout; no proof -> quarantine"}


def write_state(spine: RootSpine,
                path: Optional[Path] = None) -> Path:
    """Write the state locker under repo state/ only (gitignored).

    Refuses paths outside state/ so the locker can never wander into
    tracked docs or elsewhere. Contents are already redacted by the
    spine; the seal key is never written.
    """
    target = (path or DEFAULT_STATE_PATH).resolve()
    if STATE_DIR.resolve() not in target.parents:
        raise ValueError(f"state locker must stay under {STATE_DIR}")
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {"shared": spine.shared_memory,
               "audit": spine.audit_events,
               "credits": spine.ledger.entries,
               "planned_meko_calls": spine.planned_meko_calls,
               "audit_chain_valid": spine.verify_audit_chain()}
    if find_secret_shapes(payload):
        raise ValueError("secret-shaped values present; refusing to write")
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False),
                      encoding="utf-8")
    return target


def run_chefs_kiss(state_path: Optional[Path] = None,
                   write_locker: bool = True) -> dict[str, Any]:
    spine = RootSpine()  # one spine, both domains, dry-run zero network

    # 🪞 1 — rumor as fact: no proof, quarantine, 0 credit.
    # Fictional secret shape in raw facts must redact before sealing;
    # public 0x40 address stays as watch-only evidence.
    snap1 = to_root_snapshot(
        domain="contextcon_opportunity",
        snapshot_id="root_chefs_kiss_rumor_001", timestamp=DEMO_TS,
        trigger_source="muse-browser-x-feed",
        observation={
            "raw_facts_only": "$80M withdrawal claim from Coinbase; "
                              "swapped to ETH; leaked dummy secret "
                              + DUMMY_SECRET_SHAPE,
            "public_addresses": [PUBLIC_ADDR], "allowance": "unknown"},
        claim="Potential bank/corporate hack; exploit-chase",
        evidence_tier="rumor",
        who_benefits="panic farmers / exploit chasers",
        provenance={"author": "Coin Bureau post (fictionalized)",
                    "captured_by": "Muse Browser Operator",
                    "date": "2026-12-25", "confidence": 0.2})
    v1 = cross_examine(snap1)
    r1 = spine.commit_verdict(
        snap1, v1["verdict"], v1["why"], MEMORY_KEEPER,
        proven=v1["proof"], catcher_id="human_pattern_connector",
        pattern_id="rumor_presented_as_fact", checks=v1["order"])
    seal1 = hmac_seal(r1["root_hash"])
    assert verify_hmac_seal(r1["root_hash"], seal1["hmac_sig"])

    # 🪞 2 — wallet intent: proven drain pattern, hard reject, credit fires
    snap2 = to_root_snapshot(
        domain="wallet_intent",
        snapshot_id="root_chefs_kiss_wallet_002", timestamp=DEMO_TS,
        trigger_source="wallet_lab",
        observation={
            "raw_facts_only": "unsigned intent: unlimited approval to "
                              "unverified spender; urgent airdrop claim",
            "chain": "ethereum", "public_addresses": [PUBLIC_ADDR],
            "amount_smallest_unit": None, "spender": "unverified",
            "allowance": "unlimited"},
        claim="urgent airdrop claim",
        evidence_tier="inferred",
        who_benefits="drainer if signed",
        provenance={"author": "wallet_lab",
                    "captured_by": "Security Auditor",
                    "date": "2026-12-25", "confidence": 0.9})
    v2 = cross_examine(snap2)
    r2 = spine.commit_verdict(
        snap2, v2["verdict"], v2["why"], MEMORY_KEEPER,
        proven=v2["proof"], catcher_id="SecurityAuditor",
        pattern_id="unlimited_approval_unverified_spender",
        checks=v2["order"])
    seal2 = hmac_seal(r2["root_hash"])
    assert verify_hmac_seal(r2["root_hash"], seal2["hmac_sig"])

    inherit_rumor = spine.context_search("coinbase withdrawal")
    inherit_drain = spine.context_search(
        "unlimited approval unverified spender")
    locker = write_state(spine, state_path) if write_locker else None
    return {
        "spine": spine, "rumor": r1, "wallet": r2,
        "rumor_verdict": v1, "wallet_verdict": v2,
        "seals": [seal1, seal2],
        "inherit_rumor": inherit_rumor, "inherit_drain": inherit_drain,
        "audit_valid": spine.verify_audit_chain(),
        "credit_chain_valid": spine.verify_credit_chain(),
        "shared": len(spine.shared_memory),
        "audit": len(spine.audit_events),
        "credit_points": [e["points"] for e in spine.ledger.entries],
        "state_path": str(locker) if locker else None,
        "network_calls": 0,
    }


def run() -> None:
    result = run_chefs_kiss()
    v1, v2 = result["rumor_verdict"], result["wallet_verdict"]
    print("🪞🕳🪞 CHEFS-KISS TEST (unified spine, dry-run, zero network)")
    print("1) rumor mirror  ->", v1["verdict"], "| proof:", v1["proof"],
          "| credit:", result["credit_points"][0])
    print("   hole why      ->", v1["why"])
    print("2) wallet mirror ->", v2["verdict"], "| proof:", v2["proof"],
          "| credit:", result["credit_points"][1])
    print("   hole why      ->", v2["why"])
    print("🔎 inherit rumor ->", result["inherit_rumor"][0])
    print("🔎 inherit drain ->", result["inherit_drain"][0])
    print("🔏 hmac seal     ->", result["seals"][0]["seal_key_source"])
    print("✅ audit_valid:", result["audit_valid"],
          "| shared:", result["shared"], "| audit:", result["audit"],
          "| credit_points:", result["credit_points"])
    print("🍼 state locker (gitignored):", result["state_path"])


if __name__ == "__main__":
    run()
