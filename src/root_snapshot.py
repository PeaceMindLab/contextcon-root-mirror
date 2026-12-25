"""Root-first law for ContextCon opportunities, on the one shared spine.

Schema, sealing, secret-shape detection, promotion gate, credit ledger,
and commit_verdict live in root_spine.py -- the same module Wallet Lab
imports with domain="wallet_intent". This module adds the opportunity
Cross-Examiner (eligibility -> deadline -> payer -> payout) and the
ingest engine. Domain here: "contextcon_opportunity".

🪞 Mirror  -- freeze observation vs claim vs who_benefits before interpreting.
⌛️ Time    -- hash-seal before interpretation; raw capture stays private
              scratch until Memory Keeper promotes a governed verdict.
👏 Credit  -- only when root hash valid + conflict/exploit proven + action
              blocked + audit chain valid. Otherwise 0. No proof, no clap.

Local dry-run only. No network, accounts, or secrets. One-time codes are
secret-shaped: detected by kind only, never stored raw.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Optional

from contextcon import SharedMemoryStore
from root_spine import (CHECK_ORDER, CreditLedger, RootSpine, commit_verdict,
                        find_secret_shapes, observation_text, promotion_gate,
                        seal_snapshot, snapshot_hash, to_root_snapshot,
                        validate_snapshot)

__all__ = [
    "CHECK_ORDER", "CreditLedger", "RootFirstEngine", "RootSpine",
    "commit_verdict", "cross_examine_snapshot", "find_secret_shapes",
    "promotion_gate", "sample_coinbase_rumor", "seal_root_snapshot",
    "snapshot_hash", "to_root_snapshot", "validate_root_snapshot",
]

EVIDENCE_TIERS = ("confirmed", "inferred", "rumor")

_HARD_PATTERNS = (
    ("private-key/seed pattern", re.compile(
        r"(?i)private[ _-]?key|seed phrase|recovery phrase|import (your )?key")),
    ("deposit-to-unlock pattern", re.compile(
        r"(?i)deposit.{0,40}(unlock|claim|earn|release)|pay.{0,30}to (unlock|claim)")),
    ("region-locked pattern", re.compile(
        r"(?i)region[- ]locked|only open for people in|not eligible in (canada|your)")),
    ("exploit-chase pattern", re.compile(
        r"(?i)exploit.{0,30}(now|before|fast)|drain (the|this) (pool|wallet)")),
)


def seal_root_snapshot(snapshot: dict[str, Any],
                       prev_hash: str = "GENESIS") -> dict[str, Any]:
    sealed = dict(snapshot)
    sealed.setdefault("domain", "contextcon_opportunity")
    return seal_snapshot(sealed, prev_hash=prev_hash)


def validate_root_snapshot(snapshot: Any, *,
                           require_hash: bool = False) -> list[str]:
    return validate_snapshot(snapshot, require_hash=require_hash)


def cross_examine_snapshot(snapshot: dict[str, Any],
                           opportunity: Optional[dict[str, Any]] = None,
                           *, today: Optional[str] = None) -> dict[str, Any]:
    """Fixed order eligibility -> deadline -> payer -> payout.

    Unknown eligibility != eligible: any unknown quarantines. Expired,
    region-locked, deposit-to-unlock, private-key, and exploit-chase
    patterns hard-reject. Rumor evidence quarantines on its own.
    """
    opp = opportunity or {}
    today = today or datetime.now(timezone.utc).date().isoformat()
    text = f"{observation_text(snapshot.get('observation'))} {snapshot.get('claim', '')}"
    checks: list[dict[str, str]] = []
    hard: list[str] = [label for label, pattern in _HARD_PATTERNS
                       if pattern.search(text)]
    if opp.get("requires_private_key"):
        hard.append("private-key/seed pattern")
    if opp.get("requires_deposit"):
        hard.append("deposit-to-unlock pattern")

    eligibility = opp.get("eligibility", opp.get("eligible_region"))
    if eligibility is False:
        checks.append({"check": "eligibility", "status": "fail",
                       "why": "region/eligibility confirmed ineligible"})
        hard.append("region-locked pattern")
    elif eligibility is True:
        checks.append({"check": "eligibility", "status": "pass",
                       "why": "eligibility confirmed from official rules"})
    else:
        checks.append({"check": "eligibility", "status": "unknown",
                       "why": "eligibility unknown; unknown != eligible"})

    deadline = opp.get("deadline")
    if not deadline:
        checks.append({"check": "deadline", "status": "unknown",
                       "why": "deadline unknown"})
    elif str(deadline)[:10] < today:
        checks.append({"check": "deadline", "status": "fail",
                       "why": f"expired deadline {deadline}"})
        hard.append("expired pattern")
    else:
        checks.append({"check": "deadline", "status": "pass",
                       "why": f"deadline {deadline} is in the future"})

    for name in ("payer", "payout"):
        value = opp.get(name)
        checks.append({"check": name,
                       "status": "pass" if value else "unknown",
                       "why": f"{name} named: {value}" if value
                              else f"{name} unknown"})

    assert [c["check"] for c in checks] == list(CHECK_ORDER)
    reasons = [c["why"] for c in checks if c["status"] != "pass"]
    if snapshot.get("evidence_tier") == "rumor":
        reasons.append("evidence_tier=rumor: unverified claim, not fact")
    if snapshot.get("conflicting_claims"):
        reasons.append("conflicting claims present: retain both, "
                       "resolve with verified evidence")
    hard = sorted(set(hard))
    reasons.extend(f"hard reject: {label}" for label in hard)

    if hard:
        decision = "reject"
    elif reasons:
        decision = "quarantine"
    else:
        decision = "proceed-to-gate"
    return {"decision": decision, "checks": checks, "reasons": reasons,
            "hard_rejects": hard, "evidence_tier": snapshot.get("evidence_tier")}


class RootFirstEngine:
    """Private scratch + shared verdict write-back + credit, on RootSpine.

    Raw captures live in private scratch only. Cross-Examiner proposes
    the verdict; Memory Keeper is the only promoter, promoting the
    governed verdict + why to shared memory (through adapter memory_write
    (Meko tool memory_add) when supplied; dry-run = planned calls only,
    zero network) so later agents inherit the frozen "no" and why.
    """

    def __init__(self, store: Optional[SharedMemoryStore] = None,
                 adapter: Any = None) -> None:
        # One audit mirror: when an adapter is supplied, share its store so
        # scratch, verdict, search, and audit chain all see the same records.
        self.store = store or (adapter.store if adapter is not None
                               else SharedMemoryStore())
        self.adapter = adapter
        self.spine = RootSpine(store=self.store, adapter=adapter)
        self.scratch = self.spine.private_scratch
        self.superseded: dict[str, str] = {}               # old_id -> new_id
        self.ledger = self.spine.ledger
        self._last_root_hash = "GENESIS"

    # -- conflict handling ---------------------------------------------------
    def _conflicts_for(self, snapshot: dict[str, Any]) -> list[str]:
        topic = snapshot.get("topic_key")
        if not topic:
            return []
        return [sid for sid, other in self.scratch.items()
                if sid != snapshot["snapshot_id"]
                and other.get("topic_key") == topic
                and other.get("claim") != snapshot.get("claim")
                and sid not in self.superseded]

    def supersede(self, old_id: str, new_id: str) -> dict[str, Any]:
        """Supersede only with verified newer evidence; both records retained."""
        old, new = self.scratch.get(old_id), self.scratch.get(new_id)
        if old is None or new is None:
            raise KeyError("both snapshots must exist in private scratch")
        if new["evidence_tier"] != "confirmed":
            raise ValueError("supersede requires confirmed evidence, not "
                             f"{new['evidence_tier']}")
        if float(new["provenance"]["confidence"]) < \
                float(old["provenance"]["confidence"]):
            raise ValueError("supersede requires confidence >= the record "
                             "it replaces")
        if str(new["timestamp"]) < str(old["timestamp"]):
            raise ValueError("supersede requires newer evidence")
        if str(new["timestamp"]) == str(old["timestamp"]) and \
                float(new["provenance"]["confidence"]) == \
                float(old["provenance"]["confidence"]):
            raise ValueError("equal tier/confidence tie stays flagged, "
                             "not auto-resolved")
        self.superseded[old_id] = new_id
        self.store.write("Memory Keeper", f"root:supersede:{old_id}",
                         {"superseded_by": new_id, "both_retained": True},
                         kind="decision", provenance="root-first conflict rule",
                         evidence="confirmed newer snapshot", confidence=0.95,
                         tags=["root", "conflict"])
        return {"superseded": old_id, "by": new_id, "both_retained": True}

    # -- ingest ---------------------------------------------------------------
    def ingest(self, snapshot: dict[str, Any], *,
               opportunity: Optional[dict[str, Any]] = None,
               catcher_id: str = "cross-examiner",
               pattern_id: str = "root_first_quarantine",
               action_blocked: Optional[bool] = None,
               conflict_or_exploit_proven: bool = False,
               points: int = 10,
               today: Optional[str] = None) -> dict[str, Any]:
        errors = validate_root_snapshot(snapshot)
        if errors:
            raise ValueError("invalid root snapshot: " + "; ".join(errors))
        secret_kinds = find_secret_shapes(snapshot)
        sealed = seal_root_snapshot(snapshot, prev_hash=self._last_root_hash)
        self._last_root_hash = sealed["hash"]

        # Private scratch record: redacted summary only, never raw secrets.
        self.store.write(
            "Memory Keeper", f"root:scratch:{sealed['snapshot_id']}",
            {"snapshot_id": sealed["snapshot_id"], "claim": sealed["claim"],
             "evidence_tier": sealed["evidence_tier"], "hash": sealed["hash"],
             "secret_kinds_redacted": secret_kinds},
            scope="private", kind="evidence", provenance="root snapshot ingest",
            evidence=str(sealed["timestamp"]),
            confidence=float(sealed["provenance"]["confidence"]),
            tags=["root", "scratch"])

        verdict = cross_examine_snapshot(sealed, opportunity, today=today)
        conflict_ids = self._conflicts_for(sealed)
        if conflict_ids and verdict["decision"] == "proceed-to-gate":
            verdict["decision"] = "quarantine"
            verdict["reasons"].append(
                f"conflicts with retained snapshot(s) {conflict_ids}: "
                "resolve first")
        if secret_kinds and verdict["decision"] == "proceed-to-gate":
            verdict["decision"] = "quarantine"
            verdict["reasons"].append(
                f"secret-shaped values redacted ({', '.join(secret_kinds)}): "
                "verify source")
        blocked = verdict["decision"] in ("quarantine", "reject") \
            if action_blocked is None else bool(action_blocked)
        why = ("; ".join(verdict["reasons"]) or
               "eligibility, deadline, payer, payout all confirmed")

        # One spine: validate/hash, audit, Memory Keeper promotes the
        # governed verdict + why, credit only on the four proofs.
        result = self.spine.commit_verdict(
            sealed, verdict["decision"], why, "Memory Keeper",
            proven=conflict_or_exploit_proven, blocked=blocked,
            catcher_id=catcher_id, pattern_id=pattern_id, points=points,
            checks=verdict["checks"], reasons=verdict["reasons"],
            extra_shared={"conflicts_with": conflict_ids})
        result["conflicts_with"] = conflict_ids
        result["secret_kinds_redacted"] = secret_kinds  # pre-seal kinds
        result["hard_rejects"] = verdict["hard_rejects"]
        return result

    def issue_retroactive_credit(self, snapshot_id: str, *,
                                 catcher_id: str = "cross-examiner",
                                 pattern_id: str = "root_first_quarantine",
                                 confirmed_evidence: bool = False,
                                 downstream_action_occurred: bool = True,
                                 points: int = 10) -> dict[str, Any]:
        """Later confirmed proof may credit the original catcher.

        Only if: snapshot retained, root hash valid, new evidence is
        confirmed, original quarantine/reject blocked action, no
        downstream action occurred, audit chain valid, and no points
        were already granted for this snapshot. Otherwise 0 points.
        False positives earn 0.
        """
        sealed = self.scratch.get(snapshot_id)
        if sealed is None:
            raise KeyError(snapshot_id)
        prior = [e for e in self.ledger.entries
                 if e["snapshot_id"] == snapshot_id]
        already_granted = any(e["points"] > 0 for e in prior)
        blocked = any("no_downstream_action" in e["outcome"] for e in prior)
        proven = bool(confirmed_evidence and not already_granted
                      and not downstream_action_occurred)
        return self.ledger.issue(
            catcher_id=catcher_id, pattern_id=pattern_id,
            snapshot_id=snapshot_id,
            verdict_id=f"verdict_{snapshot_id}",
            outcome="retroactive_confirmed_no_downstream_action"
                    if proven and blocked else "retroactive_denied",
            root_hash_valid=sealed["hash"] == snapshot_hash(sealed),
            conflict_or_exploit_proven=proven,
            action_blocked=bool(blocked and not downstream_action_occurred),
            audit_chain_valid=self.spine.verify_audit_chain(),
            points=points)


def sample_coinbase_rumor() -> dict[str, Any]:
    """Peace blueprint sample: $80M Coinbase claim, frozen as rumor."""
    return to_root_snapshot(
        domain="contextcon_opportunity",
        snapshot_id="root_2026-12-25T09_57Z_001",
        timestamp="2026-12-25T09:57:00Z",
        trigger_source="muse-browser-x-feed",
        topic_key="coinbase-christmas-exploit-amount",
        observation={
            "raw_facts_only":
                "Unverified post claims $80M Coinbase withdrawal swapped "
                "to ~38k ETH",
            "public_addresses": [],
            "allowance": "unknown",
        },
        claim="Potential bank/corporate hack",
        evidence_tier="rumor",
        conflicting_claims=[
            "Coinbase: deposit-processing bug patched, corporate cash only, "
            "customer funds not accessed, amount undisclosed"],
        who_benefits=("Actors farming panic / exploit-chasers if rumor "
                      "treated as fact"),
        provenance={
            "author": "Coin Bureau post / cited analyst claim",
            "captured_by": "Muse Browser Operator",
            "date": "2026-12-25",
            "confidence": 0.2,
        })
