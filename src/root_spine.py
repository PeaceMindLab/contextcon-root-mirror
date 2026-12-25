"""One Root Mirror audit spine shared by ContextCon and Wallet Lab.

🪞 Mirror -- freeze observation vs claim vs who_benefits before interpreting.
⌛️ Time   -- hash-seal before interpretation; raw capture stays in private
             scratch, Memory Keeper (only promoter) promotes the governed
             verdict + why so later agents inherit the frozen "no".
👏 Credit -- reputation points only, and only if root hash valid +
             conflict/drain proven + action blocked + audit chain valid.
             Otherwise 0. False positives earn 0. No proof, no clap.

Two entry points, one contract:
  domain="contextcon_opportunity"  (opportunity / quest claims)
  domain="wallet_intent"           (unsigned wallet transaction intents)

Dry-run by default: planned memory_write (Meko tool memory_add) calls are
recorded with zero network. Live Meko only through an adapter the caller
supplies, configured by env var *names* (MEKO_MCP_URL, MEKO_API_KEY,
MEKO_DATAPACK_ID) -- values never enter chat, memory, logs, or git.

Secrets never stored: private keys, seeds, and one-time codes are
rejected/redacted by kind only. Public 0x...40 addresses are watch-only
evidence and are preserved; 0x...64 private keys are secrets.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

DOMAINS = ("contextcon_opportunity", "wallet_intent")
EVIDENCE_TIERS = ("confirmed", "inferred", "rumor")
VERDICTS = ("pass", "gate", "quarantine", "hard_reject", "reject",
            "proceed_to_gate", "proceed-to-gate")
BLOCKED_VERDICTS = ("quarantine", "hard_reject", "reject")
CHECK_ORDER = ("eligibility", "deadline", "payer", "payout")
REQUIRED_FIELDS = (
    "snapshot_id", "timestamp", "domain", "trigger_source", "observation",
    "claim", "evidence_tier", "who_benefits", "provenance",
    "redactions_applied",
)
PROVENANCE_FIELDS = ("author", "captured_by", "date", "confidence")
MEMORY_KEEPER = "Memory Keeper"
CROSS_EXAMINER = "Cross-Examiner"
CREDIT_KIND = ("reputation points / loss-avoided receipt only; not money, "
               "tokens, or securities; no real payouts; not redeemable")

# Kind-only secret detection. Values are never returned or logged.
_SECRET_KINDS = (
    ("one-time-code", re.compile(
        r"(?i)\b(one[- ]?time (code|passcode|password)|otp|verification code|"
        r"confirmation code|security code|2fa code)\b\D{0,12}\d{4,8}\b")),
    ("api-key", re.compile(r"\bmko_tkn_[A-Za-z0-9_\-]{8,}\b|\bsk-[A-Za-z0-9_\-]{16,}\b")),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{12,}")),
    ("private-key", re.compile(r"\b0x[0-9a-fA-F]{64}\b")),
    ("labelled-secret", re.compile(
        r"(?i)\b(password|auth[_ ]?token|api[_ ]?key|secret|seed phrase)\s*[:=]\s*\S+")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    # Public 0x...40 addresses are evidence, not secrets; 0x...64 keys are.
)
_SECRET_KEY = re.compile(
    r"(?i)password|token|secret|seed|private|api[_ ]?key|one[_ ]?time|otp|"
    r"verification[_ ]?code|confirmation[_ ]?code")
_REDACTIONS = (
    (re.compile(r"(?i)\b(one[- ]?time (?:code|passcode|password)|otp|"
                r"verification code|confirmation code|security code|2fa code)"
                r"\b\D{0,12}\d{4,8}\b"),
     "one-time code shared once for session [redacted]"),
    (re.compile(r"\bmko_tkn_[A-Za-z0-9_\-]{8,}\b|\bsk-[A-Za-z0-9_\-]{16,}\b"),
     "[redacted-api-key]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{12,}"), "Bearer [redacted]"),
    (re.compile(r"\b0x[0-9a-fA-F]{64}\b"), "[redacted-private-key]"),
    (re.compile(r"(?i)\b(password|auth[_ ]?token|api[_ ]?key|secret|"
                r"seed phrase|recovery phrase|private[ _-]?key)\s*[:=]\s*\S+"),
     r"\1=[redacted]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
     "[redacted-email]"),
    # Public 0x...40 wallet addresses are evidence, not secrets: preserved.
)


def canonical(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def sha256_hex(payload: Any) -> str:
    return hashlib.sha256(canonical(payload).encode()).hexdigest()


def redact_value(value: Any) -> Any:
    """Redact secret-shaped strings before anything is sealed or promoted."""
    if isinstance(value, str):
        out = value
        for pattern, replacement in _REDACTIONS:
            out = pattern.sub(replacement, out)
        return out
    if isinstance(value, dict):
        return {k: ("[redacted]" if _SECRET_KEY.search(str(k))
                    and v not in (None, "", "[redacted]") else redact_value(v))
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(v) for v in value]
    return value


def find_secret_shapes(value: Any) -> list[str]:
    """Return secret *kinds* present (never the values), sorted, de-duplicated."""
    kinds: set[str] = set()
    if isinstance(value, str):
        for kind, pattern in _SECRET_KINDS:
            if pattern.search(value):
                kinds.add(kind)
    elif isinstance(value, dict):
        for key, item in value.items():
            if _SECRET_KEY.search(str(key)) and item not in (None, "", "[redacted]"):
                kinds.add("labelled-secret")
            kinds.update(find_secret_shapes(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            kinds.update(find_secret_shapes(item))
    return sorted(kinds)


def _parse_time(value: Any) -> Optional[datetime]:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def observation_text(observation: Any) -> str:
    """Plain-text view of a string or structured observation, for search."""
    if isinstance(observation, str):
        return observation
    if isinstance(observation, dict):
        bits = [str(observation.get("raw_facts_only", ""))]
        for key in ("chain", "spender", "allowance", "amount_smallest_unit"):
            if observation.get(key) not in (None, ""):
                bits.append(f"{key}={observation[key]}")
        bits.extend(str(a) for a in observation.get("public_addresses", []))
        return " ".join(b for b in bits if b)
    return str(observation or "")


def to_root_snapshot(*, domain: str, observation: Any, claim: str,
                     evidence_tier: str, who_benefits: str,
                     provenance: dict[str, Any],
                     trigger_source: str = "muse-browser",
                     conflicting_claims: Optional[list] = None,
                     snapshot_id: Optional[str] = None,
                     timestamp: Optional[str] = None,
                     topic_key: Optional[str] = None) -> dict[str, Any]:
    """Build one unified Root Snapshot (unsealed; commit_verdict seals it).

    observation may be a plain string (legacy/opportunity) or the unified
    structured object {raw_facts_only, chain, public_addresses,
    amount_smallest_unit, spender, allowance}. Secret-shaped values are
    redacted here, before sealing; public 0x...40 addresses survive.
    """
    if domain not in DOMAINS:
        raise ValueError(f"domain must be one of {DOMAINS}")
    if evidence_tier not in EVIDENCE_TIERS:
        raise ValueError(f"evidence_tier must be one of {EVIDENCE_TIERS}")
    now = datetime.now(timezone.utc)
    snap: dict[str, Any] = {
        "snapshot_id": snapshot_id or
            f"root_{now.strftime('%Y-%m-%dT%H_%MZ')}_{uuid.uuid4().hex[:6]}",
        "timestamp": timestamp or now.isoformat().replace("+00:00", "Z"),
        "domain": domain,
        "trigger_source": trigger_source,
        "observation": copy.deepcopy(observation),
        "claim": claim,
        "evidence_tier": evidence_tier,
        "conflicting_claims": list(conflicting_claims or []),
        "who_benefits": who_benefits,
        "provenance": copy.deepcopy(provenance),
        "redactions_applied": True,
    }
    if topic_key:
        snap["topic_key"] = topic_key
    return redact_value(snap)


def snapshot_hash(snapshot: dict[str, Any]) -> str:
    """sha256 over canonical JSON of the body excluding the hash field."""
    return sha256_hex({k: v for k, v in snapshot.items() if k != "hash"})


def seal_snapshot(snapshot: dict[str, Any], prev_hash: str = "GENESIS") -> dict[str, Any]:
    """Return a redacted, hash-sealed copy. Raw secrets never survive sealing."""
    sealed = redact_value(copy.deepcopy(snapshot))
    sealed.setdefault("conflicting_claims", [])
    sealed.setdefault("domain", "contextcon_opportunity")  # legacy snapshots
    sealed["prev_hash"] = prev_hash
    sealed["redactions_applied"] = True
    sealed.pop("hash", None)
    sealed["hash"] = snapshot_hash(sealed)
    return sealed


def validate_snapshot(snapshot: Any, *, require_hash: bool = False,
                      require_domain: bool = False) -> list[str]:
    """Unified schema validation. Returns error strings (empty = valid).

    Legacy snapshots without domain/structured observation still validate
    unless require_domain=True; new snapshots must carry a known domain.
    """
    if not isinstance(snapshot, dict):
        return ["snapshot must be a JSON object"]
    errors: list[str] = []
    required = REQUIRED_FIELDS if require_domain else tuple(
        f for f in REQUIRED_FIELDS if f != "domain")
    for name in required:
        if name not in snapshot or snapshot[name] in (None, ""):
            errors.append(f"missing required field: {name}")
    if errors:
        return errors
    if not re.fullmatch(r"root_[A-Za-z0-9_\-:.]+", str(snapshot["snapshot_id"])):
        errors.append("snapshot_id must start with root_ and contain no spaces")
    if _parse_time(snapshot["timestamp"]) is None:
        errors.append("timestamp must be ISO-8601")
    if "domain" in snapshot and snapshot["domain"] not in DOMAINS:
        errors.append(f"domain must be one of {DOMAINS}")
    for name in ("trigger_source", "claim", "who_benefits"):
        if not isinstance(snapshot[name], str) or not snapshot[name].strip():
            errors.append(f"{name} must be a non-empty string")
    observation = snapshot["observation"]
    if isinstance(observation, str):
        if not observation.strip():
            errors.append("observation must be a non-empty string or object")
    elif isinstance(observation, dict):
        if not str(observation.get("raw_facts_only", "")).strip():
            errors.append("observation.raw_facts_only must be a non-empty string")
        if observation.get("allowance") not in (None, "exact", "unlimited",
                                                "none", "unknown"):
            errors.append("observation.allowance must be exact|unlimited|none|unknown")
        addresses = observation.get("public_addresses", [])
        if not isinstance(addresses, list) or not all(
                isinstance(a, str) for a in addresses):
            errors.append("observation.public_addresses must be a list of strings")
    else:
        errors.append("observation must be a non-empty string or object")
    if snapshot["evidence_tier"] not in EVIDENCE_TIERS:
        errors.append(f"evidence_tier must be one of {EVIDENCE_TIERS}")
    if not isinstance(snapshot["redactions_applied"], bool):
        errors.append("redactions_applied must be boolean")
    if not isinstance(snapshot.get("conflicting_claims", []), list):
        errors.append("conflicting_claims must be a list")
    if "verdict" in snapshot and snapshot["verdict"] not in VERDICTS:
        errors.append(f"verdict must be one of {VERDICTS}")
    provenance = snapshot["provenance"]
    if not isinstance(provenance, dict):
        errors.append("provenance must be an object")
    else:
        for name in PROVENANCE_FIELDS:
            if name not in provenance or provenance[name] in (None, ""):
                errors.append(f"missing provenance field: {name}")
        confidence = provenance.get("confidence")
        if not isinstance(confidence, (int, float)) or isinstance(confidence, bool) \
                or not 0.0 <= float(confidence) <= 1.0:
            errors.append("provenance.confidence must be a number 0..1")
        if "date" in provenance and _parse_time(str(provenance["date"])) is None \
                and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(provenance["date"])):
            errors.append("provenance.date must be a date or ISO-8601 timestamp")
    if "confidence" in snapshot:
        confidence = snapshot["confidence"]
        if not isinstance(confidence, (int, float)) or isinstance(confidence, bool) \
                or not 0.0 <= float(confidence) <= 1.0:
            errors.append("confidence must be a number 0..1")
    if require_hash or "hash" in snapshot:
        if not re.fullmatch(r"[0-9a-f]{64}", str(snapshot.get("hash", ""))):
            errors.append("hash must be a sha256 hex digest (seal the snapshot first)")
        elif snapshot["hash"] != snapshot_hash(snapshot):
            errors.append("hash mismatch: snapshot body was altered after sealing")
    prev = snapshot.get("prev_hash")
    if prev is not None and prev != "GENESIS" \
            and not re.fullmatch(r"[0-9a-f]{64}", str(prev)):
        errors.append("prev_hash must be GENESIS or a sha256 hex digest")
    return errors


def promotion_gate(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Private scratch -> shared/Meko gate. All fields, sealed, secret-free."""
    errors = validate_snapshot(snapshot, require_hash=True)
    if snapshot.get("redactions_applied") is not True:
        errors.append("redactions_applied must be true before promotion")
    kinds = find_secret_shapes(snapshot)
    if kinds:
        errors.append(f"secret-shaped values present ({', '.join(kinds)}); redact first")
    return {"promotable": not errors, "errors": errors, "secret_kinds": kinds}


class CreditLedger:
    """Append-only, hash-chained reputation-point receipts.

    Points / loss-avoided receipts only -- not money, tokens, or
    securities; no real payouts; illustrative and not redeemable.
    False positives earn 0. No proof, no clap.
    """

    def __init__(self) -> None:
        self.entries: list[dict[str, Any]] = []

    def verify(self) -> bool:
        prev = "GENESIS"
        for entry in self.entries:
            if entry["prev_hash"] != prev:
                return False
            if sha256_hex({k: v for k, v in entry.items() if k != "hash"}) \
                    != entry["hash"]:
                return False
            prev = entry["hash"]
        return True

    def issue(self, *, catcher_id: str, pattern_id: str, snapshot_id: str,
              verdict_id: str, outcome: str, root_hash_valid: bool,
              conflict_or_exploit_proven: bool, action_blocked: bool,
              audit_chain_valid: bool, points: int = 10,
              loss_avoided_estimate: str = "illustrative_only") -> dict[str, Any]:
        """Fire only if all four proofs hold; otherwise record a 0-point denial."""
        proofs = {
            "root_hash_valid": bool(root_hash_valid),
            "conflict_or_exploit_proven": bool(conflict_or_exploit_proven),
            "action_blocked": bool(action_blocked),
            "audit_chain_valid": bool(audit_chain_valid),
        }
        granted = all(proofs.values())
        entry: dict[str, Any] = {
            "credit_id": f"cr_{len(self.entries) + 1:03d}",
            "catcher_id": str(redact_value(catcher_id)),
            "pattern_id": pattern_id,
            "snapshot_id": snapshot_id,
            "verdict_id": verdict_id,
            "outcome": outcome,
            "loss_avoided_estimate": loss_avoided_estimate,
            "points": int(points) if granted else 0,
            "granted": granted,
            "proofs": proofs,
            "credit_kind": CREDIT_KIND,
            "audit_chain_valid": bool(audit_chain_valid),
            "issued_at": datetime.now(timezone.utc).isoformat(),
            "prev_hash": self.entries[-1]["hash"] if self.entries else "GENESIS",
        }
        entry["hash"] = sha256_hex(entry)
        self.entries.append(entry)
        return entry


class RootSpine:
    """The one audit spine: private scratch, shared verdicts, audit, credit.

    Cross-Examiner proposes; Memory Keeper is the only promoter. Blocked
    "no" + why is promoted to shared memory (and, through an adapter,
    planned memory_write (Meko tool memory_add) in dry-run, zero network)
    so later agents inherit it. Raw private scratch stays private.

    Optional seams, both duck-typed so this module stays standalone:
    - store: ContextCon SharedMemoryStore mirror (write/context_search/
      verify_audit_chain). Proposal + promotion records land there too.
    - adapter: MekoAdapter/LocalMekoAdapter (memory_write/context_search/
      traces, planned_calls in dry-run). Live only if caller built it live.
    """

    def __init__(self, store: Any = None, adapter: Any = None) -> None:
        self.store = store or (adapter.store if adapter is not None
                               and getattr(adapter, "store", None) is not None
                               else None)
        self.adapter = adapter
        self.private_scratch: dict[str, dict[str, Any]] = {}
        self.shared_memory: list[dict[str, Any]] = []
        self.audit_events: list[dict[str, Any]] = []
        self.planned_meko_calls: list[dict[str, Any]] = []
        self.ledger = CreditLedger()
        self._last_root_hash = "GENESIS"

    # -- audit -------------------------------------------------------------
    def _log(self, actor: str, action: str, detail: str,
             snapshot_id: Optional[str] = None) -> dict[str, Any]:
        event = {
            "actor": actor, "action": action,
            "detail": str(redact_value(detail)), "snapshot_id": snapshot_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "prev_hash": self.audit_events[-1]["hash"] if self.audit_events
                         else "GENESIS",
        }
        event["hash"] = sha256_hex(event)
        self.audit_events.append(event)
        return event

    def verify_audit_chain(self) -> bool:
        prev = "GENESIS"
        for event in self.audit_events:
            if event["prev_hash"] != prev:
                return False
            if sha256_hex({k: v for k, v in event.items() if k != "hash"}) \
                    != event["hash"]:
                return False
            prev = event["hash"]
        if self.store is not None and not self.store.verify_audit_chain():
            return False
        return True

    def verify_credit_chain(self) -> bool:
        return self.ledger.verify()

    # -- promotion -----------------------------------------------------------
    def promote(self, actor: str, shared_value: dict[str, Any],
                *, confidence: float = 0.8, evidence: str = "") -> dict[str, Any]:
        """Memory Keeper only: shared memory + adapter dry-run/live seam."""
        if actor != MEMORY_KEEPER:
            raise PermissionError(
                "only Memory Keeper may promote private -> shared")
        record = redact_value(copy.deepcopy(shared_value))
        record["promoted_by"] = MEMORY_KEEPER
        self.shared_memory.append(record)
        key = (f"decision:wallet:{record.get('snapshot_id')}"
               if record.get("domain") == "wallet_intent"
               else f"decision:root:{record.get('snapshot_id')}")
        write_kwargs = dict(
            agent=MEMORY_KEEPER, key=key, value=record, scope="shared",
            kind="decision",
            provenance="Memory Keeper promotion of Cross-Examiner proposal",
            evidence=evidence or f"snapshot {record.get('timestamp', '')}",
            confidence=confidence,
            tags=["root", "verdict", str(record.get("verdict", ""))])
        if self.adapter is not None:
            self.adapter.memory_write(**write_kwargs)  # dry-run: planned only
            for call in getattr(self.adapter, "planned_calls", []):
                planned = {"tool": "memory_write (Meko tool memory_add)"
                           if call.get("tool") == "memory_add"
                           else call.get("tool"),
                           "mode": "dry-run", "network_calls": 0, "key": key}
                if planned not in self.planned_meko_calls:
                    self.planned_meko_calls.append(planned)
        elif self.store is not None:
            self.store.write(**write_kwargs)
            self.planned_meko_calls.append({
                "tool": "memory_write (Meko tool memory_add)", "mode": "dry-run",
                "network_calls": 0, "key": key, "scope": "shared",
                "value": record})
        else:
            self.planned_meko_calls.append({
                "tool": "memory_write (Meko tool memory_add)", "mode": "dry-run",
                "network_calls": 0, "key": key, "scope": "shared",
                "value": record})
        self._log(MEMORY_KEEPER, "memory.promote",
                  f"shared verdict {record.get('verdict')} for "
                  f"{record.get('snapshot_id')}", record.get("snapshot_id"))
        return record

    # -- search ----------------------------------------------------------------
    def context_search(self, query: str, limit: int = 5) -> list[dict[str, Any]]:
        """Later agents inherit the 'no': relevance + plain-language why."""
        if self.store is not None:
            hits = self.store.context_search("Builder", query, limit)
            out = []
            for h in hits:
                why = h["why"]
                value = h["record"].value
                if isinstance(value, dict) and value.get("verdict"):
                    why += f"; verdict {value['verdict']}: {value.get('why', '')}"
                out.append({"key": h["record"].key, "score": h["score"],
                            "why": why, "value": value})
            return out
        tokens = set(re.findall(r"[a-z0-9]+", query.lower()))
        scored = []
        for record in self.shared_memory:
            haystack = set(re.findall(
                r"[a-z0-9]+",
                f"{record.get('snapshot_id')} {record.get('claim')} "
                f"{observation_text(record.get('observation'))} "
                f"{record.get('verdict')} {record.get('why')}".lower()))
            overlap = len(tokens & haystack)
            if overlap:
                confidence = float(record.get("confidence", 0.8))
                scored.append({
                    "key": f"decision:root:{record.get('snapshot_id')}",
                    "score": round((overlap / max(len(tokens), 1))
                                   * (0.5 + 0.5 * confidence), 4),
                    "why": f"{overlap} query terms matched; "
                           f"confidence {confidence}; verdict "
                           f"{record.get('verdict')}: {record.get('why')}",
                    "value": record})
        scored.sort(key=lambda item: -item["score"])
        return scored[:limit]

    # -- the bridge ------------------------------------------------------------
    def commit_verdict(self, snapshot: dict[str, Any], verdict: str, why: str,
                       memory_keeper: str = MEMORY_KEEPER, *,
                       proven: bool = False,
                       blocked: Optional[bool] = None,
                       catcher_id: str = "cross-examiner",
                       pattern_id: str = "root_first_quarantine",
                       points: int = 10,
                       checks: Optional[list] = None,
                       reasons: Optional[list] = None,
                       extra_shared: Optional[dict[str, Any]] = None
                       ) -> dict[str, Any]:
        """Validate + seal, audit, promote blocked no+why, credit 4 proofs.

        Cross-Examiner has already proposed (verdict/why); only the Memory
        Keeper may commit/promote. Credit fires only if root hash valid +
        conflict/drain proven + action blocked + audit chain valid.
        """
        if memory_keeper != MEMORY_KEEPER:
            raise PermissionError(
                "only Memory Keeper may promote private -> shared")
        if verdict not in VERDICTS:
            raise ValueError(f"verdict must be one of {VERDICTS}")
        errors = validate_snapshot(snapshot)
        if errors:
            raise ValueError("invalid root snapshot: " + "; ".join(errors))
        secret_kinds = find_secret_shapes(snapshot)
        if "hash" in snapshot and snapshot["hash"] == snapshot_hash(snapshot):
            sealed = redact_value(copy.deepcopy(snapshot))
            sealed.setdefault("domain", "contextcon_opportunity")
            sealed.setdefault("conflicting_claims", [])
            if sealed["hash"] != snapshot_hash(sealed):
                sealed = seal_snapshot(snapshot, prev_hash=self._last_root_hash)
        else:
            sealed = seal_snapshot(snapshot, prev_hash=self._last_root_hash)
        root_hash_valid = sealed["hash"] == snapshot_hash(sealed)
        self.private_scratch[sealed["snapshot_id"]] = sealed
        self._last_root_hash = sealed["hash"]
        self._log(CROSS_EXAMINER, "root.snapshot",
                  f"froze {sealed['snapshot_id']} domain={sealed['domain']} "
                  f"tier={sealed['evidence_tier']}", sealed["snapshot_id"])

        is_blocked = verdict in BLOCKED_VERDICTS if blocked is None \
            else bool(blocked)
        verdict_id = f"verdict_{sealed['snapshot_id']}"
        confidence = float(sealed["provenance"]["confidence"])
        shared_value: dict[str, Any] = {
            "snapshot_id": sealed["snapshot_id"], "verdict_id": verdict_id,
            "domain": sealed["domain"], "decision": verdict, "verdict": verdict,
            "why": str(redact_value(why)),
            "reasons": list(reasons or ([why] if why else [])),
            "checks": list(checks or []),
            "evidence_tier": sealed["evidence_tier"],
            "observation": sealed["observation"], "claim": sealed["claim"],
            "who_benefits": sealed["who_benefits"],
            "conflicting_claims": sealed.get("conflicting_claims", []),
            "root_hash": sealed["hash"], "prev_hash": sealed["prev_hash"],
            "timestamp": sealed["timestamp"], "confidence": confidence,
            "proposed_by": CROSS_EXAMINER, "action_blocked": is_blocked,
            "promotable": promotion_gate(sealed)["promotable"],
            "secret_kinds_redacted": secret_kinds,
            "network_calls": 0,
        }
        if extra_shared:
            shared_value.update(redact_value(copy.deepcopy(extra_shared)))
        # Cross-Examiner proposes in private (store mirror); Memory Keeper promotes.
        if self.store is not None:
            key = (f"decision:wallet:{sealed['snapshot_id']}"
                   if sealed["domain"] == "wallet_intent"
                   else f"decision:root:{sealed['snapshot_id']}")
            self.store.write(
                CROSS_EXAMINER, key, shared_value, scope="private",
                kind="decision", provenance="root-first Cross-Examiner proposal",
                evidence=f"snapshot {sealed['timestamp']}",
                confidence=confidence,
                tags=["root", "verdict", "proposal", verdict])
        self._log(CROSS_EXAMINER, "verdict.propose",
                  f"{verdict}: {why}", sealed["snapshot_id"])
        promoted = self.promote(MEMORY_KEEPER, shared_value,
                                confidence=confidence,
                                evidence=f"snapshot {sealed['timestamp']}")
        credit = self.ledger.issue(
            catcher_id=catcher_id, pattern_id=pattern_id,
            snapshot_id=sealed["snapshot_id"], verdict_id=verdict_id,
            outcome=f"{verdict}_no_downstream_action" if is_blocked else verdict,
            root_hash_valid=root_hash_valid,
            conflict_or_exploit_proven=bool(proven),
            action_blocked=is_blocked,
            audit_chain_valid=self.verify_audit_chain(),
            points=points)
        self._log(MEMORY_KEEPER, "credit.issue",
                  f"{credit['points']} points for {pattern_id}; "
                  f"proofs={credit['proofs']}", sealed["snapshot_id"])
        return {
            "snapshot_id": sealed["snapshot_id"],
            "domain": sealed["domain"],
            "root_snapshot": sealed, "root_hash": sealed["hash"],
            "root_hash_valid": root_hash_valid,
            "secret_kinds_redacted": secret_kinds,
            "promotion_gate": promotion_gate(sealed),
            "verdict_id": verdict_id, "decision": verdict, "verdict": verdict,
            "why": shared_value["why"], "reasons": shared_value["reasons"],
            "checks": shared_value["checks"],
            "proposed_by": CROSS_EXAMINER, "promoted_by": MEMORY_KEEPER,
            "shared_verdict": promoted,
            "shared_memory": list(self.shared_memory),
            "planned_meko_calls": list(self.planned_meko_calls),
            "planned_memory_write":
                "memory_write (Meko tool memory_add) dry-run; zero network",
            "audit_event": self.audit_events[-1],
            "audit_events": list(self.audit_events),
            "credit": credit,
            "audit_chain_valid": self.verify_audit_chain(),
            "credit_chain_valid": self.verify_credit_chain(),
            "network_calls": 0,
        }


def commit_verdict(snapshot: dict[str, Any], verdict: str, why: str,
                   memory_keeper: str = MEMORY_KEEPER, *,
                   spine: Optional[RootSpine] = None,
                   **kwargs: Any) -> dict[str, Any]:
    """Module-level bridge used by both entry points.

    Pass a shared RootSpine to keep one chain across calls; without one a
    fresh spine is created and returned in the result as result["spine"].
    """
    spine = spine or RootSpine()
    result = spine.commit_verdict(snapshot, verdict, why, memory_keeper,
                                  **kwargs)
    result["spine"] = spine
    return result
