"""ContextCon local prototype: governed shared memory for Peace+Muse gears.

Local-only, fictional-data-first. This is NOT Meko and makes no network calls.
It models the Meko-shaped surface (memory / context_search / traces) so a real
Meko MCP/REST adapter can replace LocalMekoAdapter after Peace approves accounts.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable, Optional

AGENTS = (
    "Commander", "Cross-Examiner", "Builder", "Browser Operator",
    "Market Hunter", "Security Auditor", "Memory Keeper",
)

_SECRET_PATTERNS = [
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[redacted-email]"),
    (re.compile(r"\bAC[0-9a-fA-F]{32}\b"), "[redacted-account-sid]"),
    (re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b"), "[redacted-phone]"),
    (re.compile(r"(?i)\b(password|auth[_ ]?token|api[_ ]?key|secret|seed phrase|private key)\s*[:=]\s*\S+"),
     r"\1=[redacted]"),
    # One-time codes are secret-shaped: keep only a redacted event, never the code.
    (re.compile(r"(?i)\b(one[- ]?time (?:code|passcode|password)|otp|verification code|"
                r"confirmation code|security code|2fa code)\b\D{0,12}\d{4,8}\b"),
     "one-time code shared once for session [redacted]"),
    (re.compile(r"\bmko_tkn_[A-Za-z0-9_\-]{8,}\b"), "[redacted-api-key]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{12,}"), "Bearer [redacted]"),
    (re.compile(r"\b0x[0-9a-fA-F]{64}\b"), "[redacted-private-key]"),
    # Public 0x...40 wallet addresses are evidence, not secrets: preserved.
    # 0x...64 private keys above are secrets: always redacted.
]


def redact(value: Any) -> Any:
    """Redact secret-shaped strings before anything enters shared memory."""
    if isinstance(value, str):
        out = value
        for pattern, replacement in _SECRET_PATTERNS:
            out = pattern.sub(replacement, out)
        return out
    if isinstance(value, dict):
        return {k: ("[redacted]" if re.search(
                        r"(?i)password|token|secret|seed|private|api[_ ]?key|one[_ ]?time|otp|"
                        r"verification[_ ]?code|confirmation[_ ]?code", str(k))
                    else redact(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


def _hash(payload: Any) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text.lower()))


@dataclass
class MemoryRecord:
    agent: str
    key: str
    value: Any
    scope: str = "shared"               # private | shared
    kind: str = "fact"                  # fact | lesson | decision | evidence | artifact
    provenance: str = "local-demo"      # where this came from
    evidence: str = ""                  # dated source / test / URL label
    confidence: float = 0.8
    tags: list[str] = field(default_factory=list)
    supersedes: Optional[str] = None
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    prev_hash: str = ""
    record_hash: str = ""
    active: bool = True

    def seal(self, prev_hash: str) -> None:
        self.prev_hash = prev_hash
        body = asdict(self)
        body.pop("record_hash", None)
        self.record_hash = _hash(body)


@dataclass
class AuditEvent:
    actor: str
    action: str
    detail: str
    record_id: Optional[str] = None
    at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    prev_hash: str = ""
    event_hash: str = ""

    def seal(self, prev_hash: str) -> None:
        self.prev_hash = prev_hash
        body = asdict(self)
        body.pop("event_hash", None)
        self.event_hash = _hash(body)


class SharedMemoryStore:
    """Private + shared memory with provenance, conflicts, and hash-chained audit."""

    def __init__(self) -> None:
        self.records: list[MemoryRecord] = []
        self.audit: list[AuditEvent] = []

    # -- audit -------------------------------------------------------------
    def _log(self, actor: str, action: str, detail: str, record_id: Optional[str] = None) -> None:
        event = AuditEvent(actor=actor, action=action, detail=str(redact(detail)), record_id=record_id)
        event.seal(self.audit[-1].event_hash if self.audit else "GENESIS")
        self.audit.append(event)

    def verify_audit_chain(self) -> bool:
        prev = "GENESIS"
        for event in self.audit:
            if event.prev_hash != prev:
                return False
            body = asdict(event); body.pop("event_hash", None)
            if _hash(body) != event.event_hash:
                return False
            prev = event.event_hash
        return True

    # -- write -------------------------------------------------------------
    def write(self, agent: str, key: str, value: Any, *, scope: str = "shared",
              kind: str = "fact", provenance: str = "local-demo", evidence: str = "",
              confidence: float = 0.8, tags: Iterable[str] = (),
              supersedes: Optional[str] = None) -> MemoryRecord:
        if agent not in AGENTS:
            raise ValueError(f"unknown agent: {agent}")
        if scope not in ("private", "shared"):
            raise ValueError("scope must be private or shared")
        if not 0.0 <= confidence <= 1.0:
            raise ValueError("confidence must be 0..1")
        record = MemoryRecord(
            agent=agent, key=key.strip().lower(), value=redact(value), scope=scope,
            kind=kind, provenance=str(redact(provenance)), evidence=str(redact(evidence)),
            confidence=confidence, tags=sorted(set(tags)), supersedes=supersedes,
        )
        record.seal(self.records[-1].record_hash if self.records else "GENESIS")
        self.records.append(record)
        if supersedes:
            for old in self.records:
                if old.id == supersedes:
                    old.active = False
        self._log(agent, "memory.write",
                  f"{scope} {kind} {record.key} confidence={confidence}", record.id)
        return record

    def promote(self, agent: str, record_id: str) -> MemoryRecord:
        """Private -> shared promotion. Memory Keeper is the only promoter."""
        if agent != "Memory Keeper":
            raise PermissionError("only Memory Keeper may promote private -> shared")
        source = next((r for r in self.records if r.id == record_id), None)
        if source is None:
            raise KeyError(record_id)
        promoted = self.write(agent, source.key, source.value, scope="shared", kind=source.kind,
                              provenance=f"promoted from {source.agent} private memory",
                              evidence=source.evidence, confidence=source.confidence,
                              tags=source.tags, supersedes=source.id)
        self._log(agent, "memory.promote", f"{source.id} -> {promoted.id}", promoted.id)
        return promoted

    # -- read --------------------------------------------------------------
    def visible_to(self, agent: str) -> list[MemoryRecord]:
        return [r for r in self.records if r.active and (r.scope == "shared" or r.agent == agent)]

    def get(self, agent: str, key: str) -> list[MemoryRecord]:
        key = key.strip().lower()
        return [r for r in self.visible_to(agent) if r.key == key]

    def context_search(self, agent: str, query: str, limit: int = 5) -> list[dict[str, Any]]:
        """Relevance-scored retrieval; explains score instead of dumping context."""
        query_tokens = _tokens(query)
        scored = []
        for record in self.visible_to(agent):
            haystack = _tokens(f"{record.key} {record.value} {' '.join(record.tags)} {record.kind}")
            overlap = len(query_tokens & haystack)
            if overlap == 0:
                continue
            score = round((overlap / max(len(query_tokens), 1)) * (0.5 + 0.5 * record.confidence), 4)
            scored.append({"record": record, "score": score,
                           "why": f"{overlap} query terms matched; confidence {record.confidence}"})
        scored.sort(key=lambda item: (-item["score"], item["record"].created_at))
        self._log(agent, "context_search", f"query={query!r} hits={len(scored[:limit])}")
        return scored[:limit]

    # -- conflicts ---------------------------------------------------------
    def conflicts(self) -> list[dict[str, Any]]:
        """Same shared key, different active values = conflict needing resolution."""
        by_key: dict[str, list[MemoryRecord]] = {}
        for record in self.records:
            if record.active and record.scope == "shared":
                by_key.setdefault(record.key, []).append(record)
        out = []
        for key, records in by_key.items():
            values = {json.dumps(r.value, sort_keys=True, default=str) for r in records}
            if len(values) > 1:
                out.append({"key": key, "records": records,
                            "agents": sorted({r.agent for r in records})})
        return out

    def resolve_conflict(self, agent: str, key: str, winning_value: Any,
                         evidence: str) -> MemoryRecord:
        """Resolution supersedes every conflicting record; history stays auditable."""
        conflicting = [r for r in self.records
                       if r.active and r.scope == "shared" and r.key == key.strip().lower()]
        winner = self.write(agent, key, winning_value, scope="shared", kind="decision",
                            provenance="conflict resolution", evidence=evidence, confidence=0.95)
        for old in conflicting:
            old.active = False
        self._log(agent, "memory.resolve_conflict",
                  f"{key}: superseded {[r.id for r in conflicting]}", winner.id)
        return winner

    # -- traces ------------------------------------------------------------
    def decision_trace(self, key: Optional[str] = None) -> list[dict[str, Any]]:
        records = [r for r in self.records if key is None or r.key == key.strip().lower()]
        return [{"id": r.id, "agent": r.agent, "key": r.key, "value": r.value,
                 "scope": r.scope, "kind": r.kind, "provenance": r.provenance,
                 "evidence": r.evidence, "confidence": r.confidence, "active": r.active,
                 "created_at": r.created_at, "hash": r.record_hash[:12]} for r in records]

    def export_audit(self) -> dict[str, Any]:
        return {"records": self.decision_trace(),
                "events": [asdict(e) for e in self.audit],
                "audit_chain_valid": self.verify_audit_chain(),
                "conflicts": [{"key": c["key"], "agents": c["agents"]} for c in self.conflicts()]}


class LocalMekoAdapter:
    """Meko-shaped local adapter. Swap for real Meko MCP/REST after account gate.

    Future env names only (values set by Peace in host, never in repo):
    MEKO_MCP_URL, MEKO_API_KEY, MEKO_DATAPACK_ID.
    """

    def __init__(self, store: Optional[SharedMemoryStore] = None) -> None:
        self.store = store or SharedMemoryStore()
        self.backend = "local-mock-not-meko"

    def memory_write(self, **kwargs: Any) -> MemoryRecord:
        return self.store.write(**kwargs)

    def context_search(self, agent: str, query: str, limit: int = 5) -> list[dict[str, Any]]:
        return self.store.context_search(agent, query, limit)

    def traces(self, key: Optional[str] = None) -> list[dict[str, Any]]:
        return self.store.decision_trace(key)


@dataclass
class Opportunity:
    name: str
    eligible_region: Optional[bool]      # None = unknown, blocks proceed
    deadline: Optional[str]              # ISO date/datetime
    payer: Optional[str]
    payout: Optional[str]
    requires_deposit: bool = False
    requires_private_key: bool = False


def cross_examine(store: SharedMemoryStore, opp: Opportunity,
                  today: Optional[str] = None) -> dict[str, Any]:
    """Eligibility -> deadline -> payer -> payout, using shared lessons.

    Unknown is not eligible. Deposit/private-key patterns are hard rejects.
    """
    today = today or datetime.now(timezone.utc).date().isoformat()
    reasons: list[str] = []
    if opp.requires_private_key:
        reasons.append("hard abort: private-key/seed pattern")
    if opp.requires_deposit:
        reasons.append("deposit-to-earn pattern: capital at risk, not free")
    if opp.eligible_region is False:
        reasons.append("region ineligible")
    elif opp.eligible_region is None:
        reasons.append("eligibility unknown: verify official rules before building")
    if not opp.deadline:
        reasons.append("deadline unknown")
    elif opp.deadline[:10] < today:
        reasons.append(f"expired deadline {opp.deadline}")
    if not opp.payer:
        reasons.append("payer unnamed")
    if not opp.payout:
        reasons.append("payout asset/amount/date unknown")

    lessons = store.context_search("Cross-Examiner", f"{opp.name} expired regional deposit eligibility")
    hard = any(r.startswith("hard abort") or "ineligible" in r or "expired" in r
               or "deposit-to-earn" in r for r in reasons)
    decision = "reject" if hard else ("verify-first" if reasons else "proceed-to-gate")
    result = {"opportunity": opp.name, "decision": decision, "reasons": reasons,
              "lessons_reused": [hit["record"].key for hit in lessons]}
    # Cross-Examiner proposes; Memory Keeper is the only promoter to shared.
    proposal = store.write(
        "Cross-Examiner", f"decision:{opp.name.lower().replace(' ', '-')}",
        result, scope="private", kind="decision",
        provenance="anti-trick protocol (Cross-Examiner proposal)",
        evidence=f"checked {today}", confidence=0.9,
        tags=["anti-trick", "decision", "proposal"])
    store.promote("Memory Keeper", proposal.id)
    return result


def seed_demo(store: SharedMemoryStore) -> None:
    """Fictional replay of real lessons, with no private user data."""
    store.write("Market Hunter", "lesson:expired-quest-displayed-live",
                "A displayed quest can be expired; read activity and claim windows.",
                kind="lesson", provenance="fictional replay", evidence="demo fixture 2026-12-24",
                confidence=0.95, tags=["expired", "eligibility", "quest"])
    store.write("Cross-Examiner", "lesson:regional-listing",
                "Regional listings can exclude your country; eligibility before drafting.",
                kind="lesson", provenance="fictional replay", evidence="demo fixture 2026-12-24",
                confidence=0.95, tags=["regional", "eligibility"])
    store.write("Security Auditor", "lesson:deposit-to-earn",
                "Funding first to unlock a smaller reward is a deposit pattern.",
                kind="lesson", provenance="fictional replay", evidence="demo fixture 2026-12-24",
                confidence=0.95, tags=["deposit", "eligibility"])
    store.write("Builder", "northstar:audit-rule",
                "Never double-book; never invent price or arrival; escalate emergencies to a human.",
                kind="fact", provenance="NorthStar prototype", evidence="30/30 local audit tests",
                confidence=0.9, tags=["northstar", "audit", "booking"])
    store.write("Memory Keeper", "private:scratch-note",
                "Draft thought not ready to share.", scope="private", kind="fact",
                provenance="local demo", confidence=0.5, tags=["scratch"])


def run_demo() -> dict[str, Any]:
    started = time.perf_counter()
    adapter = LocalMekoAdapter()
    store = adapter.store
    seed_demo(store)

    # Conflict: two agents disagree on a deadline; Cross-Examiner resolves with evidence.
    store.write("Market Hunter", "contextcon:deadline", "2027-01-18", provenance="aggregator",
                evidence="secondary listing", confidence=0.5, tags=["contextcon", "deadline"])
    store.write("Cross-Examiner", "contextcon:deadline", "2027-01-17 23:59 PT",
                provenance="official HackerEarth page", evidence="checked 2026-12-24",
                confidence=0.95, tags=["contextcon", "deadline"])
    conflicts_before = [c["key"] for c in store.conflicts()]
    store.resolve_conflict("Commander", "contextcon:deadline", "2027-01-17 23:59 PT",
                           evidence="official HackerEarth page checked 2026-12-24")

    verdicts = [
        cross_examine(store, Opportunity(
            "Fictional Expired Quest", True, "2026-11-07", "Sponsor", "$10"), today="2026-12-24"),
        cross_examine(store, Opportunity(
            "Fictional Regional Bounty", False, "2027-01-31", "Sponsor", "250 tokens"),
            today="2026-12-24"),
        cross_examine(store, Opportunity(
            "ContextCon Remember Everything", True, "2027-01-17", "Yugabyte",
            "$10,000 pool, five awards"), today="2026-12-24"),
    ]
    search = adapter.context_search("Builder", "northstar double-book audit human")
    return {
        "backend": adapter.backend,
        "conflicts_before_resolution": conflicts_before,
        "conflicts_after_resolution": [c["key"] for c in store.conflicts()],
        "verdicts": verdicts,
        "builder_reused": [{"key": h["record"].key, "score": h["score"], "why": h["why"]}
                           for h in search],
        "audit_chain_valid": store.verify_audit_chain(),
        "records": len(store.records),
        "audit_events": len(store.audit),
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
    }


def main(argv: Optional[list[str]] = None) -> int:
    """CLI: demo by default; Root Snapshot ingest with --ingest.

    python3 src/contextcon.py --ingest root_snapshot.json
    python3 src/contextcon.py --ingest examples/coinbase-rumor-root-snapshot.json --meko-dry-run
    python3 src/contextcon.py --sample-coinbase

    Ingest validates + hash-seals the snapshot before interpretation. Raw
    capture stays in private scratch; Cross-Examiner proposes a verdict and
    Memory Keeper (only promoter) promotes the governed verdict + why to
    shared memory (planned memory_write (Meko tool memory_add) with
    --meko-dry-run, zero network). Credit records reputation points only --
    not money/tokens/securities -- awarded only if root hash valid +
    conflict/exploit proven (--proven) + action blocked + audit chain
    valid. Otherwise 0. False positives earn 0. No proof, no clap.
    """
    import argparse

    parser = argparse.ArgumentParser(description="ContextCon governed shared memory")
    parser.add_argument("--ingest", metavar="FILE",
                        help="ingest a Root Snapshot JSON file")
    parser.add_argument("--sample-coinbase", action="store_true",
                        help="ingest the built-in Coinbase $80M rumor sample")
    parser.add_argument("--meko-dry-run", action="store_true",
                        help="write verdict through MekoAdapter dry-run (no network)")
    parser.add_argument("--opportunity", metavar="JSON",
                        help='JSON: {"eligibility":true,"deadline":"2027-01-17",'
                             '"payer":"...","payout":"..."}')
    parser.add_argument("--catcher", default="cross-examiner")
    parser.add_argument("--pattern", default="root_first_quarantine")
    parser.add_argument("--proven", action="store_true",
                        help="conflict/exploit is proven (required for credit)")
    parser.add_argument("--points", type=int, default=10)
    args = parser.parse_args(argv)

    if not args.ingest and not args.sample_coinbase:
        print(json.dumps(run_demo(), indent=2))
        return 0

    from root_snapshot import RootFirstEngine, sample_coinbase_rumor

    if args.sample_coinbase:
        snapshot = sample_coinbase_rumor()
    else:
        with open(args.ingest, encoding="utf-8") as handle:
            snapshot = json.load(handle)
    opportunity = json.loads(args.opportunity) if args.opportunity else None

    adapter = None
    if args.meko_dry_run:
        from meko_adapter import MekoAdapter
        adapter = MekoAdapter.from_env(dry_run=True)
    engine = RootFirstEngine(adapter=adapter)
    try:
        result = engine.ingest(
            snapshot, opportunity=opportunity, catcher_id=args.catcher,
            pattern_id=args.pattern, conflict_or_exploit_proven=args.proven,
            points=args.points)
    except (ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2))
        return 2
    if adapter is not None:
        result["meko_backend"] = adapter.backend
        result["meko_planned_calls"] = [
            {"tool": "memory_write (Meko tool memory_add)"
             if call["tool"] == "memory_add" else call["tool"]}
            for call in adapter.planned_calls]
    # Later agents inherit the "no": prove shared search finds the verdict.
    hits = engine.store.context_search(
        "Builder", f"{snapshot.get('claim', '')} quarantine verdict root")
    result["shared_search_hits"] = [
        {"key": hit["record"].key, "score": hit["score"], "why": hit["why"]}
        for hit in hits]
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
