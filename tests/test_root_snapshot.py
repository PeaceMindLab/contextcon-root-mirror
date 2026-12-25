import copy
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from contextcon import redact
from meko_adapter import MekoAdapter
from root_snapshot import (CreditLedger, RootFirstEngine, cross_examine_snapshot,
                           find_secret_shapes, promotion_gate, sample_coinbase_rumor, snapshot_hash,
                           seal_root_snapshot, snapshot_hash, validate_root_snapshot)

REPO = os.path.join(os.path.dirname(__file__), '..')
CLEAN_OPP = {"eligibility": True, "deadline": "2027-01-17",
             "payer": "Sponsor", "payout": "$1,000"}


def confirmed_snapshot(**overrides):
    snap = {
        "snapshot_id": "root_2026-12-25T10_00Z_002",
        "timestamp": "2026-12-25T10:00:00Z",
        "trigger_source": "official-rules-page",
        "topic_key": "demo-opportunity",
        "observation": "Official rules list Canada as eligible",
        "claim": "Opportunity is open to Toronto entrants",
        "evidence_tier": "confirmed",
        "conflicting_claims": [],
        "who_benefits": "Entrants who verify before building",
        "provenance": {"author": "official rules", "captured_by": "Cross-Examiner",
                       "date": "2026-12-25", "confidence": 0.95},
        "redactions_applied": True,
    }
    snap.update(overrides)
    return snap


class SchemaTests(unittest.TestCase):
    def test_sample_validates_and_seals(self):
        sealed = seal_root_snapshot(sample_coinbase_rumor())
        self.assertEqual(validate_root_snapshot(sealed, require_hash=True), [])
        self.assertEqual(sealed["hash"], snapshot_hash(sealed))
        self.assertTrue(promotion_gate(sealed)["promotable"])

    def test_missing_gate_fields_rejected(self):
        for field in ("snapshot_id", "timestamp", "observation", "claim",
                      "evidence_tier", "who_benefits", "provenance"):
            snap = sample_coinbase_rumor()
            del snap[field]
            self.assertTrue(validate_root_snapshot(snap), field)
        snap = sample_coinbase_rumor()
        del snap["provenance"]["confidence"]
        self.assertTrue(any("confidence" in e for e in validate_root_snapshot(snap)))

    def test_bad_tier_confidence_timestamp_rejected(self):
        snap = sample_coinbase_rumor()
        snap["evidence_tier"] = "probably"
        snap["provenance"]["confidence"] = 1.5
        snap["timestamp"] = "yesterday-ish"
        errors = validate_root_snapshot(snap)
        self.assertEqual(len(errors), 3)

    def test_tampered_hash_detected(self):
        sealed = seal_root_snapshot(sample_coinbase_rumor())
        sealed["claim"] = "Confirmed $80M hack, act now"
        self.assertTrue(any("hash mismatch" in e
                            for e in validate_root_snapshot(sealed, require_hash=True)))
        self.assertFalse(promotion_gate(sealed)["promotable"])


class RedactionTests(unittest.TestCase):
    def test_one_time_code_never_stored_raw(self):
        text = "verification code 123456 and one-time code: 987654"
        out = redact(text)
        self.assertNotIn("123456", out)
        self.assertNotIn("987654", out)
        self.assertIn("one-time code shared once for session", out)
        self.assertEqual(find_secret_shapes(text), ["one-time-code"])
        self.assertEqual(redact({"otp": "123456"})["otp"], "[redacted]")

    def test_secret_kinds_only_no_values(self):
        kinds = find_secret_shapes(
            {"note": "mail a@example.com key mko_tkn_TESTONLY123456"})
        self.assertEqual(kinds, ["api-key", "email"])
        self.assertNotIn("TESTONLY", str(kinds))

    def test_ingest_redacts_secret_before_scratch_and_shared(self):
        engine = RootFirstEngine()
        snap = confirmed_snapshot(
            observation="Official rules; verification code 246810 was shared")
        result = engine.ingest(snap, opportunity=CLEAN_OPP, today="2026-12-25")
        self.assertEqual(result["secret_kinds_redacted"], ["one-time-code"])
        stored = json.dumps(engine.scratch) + json.dumps(
            engine.store.export_audit(), default=str)
        self.assertNotIn("246810", stored)
        self.assertEqual(result["decision"], "quarantine")  # verify source first


class CrossExamineSnapshotTests(unittest.TestCase):
    def test_coinbase_rumor_quarantined_unknown_eligibility(self):
        verdict = cross_examine_snapshot(
            seal_root_snapshot(sample_coinbase_rumor()), today="2026-12-25")
        self.assertEqual(verdict["decision"], "quarantine")
        self.assertEqual([c["check"] for c in verdict["checks"]],
                         ["eligibility", "deadline", "payer", "payout"])
        self.assertEqual(verdict["checks"][0]["status"], "unknown")
        self.assertTrue(any("rumor" in r for r in verdict["reasons"]))

    def test_unknown_eligibility_never_proceeds(self):
        verdict = cross_examine_snapshot(
            confirmed_snapshot(),
            {"deadline": "2027-01-17", "payer": "S", "payout": "$1"},
            today="2026-12-25")
        self.assertEqual(verdict["decision"], "quarantine")

    def test_hard_rejects(self):
        for claim in ("Deposit to unlock your reward",
                      "Import your private key to claim",
                      "Region-locked: only open for people in Ukraine"):
            verdict = cross_examine_snapshot(
                confirmed_snapshot(claim=claim), CLEAN_OPP, today="2026-12-25")
            self.assertEqual(verdict["decision"], "reject", claim)
        expired = cross_examine_snapshot(
            confirmed_snapshot(),
            {**CLEAN_OPP, "deadline": "2026-11-07"}, today="2026-12-25")
        self.assertEqual(expired["decision"], "reject")

    def test_clean_confirmed_proceeds_to_gate(self):
        verdict = cross_examine_snapshot(
            confirmed_snapshot(), CLEAN_OPP, today="2026-12-25")
        self.assertEqual(verdict["decision"], "proceed-to-gate")
        self.assertEqual(verdict["reasons"], [])


class EngineTests(unittest.TestCase):
    def test_ingest_quarantine_verdict_shared_scratch_private(self):
        engine = RootFirstEngine()
        result = engine.ingest(sample_coinbase_rumor(), today="2026-12-25")
        self.assertEqual(result["decision"], "quarantine")
        self.assertTrue(result["root_hash_valid"])
        self.assertTrue(result["audit_chain_valid"])
        # Verdict + why inherited by later agents via shared search.
        hits = engine.store.context_search("Builder", "coinbase hack quarantine")
        self.assertTrue(any(h["record"].key.startswith("decision:root:")
                            for h in hits))
        # Raw capture stays private scratch.
        scratch_key = "root:scratch:root_2026-12-25T09_57Z_001"
        self.assertEqual(engine.store.get("Builder", scratch_key), [])
        self.assertEqual(len(engine.store.get("Memory Keeper", scratch_key)), 1)

    def test_rumor_credit_zero_without_proof(self):
        engine = RootFirstEngine()
        result = engine.ingest(sample_coinbase_rumor(), today="2026-12-25")
        self.assertEqual(result["credit"]["points"], 0)
        self.assertFalse(result["credit"]["granted"])
        self.assertTrue(result["credit_chain_valid"])

    def test_credit_fires_only_with_all_four_proofs(self):
        engine = RootFirstEngine()
        result = engine.ingest(
            sample_coinbase_rumor(), today="2026-12-25",
            catcher_id="human_vibe_coder", pattern_id="rumor_presented_as_fact",
            conflict_or_exploit_proven=True)
        self.assertEqual(result["credit"]["points"], 10)
        self.assertTrue(result["credit"]["granted"])
        self.assertTrue(engine.ledger.verify())

    def test_credit_denied_if_not_blocked_or_audit_invalid(self):
        ledger = CreditLedger()
        base = dict(catcher_id="c", pattern_id="p", snapshot_id="root_x",
                    verdict_id="verdict_x", outcome="quarantined",
                    root_hash_valid=True, conflict_or_exploit_proven=True,
                    action_blocked=True, audit_chain_valid=True)
        self.assertEqual(ledger.issue(**base)["points"], 10)
        self.assertEqual(ledger.issue(**{**base, "action_blocked": False})["points"], 0)
        self.assertEqual(ledger.issue(**{**base, "audit_chain_valid": False})["points"], 0)
        self.assertEqual(ledger.issue(**{**base, "root_hash_valid": False})["points"], 0)
        self.assertTrue(ledger.verify())
        ledger.entries[0]["points"] = 9999
        self.assertFalse(ledger.verify())

    def test_conflict_retains_both_supersede_verified_only(self):
        engine = RootFirstEngine()
        engine.ingest(sample_coinbase_rumor(), today="2026-12-25")
        rival = sample_coinbase_rumor()
        rival.update(snapshot_id="root_2026-12-25T11_00Z_003",
                     timestamp="2026-12-25T11:00:00Z",
                     claim="Amount was small corporate cash only",
                     evidence_tier="inferred", conflicting_claims=[])
        rival["provenance"] = {**rival["provenance"], "confidence": 0.6}
        result = engine.ingest(rival, today="2026-12-25")
        self.assertEqual(result["conflicts_with"], ["root_2026-12-25T09_57Z_001"])
        self.assertEqual(len(engine.scratch), 2)  # both retained
        with self.assertRaises(ValueError):       # inferred cannot supersede
            engine.supersede("root_2026-12-25T09_57Z_001", rival["snapshot_id"])
        verified = copy.deepcopy(rival)
        verified.update(snapshot_id="root_2026-12-25T12_00Z_004",
                        timestamp="2026-12-25T12:00:00Z",
                        evidence_tier="confirmed")
        verified["provenance"] = {**verified["provenance"], "confidence": 0.95}
        engine.ingest(verified, today="2026-12-25")
        outcome = engine.supersede("root_2026-12-25T09_57Z_001",
                                   verified["snapshot_id"])
        self.assertTrue(outcome["both_retained"])
        self.assertEqual(len(engine.scratch), 3)

    def test_meko_dry_run_verdict_write_planned_no_network(self):
        adapter = MekoAdapter.from_env(dry_run=True, environ={})
        engine = RootFirstEngine(adapter=adapter)
        result = engine.ingest(sample_coinbase_rumor(), today="2026-12-25")
        self.assertEqual(result["decision"], "quarantine")
        self.assertEqual(adapter.backend, "meko-dry-run")
        self.assertEqual([c["tool"] for c in adapter.planned_calls], ["memory_add"])
        planned = json.dumps(adapter.planned_calls)
        self.assertIn("quarantine", planned)


    def test_public_address_evidence_private_key_secret(self):
        addr = "0x" + "a" * 40
        snap = sample_coinbase_rumor()
        snap["observation"]["raw_facts_only"] += f" from {addr}"
        snap["observation"]["public_addresses"] = [addr]
        self.assertNotIn("wallet-address", find_secret_shapes(snap))
        self.assertTrue(promotion_gate(seal_root_snapshot(snap))["promotable"])
        snap["observation"]["raw_facts_only"] += " key 0x" + "b" * 64
        self.assertIn("private-key", find_secret_shapes(snap))

    def test_supersede_equal_tie_stays_flagged(self):
        engine = RootFirstEngine()
        engine.ingest(sample_coinbase_rumor(), today="2026-12-25")
        tie = sample_coinbase_rumor()
        tie.update(snapshot_id="root_2026-12-25T09_57Z_009",
                   claim="Different claim, same time and confidence",
                   evidence_tier="confirmed", conflicting_claims=[])
        engine.ingest(tie, today="2026-12-25")
        with self.assertRaises(ValueError):
            engine.supersede("root_2026-12-25T09_57Z_001", tie["snapshot_id"])
        self.assertEqual(len(engine.scratch), 2)

    def test_retroactive_credit_original_catcher_only_when_confirmed(self):
        engine = RootFirstEngine()
        result = engine.ingest(sample_coinbase_rumor(), today="2026-12-25")
        self.assertEqual(result["credit"]["points"], 0)
        denied = engine.issue_retroactive_credit(
            result["snapshot_id"], confirmed_evidence=False,
            downstream_action_occurred=False)
        self.assertEqual(denied["points"], 0)  # false positive / unproven
        granted = engine.issue_retroactive_credit(
            result["snapshot_id"], confirmed_evidence=True,
            downstream_action_occurred=False)
        self.assertEqual(granted["points"], 10)
        again = engine.issue_retroactive_credit(
            result["snapshot_id"], confirmed_evidence=True,
            downstream_action_occurred=False)
        self.assertEqual(again["points"], 0)  # no double credit
        self.assertTrue(engine.ledger.verify())

    def test_example_snapshot_hash_canonical_genesis(self):
        path = os.path.join(REPO, "examples",
                            "coinbase-rumor-root-snapshot.json")
        with open(path, encoding="utf-8") as fh:
            snap = json.load(fh)
        self.assertEqual(snap["prev_hash"], "GENESIS")
        self.assertEqual(snap["hash"], snapshot_hash(snap))
        self.assertEqual(validate_root_snapshot(snap, require_hash=True), [])


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(REPO, "src", "contextcon.py"), *args],
            capture_output=True, text=True, cwd=REPO, timeout=30)

    def test_cli_ingest_sample_file(self):
        proc = self.run_cli(
            "--ingest", "examples/coinbase-rumor-root-snapshot.json",
            "--meko-dry-run")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["decision"], "quarantine")
        self.assertEqual(out["credit"]["points"], 0)
        self.assertEqual(out["meko_backend"], "meko-dry-run")
        self.assertTrue(out["shared_search_hits"])
        self.assertEqual(out["proposed_by"], "Cross-Examiner")
        self.assertEqual(out["promoted_by"], "Memory Keeper")
        self.assertEqual(out["meko_planned_calls"],
                         [{"tool": "memory_write (Meko tool memory_add)"}])
        self.assertTrue(out["audit_chain_valid"])

    def test_cli_sample_coinbase(self):
        proc = self.run_cli("--sample-coinbase")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["decision"], "quarantine")


if __name__ == "__main__":
    unittest.main()
