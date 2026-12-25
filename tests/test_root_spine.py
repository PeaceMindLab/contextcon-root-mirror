import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from root_snapshot import RootFirstEngine, sample_coinbase_rumor
from root_spine import (RootSpine, commit_verdict, to_root_snapshot,
                        validate_snapshot)

PROV = {"author": "official rules", "captured_by": "Cross-Examiner",
        "date": "2026-12-25", "confidence": 0.95}
ADDR = "0x" + "1" * 40


def wallet_snapshot(**overrides):
    kwargs = dict(
        domain="wallet_intent",
        observation={"raw_facts_only": f"unlimited approval to {ADDR}",
                     "chain": "ethereum", "public_addresses": [ADDR],
                     "amount_smallest_unit": None, "spender": ADDR,
                     "allowance": "unlimited"},
        claim="Approval request claims approve is safe",
        evidence_tier="confirmed",
        who_benefits="Spender if signed unverified",
        provenance=PROV, trigger_source="wallet_lab")
    kwargs.update(overrides)
    return to_root_snapshot(**kwargs)


class UnifiedSchemaTests(unittest.TestCase):
    def test_both_domains_validate(self):
        for domain in ("contextcon_opportunity", "wallet_intent"):
            snap = to_root_snapshot(
                domain=domain, observation="raw facts", claim="claim",
                evidence_tier="inferred", who_benefits="someone",
                provenance=PROV)
            self.assertEqual(
                validate_snapshot(snap, require_domain=True), [], domain)
        with self.assertRaises(ValueError):
            to_root_snapshot(domain="other", observation="x", claim="y",
                             evidence_tier="rumor", who_benefits="z",
                             provenance=PROV)

    def test_structured_observation_validated(self):
        self.assertEqual(validate_snapshot(wallet_snapshot(),
                                           require_domain=True), [])
        bad = wallet_snapshot()
        bad["observation"]["allowance"] = "infinite-ish"
        self.assertTrue(any("allowance" in e
                            for e in validate_snapshot(bad)))


class CommitVerdictTests(unittest.TestCase):
    def test_wallet_hard_reject_credit_and_shared_no(self):
        spine = RootSpine()
        result = commit_verdict(
            wallet_snapshot(), "hard_reject",
            "unlimited ERC-20 allowance: standing permission, drain risk",
            spine=spine, proven=True,
            pattern_id="unlimited_erc20_allowance")
        self.assertTrue(result["root_hash_valid"])
        self.assertTrue(result["audit_chain_valid"])
        self.assertTrue(spine.verify_audit_chain())
        self.assertEqual(result["credit"]["points"], 10)
        self.assertTrue(all(result["credit"]["proofs"].values()))
        self.assertEqual(spine.shared_memory[-1]["domain"], "wallet_intent")
        self.assertEqual(spine.shared_memory[-1]["promoted_by"],
                         "Memory Keeper")
        self.assertEqual(spine.planned_meko_calls[-1]["tool"],
                         "memory_write (Meko tool memory_add)")
        self.assertEqual(spine.planned_meko_calls[-1]["network_calls"], 0)
        hits = spine.context_search("unlimited allowance hard_reject")
        self.assertTrue(hits)
        self.assertIn("hard_reject", hits[0]["why"])

    def test_coinbase_quarantine_zero_credit_shared_why(self):
        engine = RootFirstEngine()
        result = engine.ingest(sample_coinbase_rumor(), today="2026-12-25")
        self.assertEqual(result["decision"], "quarantine")
        self.assertEqual(result["domain"], "contextcon_opportunity")
        self.assertEqual(result["credit"]["points"], 0)
        self.assertTrue(result["audit_chain_valid"])
        self.assertTrue(engine.spine.verify_audit_chain())
        hits = engine.spine.context_search("coinbase hack quarantine")
        self.assertTrue(hits)
        self.assertIn("quarantine", hits[0]["why"] + hits[0]["key"])

    def test_one_spine_one_chain_both_domains(self):
        spine = RootSpine()
        commit_verdict(wallet_snapshot(), "hard_reject", "unlimited",
                       spine=spine, proven=True)
        commit_verdict(sample_coinbase_rumor(), "quarantine",
                       "eligibility unknown; evidence_tier=rumor",
                       spine=spine, proven=False)
        self.assertEqual([r["domain"] for r in spine.shared_memory],
                         ["wallet_intent", "contextcon_opportunity"])
        self.assertTrue(spine.verify_audit_chain())
        self.assertTrue(spine.verify_credit_chain())
        self.assertEqual([e["points"] for e in spine.ledger.entries],
                         [10, 0])  # false positive / unproven earns 0

    def test_memory_keeper_only_promoter(self):
        spine = RootSpine()
        with self.assertRaises(PermissionError):
            commit_verdict(wallet_snapshot(), "hard_reject", "unlimited",
                           memory_keeper="Cross-Examiner", spine=spine)
        with self.assertRaises(PermissionError):
            spine.promote("Builder", {"snapshot_id": "root_x",
                                      "verdict": "quarantine"})

    def test_secrets_redacted_public_address_kept(self):
        secret = "0x" + "ab" * 32
        snap = wallet_snapshot()
        snap["observation"]["raw_facts_only"] += \
            f" key {secret} one-time code 123456"
        spine = RootSpine()
        result = commit_verdict(snap, "hard_reject",
                                "private-key/one-time-code request",
                                spine=spine, proven=True)
        blob = json.dumps(result["root_snapshot"]) + \
            json.dumps(result["shared_verdict"])
        self.assertNotIn(secret, blob)
        self.assertNotIn("123456", blob)
        self.assertIn(ADDR, blob)  # public 0x40 evidence preserved


if __name__ == "__main__":
    unittest.main()
