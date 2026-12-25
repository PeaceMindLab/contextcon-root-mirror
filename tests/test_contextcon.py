import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))
import unittest

from contextcon import (LocalMekoAdapter, Opportunity, SharedMemoryStore,
                        cross_examine, redact, run_demo, seed_demo)


class SharedMemoryTests(unittest.TestCase):
    def setUp(self):
        self.store = SharedMemoryStore()
        seed_demo(self.store)

    def test_shared_memory_visible_across_agents(self):
        hits = self.store.context_search("Builder", "expired quest eligibility")
        self.assertTrue(any(h["record"].key == "lesson:expired-quest-displayed-live" for h in hits))

    def test_private_memory_not_visible_to_other_agents(self):
        self.assertEqual(self.store.get("Builder", "private:scratch-note"), [])
        self.assertEqual(len(self.store.get("Memory Keeper", "private:scratch-note")), 1)

    def test_promote_private_to_shared(self):
        private = self.store.get("Memory Keeper", "private:scratch-note")[0]
        promoted = self.store.promote("Memory Keeper", private.id)
        self.assertEqual(promoted.scope, "shared")
        self.assertEqual(len(self.store.get("Builder", "private:scratch-note")), 1)

    def test_only_memory_keeper_promotes(self):
        private = self.store.get("Memory Keeper", "private:scratch-note")[0]
        with self.assertRaises(PermissionError):
            self.store.promote("Cross-Examiner", private.id)

    def test_provenance_and_evidence_kept(self):
        record = self.store.get("Commander", "northstar:audit-rule")[0]
        self.assertEqual(record.provenance, "NorthStar prototype")
        self.assertIn("30/30", record.evidence)

    def test_conflict_detection_and_resolution(self):
        self.store.write("Market Hunter", "demo:deadline", "Jan 18", confidence=0.5)
        self.store.write("Cross-Examiner", "demo:deadline", "Jan 17", confidence=0.95)
        self.assertIn("demo:deadline", [c["key"] for c in self.store.conflicts()])
        winner = self.store.resolve_conflict("Commander", "demo:deadline", "Jan 17", "official page")
        self.assertEqual(self.store.conflicts(), [])
        active = self.store.get("Builder", "demo:deadline")
        self.assertEqual([r.id for r in active], [winner.id])
        # History is retained for audit, not deleted.
        self.assertEqual(len(self.store.decision_trace("demo:deadline")), 3)

    def test_redaction_blocks_secret_shapes(self):
        record = self.store.write(
            "Builder", "demo:contact",
            "mail demo@example.com phone 416-555-0100 password=hunter2 "
            "sid " + "AC" + "0123456789abcdef" * 2 + " wallet 0x" + "a" * 40)
        text = str(record.value)
        for leaked in ("demo@example.com", "416-555-0100",
                       "AC" + "0123456789abcdef" * 2):
            self.assertNotIn(leaked, text)
        # Public 0x...40 address is evidence, not a secret: preserved.
        self.assertIn("0x" + "a" * 40, text)
        # 0x...64 private key is a secret: redacted.
        self.assertNotIn("0x" + "b" * 64, redact("key 0x" + "b" * 64))
        self.assertEqual(redact({"api_key": "xyz"})["api_key"], "[redacted]")

    def test_audit_chain_valid_and_tamper_evident(self):
        self.store.context_search("Builder", "northstar audit")
        self.assertTrue(self.store.verify_audit_chain())
        self.store.audit[0].detail = "tampered"
        self.assertFalse(self.store.verify_audit_chain())

    def test_unknown_agent_and_scope_rejected(self):
        with self.assertRaises(ValueError):
            self.store.write("Stranger", "x", "y")
        with self.assertRaises(ValueError):
            self.store.write("Builder", "x", "y", scope="public")

    def test_search_explains_relevance(self):
        hits = self.store.context_search("Builder", "northstar double-book audit")
        self.assertTrue(hits)
        self.assertIn("matched", hits[0]["why"])
        self.assertGreater(hits[0]["score"], 0)


class CrossExamineTests(unittest.TestCase):
    def setUp(self):
        self.store = SharedMemoryStore()
        seed_demo(self.store)

    def test_expired_rejected(self):
        result = cross_examine(self.store, Opportunity(
            "Old Quest", True, "2026-11-07", "Sponsor", "$10"), today="2026-12-24")
        self.assertEqual(result["decision"], "reject")

    def test_regional_ineligible_rejected(self):
        result = cross_examine(self.store, Opportunity(
            "Regional Bounty", False, "2027-01-31", "Sponsor", "250"), today="2026-12-24")
        self.assertEqual(result["decision"], "reject")

    def test_unknown_eligibility_blocks_proceed(self):
        result = cross_examine(self.store, Opportunity(
            "Mystery Prize", None, "2027-01-31", "Sponsor", "$100"), today="2026-12-24")
        self.assertEqual(result["decision"], "verify-first")

    def test_deposit_and_private_key_hard_reject(self):
        deposit = cross_examine(self.store, Opportunity(
            "Fund First", True, "2027-01-31", "Sponsor", "$10", requires_deposit=True),
            today="2026-12-24")
        key = cross_examine(self.store, Opportunity(
            "Import Key", True, "2027-01-31", "Sponsor", "$10", requires_private_key=True),
            today="2026-12-24")
        self.assertEqual(deposit["decision"], "reject")
        self.assertEqual(key["decision"], "reject")

    def test_clean_opportunity_proceeds_to_gate_only(self):
        result = cross_examine(self.store, Opportunity(
            "ContextCon", True, "2027-01-17", "Yugabyte", "$10,000 pool"), today="2026-12-24")
        self.assertEqual(result["decision"], "proceed-to-gate")
        # Decision itself is remembered for every other agent.
        self.assertEqual(len(self.store.get("Builder", "decision:contextcon")), 1)


class DemoTests(unittest.TestCase):
    def test_adapter_is_honestly_local(self):
        self.assertEqual(LocalMekoAdapter().backend, "local-mock-not-meko")

    def test_run_demo_end_to_end(self):
        result = run_demo()
        self.assertEqual(result["conflicts_before_resolution"], ["contextcon:deadline"])
        self.assertEqual(result["conflicts_after_resolution"], [])
        self.assertEqual([v["decision"] for v in result["verdicts"]],
                         ["reject", "reject", "proceed-to-gate"])
        self.assertTrue(result["audit_chain_valid"])
        self.assertTrue(result["builder_reused"])


if __name__ == "__main__":
    unittest.main()
