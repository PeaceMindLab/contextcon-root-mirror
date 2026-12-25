import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

import chefs_kiss_test as ck


class ChefsKissTests(unittest.TestCase):
    def setUp(self):
        self._saved = os.environ.pop(ck.SEAL_KEY_ENV, None)

    def tearDown(self):
        if self._saved is not None:
            os.environ[ck.SEAL_KEY_ENV] = self._saved

    def test_rumor_quarantine_zero_wallet_hard_reject_ten(self):
        result = ck.run_chefs_kiss(write_locker=False)
        self.assertEqual(result["rumor"]["verdict"], "quarantine")
        self.assertEqual(result["wallet"]["verdict"], "hard_reject")
        self.assertEqual(result["credit_points"], [0, 10])
        self.assertTrue(result["audit_valid"])
        self.assertTrue(result["credit_chain_valid"])
        self.assertEqual(result["network_calls"], 0)

    def test_redaction_public_address_kept_secret_shape_gone(self):
        result = ck.run_chefs_kiss(write_locker=False)
        blob = json.dumps(result["spine"].shared_memory)
        self.assertNotIn(ck.DUMMY_SECRET_SHAPE, blob)
        self.assertIn("[redacted-private-key]", blob)
        self.assertIn(ck.PUBLIC_ADDR, blob)

    def test_inherit_search_returns_no_and_why(self):
        result = ck.run_chefs_kiss(write_locker=False)
        self.assertIn("quarantine", result["inherit_rumor"][0]["why"])
        self.assertIn("hard_reject", result["inherit_drain"][0]["why"])
        self.assertIn("unlimited approval",
                      result["inherit_drain"][0]["why"])

    def test_demo_seal_labelled_and_env_name_only(self):
        seal = ck.hmac_seal("a" * 64)
        self.assertTrue(seal["demo_only"])
        self.assertIn("demo-only", seal["seal_key_source"])
        os.environ[ck.SEAL_KEY_ENV] = "TESTONLY-not-a-real-key"
        try:
            seal = ck.hmac_seal("a" * 64)
            self.assertFalse(seal["demo_only"])
            self.assertIn(ck.SEAL_KEY_ENV, seal["seal_key_source"])
            self.assertNotIn("TESTONLY", json.dumps(seal))
            self.assertTrue(ck.verify_hmac_seal("a" * 64, seal["hmac_sig"]))
        finally:
            os.environ.pop(ck.SEAL_KEY_ENV, None)

    def test_state_locker_gitignored_and_path_fenced(self):
        gitignore = (ck.REPO_ROOT / ".gitignore").read_text()
        self.assertIn("state/", gitignore)
        result = ck.run_chefs_kiss()
        locker = Path(result["state_path"])
        self.assertEqual(locker.parent, ck.STATE_DIR.resolve())
        payload = json.loads(locker.read_text())
        self.assertTrue(payload["audit_chain_valid"])
        self.assertNotIn(ck.DUMMY_SECRET_SHAPE, locker.read_text())
        with self.assertRaises(ValueError):
            ck.write_state(result["spine"], ck.REPO_ROOT / "docs" / "x.json")


if __name__ == "__main__":
    unittest.main()
