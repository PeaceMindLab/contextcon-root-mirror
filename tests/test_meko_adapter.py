import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))
"""Mock/dry-run tests for the Meko adapter. No network, no real key."""
import json
import unittest

from meko_adapter import (MekoAdapter, MekoConfigError, MekoMcpClient,
                          MekoToolError, MekoTransportError)

FAKE_KEY = "mko_tkn_TESTONLY-not-a-real-key"
FAKE_DATAPACK = "00000000-0000-4000-8000-000000000001"


class FakeTransport:
    """Records requests; replies like Meko MCP streamable HTTP."""

    def __init__(self, tool_results=None, status=200, body_override=None):
        self.requests = []
        self.tool_results = tool_results or {}
        self.status = status
        self.body_override = body_override

    def __call__(self, url, headers, payload):
        self.requests.append({"url": url, "headers": headers, "payload": payload})
        if self.body_override is not None:
            return self.status, {}, self.body_override
        if self.status >= 400:
            return self.status, {}, '{"error":{"message":"nope"}}'
        method = payload.get("method")
        if method == "initialize":
            return 200, {"Mcp-Session-Id": "sess-test"}, json.dumps(
                {"jsonrpc": "2.0", "id": payload["id"],
                 "result": {"protocolVersion": "2025-03-26"}})
        if method == "notifications/initialized":
            return 202, {}, ""
        if method == "tools/call":
            name = payload["params"]["name"]
            result = self.tool_results.get(name, {"ok": True})
            return 200, {}, json.dumps(
                {"jsonrpc": "2.0", "id": payload["id"],
                 "result": {"content": [{"type": "text",
                                          "text": json.dumps(result)}]}})
        raise AssertionError(f"unexpected method {method}")


def live_adapter(transport):
    return MekoAdapter.from_env(
        environ={"MEKO_API_KEY": FAKE_KEY,
                 "MEKO_MCP_URL": "https://mcp.mekodata.ai/mcp",
                 "MEKO_DATAPACK_ID": FAKE_DATAPACK},
        transport=transport)


class ConfigTests(unittest.TestCase):
    def test_missing_env_names_vars_not_values(self):
        with self.assertRaises(MekoConfigError) as ctx:
            MekoAdapter.from_env(environ={})
        self.assertIn("MEKO_API_KEY", str(ctx.exception))
        self.assertIn("MEKO_DATAPACK_ID", str(ctx.exception))

    def test_dry_run_needs_no_key_and_plans_calls(self):
        adapter = MekoAdapter.from_env(dry_run=True, environ={})
        self.assertEqual(adapter.backend, "meko-dry-run")
        out = adapter.memory_write(agent="Builder", key="k:1", value="v")
        self.assertTrue(out["promotion_pending"])  # shared, never auto-promoted
        tools = [c["tool"] for c in adapter.planned_calls]
        self.assertEqual(tools, ["memory_add"])
        args = adapter.planned_calls[0]["arguments"]
        self.assertEqual(args["agent_id"], "builder")
        self.assertIn("datapack_id", args)

    def test_non_https_url_rejected(self):
        with self.assertRaises(MekoConfigError):
            MekoMcpClient("http://example.com/mcp", FAKE_KEY)


class LiveMockTests(unittest.TestCase):
    def test_memory_write_sends_bearer_user_agent_and_datapack(self):
        transport = FakeTransport({"memory_add": {"memory_id": "mem-1"}})
        adapter = live_adapter(transport)
        out = adapter.memory_write(
            agent="Cross-Examiner", key="lesson:regional",
            value="Eligibility before drafting. mail demo@example.com",
            provenance="test", evidence="2026-12-25", tags=["eligibility"])
        self.assertEqual(out["meko_memory_id"], "mem-1")
        self.assertTrue(out["promotion_pending"])  # shared but not auto-promoted
        call = [r for r in transport.requests
                if r["payload"].get("method") == "tools/call"][0]
        self.assertEqual(call["headers"]["Authorization"], f"Bearer {FAKE_KEY}")
        self.assertIn("User-Agent", call["headers"])
        args = call["payload"]["params"]["arguments"]
        self.assertEqual(args["datapack_id"], FAKE_DATAPACK)
        self.assertEqual(args["agent_id"], "cross-examiner")
        self.assertNotIn("demo@example.com", args["text"])  # redacted pre-send
        # Session id from initialize is echoed on later calls.
        self.assertEqual(call["headers"].get("Mcp-Session-Id"), "sess-test")

    def test_promote_only_with_explicit_opt_in(self):
        transport = FakeTransport({"memory_add": {"id": "mem-2"},
                                   "memory_promote": {"promoted": ["mem-2"]}})
        adapter = live_adapter(transport)
        out = adapter.memory_write(agent="Builder", key="k:2", value="v",
                                   promote_shared=True)
        self.assertFalse(out["promotion_pending"])
        tools = [r["payload"]["params"]["name"] for r in transport.requests
                 if r["payload"].get("method") == "tools/call"]
        self.assertEqual(tools, ["memory_add", "memory_promote"])

    def test_context_search_normalizes_buckets(self):
        transport = FakeTransport({"context_search": {
            "match_quality": "strong",
            "memory": {"results": [{"id": "m1", "score": 0.9, "text": "rule"}]},
            "knowledge_base": {"results": [{"id": "k1", "score": 0.7}]},
            "conversation": {"results": []}}})
        hits = live_adapter(transport).context_search("Builder", "audit rule")
        self.assertEqual([h["bucket"] for h in hits], ["memory", "knowledge_base"])
        self.assertEqual(hits[0]["score"], 0.9)

    def test_verify_datapack_is_read_only_describe(self):
        transport = FakeTransport(
            {"datapack_describe": {"datapack_name": "PeaceMindLab ContextCon"}})
        result = live_adapter(transport).verify_datapack()
        self.assertEqual(result["datapack_name"], "PeaceMindLab ContextCon")

    def test_sse_body_parsed(self):
        sse = 'event: message\ndata: {"jsonrpc":"2.0","id":2,"result":' \
              '{"content":[{"type":"text","text":"{\\"ok\\": true}"}]}}\n\n'
        calls = {"n": 0}

        def transport(url, headers, payload):
            calls["n"] += 1
            if payload.get("method") == "initialize":
                return 200, {}, json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}})
            if payload.get("method") == "notifications/initialized":
                return 202, {}, ""
            return 200, {}, sse

        adapter = live_adapter(transport)
        self.assertEqual(adapter.verify_datapack(), {"ok": True})

    def test_http_401_scrubs_key(self):
        transport = FakeTransport(status=401,
                                  body_override=f"bad key {FAKE_KEY}")
        with self.assertRaises(MekoTransportError) as ctx:
            live_adapter(transport).verify_datapack()
        self.assertNotIn(FAKE_KEY, str(ctx.exception))
        self.assertIn("Settings > API Keys", str(ctx.exception))

    def test_free_tier_quota_error_is_clear(self):
        transport = FakeTransport({"context_search": {"error": {
            "code": "free_tier_limit_reached",
            "metric_name": "context_searches"}}})
        with self.assertRaises(MekoToolError) as ctx:
            live_adapter(transport).context_search("Builder", "x")
        self.assertIn("free-tier limit", str(ctx.exception))
        self.assertIn("do not upgrade without Peace approval", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
