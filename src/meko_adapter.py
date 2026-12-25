"""Real Meko MCP adapter scaffold for ContextCon.

Verified against official Meko docs, checked 2026-12-25:
- MCP endpoint: https://mcp.mekodata.ai/mcp (same for every datapack;
  datapack_id is passed inside each tool call)
  https://docs.mekodata.ai/reference/mcp-server/
- Auth: user API key from portal Settings > API Keys, sent as
  `Authorization: Bearer <key>` plus a required `User-Agent` header.
  Keys start with mko_tkn_ and are shown once.
  https://docs.mekodata.ai/reference/datapack-api/
- Tools used here: memory_add, context_search, memory_get_all,
  datapack_describe, memory_promote (explicit opt-in only).
  Memory search/add and context search live on MCP, not REST.
- Free quotas (one-time): 10,000 memory adds, 1,000 context searches,
  1,000 memory searches. Quota errors carry free_tier_limit_reached.

Secrets: read ONLY from env names MEKO_API_KEY / MEKO_MCP_URL /
MEKO_DATAPACK_ID. Never log, print, or embed the key. Dry-run mode
makes no network calls and needs no key, so the demo/tests run safely
before Peace generates a key.

Interface matches LocalMekoAdapter: memory_write / context_search /
traces, plus backend label. A local SharedMemoryStore mirror keeps the
hash-chained audit, conflict detection, and redaction from the
prototype; Meko is the durable shared layer behind it.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any, Callable, Optional

from contextcon import SharedMemoryStore, redact

DEFAULT_MCP_URL = "https://mcp.mekodata.ai/mcp"
USER_AGENT = "peacemindlab-contextcon/0.1"
PROTOCOL_VERSION = "2025-03-26"
ENV_NAMES = ("MEKO_API_KEY", "MEKO_MCP_URL", "MEKO_DATAPACK_ID")


class MekoConfigError(RuntimeError):
    """Missing/invalid env configuration. Message names vars, never values."""


class MekoTransportError(RuntimeError):
    """HTTP/network failure talking to the MCP endpoint."""


class MekoToolError(RuntimeError):
    """MCP tool returned an error (including free-tier quota)."""


def _slug_agent(agent: str) -> str:
    """Meko agent_id is a stable attribution name, e.g. cross-examiner."""
    return re.sub(r"[^a-z0-9]+", "-", agent.lower()).strip("-") or "agent"


def _scrub(text: str, api_key: str = "") -> str:
    out = str(redact(text))
    if api_key:
        out = out.replace(api_key, "[redacted]")
    out = re.sub(r"mko_tkn_[A-Za-z0-9_\-]+", "[redacted]", out)
    return out


class MekoMcpClient:
    """Minimal MCP streamable-HTTP JSON-RPC client (stdlib only).

    transport: injectable callable (url, headers, payload_dict) ->
    (status, headers_dict, body_text). Tests inject a mock; the default
    transport uses urllib. No transport is touched in dry-run mode.
    """

    def __init__(self, url: str, api_key: str, *,
                 transport: Optional[Callable] = None,
                 timeout: float = 30.0) -> None:
        if not url.startswith("https://"):
            raise MekoConfigError("MEKO_MCP_URL must be an https:// URL")
        if not api_key:
            raise MekoConfigError("MEKO_API_KEY is empty")
        self.url = url
        self._api_key = api_key
        self.timeout = timeout
        self._transport = transport or self._urllib_transport
        self._session_id: Optional[str] = None
        self._next_id = 0
        self._initialized = False

    # -- transport ------------------------------------------------------
    def _urllib_transport(self, url, headers, payload):
        request = urllib.request.Request(
            url, data=json.dumps(payload).encode(), headers=headers,
            method="POST")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                return resp.status, dict(resp.headers), resp.read().decode(
                    "utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers or {}), exc.read().decode(
                "utf-8", "replace")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise MekoTransportError(
                f"Meko MCP unreachable: {_scrub(str(exc), self._api_key)}") from exc

    def _headers(self) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "User-Agent": USER_AGENT,
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        return headers

    @staticmethod
    def _parse_body(body: str) -> dict[str, Any]:
        body = body.strip()
        if not body:
            return {}
        if body.startswith("{"):
            return json.loads(body)
        # Server-sent events: take the last data: line carrying JSON.
        parsed: dict[str, Any] = {}
        for line in body.splitlines():
            line = line.strip()
            if line.startswith("data:"):
                chunk = line[5:].strip()
                if chunk and chunk != "[DONE]":
                    parsed = json.loads(chunk)
        return parsed

    def _rpc(self, method: str, params: Optional[dict] = None,
             *, notification: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if not notification:
            self._next_id += 1
            payload["id"] = self._next_id
        if params is not None:
            payload["params"] = params
        status, headers, body = self._transport(
            self.url, self._headers(), payload)
        session = headers.get("Mcp-Session-Id") or headers.get("mcp-session-id")
        if session:
            self._session_id = session
        if status >= 400:
            hint = {401: "API key rejected; regenerate in Settings > API Keys",
                    403: "forbidden; check datapack grant for this key's account",
                    404: "endpoint or datapack not found; check MEKO_MCP_URL / MEKO_DATAPACK_ID",
                    429: "rate limited; wait and retry"}.get(status, "see body")
            raise MekoTransportError(
                f"Meko MCP HTTP {status} on {method}: {hint}. "
                f"{_scrub(body[:300], self._api_key)}")
        if notification:
            return {}
        try:
            message = self._parse_body(body)
        except (ValueError, json.JSONDecodeError) as exc:
            raise MekoTransportError(
                f"Meko MCP returned non-JSON on {method}") from exc
        if "error" in message:
            err = message["error"] or {}
            raise MekoToolError(
                f"Meko MCP error on {method}: "
                f"{_scrub(str(err.get('message', err)), self._api_key)}")
        return message.get("result") or {}

    def initialize(self) -> dict[str, Any]:
        if self._initialized:
            return {}
        result = self._rpc("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "peacemindlab-contextcon", "version": "0.1"},
        })
        self._rpc("notifications/initialized", {}, notification=True)
        self._initialized = True
        return result

    def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        """Call one MCP tool; return parsed structured content.

        Meko tools return content blocks; JSON text is parsed when
        possible. Tool-level errors (isError, error/detail fields,
        free_tier_limit_reached) raise MekoToolError.
        """
        self.initialize()
        result = self._rpc("tools/call",
                           {"name": name, "arguments": arguments})
        if result.get("isError"):
            raise MekoToolError(
                f"Meko tool {name} failed: "
                f"{_scrub(json.dumps(result)[:400], self._api_key)}")
        structured = result.get("structuredContent")
        if structured is not None:
            payload = structured
        else:
            texts = [block.get("text", "") for block in result.get("content", [])
                     if isinstance(block, dict) and block.get("type") == "text"]
            joined = "\n".join(texts).strip()
            try:
                payload = json.loads(joined) if joined else {}
            except json.JSONDecodeError:
                payload = {"text": joined}
        if isinstance(payload, dict):
            error = payload.get("error") or (
                payload.get("detail") if isinstance(payload.get("detail"), dict)
                else None)
            if error:
                code = error.get("code") or error.get("error") or ""
                if code == "free_tier_limit_reached" or \
                        "free_tier_limit_reached" in json.dumps(error):
                    metric = error.get("metric_name", "unknown meter")
                    raise MekoToolError(
                        f"Meko free-tier limit reached ({metric}). "
                        "Further calls to this tool are blocked on Free; "
                        "do not upgrade without Peace approval.")
                raise MekoToolError(
                    f"Meko tool {name} error: "
                    f"{_scrub(json.dumps(error)[:400], self._api_key)}")
        return payload


class MekoAdapter:
    """Drop-in replacement for LocalMekoAdapter backed by real Meko.

    dry_run=True (default when built via from_env without a key):
    records planned tool calls, makes zero network calls, and still
    maintains the local audit mirror so demo/tests behave identically.
    """

    def __init__(self, *, datapack_id: str = "", client: Optional[MekoMcpClient] = None,
                 dry_run: bool = False,
                 store: Optional[SharedMemoryStore] = None) -> None:
        if not dry_run and client is None:
            raise MekoConfigError(
                "live MekoAdapter needs a client; use from_env() or dry_run=True")
        if not dry_run and not datapack_id:
            raise MekoConfigError("MEKO_DATAPACK_ID is empty")
        self.datapack_id = datapack_id
        self.client = client
        self.dry_run = dry_run
        self.store = store or SharedMemoryStore()
        self.backend = "meko-dry-run" if dry_run else "meko-mcp"
        self.planned_calls: list[dict[str, Any]] = []

    @classmethod
    def from_env(cls, *, dry_run: bool = False,
                 environ: Optional[dict] = None,
                 transport: Optional[Callable] = None) -> "MekoAdapter":
        env = os.environ if environ is None else environ
        api_key = (env.get("MEKO_API_KEY") or "").strip()
        url = (env.get("MEKO_MCP_URL") or DEFAULT_MCP_URL).strip()
        datapack_id = (env.get("MEKO_DATAPACK_ID") or "").strip()
        if dry_run:
            return cls(datapack_id=datapack_id or "dry-run-datapack",
                       dry_run=True)
        missing = [name for name, value in
                   (("MEKO_API_KEY", api_key), ("MEKO_DATAPACK_ID", datapack_id))
                   if not value]
        if missing:
            raise MekoConfigError(
                "missing env: " + ", ".join(missing) +
                " (set values securely in the host, never in chat or repo; "
                "see MEKO_README.md)")
        client = MekoMcpClient(url, api_key, transport=transport)
        return cls(datapack_id=datapack_id, client=client)

    # -- internal ---------------------------------------------------------
    def _call(self, tool: str, arguments: dict[str, Any]) -> Any:
        arguments = {**arguments, "datapack_id": self.datapack_id}
        if self.dry_run:
            self.planned_calls.append({"tool": tool, "arguments": redact(arguments)})
            return {"dry_run": True, "tool": tool}
        assert self.client is not None
        return self.client.call_tool(tool, arguments)

    # -- interface (matches LocalMekoAdapter) -----------------------------
    def verify_datapack(self) -> Any:
        """Read-only check that key + datapack_id reach PeaceMindLab ContextCon."""
        return self._call("datapack_describe", {"include_status": True})

    def memory_write(self, *, promote_shared: bool = False, **kwargs: Any) -> dict[str, Any]:
        """Write locally (audit/redaction) and to Meko memory_add.

        scope="shared" alone does NOT promote: Meko promotion is one-way
        (private memory is removed, team-visible) and official docs say
        preview + explicit confirmation first. Pass promote_shared=True
        only after that confirmation; it then calls memory_promote with
        the id Meko returned, when one is present.
        """
        record = self.store.write(**kwargs)
        text = json.dumps({
            "key": record.key, "value": record.value, "scope": record.scope,
            "kind": record.kind, "provenance": record.provenance,
            "evidence": record.evidence, "confidence": record.confidence,
            "tags": record.tags, "local_record_id": record.id,
            "local_hash": record.record_hash,
        }, default=str)
        result = self._call("memory_add", {
            "text": text,
            "agent_id": _slug_agent(record.agent),
            "metadata": {"contextcon_key": record.key, "kind": record.kind,
                         "scope": record.scope, "local_record_id": record.id},
        })
        promoted = None
        memory_id = None
        if isinstance(result, dict):
            memory_id = (result.get("memory_id") or result.get("id")
                         or (result.get("memory") or {}).get("id"))
        if promote_shared and record.scope == "shared" and memory_id:
            promoted = self._call("memory_promote", {
                "memory_ids": [memory_id],
                "agent_id": _slug_agent(record.agent),
            })
        return {"record": record, "meko": result, "meko_memory_id": memory_id,
                "promoted": promoted,
                "promotion_pending": bool(record.scope == "shared"
                                          and not promoted)}

    def context_search(self, agent: str, query: str, limit: int = 5) -> list[dict[str, Any]]:
        """Meko context_search, normalized to local hit shape.

        Dry-run falls back to the local mirror so demo output is real
        local retrieval, clearly labelled backend=meko-dry-run.
        Live results keep Meko's separate memory / knowledge_base /
        conversation buckets; check bucket status before treating an
        empty bucket as proof nothing is stored.
        """
        if self.dry_run:
            self.planned_calls.append({
                "tool": "context_search",
                "arguments": {"query": query, "agent_id": _slug_agent(agent),
                              "limit": limit, "datapack_id": self.datapack_id}})
            return self.store.context_search(agent, query, limit)
        payload = self._call("context_search", {
            "query": query, "agent_id": _slug_agent(agent), "limit": limit})
        hits: list[dict[str, Any]] = []
        if isinstance(payload, dict):
            for bucket in ("memory", "knowledge_base", "conversation"):
                section = payload.get(bucket) or {}
                rows = section.get("results") if isinstance(section, dict) else section
                for row in rows or []:
                    if not isinstance(row, dict):
                        continue
                    hits.append({
                        "record": row,
                        "score": row.get("score", row.get("raw_similarity_score")),
                        "why": f"meko bucket={bucket}; "
                               f"match_quality={payload.get('match_quality')}",
                        "bucket": bucket,
                    })
            if not hits and payload.get("results"):
                for row in payload["results"]:
                    hits.append({"record": row, "score": row.get("score"),
                                 "why": "meko context_search", "bucket": "memory"})
        return hits[:limit]

    def traces(self, key: Optional[str] = None) -> list[dict[str, Any]]:
        """Local hash-chained decision trace (auditable offline).

        Live mode also pages Meko memory_get_all so promoted/shared
        memories written by other agents are visible; local trace stays
        the tamper-evident record for this process.
        """
        local = self.store.decision_trace(key)
        if self.dry_run:
            self.planned_calls.append({
                "tool": "memory_get_all",
                "arguments": {"page": 1, "page_size": 20,
                              "datapack_id": self.datapack_id}})
            return local
        remote = self._call("memory_get_all", {"page": 1, "page_size": 20})
        return [{"source": "local-audit", "records": local},
                {"source": "meko-memory_get_all", "page": remote}]


if __name__ == "__main__":
    # Safe smoke: dry-run only, no key, no network.
    adapter = MekoAdapter.from_env(dry_run=True)
    adapter.memory_write(agent="Builder", key="northstar:audit-rule",
                         value="Never double-book; escalate emergencies to a human.",
                         provenance="dry-run smoke", evidence="local", tags=["northstar"])
    print(json.dumps({
        "backend": adapter.backend,
        "planned_calls": adapter.planned_calls,
        "hits": [{"key": h["record"].key, "score": h["score"]}
                 for h in adapter.context_search("Builder", "northstar double-book")],
        "audit_chain_valid": adapter.store.verify_audit_chain(),
    }, indent=2))
