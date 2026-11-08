"""The MCP server, driven in-process through the SDK's own client, against the repo's fakes.

Prometheus is an httpx MockTransport; Kubernetes is FakeCluster. Both go through build_sources,
so the read-only HTTP clients are the ones under test too.
"""
import asyncio
import json
import logging
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from mcp import Client, StdioServerParameters
from mcp.server.mcpserver.exceptions import ToolError

from oncall_agent import mcp_server
from oncall_agent.fakes import FakeCluster
from oncall_agent.sources import SourceError

REPO = Path(__file__).resolve().parent.parent
CATALOG = {"slo-service": {"namespace": "slo", "deployment": "slo-service", "owner": "@esme", "replicas": 2,
                           "alerts": ["SLOErrorBudgetFastBurn"], "dependencies": [], "endpoints": []}}
EXPECTED_TOOLS = {"list_services", "get_alerts", "query_metric", "get_pod_status", "recent_deploys", "diagnose"}


class FakeProm:
    """Answers instant and range queries; records every PromQL string it was sent."""

    def __init__(self):
        self.queries: list[str] = []
        self.instant = {"slo:request_errors:ratio_rate5m": 0.12, "slo:request_errors:ratio_rate5m offset 1h": 0.001}

    def handler(self, req: httpx.Request) -> httpx.Response:
        q = req.url.params["query"]
        self.queries.append(q)
        if req.url.path == "/api/v1/query_range":
            result = [{"metric": {}, "values": [[1700000000 + 60 * i, "0.05"] for i in range(5)]}]
        elif q == 'ALERTS{alertstate="firing"}':
            result = [{"metric": {"__name__": "ALERTS", "alertname": "SLOErrorBudgetFastBurn", "severity": "page"},
                       "value": [0, "1"]},
                      {"metric": {"__name__": "ALERTS", "alertname": "SomeoneElsesAlert"}, "value": [0, "1"]}]
        else:
            result = [{"metric": {}, "value": [0, str(self.instant[q])]}] if q in self.instant else []
        return httpx.Response(200, json={"status": "success", "data": {"resultType": "vector", "result": result}})


@pytest.fixture
def env(monkeypatch):
    cluster, prom = FakeCluster(), FakeProm()
    # the newest rollout happened 10 minutes ago, so the bot will blame it
    cluster.replicasets[-1]["metadata"]["creationTimestamp"] = \
        (datetime.now(timezone.utc) - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")
    route = httpx.MockTransport(lambda r: prom.handler(r) if r.url.host == "prom" else cluster.handler(r))
    monkeypatch.setattr(mcp_server, "CATALOG", CATALOG)
    monkeypatch.setattr(mcp_server, "SOURCES", mcp_server.build_sources("http://prom", "https://k8s.test", transport=route))
    return cluster, prom


def call(tool: str, **args):
    """One tools/call over an in-process MCP session."""
    async def go():
        async with Client(mcp_server.server) as c:
            return await c.call_tool(tool, args)
    return asyncio.run(go())


def ok(result) -> dict:
    assert not result.is_error, result.content[0].text
    return result.structured_content


def refused(result) -> str:
    assert result.is_error
    return result.content[0].text


# --- the tools, over MCP ---

def test_diagnose_returns_the_bots_cited_report_and_changes_nothing(env):
    cluster, _ = env
    out = ok(call("diagnose", service="slo-service"))
    assert out["likely_cause"]["key"] == "bad_deploy" and out["likely_cause"]["confidence"] == "high"
    assert "Likely cause (high confidence)" in out["report"] and "[E1, E2, E4]" in out["report"]
    assert "rollout undo" not in out["report"]                    # no remediation planned, so none suggested
    assert {m for m, _ in cluster.calls} == {"GET"} and cluster.image == "app:1.5.0"


def test_list_services_alerts_and_deploys(env):
    services = ok(call("list_services"))
    assert services["services"]["slo-service"]["namespace"] == "slo"
    assert "error_ratio" in services["metric_queries"]
    alerts = ok(call("get_alerts", service="slo-service"))
    assert [a["alertname"] for a in alerts["firing"]] == ["SLOErrorBudgetFastBurn"]     # not someone else's
    deploys = ok(call("recent_deploys", service="slo-service"))
    assert [r["image"] for r in deploys["revisions"]] == ["app:1.5.0", "app:1.4.0"]
    assert "unknown service" in refused(call("recent_deploys", service="payments"))


def test_query_metric_runs_only_the_named_queries_in_a_bounded_window(env):
    _, prom = env
    out = ok(call("query_metric", service="slo-service", query="restarts_15m", minutes=30, step_s=60))
    assert 'namespace="slo",pod=~"slo-service-.*"' in out["promql"] and len(out["series"][0]["values"]) == 5
    assert prom.queries == [out["promql"]]

    for bad in ['count({__name__=~".+"})', "error_ratio or vector(1)", "ERROR_RATIO"]:
        assert "not allowed" in refused(call("query_metric", service="slo-service", query=bad))
    assert "minutes" in refused(call("query_metric", service="slo-service", query="error_ratio", minutes=60 * 24 * 30))
    assert "step_s" in refused(call("query_metric", service="slo-service", query="error_ratio", step_s=1))
    assert "too many points" in refused(call("query_metric", service="slo-service", query="error_ratio",
                                             minutes=360, step_s=15))
    assert prom.queries == [out["promql"]]                         # nothing refused ever reached Prometheus


def test_pod_status_is_limited_to_catalog_namespaces(env):
    cluster, _ = env
    out = ok(call("get_pod_status", namespace="slo"))
    assert out["pods_total"] == 2 and out["pods"][0]["containers"][0]["ready"] is True
    for ns in ["kube-system", "default", "slo/../kube-system"]:
        assert "not in the service catalog" in refused(call("get_pod_status", namespace=ns))
    assert all("/namespaces/slo/" in path for _, path in cluster.calls)


def test_pod_status_never_returns_env_values_or_tokens(env):
    cluster, _ = env
    pod = cluster.pod("slo-service-h2-bad", "app:1.5.0", restarts=7, env=[
        {"name": "DB_PASSWORD", "value": "hunter2"},
        {"name": "API_KEY", "valueFrom": {"secretKeyRef": {"name": "api", "key": "key"}}}])
    pod["status"]["containerStatuses"][0]["state"] = {"waiting": {
        "reason": "CrashLoopBackOff",
        "message": "auth failed: Authorization: Bearer abc.def-123 password=hunter2 "
                   "url=https://svc:s3cr3t@db.internal token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"}}
    cluster.pods.append(pod)
    cluster.events.append({"type": "Warning", "reason": "BackOff", "count": 3, "involvedObject": {"name": pod["metadata"]["name"]},
                           "message": "probe failed with api_key=AKIAABCDEFGHIJKLMNOP"})
    result = call("get_pod_status", namespace="slo", name_prefix="slo-service-h2-bad")
    everything = json.dumps(ok(result)) + result.content[0].text
    for secret in ["hunter2", "abc.def-123", "s3cr3t", "eyJhbGciOiJIUzI1NiJ9", "AKIAABCDEFGHIJKLMNOP"]:
        assert secret not in everything
    c = ok(result)["pods"][0]["containers"][0]
    assert c["env"] == [{"name": "DB_PASSWORD", "value": "[REDACTED]"}, {"name": "API_KEY", "from": "secretKeyRef"}]
    assert c["reason"] == "CrashLoopBackOff" and c["restarts"] == 7     # the useful part survives


def test_outputs_are_size_bounded(env, monkeypatch):
    cluster, _ = env
    cluster.pods = [cluster.pod(f"slo-service-h2-{i:04d}", "app:1.5.0") for i in range(300)]
    out = ok(call("get_pod_status", namespace="slo"))
    assert out["pods_total"] == 300 and len(out["pods"]) == mcp_server.MAX_ITEMS
    monkeypatch.setattr(mcp_server, "MAX_OUTPUT_BYTES", 2000)          # the backstop for every tool
    result = call("get_pod_status", namespace="slo")
    assert ok(result)["truncated"] is True and len(result.content[0].text) <= 2000


def test_every_call_is_logged(env, caplog):
    with caplog.at_level(logging.INFO, logger="oncall-agent"):
        call("recent_deploys", service="slo-service")
        call("get_pod_status", namespace="kube-system")
    lines = [json.loads(r.getMessage()) for r in caplog.records if r.getMessage().startswith('{"event": "mcp_tool_call"')]
    assert [(x["tool"], x["outcome"]) for x in lines] == [("recent_deploys", "ok"), ("get_pod_status", "refused")]
    assert lines[1]["args"] == {"namespace": "kube-system"}


def test_a_source_that_is_down_is_a_clear_error(env, monkeypatch):
    monkeypatch.setattr(mcp_server, "SOURCES", mcp_server.build_sources("http://prom", None))
    assert "kubernetes unavailable" in refused(call("recent_deploys", service="slo-service"))


def test_the_http_clients_cannot_write(env):
    cluster, _ = env
    kube = mcp_server.SOURCES.kube
    with pytest.raises(SourceError, match="read-only"):
        kube.patch("/apis/apps/v1/namespaces/slo/deployments/slo-service", [], "application/json-patch+json")
    with pytest.raises(SourceError, match="read-only"):
        kube.request("DELETE", "/apis/apps/v1/namespaces/slo/deployments/slo-service")
    assert cluster.calls == []                                     # refused before anything was sent


def test_resource_and_prompt():
    async def go():
        async with Client(mcp_server.server) as c:
            res = await c.read_resource("oncall://playbooks")
            prompt = await c.get_prompt("triage_alert", {"service": "slo-service", "alertname": "SLOErrorBudgetFastBurn"})
            return res, prompt
    res, prompt = asyncio.run(go())
    assert "bad_deploy" in res.contents[0].text
    assert 'diagnose(service="slo-service")' in prompt.messages[0].content.text


# --- read-only by design: the guard, and proof that it can fail ---

WRITE_WORDS = re.compile(r"\b(rollback|roll back|undo|scale|delete|patch|apply|create|update|write|exec|kill|"
                         r"restart|drain|cordon|evict|remediat\w*)\b", re.IGNORECASE)


def write_like_tools() -> list[str]:
    tools = asyncio.run(mcp_server.server.list_tools())
    return [t.name for t in tools
            if WRITE_WORDS.search(t.name.replace("_", " ")) or WRITE_WORDS.search(t.description or "")
            or not (t.annotations and t.annotations.read_only_hint)]


def test_no_write_tools_and_no_remediation_code():
    assert {t.name for t in asyncio.run(mcp_server.server.list_tools())} == EXPECTED_TOOLS
    assert write_like_tools() == []
    # A fresh interpreter, because other tests have already imported the remediation code.
    loaded = subprocess.run([sys.executable, "-c", "import sys, oncall_agent.mcp_server; "
                             "print(' '.join(m for m in sys.modules if m.startswith('oncall_agent')))"],
                            cwd=REPO, capture_output=True, text=True, check=True).stdout.split()
    assert "oncall_agent.mcp_server" in loaded
    assert "oncall_agent.remediate" not in loaded and "oncall_agent.app" not in loaded


def test_guard_fails_if_a_rollback_tool_is_registered(monkeypatch):
    manager = mcp_server.server._tool_manager
    monkeypatch.setattr(manager, "_tools", dict(manager._tools))   # restored when the test ends

    def rollback(service: str) -> dict:
        return {}

    # even one that claims to be read-only is caught by its name and description
    mcp_server.server.add_tool(rollback, description="Roll back a deployment to its previous revision.",
                               annotations=mcp_server.READ_ONLY)
    assert write_like_tools() == ["rollback"]
    with pytest.raises(AssertionError):
        test_no_write_tools_and_no_remediation_code()
    monkeypatch.undo()
    test_no_write_tools_and_no_remediation_code()                  # back to read-only


# --- transports ---

def test_stdio_transport_with_the_sdk_client():
    """The real entry point as a subprocess: logs on stderr must not corrupt the protocol on stdout."""
    async def go():
        params = StdioServerParameters(command=sys.executable, args=["-m", "oncall_agent.mcp_server"], cwd=str(REPO))
        async with Client(params) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            return names, await c.call_tool("list_services", {})
    names, result = asyncio.run(go())
    assert names == EXPECTED_TOOLS
    assert "slo-service" in result.structured_content["services"]     # read from the repo's services.yaml


def test_http_transport_requires_the_bearer_token():
    from starlette.testclient import TestClient
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}
    h = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    with TestClient(mcp_server.http_app("s3cret"), base_url="http://127.0.0.1:8765") as c:
        assert c.post("/mcp", json=init, headers=h).status_code == 401
        assert c.post("/mcp", json=init, headers={**h, "Authorization": "Bearer wrong"}).status_code == 401
        r = c.post("/mcp", json=init, headers={**h, "Authorization": "Bearer s3cret"})
        assert r.status_code == 200 and r.json()["result"]["serverInfo"]["name"] == "oncall-agent"
