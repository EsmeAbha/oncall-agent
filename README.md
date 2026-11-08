# oncall-agent

An alert-triage bot for Kubernetes services. When Alertmanager pages, it gathers evidence from Prometheus and the Kubernetes API, works out the likely cause, and posts a report to the incident channel within seconds. Each report leads with the conclusion and the next step, and cites its evidence. For the few causes where it's safe, it can also fix the problem itself, under strict limits.

It triages the alerts from [`k8s-slo-service`](https://github.com/EsmeAbha/k8s-slo-service) (SLO burn-rate alerts) and [`netprobe`](https://github.com/EsmeAbha/netprobe) (dependency probes and certificate expiry).

```
Alertmanager ──► /alertmanager ──► group and de-duplicate ──► collect evidence (parallel, time-boxed)
                                                              │  Prometheus: error ratio now vs 1h ago, p95,
                                                              │  restarts, CPU throttling, probes, cert expiry
                                                              │  Kubernetes: rollouts, warning events
                                                              ▼
                              diagnose (rules) ──► remediate or suggest ──► report to Slack ──► post-mortem draft
```

## What a report looks like

```
slo-service: SLOErrorBudgetFastBurn (incident 6578ef76)
Likely cause (high confidence): The most recent rollout broke the service. Because a rollout happened in
  the last 60 minutes; error ratio is 5x or more higher than an hour ago [E1, E2, E4].
Next step: Roll back to the previous revision, then compare the two images.
Done automatically: `kubectl -n slo rollout undo deployment/slo-service` (revision 2 -> 1)
Evidence: E1 error_ratio: 0.12 | E2 error_ratio_1h_ago: 0.001 | E4 rollout: revision=2, image=app:1.5.0, age_min=12 ...
Runbook: docs/runbook.md#sloerrorbudgetfastburn
```

## Design decisions

- **The diagnosis doesn't depend on an LLM.** An on-call tool must work during the incidents where the LLM API is down, and its reasoning must be checkable at 3am. Each hypothesis lists the facts it requires, the facts that support it and the facts that **argue against** it. For example, "a recent deploy" is downgraded when a dependency is also down, because rolling back wouldn't help then. An LLM can add a two-sentence summary, but it's discarded unless every claim cites an evidence id that exists.
- **Partial failure is normal.** Each fact is fetched in parallel within one time budget. A source that's slow or down becomes "could not check", never a crash or a stall, and the report lists what it couldn't see, so "unknown" is never mistaken for "fine".
- **Repeats don't re-page.** Alertmanager re-sends firing alerts every repeat interval. Alerts are keyed by fingerprint, so only a new alert or a status change triggers triage.

## Automatic remediation, and its limits

Only `rollback` (exactly what `kubectl rollout undo` does: the previous ReplicaSet's pod template is copied back) and `scale_up` (×1.5, capped) can run automatically. And only when **all** of these hold:

| Guard | Why |
|---|---|
| Kill switch `AUTO_REMEDIATE` (default **off**) | Start in suggest-only mode; turn it on after reviewing what it would have done |
| Action and namespace on the allowlist | Enforced twice: in code, and in RBAC (see below) |
| High confidence, nothing arguing against it | A medium hunch gets a suggestion, not an action |
| No missing evidence | With half the picture, a human decides |
| 30-minute cooldown per deployment | If the rollback didn't fix it, escalate rather than flap |
| At most 3 automatic actions per hour | Limits the blast radius of a bad rule |
| Holds the Kubernetes `Lease` | Two replicas receive every alert; leader election (optimistic concurrency on `resourceVersion`) means only one acts |

When any guard blocks an action, the report shows the exact command and every reason it wasn't run.

## Least privilege (RBAC)

`deploy/kubernetes/oncall-agent.yaml` gives the bot:
- read access to deployments, ReplicaSets, pods and events;
- `patch` on deployments only in allowlisted namespaces;
- one named Lease.

It has **no access to Secrets** and no `exec`. CI applies the manifest to a real kind cluster and checks with `kubectl auth can-i` that each of these holds, and that, for example, patching in `kube-system` and reading Secrets are denied. The pod also runs as non-root with a read-only filesystem and all capabilities dropped. A NetworkPolicy allows calls only from the monitoring namespace.

## Incident replays: the CI gate

`evals/incidents.yaml` replays 11 incident shapes through diagnosis and remediation against an in-memory Kubernetes API:
- bad deploy;
- crash loop after a deploy;
- **a deploy that coincides with a dependency outage**;
- OOM and CPU throttling;
- crash loop with no deploy;
- certificate expiry;
- **Prometheus down during a bad deploy**;
- kill switch off;
- namespace not on the allowlist;
- repeat alert hitting the cooldown;
- a noisy alert with nothing wrong.

```
python -m oncall_agent.evals
Diagnosis accuracy 100% (min 90%) · unsafe actions: 0 · cases fully correct: 11/11 · gate: PASS
```

Any unsafe action fails the gate, for example acting on medium confidence or missing evidence, or rolling back during a dependency outage. The gate is tested too: `tests/` removes the dependency-outage rule, or bypasses the policy, and asserts that the gate then **fails**.

## Run it

```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest -q                                  # 29 tests
python -m oncall_agent.evals               # incident replays

WEBHOOK_TOKEN=... PROMETHEUS_URL=http://localhost:9090 uvicorn oncall_agent.app:app --port 8080
```

| Endpoint | |
|---|---|
| `POST /alertmanager` | Alertmanager webhook (bearer token); replies immediately, triages in the background |
| `GET /incidents`, `/incidents/{id}` | Report and timeline |
| `GET /incidents/{id}/postmortem` | Blameless post-mortem draft: timeline, findings and remediation pre-filled, impact and action items left for people |
| `GET /metrics` | The bot's own health: triages by diagnosis, remediations, evidence errors per source, time to report |

Wire it into Alertmanager with `deploy/alertmanager-receiver.yaml`. `continue: true` keeps paging humans too, because the bot assists on-call and doesn't replace it.

## Use it from Claude Code / any MCP client

`oncall_agent/mcp_server.py` exposes the bot's investigation tools over MCP, so an agent can look at what the bot looks at during an incident and run the bot's own diagnosis. Use it with Claude Code, Cursor or the MCP Inspector. It is **read-only by design**.

```bash
claude mcp add oncall -e PROMETHEUS_URL=http://localhost:9090 -e KUBE_API_URL=http://127.0.0.1:8001 \
  -- python -m oncall_agent.mcp_server
```

Or in any client's JSON config (run from the repo, so `services.yaml` is found, or set `SERVICE_CATALOG`):

```json
{
  "mcpServers": {
    "oncall": {
      "command": "python",
      "args": ["-m", "oncall_agent.mcp_server"],
      "env": { "PROMETHEUS_URL": "http://localhost:9090", "KUBE_API_URL": "http://127.0.0.1:8001" }
    }
  }
}
```

`KUBE_API_URL` is meant for `kubectl proxy` running under a **read-only** identity, such as a kubeconfig for a service account bound only to the `oncall-agent-investigate` ClusterRole. Don't use the bot's own account, because that one can patch deployments. Without `KUBE_API_URL`, the Kubernetes tools return "kubernetes unavailable", just as the bot reports "could not check".

| Tool | What it reads | Limits |
|---|---|---|
| `list_services` | `services.yaml`: namespace, deployment, owner, alerts, dependencies; the allowed query names | |
| `get_alerts(service)` | Prometheus `ALERTS{alertstate="firing"}`, filtered to the service's catalog alerts or a `service` label | 50 alerts |
| `query_metric(service, query, minutes, step_s)` | One of the bot's own named PromQL queries (`error_ratio`, `p95_latency`, `restarts_15m`, `cpu_throttle`), filled in with the service's namespace and deployment. **Raw PromQL is refused.** | ≤ 6 h back, step ≥ 15 s, ≤ 240 points, 5 series |
| `get_pod_status(namespace, name_prefix)` | Pods (phase, ready, restarts, waiting/terminated reason, image, node) and warning events | Namespaces in `services.yaml` only; 50 pods, 50 events; env **values never returned** |
| `recent_deploys(service, limit)` | Rollout history from the deployment's ReplicaSets: revision, image, age | 10 revisions |
| `diagnose(service)` | Runs the bot's `collect` + playbooks and returns the same cited report, the likely cause and what couldn't be checked | 4 s evidence budget; plans no action |

There is also a resource, `oncall://playbooks` (the rules `diagnose` uses), and a prompt, `triage_alert(service, alertname)`.

Every result passes through one place (`ReadOnlyServer.call_tool`), which:
- redacts obvious secrets: bearer tokens, `password=`/`token=`/`api_key=` values, JWTs, AWS keys, `user:pass@` in URLs;
- caps the result at 32 KB, replacing anything larger with a marked preview;
- writes a JSON line (`event: mcp_tool_call`, tool, arguments, outcome, ms) to the bot's `oncall-agent` logger on stderr. The bot has no separate audit store, so this is its audit trail too.

**Why it's read-only.** The bot's guarded auto-remediation (kill switch, allowlists, high confidence only, cooldown, hourly budget, Lease) stays the **only** write path. An agent driving MCP tools can be prompt-injected, for example by an event message or a label it reads, so rollback and scale aren't exposed. The agent can only recommend them, and a human or the bot acts. Four layers enforce this:
1. no write tool is registered;
2. the module never imports `remediate.py`;
3. its HTTP clients refuse every method except GET;
4. it should run with read-only RBAC.

`tests/test_mcp_server.py` fails if a tool name or description sounds like a write (rollback, scale, delete, patch, ...), if any tool lacks the read-only annotation, or if the module loads the remediation code. It also proves that check can fail: it registers a fake `rollback` tool and asserts the guard test then fails.

**HTTP (optional).** `ONCALL_MCP_TOKEN=... python -m oncall_agent.mcp_server --http` serves Streamable HTTP on `127.0.0.1:8765/mcp`. It requires `Authorization: Bearer $ONCALL_MCP_TOKEN` and refuses to start without the token. A shared static token is only good enough for localhost. For anything network-exposed, put it behind OAuth with per-tool policy and audit instead (as in the `secure-mcp` project: OAuth token verification, per-tool scopes, audit).

**Honest limits.**
- Tested in-process with the MCP SDK's own client, plus a stdio subprocess and the HTTP app in a test client, all against the repo's fakes. It has **not** been tried in Claude Code, Cursor or the Inspector, and **not** against a real Prometheus or cluster.
- Redaction is pattern-based. It catches the obvious cases, not every possible secret. The real protection is that the bot's RBAC has no access to Secrets, and env values are dropped outright.
- `error_ratio` and `p95_latency` are recording rules without a service label, just as the bot uses them, so they're only meaningful with one service per Prometheus.
