# Custody qualification on Kubernetes

The [native replica lab](native-replica-qualification.md) exercised the
gateway with a fixture in place of the Vault Service. This exercise deploys
the actual Custody Helm chart on kind with Calico enforcing NetworkPolicy.
It uses separate fixture-only credentials, a synthetic HTTPS OIDC provider,
verified PostgreSQL TLS, and a generated A1 certificate and device keys.
The chart's readiness probes, native authorization, TLS and audit behavior
are unchanged. No release cache PVC is configured.

## Run

Run **Custody Kubernetes qualification** in GitHub Actions, or use a disposable
Linux Docker host with Node.js 20+, OpenSSL 3, Helm 3, kubectl and kind. Use the
same pinned tools and Calico manifest as the
[workflow](../.github/workflows/custody-kubernetes.yml). For an existing
*disposable* kind cluster configured like the workflow:

```sh
docker build --tag sinete-custody-lab:ci .
kind load docker-image --name sinete-qualification sinete-custody-lab:ci
SINETE_KUBE_CONTEXT=kind-sinete-qualification \
  SINETE_KUBE_EVIDENCE="$PWD/custody-kubernetes.jsonl" \
  node crates/sinete-agent/tests/portal-smoke.mjs --kubernetes sinete-custody-lab:ci
```

Do not run this in a shared or production cluster. The runner requires an
explicit `kind-sinete-…` context with a loopback API and creates a fresh
namespace. It verifies that an unauthorized Pod cannot connect to the
PostgreSQL Pod before installing the application. It installs the migration,
bootstrap and runtime Helm releases, uses the chart's runtime DB roles,
and deletes only its fixture namespace when done.

Browser traffic reaches the chart's gateway Pods through a fixture-only
NodePort, mapped by kind to `127.0.0.1:18443`. Use the workflow's kind
configuration and leave this port free on the host. The native fault
scenarios still use loopback `kubectl port-forward` to pin the warmed and
cold paths to specific gateway Pods. Both routes verify public TLS and
use the canonical Host. The gateway reaches Vault and Console over their
real Service IPs under NetworkPolicy. This does not exercise an external
load balancer or its health checks.

## Vault and PostgreSQL faults ([#157](https://github.com/ryro-hq/sinete/issues/157))

The exercise force-deletes one Vault Pod, denies DB connections for one
running Vault (the readiness-only case), and denies DB connections for the
whole fixture database. The readiness fault uses the PostgreSQL Pod's view
of the client's IP and terminates existing matching connections so a warm
pool cannot hide the fault. The whole-database fault leaves the fixture
observer's local socket available for verifying the audit trail; it is a
connectivity fault, not a PostgreSQL server failover.

It records the Pod conditions, EndpointSlice conditions (`ready`, `serving`,
`terminating`), request start time, latency and HTTP status or transport
error. A warmed gateway continues sending fresh signing operations while the
fault occurs; the other gateway is replaced *before* the fault so its first
request afterward has no pre-existing upstream connection. The lab also
samples established upstream sockets in the warmed Pod. Socket snapshots
do not identify exactly which socket served each request. All convergence
and outage times are sampled observations, not exact bounds or an SLA.

The Vault readiness probe uses Kubernetes defaults (a 10 s period, 1 s
timeout and three consecutive failures). An unready but running Vault need
not disappear from EndpointSlices as quickly as a force-deleted Pod. The
gateway resolves the Service, not the readiness of each Pod; its DNS
refresh interval does not bound the exposure. A force-deletion is not a
planned Vault Helm rollout; that case is tracked in
[#179](https://github.com/ryro-hq/sinete/issues/179).

Each returned signature must verify and match a committed ledger receipt,
including during recovery. A timeout, disconnect or proxy error is **not**
proof that the signature operation did not commit. A committed event with
no acknowledged response is recorded separately. NGINX does not replay
signing POSTs. Reusing the same device proof is rejected as a replay if it
was already accepted. A fresh proof requests a **new** audited operation;
it does not recover the lost response. Treat an ambiguous failure as such
and do not automatically repeat the signing action.

## Console rollouts ([#158](https://github.com/ryro-hq/sinete/issues/158))

The exercise rolls the chart's one-Console default using `Recreate`, then
its two-Console option using the chart's rolling strategy. It polls a
previously signed-in browser's session-status and devices page during
both. In the two-Console round it starts and approves a pairing before
the Helm upgrade, waits until a new Console Pod exists, and redeems and
releases the device without reauthentication of the member or retrying
the pairing. Sampling continues until the retiring Pods are gone. The
two-Console check fails on any sampled browser request interruption.

The [December 15 run](https://github.com/ryro-hq/sinete/actions/runs/49429589865)
observed one `502` on a session-status request as the last old Console
terminated, even though every EndpointSlice sample had a ready endpoint.
The chart now keeps each retiring Console serving for ten seconds before
SIGTERM in the multi-replica profile on Kubernetes 1.30+. This gives
Service routing time to converge; the gateway still does not retry upstream
requests.

The [post-rebase run](https://github.com/ryro-hq/sinete/actions/runs/49624328652)
lost its browser port-forward during the one-Console rollout: the local
port kept refusing connections even when the new Console endpoint was ready.
That run did not reach the two-Console rollout. The fixture's browser NodePort
keeps the test transport independent of the tunnel; browser requests are
still sampled without retries during the rollout.

For the default one-Console installation, expect an interruption on
recreation; a browser request made during that window may need to be
repeated. That mode lets a ReadWriteOnce release catalog move to the new
Pod. Two Consoles require no release cache PVC or an appropriate shared
cache. This test exercises **no PVC**, not the storage controller or a
shared cache.

## Evidence

The workflow saves `custody-kubernetes.jsonl` with endpoint transitions,
fault and rollout markers, sampled request outcomes, and receipt counts.
The native timing summary counts non-successes that complete at or after
observed withdrawal (`non_success_after_withdrawal`), including requests
that were already in flight. Request start times are recorded separately.
It does not save tokens, cookies, signatures, or raw audit events. Use the
artifacts from both passing and failing cluster runs to understand the
tested kind/Calico combination; the loopback results do not qualify
Kubernetes convergence or Console continuity.

### Recorded results: 2026-12-13

The [complete run](https://github.com/ryro-hq/sinete/actions/runs/49151093400)
passed on Kubernetes 1.34.3 with Calico 3.31.4 and one kind node. The
negative connectivity check confirmed that NetworkPolicy was enforced.

| Fault | Time from fault initiation to observed withdrawal | Sampled native results | Successful p95 |
|---|---:|---|---:|
| Vault Pod force-deleted | 0.27 s | Five successes; no failure sampled. | 118 ms |
| One live Vault unable to reach PostgreSQL | 23.79 s | 23 successes and one `503` (65 ms) on the first request from the cold gateway. | 22 ms |
| Both Vaults unable to reach PostgreSQL | 29.36 s | Two successes before the cut or after recovery; 26 `503` responses during the fault. | 17 ms |

Every successful response matched a committed receipt, no unacknowledged
commits were observed, and full ledger verification passed. Both Vault
endpoints were observed ready again 8.86 s after allowing PostgreSQL
connections following the shared cut.

The [first run](https://github.com/ryro-hq/sinete/actions/runs/49150078620)
finished the Vault experiments but stopped at the one-Console rollout
because the observer did not yet handle `endpoints: null`. Its force-delete
round produced a `502` (50 ms) on the initial cold-gateway request before
withdrawal was observed at 0.21 s. Its single-Vault database fault reached
withdrawal at 23.64 s with 24 successful requests and no failure sampled.
The different results show why an error-free sample does not establish a
zero-error failover. In the first force-delete round, the warmed gateway
retained three established upstream sockets while the cold gateway saw
the `502`; that does not identify the Pod behind any retained connection.

### Recorded results: 2026-12-15 and 2026-12-17

A warmed gateway can keep returning `503` after Kubernetes withdraws the
affected endpoint, even though another Vault is ready. In the two runs
below, every request through the warmed gateway during the single-Vault
database fault failed, including six requests in each run that **started**
after observed withdrawal. The first call from a cold gateway also returned
`503` before withdrawal. An untouched replacement gateway signed and
returned a committed receipt after withdrawal and **before** DB access was
restored:

| Run | Fault initiation to observed withdrawal | Warm gateway during fault | Last warm `503` after observed withdrawal | First success from replacement gateway after observed withdrawal |
|---|---:|---|---:|---:|
| [December 15](https://github.com/ryro-hq/sinete/actions/runs/49429589865) | 29.58 s | 30 of 30 returned `503` | 5.43 s | 6.52 s |
| [December 17](https://github.com/ryro-hq/sinete/actions/runs/50099718666) | 28.50 s | 29 of 29 returned `503` | 5.37 s | 6.18 s |

Each run also had a successful warm-up and a successful recovery check
(31 `503` and three successes overall on December 15; 30 `503` and three
successes on December 17). The Vault scenario passes because it verifies
the survivor via the replacement gateway, not because the warmed route
has recovered. The last observed warm failure is a lower bound on the
post-withdrawal impact in these samples, not a recovery time.

The chart pins NGINX 1.30.8, which enables
[upstream keepalive by default](https://nginx.org/en/docs/http/ngx_http_upstream_module.html#keepalive).
Endpoint withdrawal does not close established TCP connections. The
observations are consistent with upstream reuse, but the socket samples
do not prove which Vault Pod answered individual requests. Mitigation is
tracked in [#178](https://github.com/ryro-hq/sinete/issues/178); Vault and
gateway defaults are unchanged here.

The December 17 run also exercised both Console strategies, including the
multi-replica `preStop` hook:

| Console rollout | Browser outcomes | Changes with zero ready endpoints | Successful p95 |
|---|---|---:|---:|
| One replica, `Recreate` | 16 successes, two `502` responses and four client deadlines. | 4 | 81 ms |
| Two replicas, rolling update, no PVC | All 134 requests succeeded. The in-flight pairing was redeemed and the device released after a new-revision Pod appeared. | 0 | 30 ms |

The existing browser session remained valid after both rollouts. The
two-Console result describes the sampled rollout; it is not a guarantee
about every connection, storage configuration, or load balancer.
