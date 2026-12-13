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

The client reaches a gateway Pod over a loopback `kubectl port-forward`.
Public TLS and the canonical Host are still verified and the gateway
reaches Vault and Console over their real Service IPs under NetworkPolicy.
This does not exercise an external load balancer or its health checks.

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
the pairing. The two-Console check fails on any sampled browser request
interruption.

For the default one-Console installation, expect an interruption on
recreation; a browser request made during that window may need to be
repeated. That mode lets a ReadWriteOnce release catalog move to the new
Pod. Two Consoles require no release cache PVC or an appropriate shared
cache. This test exercises **no PVC**, not the storage controller or a
shared cache.

## Evidence

The workflow saves `custody-kubernetes.jsonl` with endpoint transitions,
fault and rollout markers, sampled request outcomes, and receipt counts.
It does not save tokens, cookies, signatures, or raw audit events. Use the
artifact from a successful cluster run to record conclusions about the
tested kind/Calico combination; the loopback results do not qualify
Kubernetes convergence or Console continuity.
