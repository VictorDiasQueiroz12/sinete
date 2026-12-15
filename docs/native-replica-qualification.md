# Custody native replica qualification

This is a repeatable lab for [#146](https://github.com/ryro-hq/sinete/issues/146),
not a high-availability claim. It uses the shipped NGINX route templates,
one Console, two independent Vault processes, a shared KEK and PostgreSQL
18 database, a fixture OIDC provider, and a generated A1 certificate. The
client uses the native device proof protocol; it does not launch a portal or
test an OS certificate picker. Pairing, device release, A1 import, native
enablement and the grant use the same public routes as an installation.

The lab controls endpoint membership through a TCP relay in place of a
ClusterIP. It can send a login start to A and the callback to B without
guessing from successful responses. It can also leave an unready or dead
endpoint in rotation, then remove it. The relay does not perform health
checks, retries or TLS termination. When changing routes the harness closes
existing relay connections to make the next endpoint selection deterministic.
This exercises the actual gateway behavior for each tested state, **not**
established-connection draining or the time it takes a real Kubernetes
installation to converge.

In the chart, the Vault's private `/readyz` controls Kubernetes readiness and
NGINX selects the Vault **Service**, not individual Pods. The Console's
readiness also checks the Vault's internal login readiness. NGINX does not
poll either probe and has `proxy_next_upstream off`; the gateway's chart
probe is TCP. The chart defaults to two Vaults but still requires the
`agent.enabled` configuration for native discovery and pairing. The lab
supplies the corresponding Vault agent settings without running the Edge;
it does not change chart values or remove the chart's dependency on Edge
([#141](https://github.com/ryro-hq/sinete/issues/141)).

## Run locally

Use a disposable Linux machine or VM with PostgreSQL **18** binaries
(`initdb`, `pg_ctl`, `createdb`, `psql`), Node.js 20+, OpenSSL 3, the Sinete
Rust build prerequisites, and either Docker (host networking for the pinned
NGINX container) or NGINX 1.27.3+ with stream and SSL preread support.
Loopback ports 8443, 8444, 8445 and the selected PostgreSQL port must be free.
As for the existing gateway smoke, add
`127.0.0.1 console.localhost idp.localhost` to the lab's hosts file so both
the server and Node.js resolve those names to loopback.
Do not run this against a production database or use real identities, keys
or certificates. The process roles are distinct from the fixture schema
owner and all application connections still verify TLS and the peer name.
Only the documented private-IdP address setting is needed for the loopback
OIDC provider; the Vault still verifies the provider's HTTPS and ID tokens.

From the repository root, in Bash:

```sh
cargo build --locked -p sinete
umask 077
lab=$(mktemp -d)
port=55432
trap 'pg_ctl -D "$lab/data" -m fast -w stop >/dev/null 2>&1 || true; rm -rf "$lab"' EXIT

openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=Sinete lab Postgres CA' -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign' -keyout "$lab/ca.key" -out "$lab/ca.crt"
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=Sinete lab Postgres' \
  -keyout "$lab/server.key" -out "$lab/server.csr"
openssl x509 -req -in "$lab/server.csr" -CA "$lab/ca.crt" -CAkey "$lab/ca.key" \
  -set_serial 1 -days 1 -extfile <(printf '%s\n' 'subjectAltName=IP:127.0.0.1' \
    'basicConstraints=critical,CA:FALSE' 'extendedKeyUsage=serverAuth') -out "$lab/server.crt"
chmod 0600 "$lab/server.key"

password=$(openssl rand -hex 24)
initdb -D "$lab/data" -U sinete -A scram-sha-256 --pwfile=<(printf '%s\n' "$password")
pg_ctl -D "$lab/data" -l "$lab/postgres.log" \
  -o "-h 127.0.0.1 -p $port -k $lab -c ssl=on -c ssl_cert_file=$lab/server.crt -c ssl_key_file=$lab/server.key" -w start
PGPASSWORD="$password" PGSSLMODE=verify-full PGSSLROOTCERT="$lab/ca.crt" \
  createdb -h 127.0.0.1 -p "$port" -U sinete sinete

export DATABASE_URL="postgresql://sinete:$password@127.0.0.1:$port/sinete"
export SINETE_SMOKE_DATABASE_CA="$lab/ca.crt"
node crates/sinete-agent/tests/portal-smoke.mjs --replicas target/debug/sinete
```

To use host NGINX instead of Docker, set `SINETE_SMOKE_NGINX` to the binary
path before running the smoke. If stream is dynamically linked, also set
`SINETE_SMOKE_NGINX_STREAM_MODULE` to the path to `ngx_stream_module.so`.
The host runner changes fixture paths and resolver, not routing or TLS
verification. Run on an isolated test host: the unmodified gateway stream
listener binds port 8443 on all interfaces.

The native baseline is two short, closed-loop rounds: 24 RSA-PSS-SHA256
attempts each, four independently signed-in people/devices, one synthetic
certificate, one in-flight call per device, a new HTTPS connection and
fresh proof per attempt. Each `BASELINE` line has attempts/s, p50 and p95
latency, errors by HTTP status or transport error, and connections per Vault.
The harness verifies the cryptographic signature and digest/device-matched
ledger receipt for each success, then verifies the full ledger. The standard
Vault limits remain enabled; this burst does not estimate sustained capacity.

`estimated_ledger_wait_ms` is **aggregate sampled waiter time**, not a
per-signature latency: the number of waiting backends seen in
`pg_stat_activity` for the exact `custody.ledger_lock_head()` statement,
summed over samples and multiplied by the nominal 2 ms sample period.
Short waits can be missed, and the realized sample interval is not exact;
the output also includes the raw sample counts. This excludes waits for
pool acquisition, grant and budget rows, and commit I/O.

## Expand/contract rehearsal

In the same shell, with the PostgreSQL fixture still running, build the old
source tag and pass its binary as the final argument:

```sh
git worktree add --detach "$lab/alpha9" v0.1.0-alpha.9
cargo build --locked --manifest-path "$lab/alpha9/Cargo.toml" \
  --target-dir "$lab/alpha9-target" -p sinete
node crates/sinete-agent/tests/portal-smoke.mjs --replicas target/debug/sinete \
  "$lab/alpha9-target/debug/sinete"
git worktree remove "$lab/alpha9"
```

This uses alpha.9 (`b53948d`) as the already installed release and the
current binary as the candidate. It applies the additive bootstrap migration
`20261212000001` as schema owner while the old installation is serving; it
does not contract, roll back, change credentials, or re-activate policy. It
checks old Vault and Console on the expanded schema, moves traffic to the
first new Vault, brings back the second Vault, and recreates the single
Console. It finishes a pending login on the new Vault and continues with the
same existing browser cookie and paired device session.
This is an upgrade of an **installed** organization only. The
[bootstrap guide](self-hosted-bootstrap.md) requires stopping old Vaults before
preparing a *new* installation; old Vaults do not enforce the new binding.

## Results: 2026-12-13

Candidate `c733f07`, debug binaries, PostgreSQL 18.7, Node.js 22.22.1,
and the Linux amd64 NGINX 1.30.8 binary from the chart-pinned OCI image
(running on the host, not in a Pod). All ran locally on WSL2 with an Intel
i7-1165G7 and eight visible logical CPUs. Both the fresh-install and upgrade
lanes passed.

| Scenario | Observed through the gateway |
|---|---|
| Two Vaults, normal operation | SSO started on A and completed on B. Pairing started and was approved on B, and the device redeemed on A. Release and native list worked. |
| One Vault became unready and then stopped | While the fixture still published the unready endpoint, a request selected there returned `503` without replay to B. For the stopped listener the stale route returned `502`. After withdrawal, the already paired device listed and signed on B, with a verified ledger receipt. |
| PostgreSQL unreachable | The still-running Vault's `/livez` stayed `200` and both Vault and Console readiness failed. Native signing was `503` while still published and `502` with no endpoints. The still-published Console returned `503` for session status. |
| PostgreSQL reachable again | Readiness and the existing browser and device sessions recovered without process restarts or readmission. After restoring the DB links, the lab observed browser and device success within 323 ms (fresh) and 386 ms (after upgrade), including explicit endpoint re-addition. These are lab observations, not Kubernetes outage durations. |
| Audit commit failed or was interrupted | A fixture-only deferred trigger rejected the commit in one case and held it so the exact backend could be terminated in the other. Both responses were `503` without a signature or receipt. Neither advanced the ledger head. Removing the fault restored signing; full chain verification passed. |
| Expand and roll from alpha.9 | The old binaries on the expanded schema and the new Vault with the old Console worked. A login started before migration completed on the new Vault. Existing browser and paired-device sessions and the native grant remained valid without policy reactivation. Sampled native calls did not require retries. Recreating the only Console produced `502`: an affected browser request has to be repeated. The lab first observed browser success 260 ms after beginning to stop the old Console; a native signature was returned and audited while the Console was down. |

| Run | Vaults | Requests | Requests/s | p50 / p95 (ms) | Errors | Ledger waiter samples / total samples | Estimated lock wait (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Fresh | 1 | 24 | 76.3 | 27.3 / 126.4 | 0 | 6 / 157 | 12 |
| Fresh | 2 | 24 | 52.1 | 52.7 / 116.1 | 0 | 6 / 185 | 12 |
| After upgrade | 1 | 24 | 71.0 | 32.6 / 181.5 | 0 | 5 / 169 | 10 |
| After upgrade | 2 | 24 | 87.6 | 28.1 / 58.9 | 0 | 3 / 137 | 6 |

The ledger wait is observable, but two replicas did not deliver a consistent
throughput change across these short runs. This does not establish a ledger
capacity blocker or justify a topology change. The rollout did reproduce a
single-Console outage and the stale-endpoint tests reproduced a failed native
request. Follow-ups:

- [#157](https://github.com/ryro-hq/sinete/issues/157): measure actual
  EndpointSlice and gateway convergence, drain behavior on established
  connections, and retry expectations without replaying native signing POSTs.
- [#158](https://github.com/ryro-hq/sinete/issues/158): qualify browser
  continuity on the supported multi-Console chart configuration.

The genuine Helm rollout, the public load balancer, CNI/readiness propagation
and PostgreSQL failover are not qualified by this lab.
