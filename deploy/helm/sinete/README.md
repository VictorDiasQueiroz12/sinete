# Sinete Helm chart (mode 2, high availability)

Runs the three Sinete processes from one image, each as its own Deployment
(`args: [vault]`, `[edge]`, `[console]`), as described in
[`docs/architecture.md`](../../../docs/architecture.md).

| Component | Replicas | Exposed | Talks to |
|---|---|---|---|
| vault | ≥ 2, fixed | gRPC (mTLS) to edge and console only | Postgres |
| edge | ≥ 2, HPA | L4 `LoadBalancer` on the proxy port; device mTLS ends in the pod | vault, Postgres, portals (443) |
| console | ≥ 2, HPA | HTTP behind an `Ingress` (HTTPS at the controller) | vault, Postgres, S3, TSA, OTLP, OIDC |

```sh
helm lint deploy/helm/sinete --strict
helm template sinete deploy/helm/sinete -f my-values.yaml | kubeconform -strict -
helm install sinete deploy/helm/sinete -n sinete -f my-values.yaml
```

`ci/*.yaml` are the value sets the chart is validated with.

## What the chart enforces

- **Pod Security `restricted`**: non-root (65532), read-only root file
  system, all capabilities dropped, `RuntimeDefault` seccomp, no privilege
  escalation, no service account token (`automountServiceAccountToken:
  false` on the ServiceAccount and the pod), no service links. With
  `namespaces.create: true` the namespaces get the PSA `enforce`, `audit` and
  `warn` labels.
- **NetworkPolicies, default deny** for every Sinete pod, then only:
  edge → vault gRPC, console → vault gRPC, every process → Postgres and DNS,
  edge → portals (443, public ranges), console → the `consoleEgress` list
  (S3, TSA, OTLP, OIDC; empty CIDRs mean denied), ingress to the edge proxy
  port and to the console HTTP port from the ingress controller. Optionally
  an operator namespace → vault gRPC for `VaultAdmin`.
- **Secrets only as files** from existing Secrets: internal mTLS (`ca.crt`,
  `tls.crt`, `tls.key`), the sealed KEK, database URLs, Postgres CA, proxy
  listener certificate, device CA, company CA, OIDC client secret. The chart
  creates no Secret, and `sinete.toml` (a ConfigMap per component, only that
  component's table) holds file paths, never secret values.
- **Availability**: PodDisruptionBudgets, `topologySpreadConstraints` across
  zones (`DoNotSchedule`) and nodes, rolling updates with `maxUnavailable:
  0`, HPA for edge and console.
- **Probes**: liveness and startup on `/livez`, readiness on `/readyz`. The
  vault's `/readyz` is 503 while sealed, so a sealed vault never receives
  traffic but is never restarted for it.
- **Image pinning**: `image.digest` (`sha256:...`) replaces the tag.

## Namespaces

By default everything goes in the release namespace and is separated by
labels and NetworkPolicies. For the layout in the architecture document
(vault and edge in one namespace, console in another) set
`namespaces.dataPlane` and `namespaces.controlPlane`; every cross-namespace
rule then selects the peer by `kubernetes.io/metadata.name` and pod labels.

## Unsealing

Every vault pod starts sealed and must be unsealed by the custodians
(`VaultAdmin.Unseal`, Shamir shares) before it is Ready. The
`<release>-vault` Service only routes to Ready pods; the headless
`<release>-vault-unseal` Service (`publishNotReadyAddresses`) lists every pod,
so each one can be reached for unsealing. A rollout or a node drain therefore
waits for the custodians (`progressDeadlineSeconds: 3600` by default); the
PDB keeps at least one unsealed vault.

## Postgres

`cnpg.enabled: true` renders a CloudNativePG `Cluster` (operator ≥ 1.25):
three instances across zones, `synchronous: {method: any, number: 1,
dataDurability: required}` so a committed audit event survives a failover,
TLS-only `pg_hba` with SCRAM, no superuser access, and login roles that are
members of the per-process roles created by the migrations. The CA of the
cluster (`<name>-ca`) is mounted for full TLS verification. For a managed
Postgres, set `postgres.cidrs` and `postgres.caSecret`.

## Known gaps

These depend on the binary wiring or on product decisions, and are tracked in
[`docs/threat-model.md`](../../../docs/threat-model.md):

- **Migrations.** Migrations must run as the owner role, never as a process
  role. There is no `sinete migrate` subcommand yet, so the chart has no
  migration Job.
- **Edge configuration.** `[edge]` has no database or internal mTLS keys
  yet (the vault channel is built by the binary). The chart already mounts
  the database URL and the internal PKI files; add the keys to
  `edge.config` when the binary reads them. The same goes for the console
  tasks (S3, TSA, OTLP destinations, checkpoint key): mount their Secrets
  with `console.extraSecretMounts` and extend `console.config`.
- **KEK rotation.** The sealed KEK file is mounted read-only from a Secret,
  and with several replicas a local write would diverge anyway. Rotate by
  writing the new sealed file into the Secret (it is the same split, same
  shares) and restarting the vault pods one by one.
- **Console TLS.** The console serves plain HTTP; HTTPS ends at the ingress
  controller, so the hop from the controller to the pod is unencrypted on
  the pod network. Use a CNI or mesh with pod-to-pod encryption, or keep the
  ingress controller on the same nodes.
- **Packs.** The image does not ship `packs/`; mount them with
  `edge.packsConfigMap`.
- **Company CA key.** The edge's company CA key is a file (development only,
  per `crates/sinete-edge/src/ca.rs`) until the leaf issuer moves to the vault
  or an HSM.
- **Probes and NetworkPolicies.** kubelet probes come from the node; most CNIs
  (Calico, Cilium) allow them regardless of policy. If yours does not, allow
  the node CIDR to the health ports.
- **Metrics.** The processes expose no `/metrics` yet; see
  `deploy/observability/`.
