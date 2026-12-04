# Sinete Helm chart (mode 2, high availability)

Runs the three Sinete processes from one image, each as its own Deployment
(`args: [vault]`, `[edge]`, `[console]`), as described in
[`docs/architecture.md`](../../../docs/architecture.md).

For single-origin Custody, see the [Sinete Custody chart](../sinete-custody/).

| Component | Replicas | Exposed | Talks to |
|---|---|---|---|
| vault | ≥ 2, fixed | gRPC (mTLS) to edge and console only | Postgres |
| edge | ≥ 2, HPA | Health probes | — |
| console | ≥ 2, HPA | HTTP behind an `Ingress` (HTTPS at the controller) | vault, Postgres, S3, TSA, OTLP, OIDC |

```sh
helm lint deploy/helm/sinete --strict -f deploy/helm/sinete/ci/external-postgres-values.yaml
helm template sinete deploy/helm/sinete -f my-values.yaml | kubeconform -strict -
```

`ci/*.yaml` are the value sets the chart is validated with.

## What the chart enforces

- **Pod Security `restricted`**: non-root (65532), read-only root file
  system, all capabilities dropped, `RuntimeDefault` seccomp, no privilege
  escalation, no service account token (`automountServiceAccountToken:
  false` on the ServiceAccount and the pod), no service links. With
  `namespaces.create: true` the namespaces get the PSA `enforce`, `audit` and
  `warn` labels.
- **NetworkPolicies, default deny** for every Sinete pod. The console
  can reach the vault over gRPC and the ingress controller can reach the
  console over HTTP. The console and vault can reach Postgres and DNS.
  Console egress to OIDC and other destinations uses the configured
  `consoleEgress` and `consoleEgressPods` lists. Operators can reach the
  vault over gRPC from the configured operator namespace.
- **Secret files** from existing Secrets hold each process's internal
  mTLS identity, the vault's sealed KEK, the console's data KEK, database
  URLs and the optional OIDC client credential. The component ConfigMaps
  reference the mounted paths.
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
Create each referenced Secret in its consuming workload's namespace. With
a split-namespace CloudNativePG installation, provide the Postgres CA Secret
in both namespaces.

## Console and OIDC

Set `console.oidc.issuer` to the HTTPS issuer in the provider's discovery
document and set `console.oidc.clientId`. Register
`https://<console.ingress.host>/login/oidc/callback` on that client. Forward
HTTPS traffic through the Ingress or an operator-managed TLS reverse proxy.
Choose either a public client with PKCE or a confidential client with
PKCE and `client_secret_basic`. The latter uses the Secret referenced by
`console.existingSecrets.oidcClientSecret`. Set
`console.existingSecrets.oidcCa` if the provider uses a private HTTPS CA.

The provider must issue tokens with proof of MFA in `amr` or an accepted
`acr` configured in `console.oidc.mfaAcr`. Allow discovery, JWKS and token
endpoint egress in the console NetworkPolicy. Accounts must have an
existing OIDC link, or enable `jitProvisioning` and give the
`organization` ID of an existing organization for verified-email
provisioning. Identity-provider group mappings do not create workspace
administrators. Administrative membership requires the workspace's
locally assigned role. This chart expects an already provisioned tenant
and administrator. The Compose SSO lab supplies the custody bootstrap
flow for a fresh local installation.

The workspace console needs the generated `[console_services]` table and
two distinct Secrets in the console namespace:

| Value | Required contents |
|---|---|
| `console.existingSecrets.tls` | Internal CA certificate (`ca.crt`) and the **console** identity leaf and private key (`tls.crt`, `tls.key`). The Vault uses a separate identity. |
| `console.existingSecrets.dataKek` | A stable, random 32-byte raw key under the configured key name. Every console replica shares this key for its own encrypted state. |

Keep the original console data key with protected backups. The Vault's
sealed KEK stays in the Vault Secret. An unsealed Vault pod must be
reachable for the console process to establish its internal mTLS channel.
Restart the console replicas after rotating their internal identity.

## Unsealing

Every vault pod starts sealed and must be unsealed by the custodians
(`VaultAdmin.Unseal`, Shamir shares) before it is Ready. The
`<release>-vault` Service only routes to Ready pods; the headless
`<release>-vault-unseal` Service (`publishNotReadyAddresses`) lists every pod,
so each one can be reached for unsealing. A rollout or a node drain therefore
waits for the custodians (`progressDeadlineSeconds: 3600` by default); the
PDB keeps at least one unsealed vault. During initial deployment, unseal
the Vault by reaching the headless Service from the operator namespace or
by forwarding the port of a named Vault pod. The console connects to the
Ready-only gRPC Service, so it waits for an unsealed Vault even though
the operator can reach the sealed pods.

## Postgres

`cnpg.enabled: true` renders a CloudNativePG `Cluster` (operator ≥ 1.25):
three instances across zones, `synchronous: {method: any, number: 1,
dataDurability: required}` so a committed audit event survives a failover,
TLS-only `pg_hba` with SCRAM, no superuser access, and login roles that are
members of the per-process roles created by the migrations. The CA of the
cluster (`<name>-ca`) is mounted for full TLS verification. For a managed
Postgres, set `postgres.cidrs` and `postgres.caSecret`.

## Migration and Vault KEK rotation

Run migrations against PostgreSQL 18 with the same image version the
deployments will use. The migration identity owns the schema. Runtime
database accounts inherit their own process roles.

For chart-managed CloudNativePG, install the database resources with the
application replica counts at zero:

```sh
helm install sinete deploy/helm/sinete -n sinete -f my-values.yaml \
  --set vault.replicas=0 \
  --set edge.hpa.enabled=false --set edge.replicas=0 \
  --set console.hpa.enabled=false --set console.replicas=0
```

Wait for Postgres and its managed roles. With external Postgres,
provision the three `NOLOGIN` process roles first or use a migration owner
with `CREATEROLE`. For a custody v8 upgrade, stop the old writers and follow
the backup sequence in the [Compose lab README](../../local-sso/README.md#upgrade-a-v8-custody-installation).

Save the example as `sinete-migrate.yaml`. Use the chart's release image
or digest and an operator namespace with database egress. Provision the
owner's connection URL under key `url` in the dedicated
`sinete-migration-db` Secret. Use an image pull Secret if the registry
requires one. The database CA mount is for a private CA. For system
roots, omit that volume, its mount and the `--database-ca-file` pair.

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: sinete-migrate
  namespace: sinete-ops
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile: {type: RuntimeDefault}
      containers:
        - name: migrate
          image: ghcr.io/ryro-hq/sinete:VERSION
          args:
            - database
            - migrate
            - --database-url-file
            - /run/secrets/migration-db/url
            - --database-ca-file
            - /run/secrets/postgres-ca/ca.crt
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: [ALL]}
          volumeMounts:
            - {name: migration-db, mountPath: /run/secrets/migration-db, readOnly: true}
            - {name: postgres-ca, mountPath: /run/secrets/postgres-ca, readOnly: true}
      volumes:
        - name: migration-db
          secret: {secretName: sinete-migration-db, defaultMode: 0440}
        - name: postgres-ca
          secret: {secretName: sinete-pg-ca, defaultMode: 0440}
```

```sh
kubectl create -f sinete-migrate.yaml
kubectl -n sinete-ops wait --for=condition=complete job/sinete-migrate --timeout=15m
helm upgrade --install sinete deploy/helm/sinete -n sinete --reset-values -f my-values.yaml
```

Use a fresh Job name for each migration attempt. The owner credential is
mounted exclusively in that operator Job. The chart deployments mount
their own runtime database Secrets.

The Vault mounts the sealed key file from an operator-managed Secret.
`VaultAdmin.RotateKek` requires a writable key file and cannot rotate a
Kubernetes Secret volume in place. Use the operator's offline sealing
and rotation procedure to produce the next sealed key file with the
previous key versions and matching recovery material. Pause certificate
writes until every vault replica can use the new key versions. Update
the Vault Secret from the protected file, restart and unseal replicas one
at a time, then rewrap stored envelopes and verify they can be opened
before retiring any old key material. Keep all key versions required by
retained backups.

## Known gaps

- **Edge proxy.** The chart starts the health-only Edge. A real proxy needs
  the device-session verifier, mTLS Vault channel and audit recorder wired
  into the executable. The chart rejects `edge.proxyEnabled=true` and
  omits the proxy Service.
- **Console transport.** HTTPS ends at the ingress controller. Use a CNI
  or mesh with pod-to-pod encryption when the pod network requires it.
- **Console tasks.** Configure the S3, TSA and OTLP destinations after the
  corresponding tasks are wired to the deployed process.
- **Probes and NetworkPolicies.** Most CNIs allow kubelet probes from the
  node. If yours requires a rule, allow the node CIDR to the health ports.
- **Metrics.** See the [observability configuration](../../observability/README.md).
