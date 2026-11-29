# Observability for Sinete

Examples for receiving, storing and alerting on Sinete's audit export. Adapt
endpoints, tenants and CAs to your stack.

| File | What |
|---|---|
| `otel-collector/config.yaml` | Collector (contrib ≥ 0.130): OTLP/HTTP receiver with mTLS, audit filter, export-lag computation, `count` connector → metrics, exporters to Loki, Mimir, Tempo and a SIEM |
| `alerts/prometheus-rules.yaml` (+ `.test.yaml`) | Mimir/Prometheus rules on the derived counter and kube-state-metrics |
| `alerts/loki-rules.yaml` | Loki ruler rules on the audit records and the processes' logs |
| `grafana/dashboards/sinete-audit.json` | Dashboard: use by result/app/hour, blocks by reason, top users, expiring certificates, sessions, export lag, checkpoints, vault replicas, logins |
| `ocsf-mapping.md` | Sinete event → OCSF class, activity and fields |

Validation used: `otelcol-contrib validate`, `promtool check rules` and
`promtool test rules`, `yamllint`, JSON parsing of the dashboard. The LogQL
expressions were not machine-checked.

## What Sinete provides, and what it does not (yet)

- Audit data comes only from the OTLP export of the ledger (at least once;
  deduplicate on `sinete.ledger.chain` + `sinete.ledger.seq`). The processes
  never log audit events.
- The processes expose **no `/metrics`**. Counters are derived from the
  export by the collector. Certificate expiry, export lag per destination,
  checkpoint age and `sinete ledger verify` results are not emitted as
  metrics: the "planned" rule group documents them; meanwhile the dashboard
  reads expiry from Postgres (read-only role, metadata columns only), export
  lag is computed per record by the collector, and checkpoints and chain
  verification failures are read from the console's logs.
- Everything time-of-day based is in UTC; set the offsets for the
  organization's time zone.
