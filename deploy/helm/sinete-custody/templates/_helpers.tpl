{{- define "sinete-custody.fullname" -}}
{{- if le (len .Release.Name) 34 -}}
{{- printf "%s-custody" .Release.Name -}}
{{- else -}}
{{- printf "%s-%s-custody" (.Release.Name | trunc 25 | trimSuffix "-") (.Release.Name | sha256sum | trunc 8) -}}
{{- end -}}
{{- end -}}

{{- define "sinete-custody.selector" -}}
app.kubernetes.io/name: sinete-custody
app.kubernetes.io/instance: {{ .root.Release.Name | quote }}
app.kubernetes.io/component: {{ .component | quote }}
{{- end -}}

{{- /* The installation's one public origin. Every configuration file writes it as public_origin, and the gateway's PUBLIC_HOST and PUBLIC_AUTHORITY are derived from this same string, so they cannot disagree. */ -}}
{{- define "sinete-custody.publicOrigin" -}}
{{- printf "https://%s" .Values.publicHost -}}
{{- end -}}

{{- /* The public origin is https://<publicHost> on port 443, so the gateway's authority and host are the host itself. */ -}}
{{- define "sinete-custody.publicAuthority" -}}
{{- .Values.publicHost -}}
{{- end -}}

{{- define "sinete-custody.publicHostName" -}}
{{- .Values.publicHost -}}
{{- end -}}

{{- define "sinete-custody.serviceHost" -}}
{{- printf "%s-%s.%s.svc.%s" (include "sinete-custody.fullname" .root) .component .root.Release.Namespace .root.Values.clusterDomain -}}
{{- end -}}

{{- define "sinete-custody.podSecurity" -}}
automountServiceAccountToken: false
enableServiceLinks: false
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  fsGroup: 65532
  seccompProfile: {type: RuntimeDefault}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{- define "sinete-custody.containerSecurity" -}}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: [ALL]
{{- end -}}

{{- define "sinete-custody.secretProjection" -}}
- secret:
    name: {{ required "a referenced Secret name is required" .name | quote }}
    items:
    {{- range $key, $path := .items }}
      - key: {{ $key | quote }}
        path: {{ $path | quote }}
    {{- end }}
{{- end -}}

{{- define "sinete-custody.validate" -}}
{{- if not (has .Values.stage (list "runtime" "migration" "policy")) -}}
{{- fail "stage must be runtime, migration or policy" -}}
{{- end -}}
{{- $image := required "image.reference is required (use a single-origin Custody build)" .Values.image.reference -}}
{{- $pg := .Values.postgres -}}
{{- if or (and $pg.cidrs $pg.podSelector) (not (or $pg.cidrs $pg.podSelector)) -}}
{{- fail "set exactly one of postgres.cidrs or postgres.podSelector" -}}
{{- end -}}
{{- $s := .Values.secrets -}}
{{- /* Values the chart does not have, including the ones earlier releases had, are refused by values.schema.json. */ -}}
{{- $names := list $s.gatewayPublicTls $s.gatewayConsoleCa $s.gatewayVaultClient $s.consoleTls $s.consoleVaultClient $s.consoleDatabase $s.oidcPolicy $s.oidcCa $s.oidcClientSecret $s.vaultTls $s.vaultClientCa $s.vaultDatabase $s.vaultKek $s.migrationDatabase $s.postgresCa -}}
{{- if and .Values.agent.enabled (eq .Values.stage "runtime") -}}
{{- $extra := list $s.vaultGrpcTls $s.consoleGrpcIdentity $s.edgeDatabase $s.edgeGrpcIdentity $s.edgeAuditKey $s.edgeListenerTls $s.edgeDeviceCa $s.edgeProxyCa $s.vaultDeviceCa $s.vaultDiscovery -}}
{{- if ne (len (compact $extra)) (len $extra) -}}
{{- fail "the agent profile requires the Edge and gRPC Secrets" -}}
{{- end -}}
{{- $names = concat $names $extra -}}
{{- end -}}
{{- $present := compact $names -}}
{{- if ne (len $present) (len (uniq $present)) -}}
{{- fail "use distinct Secret names for each secrets entry" -}}
{{- end -}}
{{- if ne .Values.stage "migration" -}}
{{- $host := required "publicHost is required" .Values.publicHost -}}
{{- if or (gt (len $host) 253) (not (regexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $host)) -}}
{{- fail "publicHost must be a lowercase DNS hostname without a scheme or port" -}}
{{- end -}}
{{- end -}}
{{- if eq .Values.stage "runtime" -}}
{{- if not (kindIs "bool" .Values.unsafe.privateIdpAddresses) -}}
{{- fail "unsafe.privateIdpAddresses must be true or false" -}}
{{- end -}}
{{- if not (regexMatch "^([1-9][0-9]?|100)$" (.Values.vault.databaseMaxConnections | toString)) -}}
{{- fail "vault.databaseMaxConnections must be an integer between 1 and 100" -}}
{{- end -}}
{{- if not (regexMatch "^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$" .Values.vault.kekId) -}}
{{- fail "vault.kekId must be the wrapping key UUID" -}}
{{- end -}}
{{- if not .Values.gateway.sourceCidrs -}}
{{- fail "gateway.sourceCidrs must contain the client networks" -}}
{{- end -}}
{{- if .Values.agent.enabled -}}
{{- $agent := .Values.agent -}}
{{- $_ := required "agent.appPackConfigMap is required" $agent.appPackConfigMap -}}
{{- $_ := required "agent.packRevision is required" $agent.packRevision -}}
{{- if not (regexMatch "^https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?/[A-Za-z0-9._~/-]*$" (required "agent.portalUrl is required" $agent.portalUrl)) -}}
{{- fail "agent.portalUrl must be an https URL with a host name and no query" -}}
{{- end -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9._-]{0,62}$" $agent.organization) -}}
{{- fail "agent.organization must match the installed primary organization ID" -}}
{{- end -}}
{{- if not (regexMatch "^([1-9]|10)$" ($agent.approvalQuorum | toString)) -}}
{{- fail "agent.approvalQuorum must be an integer between 1 and 10" -}}
{{- end -}}
{{- if not $agent.applications -}}
{{- fail "agent.applications must name the approved pack applications" -}}
{{- end -}}
{{- range $agent.applications -}}
{{- if not (regexMatch "^[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9-]*$" .) -}}
{{- fail "each agent application needs an exact namespace/name identifier" -}}
{{- end -}}
{{- end -}}
{{- if not .Values.networkPolicy.portalEgress -}}
{{- fail "networkPolicy.portalEgress must allow the approved portal addresses" -}}
{{- end -}}
{{- range .Values.networkPolicy.portalEgress -}}
{{- if or (not .cidrs) (not .ports) (has "0.0.0.0/0" .cidrs) (has "::/0" .cidrs) -}}
{{- fail "each portal egress entry needs specific CIDRs and TCP ports" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if ne .Values.stage "migration" -}}
{{- if not .Values.networkPolicy.oidcEgress -}}
{{- fail "networkPolicy.oidcEgress must allow the provider's HTTPS endpoints" -}}
{{- end -}}
{{- range .Values.networkPolicy.oidcEgress -}}
{{- if or (and .cidrs .podSelector) (not (or .cidrs (and .namespace .podSelector))) (not .ports) -}}
{{- fail "each OIDC egress entry needs ports and either cidrs or namespace with podSelector" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
