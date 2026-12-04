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
{{- if not (has .Values.stage (list "runtime" "migration")) -}}
{{- fail "stage must be runtime or migration" -}}
{{- end -}}
{{- $image := required "image.reference is required (use a single-origin Custody build)" .Values.image.reference -}}
{{- $pg := .Values.postgres -}}
{{- if or (and $pg.cidrs $pg.podSelector) (not (or $pg.cidrs $pg.podSelector)) -}}
{{- fail "set exactly one of postgres.cidrs or postgres.podSelector" -}}
{{- end -}}
{{- $s := .Values.secrets -}}
{{- $names := list $s.gatewayPublicTls $s.gatewayConsoleCa $s.gatewayVaultClient $s.consoleTls $s.consoleVaultClient $s.consoleDatabase $s.consoleOidc $s.consoleOidcCa $s.vaultTls $s.vaultClientCa $s.vaultDatabase $s.vaultKek $s.migrationDatabase $s.postgresCa -}}
{{- $present := compact $names -}}
{{- if ne (len $present) (len (uniq $present)) -}}
{{- fail "use distinct Secret names for each secrets entry" -}}
{{- end -}}
{{- if eq .Values.stage "runtime" -}}
{{- $host := required "publicHost is required" .Values.publicHost -}}
{{- if or (gt (len $host) 253) (not (regexMatch "^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$" $host)) -}}
{{- fail "publicHost must be a lowercase DNS hostname without a scheme or port" -}}
{{- end -}}
{{- if not (regexMatch "^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$" .Values.vault.kekId) -}}
{{- fail "vault.kekId must be the wrapping key UUID" -}}
{{- end -}}
{{- if not .Values.gateway.sourceCidrs -}}
{{- fail "gateway.sourceCidrs must contain the client networks" -}}
{{- end -}}
{{- if not .Values.networkPolicy.oidcEgress -}}
{{- fail "networkPolicy.oidcEgress must allow the token and JWKS endpoints" -}}
{{- end -}}
{{- range .Values.networkPolicy.oidcEgress -}}
{{- if or (and .cidrs .podSelector) (not (or .cidrs (and .namespace .podSelector))) (not .ports) -}}
{{- fail "each OIDC egress entry needs ports and either cidrs or namespace with podSelector" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
