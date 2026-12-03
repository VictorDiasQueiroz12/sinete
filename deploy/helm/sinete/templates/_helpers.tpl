{{/* Names */}}
{{- define "sinete.fullname" -}}
{{- if contains "sinete" .Release.Name -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-sinete" .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "sinete.dataPlaneNamespace" -}}
{{- default .Release.Namespace .Values.namespaces.dataPlane -}}
{{- end -}}

{{- define "sinete.controlPlaneNamespace" -}}
{{- default .Release.Namespace .Values.namespaces.controlPlane -}}
{{- end -}}

{{/* Namespace of a component: (dict "root" $ "component" "vault") */}}
{{- define "sinete.namespaceOf" -}}
{{- if eq .component "console" -}}
{{- include "sinete.controlPlaneNamespace" .root -}}
{{- else -}}
{{- include "sinete.dataPlaneNamespace" .root -}}
{{- end -}}
{{- end -}}

{{- define "sinete.labels" -}}
app.kubernetes.io/name: sinete
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{/* Selector labels of a component: (dict "root" $ "component" "vault") */}}
{{- define "sinete.selectorLabels" -}}
app.kubernetes.io/name: sinete
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "sinete.componentLabels" -}}
{{ include "sinete.labels" .root }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/* Image reference, by digest when one is given. */}}
{{- define "sinete.image" -}}
{{- if .Values.image.digest -}}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.image.digest) -}}
{{- fail "image.digest must be sha256:<64 lowercase hex>" -}}
{{- end -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{/* Postgres CA Secret name, or empty. */}}
{{- define "sinete.postgresCaSecret" -}}
{{- if .Values.postgres.caSecret.name -}}
{{- .Values.postgres.caSecret.name -}}
{{- else if .Values.cnpg.enabled -}}
{{- printf "%s-ca" .Values.cnpg.name -}}
{{- end -}}
{{- end -}}

{{- define "sinete.postgresNamespace" -}}
{{- if .Values.postgres.namespace -}}
{{- .Values.postgres.namespace -}}
{{- else if .Values.cnpg.enabled -}}
{{- default (include "sinete.dataPlaneNamespace" .) .Values.cnpg.namespace -}}
{{- else -}}
{{- include "sinete.dataPlaneNamespace" . -}}
{{- end -}}
{{- end -}}

{{/* Topology spread for a component: (dict "root" $ "component" "vault") */}}
{{- define "sinete.topologySpread" -}}
{{- $sel := include "sinete.selectorLabels" . | fromYaml -}}
{{- with .root.Values.topologySpread }}
- maxSkew: 1
  topologyKey: {{ .zone.topologyKey }}
  whenUnsatisfiable: {{ .zone.whenUnsatisfiable }}
  labelSelector:
    matchLabels:
      {{- toYaml $sel | nindent 6 }}
- maxSkew: 1
  topologyKey: {{ .node.topologyKey }}
  whenUnsatisfiable: {{ .node.whenUnsatisfiable }}
  labelSelector:
    matchLabels:
      {{- toYaml $sel | nindent 6 }}
{{- end }}
{{- end -}}

{{/* Common volumes: config, internal PKI, Postgres URL and CA, tmp.
     (dict "root" $ "component" "vault" "values" .Values.vault) */}}
{{- define "sinete.commonVolumes" -}}
- name: config
  configMap:
    name: {{ include "sinete.fullname" .root }}-{{ .component }}-config
{{- if ne .component "edge" }}
- name: pki
  secret:
    secretName: {{ required (printf "%s.existingSecrets.tls is required" .component) .values.existingSecrets.tls }}
    defaultMode: {{ .root.Values.secretDefaultMode }}
    items:
      - {key: ca.crt, path: ca.crt}
      - {key: tls.crt, path: tls.crt}
      - {key: tls.key, path: tls.key}
- name: database-url
  secret:
    secretName: {{ required (printf "%s.existingSecrets.databaseUrl.name is required" .component) .values.existingSecrets.databaseUrl.name }}
    defaultMode: {{ .root.Values.secretDefaultMode }}
    items:
      - key: {{ .values.existingSecrets.databaseUrl.key }}
        path: url
{{- with include "sinete.postgresCaSecret" .root }}
- name: postgres-ca
  secret:
    secretName: {{ . }}
    defaultMode: {{ $.root.Values.secretDefaultMode }}
    items:
      - key: {{ $.root.Values.postgres.caSecret.key }}
        path: ca.crt
{{- end }}
{{- end }}
- name: tmp
  emptyDir:
    medium: Memory
    sizeLimit: 16Mi
{{- range .values.extraSecretMounts }}
- name: extra-{{ .name }}
  secret:
    secretName: {{ .secretName }}
    defaultMode: {{ $.root.Values.secretDefaultMode }}
{{- end }}
{{- end -}}

{{- define "sinete.commonVolumeMounts" -}}
- name: config
  mountPath: {{ dir .root.Values.configPath }}
  readOnly: true
{{- if ne .component "edge" }}
- name: pki
  mountPath: {{ .root.Values.pkiMountPath }}
  readOnly: true
- name: database-url
  mountPath: /run/secrets/sinete/database
  readOnly: true
{{- if include "sinete.postgresCaSecret" .root }}
- name: postgres-ca
  mountPath: /etc/sinete/postgres
  readOnly: true
{{- end }}
{{- end }}
- name: tmp
  mountPath: /tmp
{{- range .values.extraSecretMounts }}
- name: extra-{{ .name }}
  mountPath: {{ .mountPath }}
  readOnly: true
{{- end }}
{{- end -}}

{{/* The pod spec shared by the three components.
     (dict "root" $ "component" "vault" "values" .Values.vault
           "ports" (list ...) "volumes" "..." "mounts" "...") */}}
{{- define "sinete.podTemplate" -}}
{{- $root := .root -}}
metadata:
  labels:
    {{- include "sinete.componentLabels" . | nindent 4 }}
  annotations:
    checksum/config: {{ tpl .values.config $root | sha256sum }}
    {{- with .values.podAnnotations }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
spec:
  serviceAccountName: {{ include "sinete.fullname" $root }}-{{ .component }}
  automountServiceAccountToken: false
  enableServiceLinks: false
  {{- with .values.priorityClassName }}
  priorityClassName: {{ . }}
  {{- end }}
  {{- with $root.Values.imagePullSecrets }}
  imagePullSecrets:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  securityContext:
    {{- toYaml $root.Values.podSecurityContext | nindent 4 }}
  {{- with .values.terminationGracePeriodSeconds }}
  terminationGracePeriodSeconds: {{ . }}
  {{- end }}
  topologySpreadConstraints:
    {{- include "sinete.topologySpread" . | nindent 4 }}
  {{- with .values.nodeSelector }}
  nodeSelector:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with .values.tolerations }}
  tolerations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with .values.affinity }}
  affinity:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  containers:
    - name: {{ .component }}
      image: {{ include "sinete.image" $root }}
      imagePullPolicy: {{ $root.Values.image.pullPolicy }}
      args: [{{ .component | quote }}]
      env:
        - name: SINETE_CONFIG
          value: {{ $root.Values.configPath | quote }}
        - name: SINETE_LOG_FORMAT
          value: json
      ports:
        {{- .ports | nindent 8 }}
      # /livez only says the process is alive. /readyz may be 503 for a
      # healthy process (the vault while sealed) and must never restart it.
      livenessProbe:
        httpGet: {path: /livez, port: {{ .probePort | default "health" }}}
        periodSeconds: 10
        timeoutSeconds: 2
        failureThreshold: 6
      readinessProbe:
        httpGet: {path: /readyz, port: {{ .probePort | default "health" }}}
        periodSeconds: 5
        timeoutSeconds: 2
        failureThreshold: 2
      startupProbe:
        httpGet: {path: /livez, port: {{ .probePort | default "health" }}}
        periodSeconds: 2
        failureThreshold: 30
      securityContext:
        {{- toYaml $root.Values.containerSecurityContext | nindent 8 }}
      resources:
        {{- toYaml .values.resources | nindent 8 }}
      volumeMounts:
        {{- include "sinete.commonVolumeMounts" . | nindent 8 }}
        {{- with .mounts }}
        {{- . | nindent 8 }}
        {{- end }}
  volumes:
    {{- include "sinete.commonVolumes" . | nindent 4 }}
    {{- with .volumes }}
    {{- . | nindent 4 }}
    {{- end }}
{{- end -}}

{{/* A secret volume with a fixed item list: (dict "root" $ "name" "kek" "secret" "x" "items" (list (list "key" "path"))) */}}
{{- define "sinete.secretVolume" -}}
- name: {{ .name }}
  secret:
    secretName: {{ .secret }}
    defaultMode: {{ .root.Values.secretDefaultMode }}
    {{- with .items }}
    items:
      {{- range . }}
      - key: {{ index . 0 }}
        path: {{ index . 1 }}
      {{- end }}
    {{- end }}
{{- end -}}
