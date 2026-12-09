{{- define "soc.fullname" -}}{{ .Release.Name }}-soc{{- end -}}

{{- define "soc.labels" -}}
app.kubernetes.io/part-of: soc
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}

{{- define "soc.selector" -}}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "soc.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}
{{- end -}}

{{/* Pod Security Standard "restricted" */}}
{{- define "soc.podSecurity" -}}
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
fsGroup: 10001
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "soc.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
privileged: false
capabilities:
  drop: ["ALL"]
{{- end -}}

{{/*
Componentes del SOC. Cada uno: comando, puerto (0 = sin servicio), valores de recursos,
si lleva sidecar de OPA, y qué Secrets recibe (mínimo privilegio).
*/}}
{{- define "soc.components" -}}
api:
  args: ["uvicorn", "--factory", "soc.api.app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
  port: 8000
  values: api
  secrets: [existingSecret]
ingest:
  args: ["python", "-m", "soc.ingest.consumer"]
  port: 0
  values: ingest
  secrets: [existingSecret]
worker:
  args: ["python", "-m", "soc.worker"]
  port: 0
  values: worker
  secrets: [existingSecret]
triage:
  args: ["uvicorn", "--factory", "soc.agents.triage:app", "--host", "0.0.0.0", "--port", "9101", "--no-server-header"]
  port: 9101
  values: agents
  opa: true
  secrets: [existingSecret, llmSecret]
investigation:
  args: ["uvicorn", "--factory", "soc.agents.investigation:app", "--host", "0.0.0.0", "--port", "9102", "--no-server-header"]
  port: 9102
  values: agents
  opa: true
  secrets: [existingSecret, llmSecret]
containment:
  args: ["uvicorn", "--factory", "soc.agents.containment:app", "--host", "0.0.0.0", "--port", "9103", "--no-server-header"]
  port: 9103
  values: agents
  opa: true
  secrets: [existingSecret, llmSecret]
mcp-secops:
  args: ["uvicorn", "--factory", "soc.mcp_secops.server:app", "--host", "0.0.0.0", "--port", "8001", "--no-server-header"]
  port: 8001
  values: mcpSecops
  secrets: [existingSecret]
sandbox:
  args: ["uvicorn", "--factory", "soc.sandbox.service:app", "--host", "0.0.0.0", "--port", "9200", "--no-server-header"]
  port: 9200
  values: sandbox
  sandbox: true
  secrets: [sandboxSecret]
{{- end -}}
