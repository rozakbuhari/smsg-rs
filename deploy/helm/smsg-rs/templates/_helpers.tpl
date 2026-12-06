{{/*
Expand the name of the chart.
*/}}
{{- define "smsg-rs.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "smsg-rs.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "smsg-rs.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "smsg-rs.labels" -}}
helm.sh/chart: {{ include "smsg-rs.chart" . }}
{{ include "smsg-rs.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels.
*/}}
{{- define "smsg-rs.selectorLabels" -}}
app.kubernetes.io/name: {{ include "smsg-rs.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Secret name for sensitive credentials (admin token, postgres URL).
*/}}
{{- define "smsg-rs.secretName" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecret }}
{{- else }}
{{- include "smsg-rs.fullname" . }}
{{- end }}
{{- end }}

{{/*
Secret name for SMPP-over-TLS certificate and private key.
*/}}
{{- define "smsg-rs.smppTlsSecretName" -}}
{{- if .Values.smppTls.secretName -}}
{{- .Values.smppTls.secretName -}}
{{- else if .Values.smppTls.certManager.enabled -}}
{{- printf "%s-smpp-tls" (include "smsg-rs.fullname" . | trunc 54 | trimSuffix "-") -}}
{{- else -}}
{{- required "smppTls.secretName is required when smppTls.enabled is true and smppTls.certManager.enabled is false" .Values.smppTls.secretName -}}
{{- end -}}
{{- end }}
