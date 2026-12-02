{{- define "rustpost.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "rustpost.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "rustpost.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "rustpost.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "rustpost.selectorLabels" -}}
app.kubernetes.io/name: {{ include "rustpost.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: server
{{- end -}}

{{- define "rustpost.postgresql.fullname" -}}
{{- printf "%s-postgresql" (include "rustpost.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "rustpost.postgresql.selectorLabels" -}}
app.kubernetes.io/name: {{ include "rustpost.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: postgresql
{{- end -}}

{{- define "rustpost.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}
{{- end -}}

{{/* The database URL the server uses, without a password. */}}
{{- define "rustpost.storeUrl" -}}
{{- if .Values.postgresql.enabled -}}
{{- printf "postgres://%s@%s:5432/%s" .Values.postgresql.username (include "rustpost.postgresql.fullname" .) .Values.postgresql.database -}}
{{- else -}}
{{- required "externalDatabase.url is required when postgresql.enabled is false" .Values.externalDatabase.url -}}
{{- end -}}
{{- end -}}

{{/* The Secret and key holding the database password. */}}
{{- define "rustpost.dbSecretName" -}}
{{- if .Values.postgresql.enabled -}}
{{- default (include "rustpost.postgresql.fullname" .) .Values.postgresql.existingSecret -}}
{{- else -}}
{{- required "externalDatabase.passwordSecret.name is required when postgresql.enabled is false" .Values.externalDatabase.passwordSecret.name -}}
{{- end -}}
{{- end -}}

{{- define "rustpost.dbSecretKey" -}}
{{- if .Values.postgresql.enabled -}}password{{- else -}}{{ .Values.externalDatabase.passwordSecret.key }}{{- end -}}
{{- end -}}

{{/* Environment shared by the server and the setup init container. */}}
{{- define "rustpost.env" -}}
- name: PGPASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "rustpost.dbSecretName" . }}
      key: {{ include "rustpost.dbSecretKey" . }}
{{- if .Values.s3.enabled }}
- name: RUSTPOST_S3_ACCESS_KEY_ID
  valueFrom:
    secretKeyRef:
      name: {{ required "s3.credentialsSecret.name is required when s3.enabled" .Values.s3.credentialsSecret.name }}
      key: {{ .Values.s3.credentialsSecret.accessKeyIdKey }}
- name: RUSTPOST_S3_SECRET_ACCESS_KEY
  valueFrom:
    secretKeyRef:
      name: {{ .Values.s3.credentialsSecret.name }}
      key: {{ .Values.s3.credentialsSecret.secretAccessKeyKey }}
{{- end }}
{{- end -}}

{{- define "rustpost.volumeMounts" -}}
- name: config
  mountPath: /etc/rustpost
- name: data
  mountPath: /var/lib/rustpost
- name: tmp
  mountPath: /tmp
{{- if .Values.tls.secretName }}
- name: tls
  mountPath: /etc/rustpost/tls
  readOnly: true
{{- end }}
{{- end -}}
