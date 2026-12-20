{{/*
Expand the name of the chart.
*/}}
{{- define "attestation-gateway.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "attestation-gateway.fullname" -}}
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

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "attestation-gateway.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Common labels.
*/}}
{{- define "attestation-gateway.labels" -}}
helm.sh/chart: {{ include "attestation-gateway.chart" . }}
app.kubernetes.io/name: {{ include "attestation-gateway.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/*
Selector labels.
*/}}
{{- define "attestation-gateway.selectorLabels" -}}
app.kubernetes.io/name: {{ include "attestation-gateway.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
Create the name of the service account to use.
*/}}
{{- define "attestation-gateway.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "attestation-gateway.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
Create the ConfigMap name.
*/}}
{{- define "attestation-gateway.configMapName" -}}
{{- printf "%s-config" (include "attestation-gateway.fullname" .) -}}
{{- end -}}

{{/*
Create the Secret name.
*/}}
{{- define "attestation-gateway.secretName" -}}
{{- default (printf "%s-secret" (include "attestation-gateway.fullname" .)) .Values.existingSecret -}}
{{- end -}}

{{/*
Create the PVC name.
*/}}
{{- define "attestation-gateway.pvcName" -}}
{{- default (include "attestation-gateway.fullname" .) .Values.persistence.existingClaim -}}
{{- end -}}

{{/*
Normalize the App Check subpath.
*/}}
{{- define "attestation-gateway.appCheckSubpath" -}}
{{- $subpath := trim (printf "%v" (default "/attestation" (or (dig "server" "subpath" "" .Values.gatewayConfig) (index .Values.config "ATTESTATION_SUBPATH")))) -}}
{{- if eq $subpath "" -}}
/attestation
{{- else if hasPrefix "/" $subpath -}}
{{- trimSuffix "/" $subpath | default "/" -}}
{{- else -}}
/{{ trimSuffix "/" $subpath }}
{{- end -}}
{{- end -}}

{{/*
Normalize the admin base path.
*/}}
{{- define "attestation-gateway.adminBasePath" -}}
{{- $base := trim (printf "%v" (default "/admin" (index .Values.config "ADMIN_BASE_PATH"))) -}}
{{- if eq $base "" -}}
/admin
{{- else if hasPrefix "/" $base -}}
{{- trimSuffix "/" $base | default "/admin" -}}
{{- else -}}
/{{ trimSuffix "/" $base }}
{{- end -}}
{{- end -}}

{{/*
Return the configured health path.
*/}}
{{- define "attestation-gateway.healthPath" -}}
{{- printf "%v" (default "/healthz" (index .Values.config "HEALTH_PATH")) -}}
{{- end -}}

{{/*
Return the configured readiness path.
*/}}
{{- define "attestation-gateway.readyPath" -}}
{{- printf "%v" (default "/readyz" (index .Values.config "READY_PATH")) -}}
{{- end -}}

{{/*
Return the writable data mount path.
*/}}
{{- define "attestation-gateway.dataMountPath" -}}
{{- default "/var/lib/attestation-gateway" .Values.persistence.mountPath -}}
{{- end -}}

{{/*
Return the admin dashboard path under the public subpath.
*/}}
{{- define "attestation-gateway.adminDashboardPath" -}}
{{- printf "%s%s/" (include "attestation-gateway.appCheckSubpath" .) (include "attestation-gateway.adminBasePath" .) -}}
{{- end -}}

{{/*
Return the admin API base path under the public subpath.
*/}}
{{- define "attestation-gateway.adminAPIPath" -}}
{{- printf "%s/admin/api/v1" (include "attestation-gateway.appCheckSubpath" .) -}}
{{- end -}}
