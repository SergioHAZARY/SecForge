{{- define "secforge.fullname" -}}{{ .Release.Name | trunc 40 | trimSuffix "-" }}{{- end -}}
{{- define "secforge.tag" -}}{{ .Values.image.tag | default .Chart.AppVersion }}{{- end -}}
{{- define "secforge.labels" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
{{ include "secforge.podLabels" . }}
{{- end -}}
{{/* Labels sans « instance » : pour les gabarits de Pod, où le sélecteur l'apporte déjà. */}}
{{- define "secforge.podLabels" -}}
app.kubernetes.io/part-of: secforge
app.kubernetes.io/version: {{ include "secforge.tag" . | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}
{{- define "secforge.selector" -}}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}
{{- define "secforge.secretName" -}}{{ .Values.secrets.existingSecret | default (printf "%s-secrets" (include "secforge.fullname" .)) }}{{- end -}}
{{/* Contexte de sécurité commun : non-root, FS en lecture seule, aucune capability, seccomp. */}}
{{- define "secforge.podSecurity" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
fsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end -}}
{{- define "secforge.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
privileged: false
capabilities:
  drop: ["ALL"]
{{- end -}}
{{- define "secforge.backendEnv" -}}
- name: SECFORGE_DATABASE_URL
  valueFrom: { secretKeyRef: { name: {{ include "secforge.secretName" . }}, key: databaseUrl } }
- name: SECFORGE_REDIS_URL
  valueFrom: { secretKeyRef: { name: {{ include "secforge.secretName" . }}, key: redisUrl } }
- name: SECFORGE_JWT_SECRET
  valueFrom: { secretKeyRef: { name: {{ include "secforge.secretName" . }}, key: jwtSecret } }
- name: SECFORGE_METRICS_TOKEN
  valueFrom: { secretKeyRef: { name: {{ include "secforge.secretName" . }}, key: metricsToken, optional: true } }
- name: SECFORGE_IMAGE_PIP_AUDIT
  value: "{{ .Values.image.registry }}/{{ .Values.image.pipAudit }}:2.9.0"
{{- end -}}
