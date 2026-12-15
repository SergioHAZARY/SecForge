/* Types miroirs des schémas Pydantic du backend. */

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'
export type Category = 'sast' | 'secret' | 'dependency' | 'iac' | 'image'
export type FindingStatus =
  'open' | 'triaged' | 'false_positive' | 'accepted' | 'fixed'
export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed'
export type Gate = 'passed' | 'warning' | 'failed' | 'blocked' | 'exception'
export type ToolStatus =
  'pending' | 'running' | 'success' | 'failed' | 'skipped'
export type Role = 'admin' | 'user'

export const SEVERITIES: Severity[] = [
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'INFO',
]
export const CATEGORIES: Category[] = [
  'sast',
  'secret',
  'dependency',
  'iac',
  'image',
]
export const FINDING_STATUSES: FindingStatus[] = [
  'open',
  'triaged',
  'false_positive',
  'accepted',
  'fixed',
]

export interface User {
  id: string
  email: string
  full_name: string
  role: Role
  soc_level: number
  is_active: boolean
  locale: 'fr' | 'en'
  created_at: string
  last_login_at: string | null
}

export interface TokenPair {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
}

export interface Trend {
  new?: number
  resolved?: number
  persistent?: number
  badge?: 'better' | 'worse' | 'stable' | 'mixed'
  sbom?: {
    components: number
    by_type: Record<string, number>
    top_licenses: Record<string, number>
  } | null
}

export interface Scan {
  id: string
  project_id: string
  repo_url: string
  ref: string | null
  commit_sha: string | null
  status: ScanStatus
  created_at: string
  started_at: string | null
  finished_at: string | null
  error: string | null
  risk_score: number | null
  risk_grade: string | null
  gate: Gate | null
  severity_counts: Partial<Record<Severity, number>>
  category_counts: Partial<Record<Category, number>>
  owasp_counts: Record<string, number>
  trend: Trend
  ecosystems: string[]
  previous_scan_id: string | null
  project_name?: string
}

export interface ToolRun {
  tool: string
  category: string
  image: string
  status: ToolStatus
  started_at: string | null
  finished_at: string | null
  duration_ms: number | null
  findings_count: number
  error: string | null
}

export interface ScanDetail extends Scan {
  tool_runs: ToolRun[]
}

export interface Project {
  id: string
  name: string
  repo_url: string
  owner_id: string
  created_at: string
  last_scan: Scan | null
  scans_count: number
}

export interface TrendPoint {
  scan_id: string
  created_at: string
  risk_score: number | null
  gate: Gate | null
  severity_counts: Partial<Record<Severity, number>>
  new: number
  resolved: number
}

export interface ProjectDetail extends Project {
  scans: Scan[]
  history: TrendPoint[]
}

export interface Finding {
  id: string
  scan_id: string
  project_id: string
  tool: string
  tools: string[]
  category: Category
  severity: Severity
  rule_id: string
  title: string
  description: string
  remediation: string
  file_path: string | null
  line: number | null
  cwe: string | null
  owasp_top10_2021: string | null
  package: string | null
  installed_version: string | null
  fixed_version: string | null
  references: string[]
  fingerprint: string
  first_seen: string
  last_seen: string
  status: FindingStatus
  raw_ref: string | null
  /** Type de correction automatique possible (null : correction manuelle). */
  fix_kind: FixKind | null
}

export type FixKind =
  'npm_audit_fix' | 'pip_pin' | 'gha_pin' | 'dependabot_cooldown'
export type RemediationStatus =
  'queued' | 'running' | 'completed' | 'no_changes' | 'failed'

export interface RemediationEntry {
  finding_id: string
  kind: FixKind
  detail?: string
  reason?: string
}

export interface Remediation {
  id: string
  scan_id: string
  status: RemediationStatus
  items: (RemediationEntry & { title: string; file_path: string | null })[]
  branch: string | null
  pr_url: string | null
  summary: { applied?: RemediationEntry[]; skipped?: RemediationEntry[] }
  error: string | null
  created_at: string
  started_at: string | null
  finished_at: string | null
}

export interface FindingAudit {
  id: string
  user_id: string | null
  from_status: string
  to_status: string
  justification: string
  created_at: string
}

export interface FindingDetail extends Finding {
  audit: FindingAudit[]
  raw: unknown
  kev: boolean
  expires_at: string | null
}

export interface FindingPage {
  items: Finding[]
  total: number
  page: number
  page_size: number
  facets: Record<string, Record<string, number>>
}

export interface Dashboard {
  projects: number
  scans_total: number
  open_by_severity: Record<Severity, number>
  open_by_category: Partial<Record<Category, number>>
  owasp: Record<string, number>
  gates: Partial<Record<Gate, number>>
  avg_risk: number
  top_risky: {
    project_id: string
    name: string
    risk_score: number | null
    risk_grade: string | null
    gate: Gate | null
    scan_id: string
  }[]
  recent_scans: Scan[]
  risk_timeline: ({
    date: string
    risk_score: number | null
    project: string
  } & Partial<Record<Severity, number>>)[]
  soc?: { open_alerts: Record<string, number>; open_incidents: number }
}

/* --- SOC --- */
export type AlertStatus =
  | 'new'
  | 'in_progress'
  | 'true_positive'
  | 'false_positive'
  | 'benign'
  | 'escalated'
  | 'closed'
export type IncidentStatus =
  'open' | 'contained' | 'eradicated' | 'recovered' | 'closed'
export type Phase =
  | 'identification'
  | 'containment'
  | 'eradication'
  | 'recovery'
  | 'lessons_learned'
export type RuleKind = 'match' | 'threshold' | 'beaconing'

export interface Alert {
  id: string
  rule_slug: string
  title: string
  description: string
  severity: Severity
  status: AlertStatus
  tier: number
  mitre_tactic: string
  mitre_techniques: string[]
  src_ip: string | null
  host: string | null
  user: string | null
  project_id: string | null
  scan_id: string | null
  evidence: Record<string, unknown>
  occurrences: number
  first_seen: string
  last_seen: string
  created_at: string
  assigned_to: string | null
  verdict_reason: string
  acknowledged_at: string | null
  resolved_at: string | null
  incident_id: string | null
}

export interface LogEvent {
  id: string
  source: string
  category: string
  timestamp: string
  host: string
  src_ip: string | null
  user: string | null
  action: string
  outcome: string
  message: string
  fields: Record<string, unknown>
}

export interface PlaybookView {
  name: string
  title: string
  steps: { phase: Phase; action: string }[]
}

export interface AlertDetail extends Alert {
  events: LogEvent[]
  playbook: PlaybookView
}

export interface Incident {
  id: string
  title: string
  description: string
  severity: Severity
  status: IncidentStatus
  phase: Phase
  tlp: string
  tier: number
  detection_source: 'alert' | 'manual'
  playbook: string
  mitre_techniques: string[]
  assigned_to: string | null
  created_by: string | null
  lessons_learned: string
  created_at: string
  closed_at: string | null
}

export interface IncidentDetail extends Incident {
  tasks: {
    id: string
    phase: Phase
    title: string
    done: boolean
    done_at: string | null
  }[]
  observables: {
    id: string
    type: string
    value: string
    ioc: boolean
    note: string
    created_at: string
  }[]
  timeline: {
    id: string
    user_id: string | null
    kind: string
    message: string
    created_at: string
  }[]
  alerts: Alert[]
}

export interface DetectionRule {
  id: string
  slug: string
  name: string
  description: string
  kind: RuleKind
  level: 'low' | 'medium' | 'high' | 'critical'
  logsource: string
  mitre_tactic: string
  mitre_techniques: string[]
  definition: Record<string, unknown>
  playbook: string
  enabled: boolean
  builtin: boolean
  updated_at: string
}

export interface SocMetrics {
  period_days: number
  alerts_total: number
  by_status: Partial<Record<AlertStatus, number>>
  by_severity: Partial<Record<Severity, number>>
  by_tier: Record<string, number>
  confusion: {
    true_positive: number
    false_positive: number
    benign: number
    false_negative: number
    precision: number | null
    recall: number | null
  }
  mtta_minutes: number | null
  mttr_minutes: number | null
  rules: {
    rule: string
    total: number
    tp: number
    fp: number
    benign: number
    open: number
    precision: number | null
    fp_rate: number | null
    needs_tuning: boolean
  }[]
  alerts_per_day: Record<string, number>
  top_sources: [string, number][]
  incidents_open: number
  incidents_total: number
}

export interface MitreTactic {
  id: string
  name: string
  covered: number
  techniques: { id: string; name: string; rules: number; alerts: number }[]
}

export interface VeilleItem {
  id: string
  title: string
  severity: Severity
  packages: string[]
  projects: string[]
  fixed_version: string | null
  first_seen: string
  kev: {
    date_added: string | null
    due_date: string | null
    ransomware: boolean
    name: string
  } | null
}
