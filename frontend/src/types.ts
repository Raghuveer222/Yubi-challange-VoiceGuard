export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type IncidentStatus =
  | "OPEN"
  | "ACKNOWLEDGED"
  | "INVESTIGATING"
  | "ESCALATED"
  | "RESOLVED";

export interface IncidentAuditTrail {
  id: number;
  incident_id: string;
  previous_status: string | null;
  new_status: string;
  actor: string;
  note: string;
  changed_at: string;
}

export interface Incident {
  incident_id: string;
  call_id: string;
  violation_id: string;
  policy_category: string;
  severity: Severity;
  status: IncidentStatus;
  assigned_to: string | null;
  summary: string;
  created_at: string;
  updated_at: string;
  audit_trail: IncidentAuditTrail[];
}

export interface TimelinePoint {
  date: string;
  total_calls: number;
  passed: number;
  failed: number;
  violations: number;
  compliance_pct: number;
  avg_risk_score: number;
}

export interface DashboardSummary {
  total_calls: number;
  passed_calls: number;
  failed_calls: number;
  critical_calls: number;
  total_violations: number;
  critical_incidents: number;
  open_critical_incidents: number;
  compliance_percentage: number;
  mean_risk_score: number;
  max_risk_score: number;
  system_risk_index: number;
  critical_alert_active: boolean;
  risk_distribution: { tier: string; count: number }[];
  violation_categories: { category: string; count: number }[];
  violation_severities: { severity: string; count: number }[];
  timeline: TimelinePoint[];
  recent_incidents: Incident[];
}

export interface CallSummary {
  call_id: string;
  agent_id: string;
  channel: string;
  started_at: string;
  ended_at: string | null;
  status: string;
  risk_score: number;
  risk_tier: Severity;
  critical_override: boolean;
  violation_count: number;
  redacted_summary: string;
  turn_count: number;
  event_count: number;
  created_at: string;
}

export interface CallEvent {
  event_id: string;
  seq_index: number;
  event_type: string;
  speaker: string;
  timestamp: string;
  redacted_content: string;
  metadata: Record<string, unknown>;
}

export interface Violation {
  violation_id: string;
  call_id: string;
  event_id: string;
  policy_id: string;
  policy_category: string;
  severity: Severity;
  detection_method: "deterministic_rule" | "heuristic";
  confidence: number | null;
  confidence_basis: string;
  evidence: string;
  timestamp: string;
  recommended_action: string;
}

export interface AuditRecord {
  audit_id: string;
  call_id: string;
  action: string;
  final_status: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface CallDetail {
  call: CallSummary;
  events: CallEvent[];
  violations: Violation[];
  incidents: Incident[];
  audit_records: AuditRecord[];
}

export interface InvariantCheck {
  name: string;
  passed: boolean;
  detail: string;
  checked_count: number;
}

export interface InvariantVerifyResponse {
  all_passed: boolean;
  passed_count: number;
  total_count: number;
  checks: InvariantCheck[];
}

export interface FilterParams {
  start_date?: string;
  end_date?: string;
  severity?: string;
  category?: string;
  status?: string;
  search?: string;
}
