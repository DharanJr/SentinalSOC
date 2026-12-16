
export interface User {
  username: string;
  role: 'admin' | 'analyst';
  token?: string;
}

export interface Alert {
  id: string;
  timestamp: string;
  src_ip: string;
  dst_ip: string;
  attack_type: string;
  confidence_score: number;
  status: 'NEW' | 'INVESTIGATING' | 'RESOLVED';
}

export interface Incident {
  id: string;
  alert_id: string;
  created_at: string;
  attack_path: string[] | string;
  recommended_action: string;
  risk_score: number;
  decision:
  | 'AUTO_EXECUTED'
  | 'PENDING_APPROVAL'
  | 'APPROVED_AND_EXECUTED'
  | 'APPROVED_SIMULATED'
  | 'REJECTED';
  approved_by?: string | null;
  report_text?: string | null;
  status: 'OPEN' | 'RESOLVED';
}

export interface Report {
  id: string;
  incident_id: string;
  title: string;
  summary: string;
  details: string;
  generated_by: string;
  created_at: string;
}

export interface Approval {
  id: string;
  incident_id: string;
  analyst_username: string;
  action: 'APPROVED' | 'REJECTED';
  comments?: string;
  timestamp: string;
}

export interface DashboardSummary {
  total_alerts: number;
  total_incidents: number;
  pending_approval: number;
  approved_simulated: number;
  rejected: number;
  auto_resolved: number;
}
