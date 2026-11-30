export interface NotificationPreferences {
  in_app_enabled: boolean;
  email_enabled: boolean;
  alert_on_ssl_expiry: boolean;
  alert_on_score_drop: boolean;
  alert_on_critical_finding: boolean;
  alert_on_config_change: boolean;
  alert_on_schedule_failure: boolean;
}

export interface User {
  id: string;
  name: string;
  email: string;
  notification_preferences: NotificationPreferences;
  is_active?: boolean;
  is_demo?: boolean;
  environment?: string;
  created_at: string;
}

export interface VerificationInstructions {
  dns_txt_host: string;
  dns_txt_value: string;
  http_well_known_url: string;
  http_well_known_content: string;
}

export interface Website {
  id: string;
  domain: string;
  display_url: string;
  verification_token: string;
  verification_method: 'dns_txt' | 'http_well_known';
  verification_status: string;
  verification_status_label?: string | null;
  verification_url?: string | null;
  last_verification_attempt?: string | null;
  verification_error?: string | null;
  verified_at: string | null;
  created_at: string;
  latest_score: number | null;
  latest_grade: string | null;
  latest_scan_status: string | null;
  last_scan_at: string | null;
  is_demo?: boolean;
  is_simulated?: boolean;
  demo_status_label?: string | null;
  verification_instructions: VerificationInstructions | null;
}

export interface Finding {
  id: string;
  scan_id: string;
  website_id?: string;
  category: string;
  check_key: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: 'passed' | 'warning' | 'failed' | 'skipped' | 'unknown';
  evidence: Record<string, any> | null;
  recommendation: string | null;
  created_at: string;
}

export interface CategoryScore {
  label: string;
  target_weight: number;
  applicable_weight: number;
  earned_points: number;
  checks_total: number;
  checks_performed: number;
  passed: number;
  warning: number;
  failed: number;
  skipped: number;
  unknown: number;
  percentage: number | null;
  normalized_points: number | null;
}

export interface Scan {
  id: string;
  website_id: string;
  website_domain: string | null;
  status: 'queued' | 'running' | 'completed' | 'failed';
  security_score: number | null;
  score_grade: string | null;
  coverage_percentage: number | null;
  category_scores: Record<string, CategoryScore> | null;
  summary_data: Record<string, any> | null;
  error_message: string | null;
  started_at: string;
  completed_at: string | null;
}

export interface ScanDetail extends Scan {
  findings: Finding[];
  comparison: Record<string, any> | null;
}

export interface DashboardSummary {
  total_websites: number;
  verified_websites: number;
  total_scans: number;
  average_security_score: number | null;
  critical_issues: number;
  high_issues?: number;
  medium_issues?: number;
  open_alerts: number;
  is_demo?: boolean;
  recent_scans: Array<{
    id: string;
    website_id: string;
    domain: string;
    status: string;
    security_score: number | null;
    score_grade: string | null;
    coverage_percentage: number | null;
    started_at: string;
    completed_at: string | null;
  }>;
  recent_alerts: Array<{
    id: string;
    website_id: string;
    domain: string;
    type: string;
    severity: string;
    title: string;
    message: string;
    is_read: boolean;
    created_at: string;
  }>;
  website_overview: Array<{
    website_id: string;
    domain: string;
    verification_status: string;
    latest_score: number | null;
    coverage_percentage: number | null;
    critical_issues: number;
    last_scan_at: string | null;
  }>;
  recommendations: string[];
  active_scans: number;
}

export interface DashboardTrends {
  score_trend: Array<{ date: string; average_score: number | null; scan_count: number }>;
  vulnerabilities_by_severity: Array<{ severity: string; count: number }>;
  check_distribution: Array<{ status: string; count: number }>;
  website_comparison: Array<{
    website_id: string;
    domain: string;
    verification_status: string;
    latest_score: number | null;
    coverage_percentage: number | null;
    last_scan_at: string | null;
  }>;
  scan_activity: Array<{ date: string; average_score: number | null; scan_count: number }>;
}

export interface ReportItem {
  id: string;
  scan_id: string;
  website_id?: string;
  website_domain: string | null;
  security_score: number | null;
  coverage_percentage: number | null;
  report_format?: string;
  ai_summary: string | null;
  created_at: string;
  report_data?: Record<string, any> | null;
}

export interface AlertItem {
  id: string;
  website_id: string;
  website_domain: string | null;
  scan_id: string | null;
  type: string;
  severity: string;
  title: string;
  message: string;
  is_read: boolean;
  created_at: string;
}

export interface ScanScheduleItem {
  id: string;
  website_id: string;
  website_domain: string | null;
  frequency: 'daily' | 'weekly' | 'monthly' | 'manual';
  enabled: boolean;
  next_scan_at: string | null;
  last_run_at: string | null;
  created_at: string;
}

export interface AIConversationItem {
  id: string;
  website_id: string | null;
  scan_id: string | null;
  question: string;
  answer: string;
  provider_used: string;
  created_at: string;
  disclaimer: string;
}
