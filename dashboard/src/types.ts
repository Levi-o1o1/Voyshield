export interface TargetHealth {
  state: string;
  samples: number;
  error_rate: number;
  avg_latency_ms: number;
  rate_multiplier: number;
  reason: string;
}

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  target_health: TargetHealth;
  max_rps?: number;
  effective_rps?: number;
}

export interface DuplicateStats {
  raw_hits: number;
  deduped_findings: number;
  duplicate_reduction: number;
}

export interface Metrics {
  precision: number;
  recall: number;
  f0_5: number;
  duplicate_rate_before_after: DuplicateStats;
  duplicate_reduction: number;
  mean_time_to_verify_seconds: number;
  scope_violations: number;
  blocked_or_throttled_requests: number;
  audit_records_count: number;
  inventory_counts: Record<string, number>;
  llm_tokens_used: number;
  findings_count: number;
  open_findings: number;
  verified_fixed_findings: number;
  detected: string[];
  expected: string[];
  missing: string[];
  false_positives: string[];
}

export interface EndpointNode {
  id: string;
  method: string;
  path_template: string;
  params: Record<string, unknown>;
  roles_allowed: string[];
  business_domain: string;
  data_classes: string[];
  owner_team: string;
  inventory_status: "ACTIVE" | "ZOMBIE" | "SHADOW";
  last_seen_traffic: string | null;
  unauth_reachable: boolean;
  recommended_action: string | null;
  discovered_via: string;
  updated_at: string;
}

export interface FlowEdge {
  id: number | null;
  flow_name: string;
  step_order: number;
  from_endpoint_id: string;
  to_endpoint_id: string;
  invariants: Record<string, unknown>;
}

export interface GraphResponse {
  node_count: number;
  edge_count: number;
  endpoints: EndpointNode[];
  flow_edges: FlowEdge[];
}

export interface InventoryResponse {
  counts: Record<string, number>;
  total: number;
  endpoints: EndpointNode[];
}

export interface FindingProof {
  curl_command?: string;
  oracle_match?: unknown;
  redacted_resp?: unknown;
  redacted_evidence?: Record<string, unknown>;
  replay?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface Finding {
  finding_id: string;
  dedup_key: string;
  title: string;
  vuln_class: string;
  owasp_api_category: string;
  endpoint_id: string;
  method: string;
  root_param: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  business_impact_score: number;
  business_context_reason: string;
  confidence: number;
  owner_team: string;
  proof: FindingProof;
  suggested_fix: string;
  status: "OPEN" | "PENDING_APPROVAL" | "VERIFIED_FIXED" | "DISMISSED";
  deploy_id: string | null;
  detected_at: string;
  verified_at: string | null;
  retested_at: string | null;
}

export interface Ticket {
  finding_id: string;
  title: string;
  severity: string;
  business_impact_score: number;
  owasp_api_category: string;
  owner_team: string;
  endpoint: string;
  vuln_class: string;
  root_param: string;
  impact: string;
  curl: string;
  redacted_evidence: Record<string, unknown>;
  suggested_fix: string;
  status: string;
  confidence: number;
  business_context_reason: string;
  detected_at: string;
  verified_at: string | null;
  retested_at: string | null;
}

export interface FindingsResponse {
  count: number;
  findings: Finding[];
  tickets: Ticket[];
}

export interface Approval {
  approval_id: string;
  run_id: string;
  action_type: string;
  endpoint_id: string;
  description: string;
  planned_payload: Record<string, unknown>;
  status: "PENDING" | "APPROVED" | "REJECTED";
  decided_by: string | null;
  created_at: string;
  decided_at: string | null;
}

export interface ApprovalsResponse {
  count: number;
  pending_count: number;
  approvals: Approval[];
}

export interface Run {
  run_id: string;
  deploy_id: string | null;
  trigger_type: string;
  started_at: string;
  first_verified_at: string | null;
  finished_at: string | null;
  raw_hits_count: number;
  verified_count: number;
  scope_violations: number;
  llm_tokens_used: number;
  status: string;
}

export interface RunsResponse {
  count: number;
  runs: Run[];
}

export interface AuditRecord {
  timestamp: string;
  run_id: string;
  agent_name: string;
  rule_id: string;
  method: string;
  url: string;
  status_code: number | null;
  latency_ms: number;
  decision: string;
  reason: string | null;
  redacted_req: Record<string, unknown>;
  redacted_resp_preview: string | null;
}

export interface AuditResponse {
  total: number;
  count: number;
  offset: number;
  limit: number;
  records: AuditRecord[];
}

export interface LiveEvent {
  id: string;
  receivedAt: string;
  type: string;
  payload: Record<string, unknown>;
}

export interface ActivityItem {
  id: string;
  at: string;
  stage: string;
  message: string;
  tone: "ok" | "warn" | "error" | "info";
}
