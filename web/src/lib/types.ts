// Kiểu dữ liệu khớp API FastAPI (contracts/openapi.yaml) và hợp đồng trong contracts/*.json.

export type Role = "tier1" | "tier2" | "admin";
export type Label = "TP" | "FP" | "BTP" | "NEEDS_EVIDENCE";
export type HumanLabel = "TP" | "FP" | "BTP";
export type PriorityLevel = "CRITICAL" | "HIGH" | "LOW";
export type Queue = "tier1" | "tier2";
export type QueueStatus = "new" | "in_review" | "escalated" | "closed";

export interface Me {
  id: string;
  email: string;
  display_name: string;
  role: Role;
  active: boolean;
  permissions: string[];
}

export interface LatestTriage {
  run_id: string;
  label: Label;
  priority: PriorityLevel | null;
  route: Queue;
  rule_applied: string;
  close_suggestion: boolean;
  /** Chép từ verdict.ne_reason (chỉ NEEDS_EVIDENCE); attention null = chưa phân tầng, coi như HIGH. */
  ne_reason?: { code: string; attention: Attention | null; retriage_after: string | null; slots?: string[] } | null;
  /** Phiên bản policy family verdict đã dùng; null với cụm ngoài family. */
  policy_version?: number | null;
  /** Verdict chạy với policy khác bản đang chạy: không mời đóng một click, cần triage lại. Route đã lưu không đổi. */
  policy_outdated?: boolean;
}

export interface Decision {
  action: "accept" | "override" | "escalate";
  label: HumanLabel | null;
  priority: PriorityLevel | null;
  reason: string | null;
  decided_at: string;
  decided_by: string;
  run_id: string;
}

export interface ClusterSummary {
  cluster_id: string;
  scenario: string;
  split: string;
  rule_id: string;
  host: string;
  src_ip: string | null;
  alert_count: number;
  first_ts: string;
  last_ts: string;
  family: string | null;
  suppression: string | null;
  incident_id: string | null;
  incident_tactics: string[];
  latest: LatestTriage | null;
  queue_status: QueueStatus;
  queue: Queue | null;
  decision: Decision | null;
}

export interface ClusterPage {
  total: number;
  items: ClusterSummary[];
}

export interface FactSlot {
  value: string;
  evidence: string[];
}

export interface Verdict {
  run_id: string;
  cluster_id: string;
  path: "family" | "out_of_family";
  label: Label;
  priority: PriorityLevel | null;
  confidence: number | null;
  family: string | null;
  policy_version: number | null;
  matched_row: number | null;
  fact_slots: Record<string, FactSlot>;
  answers?: { question_id: string; answer: string; evidence: string[] }[];
  reasoning: string;
  evidence_refs: string[];
  unanswered_required: string[];
  recommended_action: { type: string; requires_approval: Queue };
  close_suggestion_allowed: boolean;
  downgraded_from: Label | null;
  verifier: "pass" | "fail" | "skipped";
  model: string | null;
  cost_usd: number | null;
  latency_ms: number | null;
}

export interface RoutingDecision {
  run_id: string;
  cluster_id: string;
  route: Queue;
  rule_applied: string;
  thresholds: Record<string, number>;
}

export interface ClusterDetail extends ClusterSummary {
  cluster: Record<string, unknown> & { representative_doc_id: string; suricata_signatures: string[]; doc_ids: string[] };
  verdict: Verdict | null;
  routing: RoutingDecision | null;
}

export interface Evidence {
  evidence_id: string;
  run_id: string;
  question_id: string;
  tool: string;
  query_template: string;
  params: Record<string, unknown>;
  status: "FOUND" | "NONE" | "ERROR" | "TIMEOUT" | "UNRESOLVED" | string;
  source: { index: string; doc_id: string; field: string } | null;
  value: unknown;
  host_alert_count_in_window: number | null;
  untrusted: boolean;
  query_hash: string;
  retrieved_at: string;
}

export interface PolicyQuestion {
  id: string;
  text: string;
  required: boolean;
  slot: string;
  tool: string;
  query_template: string;
  /** Rule mà câu hỏi áp dụng; null hoặc thiếu = mọi rule của family. */
  applies_to_rule_ids?: string[] | null;
}

export interface EntailmentRow {
  when?: Record<string, string | string[]>;
  verdict?: Label;
  priority?: PriorityLevel;
  close_suggestion?: boolean;
  note?: string;
  otherwise?: Label;
}

export interface Policy {
  family: string;
  version: number;
  description: string;
  questions: PolicyQuestion[];
  fact_slots: Record<string, { description: string; values: string[] }>;
  decisive_slots: string[];
  entailment: EntailmentRow[];
}

/** Màn duyệt policy (GET /policies/review, 6.8). */
export interface PolicySuggestion {
  suggestion_id: string;
  policy_version: number;
  kind: string;
  row: number;
  before: EntailmentRow;
  after: EntailmentRow;
  override_count: number;
  decisions: number;
  evidence_feedback_ids: number[];
}

export interface PolicyReview {
  family: string;
  description: string;
  version: number;
  source: "file" | "db";
  file_version: number;
  db_version: number | null;
  db_status: "active" | "stale" | "broken" | null;
  db_error: string | null;
  suggestions: PolicySuggestion[];
  ignored_feedback: number;
  questions: { question_id: string; text: string; rules: string[]; approved_for_rules: string[] | null; approved_by: string | null }[];
  history: {
    version: number;
    status: "draft" | "approved" | "retired";
    source: "manual" | "suggested";
    sha256: string;
    created_by: string | null;
    approved_by: string | null;
    approved_at: string | null;
    created_at: string;
  }[];
}

export interface PolicyApproveOut {
  family: string;
  version: number;
  previous_version: number;
  suggestion_id: string;
}

/** Question template đã duyệt cho cụm ngoài family (GET /templates/{id}); câu hỏi có id `<template_id>#qN` trong Verdict.answers. */
export interface TemplateQuestion {
  id: string;
  text: string;
  required: boolean;
  hypothesis: "malicious" | "benign" | "context" | string;
  interpretation?: Record<string, string> | null;
  tool: string;
  query_template: string;
}

export interface QuestionTemplate {
  template_id: string;
  version: number | null;
  description: string | null;
  questions: TemplateQuestion[];
}

export type Criticality = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

/** GET /clusters/{id}/blast-radius (6.4): máy khác cùng zone giả lập với host của cụm. */
export interface BlastRadius {
  cluster_id: string;
  host: string;
  zone: string;
  peer_count: number;
  by_criticality: Record<Criticality, number>;
  crown_jewel_peers: number;
  host_is_sensor: boolean;
  context_tag: string;
  synthetic: boolean;
}

export interface TriageOut {
  run_id: string;
  verdict: Verdict;
  routing: RoutingDecision;
  ledger: Evidence[];
}

export interface DecisionOut {
  cluster_id: string;
  queue_status: QueueStatus;
  queue: Queue;
  decision: Decision;
}

export interface UserOut {
  id: string;
  email: string;
  display_name: string;
  role: Role;
  active: boolean;
}

export interface FeedbackStat {
  family: string | null;
  rule_id: string;
  accept: number;
  override: number;
  escalate: number;
  override_rate: number | null;
}

export interface TriageConfig {
  mode: "deterministic" | "llm" | "llm-checked";
  provider: string | null;
  model: string | null;
  effort: string | null;
  llm_calls: number;
  failed_calls: number;
  cost_usd: number;
  disagreements: number;
}

export interface AlertRecord {
  doc_id: string;
  "@timestamp": string;
  rule: { id: string; level: number; description: string; mitre?: string[]; groups?: string[] };
  host?: string;
  src_ip?: string | null;
  dst_ip?: string | null;
  user?: string | null;
  src_user?: string | null;
  dst_user?: string | null;
  process?: string | null;
  command_line?: string | null;
  url?: string | null;
  user_agent?: string | null;
  suricata_signature?: string | null;
  location?: string | null;
  full_log?: string | null;
  untrusted_fields: string[];
  injection_suspect?: boolean;
}

export interface ClusterAlerts {
  cluster_id: string;
  total: number;
  items: AlertRecord[];
}

export interface IncidentSummary {
  incident_id: string;
  scenario: string;
  first_ts: string;
  last_ts: string;
  tactics: string[];
  hosts: string[];
  signal_count: number;
  attached_count: number;
  triaged: number;
}

export interface IncidentCluster extends ClusterSummary {
  tactics: string[];
}

export interface IncidentDetail extends IncidentSummary {
  steps: { tactic: string; clusters: IncidentCluster[] }[];
  attached: ClusterSummary[];
}

export interface AuditEntry {
  id: number;
  ts: string;
  actor: string | null;
  actor_role: string | null;
  action: string;
  entity_type: string;
  entity_id: string;
  request_id: string | null;
  before: Record<string, unknown> | null;
  after: Record<string, unknown> | null;
}

export type SeverityBand = "low" | "medium" | "high" | "critical";

// GET /stats/overview (src/api/stats/schemas.py): số liệu trang tổng quan, đếm trên dữ liệu đã giả danh.
export interface ScenarioWindow {
  scenario: string;
  split: string;
  first_ts: string;
  last_ts: string;
  alerts: number;
  clusters: number;
}

export interface RuleCount {
  rule_id: string;
  description: string;
  level: number;
  alerts: number;
  clusters: number;
  family: string | null;
}

export interface Overview {
  scenario: string | null;
  scenarios: ScenarioWindow[];
  window: { first_ts: string | null; last_ts: string | null; bucket_hours: number };
  volume: { alerts: number; clusters: number; rules: number; hosts: number; incidents: number; chain_incidents: number };
  coverage: { families: string[]; in_family_clusters: number; in_family_alerts: number };
  timeline: { series: string[]; points: { ts: string; counts: Record<string, number>; levels: Record<SeverityBand, number> }[] };
  severity: { band: SeverityBand; min_level: number; max_level: number; alerts: number }[];
  top_rules: RuleCount[];
  other_rules_alerts: number;
  top_hosts: { host: string; alerts: number; clusters: number }[];
  other_hosts_alerts: number;
  tactics: { tactic: string; incidents: number }[];
  triage: {
    triaged: number;
    untriaged_in_family: number;
    labels: Record<Label, number>;
    priorities: Record<PriorityLevel | "NONE", number>;
    verifier_fail: number;
  };
  queue: { tier1_open: number; tier2_open: number; closed: number; close_suggestions: number };
  decisions: { accept: number; override: number; escalate: number };
}

// GET /stats/coverage (2b.4): mỗi cụm đi đúng một đường điều tra.
export type CoveragePathName = "suppression" | "family" | "template" | "none";
export interface CoverageReport {
  scenario: string | null;
  total: { clusters: number; alerts: number; rules: number };
  paths: { path: CoveragePathName; clusters: number; alerts: number }[];
  families: string[];
  templates: string[];
  suppression_rules: string[];
  suppression_held: number;
  rules: {
    rule_id: string;
    description: string;
    path: CoveragePathName;
    target: string | null;
    clusters: number;
    alerts: number;
    mixed_paths: boolean;
    by_path?: { path: CoveragePathName; target: string | null; clusters: number; alerts: number }[];
  }[];
}

// --- Investigation Summary v1 (D13, contracts/investigation_summary.json) ------------------------------------------
// Báo cáo chỉ đọc, tất định, dựng từ verdict + routing + ledger + cluster của đúng một run_id. Không đổi verdict / route.

export type NeReasonCode = "BLOCKING_EVIDENCE" | "MISSING_EVIDENCE" | "NO_CLOSING_ROW" | "BUDGET_EXHAUSTED" | "VERIFIER_FAIL" | "NO_TEMPLATE" | "OUT_OF_SCOPE";
export type Attention = "HIGH" | "ROUTINE";
export type SummaryTool = string; // question_template.json#/$defs/tool
export type UnresolvedReason =
  | "UNRESOLVED"
  | "ERROR"
  | "TIMEOUT"
  | "SKIPPED_BUDGET"
  | "REQUIRED_UNANSWERED"
  | "WINDOW_INCOMPLETE"
  | "TRUNCATED"
  | "DNS_COVERAGE_GAP"
  | "DATA_NOT_AVAILABLE";
export type CoverageStatus = "FOUND" | "NONE" | "ERROR" | "TIMEOUT" | "SKIPPED_BUDGET" | "UNRESOLVED" | "NOT_RUN";
export type SummaryWarning =
  | "POLICY_VERSION_MISMATCH"
  | "SNAPSHOT_INCOMPLETE"
  | "LEDGER_EMPTY"
  | "TIMELINE_TRUNCATED"
  | "CLAIMS_TRUNCATED"
  | "UNTRUSTED_FIELDS_OMITTED"
  | "PLAYBOOK_UNREVIEWED"
  | "PLAYBOOK_MISMATCH"
  | "NO_PLAYBOOK";
export type ClaimType = "OBSERVATION" | "ABSENCE_IN_SCOPE" | "INTERPRETATION";
export type Attestation = "VERDICT_REFERENCED_PASS" | "NOT_ATTESTED";
export type Membership = "IN_CLUSTER" | "RETRIEVED_BY_QUERY";
export type ActivityLink = "NOT_ASSESSED" | "WEAK_SAME_HOST_WINDOW" | "WEAK_SAME_IP_WINDOW";

export interface SummaryNeReason {
  code: NeReasonCode;
  slots: string[];
  attention: Attention | null;
  retriage_after: string | null;
}

export interface VerdictSnapshot {
  label: Label;
  priority: PriorityLevel | null;
  path: "family" | "out_of_family";
  family: string | null;
  policy_version: number | null;
  matched_row: number | null;
  ne_reason: SummaryNeReason | null;
  close_suggestion_allowed: boolean;
  /** Nhãn trước khi Verifier hạ xuống NEEDS_EVIDENCE (summary-builder-3); null nếu không bị hạ. */
  downgraded_from?: Label | null;
  verifier: "pass" | "fail" | "skipped";
  route: Queue;
  rule_applied: string;
}

export interface SummaryRefs {
  doc_ids: string[];
  evidence_ids: string[];
}

export interface SummaryStatement {
  statement_id: string;
  text: string;
  refs: SummaryRefs;
}

export interface ClaimSource {
  evidence_id: string;
  index: string;
  doc_id: string;
  field: string;
}

export interface ClaimScope {
  tool: SummaryTool;
  query_template: string;
  window_from: string | null;
  window_to: string | null;
}

export interface SummaryClaim {
  statement_id: string;
  claim_type: ClaimType;
  text: string;
  slot: string | null;
  slot_value: string | null;
  attestation: Attestation;
  /** Chỉ INTERPRETATION có mapping_id (đã review trong playbook). */
  mapping_id: string | null;
  evidence_ids: string[];
  sources: ClaimSource[];
  scope: ClaimScope | null;
}

export interface UnresolvedItem {
  statement_id: string;
  question_id: string | null;
  slot: string | null;
  reason: UnresolvedReason;
  text: string;
  why_it_matters: string;
  evidence_ids: string[];
}

export interface CoverageQuestion {
  question_id: string;
  /** Câu hỏi đầy đủ từ policy đã duyệt (summary-builder-3); null với cụm ngoài family. Bản cũ không có trường này. */
  question_text?: string | null;
  slot: string | null;
  tool: SummaryTool;
  required: boolean;
  status: CoverageStatus;
  error_code: "WINDOW_OUTSIDE_DATA" | "MISSING_FIELD" | "TOO_MANY_RESULTS" | "OTHER" | null;
  window_from: string | null;
  window_to: string | null;
  /** Truy vấn hoàn tất trên dữ liệu của snapshot; KHÔNG nói đủ telemetry. */
  query_complete: boolean | null;
  truncated: boolean | null;
  telemetry_available: "UNKNOWN";
}

export interface NextCheck {
  check_id: string;
  playbook_version: number;
  trigger: { slot: string | null; reason: UnresolvedReason | NeReasonCode };
  text: string;
  data_needed: string;
  /** false: cần nguồn ngoài AIT-ADS. */
  available_in_dataset: boolean;
}

export interface TimelineItem {
  event_ts: string | null;
  retrieved_at: string | null;
  membership: Membership;
  activity_link: ActivityLink;
  doc_id: string;
  evidence_id: string | null;
  label: string;
}

export interface InvestigationSummary {
  schema_version: "1";
  cluster_id: string;
  run_id: string;
  snapshot_at: string;
  inputs_hash: string;
  builder_version: string;
  verdict_snapshot: VerdictSnapshot;
  conclusion: { status: "CANNOT_CONCLUDE" | "SYSTEM_VERDICT"; text: string };
  what_happened: SummaryStatement[];
  timeline: { total: number; items: TimelineItem[] };
  evidence_assessment: { supports_attack: SummaryClaim[]; against_attack: SummaryClaim[]; neutral: SummaryClaim[] };
  unresolved: UnresolvedItem[];
  coverage: {
    questions: CoverageQuestion[];
    dns_queries_status: { COMPLETE: number; EMPTY: number; ABSENT: number; MALFORMED: number; TRUNCATED: number } | null;
  };
  /** Số mục trước khi cắt; lớn hơn số mục thật khi và chỉ khi có CLAIMS_TRUNCATED. Bản cũ không có. */
  totals?: { supports_attack: number; against_attack: number; neutral: number; unresolved: number; coverage_questions: number };
  next_checks: NextCheck[];
  provenance: {
    policy_id: string | null;
    policy_version_used: number | null;
    playbook_id: string | null;
    playbook_version: number | null;
    playbook_reviewed_by: string | null;
  };
  relation_audit: null;
  warnings: SummaryWarning[];
}

/** GET /approvals (hành động chặn IP / khoá tài khoản chờ duyệt). target là token giả danh. */
export interface Approval {
  id: number;
  cluster_id: string;
  verdict_id: number | null;
  action_type: "close" | "block_ip" | "lock_account" | "escalate";
  target: string | null;
  required_tier: Queue;
  status: "pending" | "approved" | "rejected";
  requested_by: string | null;
  decided_by: string | null;
  decided_at: string | null;
  reason: string | null;
  created_at: string;
}

/* ───────────── Quản trị (/admin/*, chỉ admin) ───────────── */

export interface AdminSystem {
  env: string;
  uptime_seconds: number;
  data: {
    clusters: number;
    triaged: number;
    last_triage_at: string | null;
    scenarios: { scenario: string; split: string; clusters: number; first_ts: string | null; last_ts: string | null }[];
  };
  extractor: TriageConfig;
  budget: { limit_usd: number | null; spent_today_usd: number; remaining_usd: number | null; timezone: string; capped: boolean };
  users: { total: number; active: number; by_role: Partial<Record<Role, number>> };
}

export interface AdminRouting {
  thresholds: Record<string, number>;
  rules: { order: number; rule: string; route: "tier1" | "tier2"; clusters: number }[];
  routed: number;
  by_route: Partial<Record<"tier1" | "tier2", number>>;
  stale_thresholds: number;
}

export interface AdminSuppression {
  source: string;
  rules: { id: string; rule_ids: string[]; why: string; suppressed_clusters: number; suppressed_alerts: number; held_clusters: number }[];
  total_suppressed: number;
}

export interface AdminPolicies {
  policies: { family: string; version: number; source: "file" | "approved"; file_version: number | null; in_family_clusters: number; triaged: number; outdated: number }[];
  outdated_total: number;
}

/* ───────────── Context Registry (Q1: đọc) ───────────── */

export type ContextKind = "asset_identity" | "dns_resolver" | "package_repository" | "sensor_declaration" | "known_application_behavior";
export type ContextStatus = "CANDIDATE" | "UNDER_REVIEW" | "APPROVED" | "NEEDS_REVIEW" | "EXPIRED" | "REVOKED" | "SUPERSEDED" | "REJECTED";

export interface ContextEvidence {
  evidence_id: string;
  source_type: string;
  locator: string;
  sha256: string;
  retrieved_at?: string;
  extractor?: string;
  extractor_version?: string;
  fields_used?: string[];
  covers?: { host_ids?: string[]; observation_points?: string[]; paths?: string[] };
}

export interface ContextItem {
  id: string;
  lineage_id: string;
  version: number;
  kind: ContextKind;
  environment: string;
  claim: Record<string, unknown>;
  scope: { hosts?: string[]; observation_points?: string[]; paths?: string[]; zones?: string[] };
  provenance_class: string;
  evidence: ContextEvidence[];
  config_fingerprint: Record<string, string>;
  status: ContextStatus;
  proposed_by: string;
  recorded_at: string;
  approved_by?: string;
  approved_at?: string;
  expires_at?: string;
  revoked_by?: string;
  revoked_at?: string;
  revoke_reason?: string;
  requires?: { kind: string; selector: Record<string, string> }[];
  bundle_id?: string;
}

export interface ContextEnvelope {
  item: ContextItem;
  content_hash: string;
  effective_authorization: { authorized: boolean; reasons: string[]; as_of: string } | null;
}

export interface ContextEvent {
  seq: number;
  item_id: string;
  lineage_id: string;
  type: string;
  actor: string;
  recorded_at: string;
  payload: Record<string, unknown>;
  prev_hash: string;
  hash: string;
}

export interface FastEstimate {
  label: string;
  groups: Record<string, number>;
  total?: number;
}

export interface ContextCandidate {
  candidate_id: string;
  environment: string;
  kind: ContextKind;
  claim_natural_key?: string;
  scope: ContextItem["scope"];
  identity_state: "RESOLVED" | "AMBIGUOUS" | "UNKNOWN" | "NOT_APPLICABLE";
  cluster_ids?: string[];
  dependencies?: { kind: string; selector: Record<string, string> }[];
  context_item_id?: string;
  fast_estimate?: FastEstimate;
  last_seen?: string;
}

export interface ContextBundle {
  bundle_id: string;
  environment: string;
  submitted_at: string;
  items: (ContextEnvelope & { requires: ContextItem["requires"]; fast_estimate: FastEstimate | null })[];
}
