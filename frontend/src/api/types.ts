export type Paged<T> = { items: T[]; total: number; page: number };
export type Me = { email: string; name: string; role: string; permissions: string[]; csrf_token: string; workspace: Space; workspaces: Space[]; guide_seen: boolean; user_id: string; must_change_password: boolean; second_factor: boolean };
export type Space = { id: string; name: string; is_lab: boolean };
export type Mode = "manual" | "rule_only" | "ai_assisted";

export type IncidentRow = {
  id: string; ref: string; number: number; title: string; status: string; severity: string; severity_reason: string; impact: string; mode: Mode;
  incident_type: string; source_type: string; created_at: string; updated_at: string; first_event_at: string; contained_at: string | null; resolved_at: string | null;
  status_reason: string; next_step: string; assets: { id: string; name: string }[]; evidence_count: number | null; lab_run_id: string | null; assignee_id: string | null;
};
export type Check = { id: string; name: string; passed: boolean; expected: string; observed: string; phase: string; batch: string; created_at: string };
export type Decision = { id: string; effect: string; code: string; reason: string; trace: { rule: string; passed: boolean; detail: string }[]; proposed_by: string; proposal: { action_type: string; target: string; params: Record<string, string> }; policy_version: number; created_at: string };
export type Action = {
  id: string; plan_id: string; title: string; action_type: string; target: string; params: Record<string, string>; rationale: string; proposed_by: string; status: string;
  action_hash: string | null; state_hash: string | null;
  preview: { label?: string; diff?: string[]; effect?: string; preconditions?: string[]; checks?: string[]; rollback?: string; captured_at?: string };
  decision: Decision | null; approval: { actor: string; decision: string; reason: string; created_at: string } | null;
  execution: { id: string; status: string; error: string; attempt: number; duration_ms: number | null; pre_state_hash: string | null; post_state_hash: string | null; finished_at: string | null } | null;
  checks: Check[]; approved_by: string[]; approvals_needed: number;
};
export type Plan = { id: string; origin: string; runbook_ref: string; policy_version: number; requested_by: string; status: string; created_at: string; expires_at: string; expired: boolean; actions: Action[] };
export type Finding = {
  id: string; provider: string; model: string; is_fallback: boolean; input_hash: string; latency_ms: number; created_at: string; status: string;
  grounding: { claims: number; kept: number; dropped_claims: string[]; unknown_citations: string[]; provider_error: string };
  retrieved: { id: string; title: string; section: string; text: string }[];
  body: {
    summary: string; observed_facts: { text: string; evidence_ids: string[] }[];
    hypotheses: { text: string; evidence_ids: string[]; confidence: string; ambiguity: string }[];
    missing_evidence: string[]; recommendations: { text: string; runbook_passage_id: string; expected_verification: string }[];
  };
};
export type Transition = { id: number; from_status: string; to_status: string; actor: string; reason: string; at: string };
export type Identity = { id: string; name: string; status: string; kind: string; permissions: string[] };
export type Incident = IncidentRow & {
  identities: Identity[]; run: { id: string; scenario: string; seed: number; before_hash: string; after_hash: string } | null; transitions: Transition[];
  finding: Finding | null; finding_history: number; explaining: boolean; verdict: string; plans: Plan[]; checks: Check[]; notes: { at: string; by: string; text: string }[];
  playbook: { action_type: string; target: string; params: Record<string, string>; title: string }[];
};
export type Ev = { id: string; timestamp: string; received_at: string; event_type: string; action: string; outcome: string; asset_id: string; identity_id: string | null; source: string; source_type: string; content_hash: string; lab_run_id?: string | null; fields: Record<string, unknown> };
export type Detection = {
  id: string; detector: string; detector_version: string; kind: string; title: string; score: number | null; threshold: number | null; event_ids: string[]; created_at: string;
  explanation: { why?: string; note?: string; contributions?: { feature: string; label: string; value: number; typical: number; score_drop: number }[] };
  asset_id: string; incident_type?: string; techniques: Technique[];
};
export type Technique = { id: string; framework: string; name: string; tactics: string[]; url: string };
export type Audit = { id: number; at: string; actor: string; role: string; action: string; entity_type: string; entity_id: string; outcome: string; reason: string; details: Record<string, unknown>; hash: string };
export type Activity = { id: number; kind: string; message: string; incident_id: string | null; lab_run_id: string | null; at: string; data: Record<string, unknown> };
export type Evidence = { events: Ev[]; detections: Detection[]; activity: Activity[]; systems: { id: string; name: string; type: string }[] };
export type SceneData = {
  from: string; to: string; total: number; systems: { id: string; name: string; type: string; health: string; last_seen: string | null; criticality: string }[];
  events: { id: string; at: string; asset: string; identity: string | null; who: string; fields: Record<string, unknown>; type: string; action: string; outcome: string; hostile: boolean }[];
  incidents: { id: string; ref: string; title: string; severity: string; status: string; assets: string[]; from: string; to: string | null; resolved: boolean }[];
};
export type Overview = {
  generated_at: string; mystery: string | null;
  kpis: { assets: number; assets_unhealthy: number; assets_unknown: number; active: number; active_high: number; mttc_seconds: number | null; mttc_n: number; recovery_rate: number | null; recovery_n: number; denied_actions: number };
  series: { t: string; events: number; signals: number; incidents: number }[]; severity: Record<string, number>;
  lifecycle: { stage: string; label: string; count: number }[]; priority: IncidentRow[]; activity: Activity[];
  briefing: { lines: { text: string; incident_id?: string; asset_id?: string }[]; source: string };
};
export type Asset = { id: string; name: string; asset_type: string; owner: string; environment: string; criticality: string; health: string; tags: string[]; description: string; last_seen: string | null; active_incidents: number };
export type AssetDetail = Asset & { events: Ev[]; incidents: IncidentRow[]; identities: Identity[]; lab_error: string; baselines: { fixture_id: string; file: string; baseline_id: string; version: number; approved_hash: string; live_hash: string; matches: boolean; approved_by: string }[] };
export type LabFile = { fixture_id: string; file: string; hash: string; approved_hash: string; matches_baseline: boolean };
export type LabState = { state_hash: string; accounts: { id: string; name: string; status: string }[]; files: Record<string, LabFile>; acl: Record<string, string[]>; approved_acl: Record<string, string[]> };
export type Scenario = { id: string; title: string; asset: string; effect: string; response: string; verification: string; can_fail: boolean; busy: string | null; techniques: Technique[]; group: string; stages: number; case: string; case_url: string; nodes: string[]; beaten: boolean };
export type Scenarios = { items: Scenario[]; state: LabState | null; error: string; mystery: string | null; modes: { id: Mode; label: string; detail: string; fallback?: boolean }[] };
export type LabRun = { id: string; scenario: string; mode: Mode; seed: number; status: string; inject_failure: boolean; actor: string; before_hash: string | null; after_hash: string | null; incident_id: string | null; error: string; created_at: string; steps?: Step[] | null; hidden?: string | null; score?: number | null };
export type RunIncident = { id: string; ref: string; status: string; title: string; incident_type: string; severity: string; asset_ids?: string[] };
export type LabRunDetail = LabRun & { incident: RunIncident | null; incidents: RunIncident[]; detections: Detection[]; timeline: Activity[]; events: Ev[]; report?: Report | null };
export type Step = { move: string } & { [param: string]: number | string };
export type Move = { id: string; label: string; detail: string; node: string; params: { name: string; min: number; max: number; start: number; unit: string }[] };
export type RuleDraft = { name: string; query: string; group_by: string; threshold: number; window_minutes: number };
export type Report = { steps: { move: string; label: string; events: number; quiet: boolean; caught_by: { id: string; title: string; own: boolean }[]; tip: string; rule: RuleDraft | null }[]; seen: number; total: number; first_alert_s: number | null; first_alert: string; lasted_s: number };
export type Board = { points: number; rank: string; next: { at: number; name: string } | null; played: number; best: number; solved: string[]; of: number; recent: { id: string; title: string; score: number; at: string }[] };
export type Drills = { moves: Move[]; presets: { id: string; name: string; why: string; steps: Step[] }[]; max_steps: number; choices: { id: string; title: string; effect: string }[]; hint_cost: number; responses: { id: string; label: string }[]; open: string | null; ranks: { at: number; name: string }[]; board: Board };
export type Graded = { parts: { label: string; points: number; of: number; right: string }[]; hints: number; score: number; minutes: number; answer: { attack: string; event_id: string; response: string } };
export type Mystery = LabRun & { events: (Ev & { hostile: boolean })[]; names: Record<string, string>; hints: string[]; hints_left: number; result: Graded | null };
export type Spec = { action_type: string; title: string; effect: string; target_kind: string; params: string[]; preconditions: string[]; checks: string[]; rollback: string };
export type PolicySettings = { enabled_actions: string[]; protected_targets: string[]; demo_auto_approve: boolean; max_actions_per_plan: number; two_person_actions?: string[] };
export type PolicyRow = { id: string; version: number; active: boolean; settings: PolicySettings; changed_by: string; reason: string; created_at: string };
export type Policies = { active: PolicyRow; history: PolicyRow[]; catalog: Spec[]; decisions: Decision[]; agents: { name: string; kind: string; can: string[]; cannot: string[] }[] };
export type Playbook = { id: string; title: string; incident_type: string; version: number; source: string; content_hash: string; passages: { id: string; section: string; text: string }[]; actions: Spec[] };
export type Graph = { nodes: { id: string; kind: string; label: string; degree: number }[]; edges: { id: number; source_ref: string; target_ref: string; relation: string; basis: string; evidence_ids: string[]; incident_id: string }[] };
// eslint-disable-next-line @typescript-eslint/no-explicit-any -- each benchmark stores its own result shape
export type Evaluation = { id: string; kind: string; status: string; error: string; created_at: string; finished_at: string | null; results: any };
export type Service = { ok: boolean; detail: string };
export type Status = { database: Service; lab: Service; queue: Service; anomaly_model: Service; ai: { mode: string; provider: string; model: string; available: boolean; detail: string; external?: boolean }; limits: Record<string, number>; capabilities: Record<string, boolean>; demo_mode: boolean; live_ai: boolean; github_token: boolean; alerts: { on: boolean; detail: string } };
export type Computer = { id: string; asset_id: string; name: string; state: "online" | "offline" | "waiting" | "revoked"; platform: string; version: string; update: string | null; folders: string[]; allow_restore: boolean; sources: { signins?: string; error?: string }; last_seen: string | null; health: string; counts: { files: number; approved: number; changed: number; new: number }; inventory: InventorySummary; autostart: boolean; stopped_at: string | null; silent_since: string | null; tried: { id: string; ref: string; status: string } | null };
export type Repository = { asset_id: string; name: string; health: string; checked_at: string | null; error: string; approved: boolean; findings: { key: string; label: string; value: string; state: "good" | "advice" | "info" | "unknown" }[]; drift: { field: string; key: string }[] };
export type Systems = { computers: Computer[]; repositories: Repository[]; github_token: boolean };
export type HostFile = { id: string; path: string; size: number; state: "new" | "changed" | "deleted" | "approved"; live_hash: string | null; approved_hash: string | null; version: number | null; approved_by: string | null; observed_at: string };
export type InventorySummary = { reported_at: string | null; approved: boolean; new: number; unread: string[] };
export type Inventory = InventorySummary & { items: Record<"account" | "port" | "startup", { name: string; new: boolean }[]> };
