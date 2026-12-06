// Client gọi API FastAPI qua cùng origin (/api/v1, Next rewrite sang máy chủ API).
// Token JWT giữ trong sessionStorage của tab: đóng tab là đăng xuất. Mọi chuỗi từ log hiển thị bằng React (tự escape).

import type {
  AdminPolicies,
  AdminRouting,
  AdminSuppression,
  AdminSystem,
  Approval,
  AuditEntry,
  BlastRadius,
  ClusterAlerts,
  ClusterDetail,
  ClusterPage,
  ContextBundle,
  ContextCandidate,
  ContextEnvelope,
  ContextEvent,
  ContextKind,
  Decision,
  DecisionOut,
  AlertRecord,
  Evidence,
  FeedbackStat,
  InvestigationSummary,
  HumanLabel,
  IncidentDetail,
  IncidentSummary,
  Me,
  CoverageReport,
  Overview,
  Policy,
  PolicyApproveOut,
  PolicyReview,
  PriorityLevel,
  QuestionTemplate,
  Role,
  TriageConfig,
  TriageOut,
  UserOut,
} from "./types";

// Mặc định gọi cùng origin (/api/v1), Next chuyển tiếp sang API_URL (chạy local). Khi deploy web trên Vercel và API trên
// VPS, đặt NEXT_PUBLIC_API_BASE=https://api.<domain> để trình duyệt gọi thẳng API (CORS_ORIGINS phía API phải có domain
// web): tránh timeout của proxy khi triage bằng LLM mất 20–30 giây.
const ORIGIN = (process.env.NEXT_PUBLIC_API_BASE ?? "").replace(/\/$/, "");
const BASE = `${ORIGIN}/api/v1`;
const TOKEN_KEY = "as.token";

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

export const tokenStore = {
  get(): string | null {
    try {
      return sessionStorage.getItem(TOKEN_KEY);
    } catch {
      return null;
    }
  },
  set(token: string | null) {
    try {
      if (token) sessionStorage.setItem(TOKEN_KEY, token);
      else sessionStorage.removeItem(TOKEN_KEY);
    } catch {
      /* storage bị chặn: phiên chỉ sống trong bộ nhớ */
    }
  },
};

let onUnauthorized: (() => void) | null = null;
export const setUnauthorizedHandler = (fn: (() => void) | null) => {
  onUnauthorized = fn;
};

function detail(body: unknown, status: number): string {
  if (body && typeof body === "object" && "detail" in body) {
    const d = (body as { detail: unknown }).detail;
    if (typeof d === "string") return d;
    if (Array.isArray(d)) return d.map((x) => (x && typeof x === "object" && "msg" in x ? String(x.msg) : String(x))).join("; ");
  }
  if (status === 503) return "Máy chủ chưa sẵn sàng (thiếu dữ liệu hoặc Postgres)";
  if (status >= 500) return "Lỗi máy chủ";
  return `Lỗi ${status}`;
}

async function request<T>(method: string, path: string, body?: unknown, asText = false): Promise<T> {
  const token = tokenStore.get();
  const headers: Record<string, string> = { Accept: asText ? "text/markdown, text/plain" : "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (token) headers.Authorization = `Bearer ${token}`;
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError(0, "Không kết nối được máy chủ API");
  }
  const text = await res.text();
  if (asText && res.ok) return text as T;
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = null;
  }
  if (!res.ok) {
    if (res.status === 401 && path !== "/auth/login") onUnauthorized?.();
    throw new ApiError(res.status, detail(data, res.status));
  }
  return data as T;
}

const q = (params: Record<string, string | number | boolean | undefined>) => {
  const s = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined) s.set(k, String(v));
  const out = s.toString();
  return out ? `?${out}` : "";
};

export const api = {
  login: (email: string, password: string) =>
    request<{ access_token: string; expires_in: number; role: Role }>("POST", "/auth/login", { email, password }),
  me: () => request<Me>("GET", "/auth/me"),

  clusters: (params: { in_family?: boolean; suppressed?: boolean; route?: string; triaged?: boolean; status?: "open" | "closed"; limit?: number; offset?: number } = {}) =>
    request<ClusterPage>("GET", `/clusters${q({ limit: 500, ...params })}`),
  cluster: (id: string) => request<ClusterDetail>("GET", `/clusters/${encodeURIComponent(id)}`),
  clusterAlerts: (id: string, limit = 20) => request<ClusterAlerts>("GET", `/clusters/${encodeURIComponent(id)}/alerts${q({ limit })}`),
  incidents: () => request<IncidentSummary[]>("GET", "/incidents"),
  incident: (id: string) => request<IncidentDetail>("GET", `/incidents/${encodeURIComponent(id)}`),
  audit: (params: { entity_type?: string; limit?: number; offset?: number } = {}) =>
    request<{ total: number; items: AuditEntry[] }>("GET", `/audit${q(params)}`),
  /** Quản trị (admin): chỉ số đếm và cấu hình, không có nội dung alert. */
  adminSystem: () => request<AdminSystem>("GET", "/admin/system"),
  adminRouting: () => request<AdminRouting>("GET", "/admin/routing"),
  adminSuppression: () => request<AdminSuppression>("GET", "/admin/suppression"),
  adminPolicies: () => request<AdminPolicies>("GET", "/admin/policies"),
  /** Nhật ký thay đổi cấu hình (tài khoản, policy, suppression), không có hoạt động triage. */
  adminAudit: (params: { entity_type?: string; limit?: number; offset?: number } = {}) =>
    request<{ total: number; items: AuditEntry[] }>("GET", `/admin/audit${q(params)}`),
  contextItems: (params: { environment: string; kind?: ContextKind; status?: string; host?: string; cursor?: string; limit?: number }) =>
    request<{ items: ContextEnvelope[]; next_cursor: string | null }>("GET", `/context/items${q(params)}`),
  contextItem: (id: string, params: { as_of?: string; host?: string; observation_point?: string; path?: string } = {}) =>
    request<ContextEnvelope>("GET", `/context/items/${encodeURIComponent(id)}${q(params)}`),
  contextHistory: (id: string) => request<ContextEvent[]>("GET", `/context/items/${encodeURIComponent(id)}/history`),
  contextCandidates: (environment: string) => request<{ candidate: ContextCandidate }[]>("GET", `/context/candidates${q({ environment })}`),
  contextQueue: (environment: string) => request<ContextBundle[]>("GET", `/context/queue${q({ environment })}`),
  contextAudit: (params: { item_id?: string; cursor?: string; limit?: number } = {}) =>
    request<{ items: ContextEvent[]; next_cursor: string | null; chain_valid: boolean }>("GET", `/context/audit${q(params)}`),
  triage: (id: string, config: "C" | "D" = "D") => request<TriageOut>("POST", `/triage/${encodeURIComponent(id)}${q({ config })}`),
  /** Tóm tắt điều tra của cụm. null = 404, cụm chưa triage (không phải lỗi). */
  investigationSummary: async (id: string): Promise<InvestigationSummary | null> => {
    try {
      return await request<InvestigationSummary>("GET", `/clusters/${encodeURIComponent(id)}/investigation-summary${q({ format: "json" })}`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) return null;
      throw err;
    }
  },
  /** Bản Markdown (không chứa raw log) cho nút Copy Markdown. */
  investigationSummaryMarkdown: async (id: string): Promise<string> => {
    return request<string>("GET", `/clusters/${encodeURIComponent(id)}/investigation-summary${q({ format: "md" })}`, undefined, true);
  },
  /** Một raw alert đã giả danh, chỉ khi doc_id thuộc cụm hoặc evidence của run mới nhất (ngoài phạm vi: 404). */
  /** Lịch sử quyết định của analyst cho cụm, mới nhất trước (GET /clusters/{id}/decisions). */
  clusterDecisions: (id: string) => request<Decision[]>("GET", `/clusters/${encodeURIComponent(id)}/decisions`),
  rawAlert: async (id: string, docId: string): Promise<AlertRecord> => {
    // API trả {cluster_id, alert}; alert cùng dạng một item của GET /clusters/{id}/alerts
    const body = await request<{ cluster_id: string; alert: AlertRecord }>(
      "GET",
      `/clusters/${encodeURIComponent(id)}/alerts/${encodeURIComponent(docId)}`,
    );
    return body.alert;
  },
  /** Mọi cụm khớp bộ lọc: API trả tối đa 500 / trang nên đọc nối các trang. */
  /** Mọi cụm khớp bộ lọc: API trả tối đa 500 cụm một lần nên lật đủ trang (các trang sau gọi song song). */
  allClusters: async (
    params: { in_family?: boolean; suppressed?: boolean; route?: "tier1" | "tier2"; status?: "open" | "closed"; triaged?: boolean } = {},
  ) => {
    const PAGE = 500;
    const first = await request<ClusterPage>("GET", `/clusters${q({ ...params, limit: PAGE, offset: 0 })}`);
    const offsets = [];
    for (let o = PAGE; o < first.total; o += PAGE) offsets.push(o);
    const rest = await Promise.all(offsets.map((offset) => request<ClusterPage>("GET", `/clusters${q({ ...params, limit: PAGE, offset })}`)));
    return { total: first.total, items: [...first.items, ...rest.flatMap((p) => p.items)] };
  },
  approvals: (status: "pending" | "approved" | "rejected" = "pending") => request<Approval[]>("GET", `/approvals${q({ status })}`),
  ledger: (runId: string) => request<Evidence[]>("GET", `/runs/${encodeURIComponent(runId)}/ledger`),
  policy: (family: string) => request<Policy>("GET", `/policies/${encodeURIComponent(family)}`),
  policyReview: () => request<PolicyReview[]>("GET", "/policies/review"),
  approvePolicy: (family: string, suggestionId: string, policyVersion: number) =>
    request<PolicyApproveOut>("POST", `/policies/${encodeURIComponent(family)}/suggestions/${encodeURIComponent(suggestionId)}/approve`, { policy_version: policyVersion }),
  template: (templateId: string) => request<QuestionTemplate>("GET", `/templates/${encodeURIComponent(templateId)}`),
  blastRadius: (id: string) => request<BlastRadius>("GET", `/clusters/${encodeURIComponent(id)}/blast-radius`),
  overview: (scenario?: string) => request<Overview>("GET", `/stats/overview${q({ scenario })}`),
  coverage: (scenario?: string) => request<CoverageReport>("GET", `/stats/coverage${q({ scenario })}`),
  triageConfig: () => request<TriageConfig>("GET", "/triage/config"),

  decide: (
    id: string,
    body: { run_id: string; action: "accept" | "override" | "escalate"; label?: HumanLabel; priority?: PriorityLevel; reason?: string },
  ) => request<DecisionOut>("POST", `/clusters/${encodeURIComponent(id)}/decision`, body),
  feedbackStats: () => request<FeedbackStat[]>("GET", "/feedback/stats"),

  reveal: (token: string) => request<{ token: string; kind: string; original: string }>("GET", `/pseudonyms/${encodeURIComponent(token)}`),

  /** /health không cần đăng nhập; null = không gọi được API. */
  health: async (): Promise<{ status: string; env: string } | null> => {
    try {
      const res = await fetch(`${ORIGIN}/health`, { cache: "no-store" });
      return res.ok ? await res.json() : null;
    } catch {
      return null;
    }
  },
  users: () => request<UserOut[]>("GET", "/users"),
  createUser: (body: { email: string; display_name: string; role: Role; password: string }) => request<UserOut>("POST", "/users", body),
  updateUser: (id: string, body: { role?: Role; active?: boolean }) => request<UserOut>("PATCH", `/users/${encodeURIComponent(id)}`, body),
};
