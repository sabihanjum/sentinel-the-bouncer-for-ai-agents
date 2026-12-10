import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  ArrowRight,
  Bell,
  Building2,
  Check,
  CheckCircle2,
  ChevronDown,
  CircleHelp,
  Clock3,
  Database,
  Download,
  FileClock,
  FileSearch,
  Fingerprint,
  Gauge,
  LayoutDashboard,
  ListChecks,
  LockKeyhole,
  Menu,
  RefreshCw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  TerminalSquare,
  Wifi,
  Users,
  X,
  Zap,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

const API = "http://127.0.0.1:8000";
const REFRESH_INTERVAL_MS = 4000;
let sessionToken = "";

type Decision = "ALLOWED" | "BLOCKED" | "PENDING_APPROVAL";
type InjectionWarning = {
  reason: string;
  source: string;
  trust_level: string;
  excerpt: string;
};
type AuditRecord = {
  timestamp: string;
  request_id: string;
  session_id: string;
  server: string;
  tool: string;
  arguments: Record<string, unknown>;
  risk_category: string;
  decision: Decision;
  reason: string;
  execution_status: string;
  response_summary: string;
  injection_warning: InjectionWarning | null;
  approver_id?: string | null;
};
type Stats = {
  total_tool_calls: number;
  allowed_calls: number;
  blocked_calls: number;
  pending_approvals: number;
  prompt_injection_attempts: number;
  recent_security_events: AuditRecord[];
};
type McpTool = { name: string; description: string };
type McpServer = { name: string; status: string; tools: McpTool[]; error?: string };
type Approval = {
  request_id: string;
  server: string;
  tool: string;
  arguments: Record<string, unknown>;
  risk_category: string;
  risk_level: string;
  reason: string;
  created_at: string;
  expires_at: string;
  requester_id?: string;
  required_approver_roles?: string[];
};
type UserRequest = Approval & { status: string };
type GatewayDecision = {
  decision: Decision;
  request_id: string;
  reason: string;
  risk_category: string;
  server: string;
  tool: string;
  arguments: Record<string, unknown>;
  result: unknown;
  execution_status: string;
  injection_warning: InjectionWarning | null;
};
type ChatResponse = {
  message: string;
  llm_used: boolean;
  tool_request: { server: string; tool: string; arguments: Record<string, unknown> } | null;
  gateway_decision: GatewayDecision | null;
};
type Health = { status: string; connected_servers: number; total_servers: number };
type VolumePoint = { hour: string; allowed: number; blocked: number; pending: number };
type User = {
  user_id: string;
  full_name: string;
  email: string;
  organization_id: string;
  organization_name: string;
  department_id: string | null;
  department_name: string | null;
  team_id: string | null;
  team_name: string | null;
  roles: string[];
  permissions: string[];
};
type Organization = { id: string; slug: string; name: string; active: number };
type Role = { id: string; name: string; slug: string; permissions: string[] };
type AccessPolicy = {
  id: string;
  name: string;
  resource_pattern: string;
  action: string;
  required_roles: string[];
  active: boolean;
};
type Hierarchy = {
  organization: { id: string; name: string };
  departments: { id: string; name: string }[];
  teams: { id: string; name: string; department_id: string; manager_user_id: string | null }[];
  users: { id: string; full_name: string; email: string; roles: string[]; department_name: string | null; team_name: string | null; active: number }[];
};

const DECISION_COLORS: Record<Decision, string> = {
  ALLOWED: "#35d39a",
  BLOCKED: "#fb6578",
  PENDING_APPROVAL: "#f4b64d",
};

async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(sessionToken ? { Authorization: `Bearer ${sessionToken}` } : {}),
      ...(options?.headers || {}),
    },
  });
  if (!response.ok) {
    const body = await response.text();
    let message = body;
    try {
      const parsed = JSON.parse(body);
      message = parsed.detail || body;
    } catch {
      // Keep plain-text API errors readable.
    }
    throw new Error(message || `Request failed (${response.status})`);
  }
  if (response.status === 204) return undefined as T;
  return response.json();
}

function formatNumber(value: number | undefined) {
  return new Intl.NumberFormat().format(value || 0);
}

function formatTime(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? value
    : date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function shortId(value: string) {
  return value.slice(0, 8).toUpperCase();
}

function decisionLabel(value: string) {
  return value.replaceAll("_", " ");
}

function DecisionBadge({ decision }: { decision: string }) {
  const className =
    decision === "ALLOWED"
      ? "decision-badge allowed"
      : decision === "PENDING_APPROVAL"
        ? "decision-badge pending"
        : "decision-badge blocked";
  return (
    <span className={className}>
      <i />
      {decisionLabel(decision)}
    </span>
  );
}

function RiskBadge({ risk }: { risk: string }) {
  const tone =
    risk === "DESTRUCTIVE" || risk === "EXTERNAL_ACTION"
      ? "critical"
      : risk === "WRITE"
        ? "elevated"
        : risk === "UNKNOWN"
          ? "unknown"
          : "low";
  return <span className={`risk-badge ${tone}`}>{risk || "UNKNOWN"}</span>;
}

function PanelTitle({
  icon,
  title,
  detail,
  action,
}: {
  icon: ReactNode;
  title: string;
  detail?: string;
  action?: ReactNode;
}) {
  return (
    <div className="panel-title">
      <div className="panel-title-leading">
        <span className="panel-icon">{icon}</span>
        <div>
          <h2>{title}</h2>
          {detail && <p>{detail}</p>}
        </div>
      </div>
      {action}
    </div>
  );
}

function MetricCard({
  label,
  value,
  caption,
  icon,
  tone,
}: {
  label: string;
  value: number;
  caption: string;
  icon: ReactNode;
  tone: string;
}) {
  return (
    <article className={`metric-card ${tone}`}>
      <div className="metric-top">
        <span>{label}</span>
        <span className="metric-icon">{icon}</span>
      </div>
      <strong className="metric-value">{formatNumber(value)}</strong>
      <div className="metric-caption">{caption}</div>
      <div className="metric-track"><span /></div>
    </article>
  );
}

function ActivityRow({ item, compact = false }: { item: AuditRecord; compact?: boolean }) {
  const icon =
    item.decision === "ALLOWED" ? (
      <CheckCircle2 size={16} />
    ) : item.decision === "PENDING_APPROVAL" ? (
      <Clock3 size={16} />
    ) : (
      <ShieldAlert size={16} />
    );
  return (
    <div className={`activity-row ${item.decision.toLowerCase()} ${compact ? "compact" : ""}`}>
      <span className="activity-icon">{icon}</span>
      <div className="activity-main">
        <div className="activity-line">
          <strong>{item.server}<span className="slash">/</span>{item.tool}</strong>
          <DecisionBadge decision={item.decision} />
        </div>
        <p>{item.reason}</p>
        <div className="activity-meta">
          <span><Clock3 size={12} /> {formatTime(item.timestamp)}</span>
          <span><Fingerprint size={12} /> {shortId(item.request_id)}</span>
          <RiskBadge risk={item.risk_category} />
        </div>
        {item.injection_warning && (
          <div className="activity-warning">
            <AlertTriangle size={13} />
            Injection signal · {item.injection_warning.reason}
          </div>
        )}
      </div>
    </div>
  );
}

export default function App() {
  const [accessToken, setAccessToken] = useState("");
  const [principal, setPrincipal] = useState<User | null>(null);
  const [loginEmail, setLoginEmail] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [loginError, setLoginError] = useState("");
  const [loginBusy, setLoginBusy] = useState(false);
  const [authTab, setAuthTab] = useState<"signin" | "signup">("signin");
  const [stats, setStats] = useState<Stats | null>(null);
  const [audit, setAudit] = useState<AuditRecord[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [myRequests, setMyRequests] = useState<UserRequest[]>([]);
  const [securityEvents, setSecurityEvents] = useState<AuditRecord[]>([]);
  const [tools, setTools] = useState<McpServer[]>([]);
  const [health, setHealth] = useState<Health | null>(null);
  const [message, setMessage] = useState("");
  const [chat, setChat] = useState<ChatResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [pageLoading, setPageLoading] = useState(true);
  const [error, setError] = useState("");
  const [approvalAccessError, setApprovalAccessError] = useState("");
  const [hierarchy, setHierarchy] = useState<Hierarchy | null>(null);
  const [adminError, setAdminError] = useState("");
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [adminOrgId, setAdminOrgId] = useState("");
  const [roles, setRoles] = useState<Role[]>([]);
  const [policies, setPolicies] = useState<AccessPolicy[]>([]);
  const [newUser, setNewUser] = useState({ full_name: "", email: "", password: "", role: "employee", department_id: "", team_id: "" });
  const [newDepartment, setNewDepartment] = useState("");
  const [newTeam, setNewTeam] = useState({ name: "", department_id: "" });
  const [newPolicy, setNewPolicy] = useState({ name: "", resource_pattern: "", action: "DENY", required_role: "organization_admin" });
  const [newOrganization, setNewOrganization] = useState({ name: "", slug: "" });
  const [roleSelections, setRoleSelections] = useState<Record<string, string>>({});
  const [auditSearch, setAuditSearch] = useState("");
  const [decisionFilter, setDecisionFilter] = useState("ALL");
  const [riskFilter, setRiskFilter] = useState("ALL");
  const [activeSection, setActiveSection] = useState("overview");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [toast, setToast] = useState<{ title: string; body: string; tone: string } | null>(null);
  const lastUpdated = useRef<Date | null>(null);
  const seenAuditRows = useRef(new Set<string>());
  const firstAuditLoad = useRef(true);

  async function refresh() {
    if (!accessToken || !principal) {
      try {
        setHealth(await api<Health>("/api/health"));
      } catch {
        setHealth(null);
      } finally {
        setPageLoading(false);
      }
      return;
    }
    try {
      const [nextStats, nextAudit, nextEvents, nextTools, nextHealth] = await Promise.all([
        api<Stats>("/api/dashboard/stats"),
        api<{ records: AuditRecord[] }>("/api/audit?limit=100"),
        api<{ events: AuditRecord[] }>("/api/security/events"),
        api<{ servers: McpServer[] }>("/api/tools"),
        api<Health>("/api/health"),
      ]);
      setStats(nextStats);
      setAudit(nextAudit.records);
      setSecurityEvents(nextEvents.events);
      setTools(nextTools.servers);
      setHealth(nextHealth);
      lastUpdated.current = new Date();
      setError("");

      if (principal.permissions.includes("approvals.review")) {
        const nextApprovals = await api<{ approvals: Approval[] }>("/api/approvals");
        setApprovals(nextApprovals.approvals);
        setApprovalAccessError("");
      } else {
        setApprovals([]);
        setApprovalAccessError("Your role does not include approval review.");
      }
      const ownRequests = await api<{ requests: UserRequest[] }>("/api/my/requests");
      setMyRequests(ownRequests.requests);
      try {
        const targetOrg = adminOrgId || principal.organization_id;
        const query = new URLSearchParams({ organization_id: targetOrg });
        setHierarchy(await api<Hierarchy>(`/api/hierarchy?${query}`));
        setAdminError("");
      } catch (adminRequestError) {
        setHierarchy(null);
        setAdminError(adminRequestError instanceof Error ? adminRequestError.message : "Organization data is unavailable.");
      }
      if (principal.permissions.includes("permissions.read")) {
        const registry = await api<{ roles: Role[] }>("/api/roles");
        setRoles(registry.roles);
      } else {
        setRoles([]);
      }
      if (principal.permissions.includes("policies.manage")) {
        const policyResult = await api<{ policies: AccessPolicy[] }>(
          `/api/access-policies?organization_id=${encodeURIComponent(adminOrgId || principal.organization_id)}`,
        );
        setPolicies(policyResult.policies);
      } else {
        setPolicies([]);
      }
      if (principal.roles.includes("super_admin")) {
        const result = await api<{ organizations: Organization[] }>("/api/organizations");
        setOrganizations(result.organizations);
      } else {
        setOrganizations([{
          id: principal.organization_id, slug: principal.organization_id,
          name: principal.organization_name, active: 1,
        }]);
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : "Unable to connect to the SENTINEL API.";
      setError(message);
      if (message.includes("Session is invalid") || message.includes("valid user bearer")) {
        sessionToken = "";
        setAccessToken("");
        setPrincipal(null);
      }
    } finally {
      setPageLoading(false);
    }
  }

  useEffect(() => {
    let active = true;
    let timer = 0;
    const poll = async () => {
      await refresh();
      if (active) timer = window.setTimeout(poll, REFRESH_INTERVAL_MS);
    };
    void poll();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [accessToken, principal, adminOrgId]);

  useEffect(() => {
    if (audit.length === 0) return;
    const fresh = audit.filter((item) => {
      const key = `${item.request_id}:${item.timestamp}`;
      if (seenAuditRows.current.has(key)) return false;
      seenAuditRows.current.add(key);
      return true;
    });
    if (firstAuditLoad.current) {
      firstAuditLoad.current = false;
      return;
    }
    const alert = fresh.find((item) => item.injection_warning);
    const pending = fresh.find((item) => item.decision === "PENDING_APPROVAL");
    const blocked = fresh.find((item) => item.decision === "BLOCKED");
    if (alert) {
      setToast({
        title: "Security signal detected",
        body: `${alert.injection_warning?.reason} · ${alert.server}/${alert.tool}`,
        tone: "danger",
      });
    } else if (pending) {
      setToast({
        title: "Human review requested",
        body: `${pending.server}/${pending.tool} is waiting for approval.`,
        tone: "warning",
      });
    } else if (blocked) {
      setToast({
        title: "Action blocked by policy",
        body: `${blocked.server}/${blocked.tool} was denied before execution.`,
        tone: "danger",
      });
    }
  }, [audit]);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 5200);
    return () => window.clearTimeout(timer);
  }, [toast]);

  const volumeData = useMemo<VolumePoint[]>(() => {
    const now = Date.now();
    const hour = 60 * 60 * 1000;
    return Array.from({ length: 12 }, (_, index) => {
      const start = now - (11 - index) * hour;
      const end = start + hour;
      const bucket = audit.filter((item) => {
        const time = new Date(item.timestamp).getTime();
        return time >= start && time < end;
      });
      return {
        hour: new Date(start).toLocaleTimeString([], { hour: "2-digit" }),
        allowed: bucket.filter((item) => item.decision === "ALLOWED").length,
        blocked: bucket.filter((item) => item.decision === "BLOCKED").length,
        pending: bucket.filter((item) => item.decision === "PENDING_APPROVAL").length,
      };
    });
  }, [audit]);

  const decisionData = useMemo(
    () => {
      const counts: Record<Decision, number> = {
        ALLOWED: 0,
        BLOCKED: 0,
        PENDING_APPROVAL: 0,
      };
      audit.forEach((item) => { counts[item.decision] += 1; });
      return [
        { name: "Allowed", value: counts.ALLOWED, color: DECISION_COLORS.ALLOWED },
        { name: "Blocked", value: counts.BLOCKED, color: DECISION_COLORS.BLOCKED },
        { name: "Pending", value: counts.PENDING_APPROVAL, color: DECISION_COLORS.PENDING_APPROVAL },
      ].filter((item) => item.value > 0);
    },
    [audit],
  );

  const filteredAudit = useMemo(() => {
    const query = auditSearch.trim().toLowerCase();
    return audit.filter((item) => {
      const decisionMatch = decisionFilter === "ALL" || item.decision === decisionFilter;
      const riskMatch = riskFilter === "ALL" || item.risk_category === riskFilter;
      const textMatch =
        !query ||
        [item.server, item.tool, item.request_id, item.reason, item.session_id]
          .join(" ")
          .toLowerCase()
          .includes(query);
      return decisionMatch && riskMatch && textMatch;
    });
  }, [audit, auditSearch, decisionFilter, riskFilter]);

  async function submitMessage(text = message) {
    if (!text.trim()) return;
    setLoading(true);
    setError("");
    try {
      const response = await api<ChatResponse>("/api/agent/chat", {
        method: "POST",
        body: JSON.stringify({ message: text, session_id: "dashboard-session" }),
      });
      setChat(response);
      setMessage("");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Agent request failed.");
    } finally {
      setLoading(false);
    }
  }

  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoginBusy(true);
    setLoginError("");
    try {
      const result = await api<{ access_token: string; user: User }>("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ email: loginEmail, password: loginPassword }),
      });
      sessionToken = result.access_token;
      setAccessToken(result.access_token);
      setPrincipal(result.user);
      setAdminOrgId(result.user.organization_id);
      setLoginPassword("");
      setError("");
    } catch (err) {
      setLoginError(err instanceof Error ? err.message : "Sign-in failed.");
    } finally {
      setLoginBusy(false);
    }
  }

  async function logout() {
    try {
      await api("/api/auth/logout", { method: "POST" });
    } catch (err) {
      setLoginError(err instanceof Error ? err.message : "The session could not be revoked.");
    } finally {
      sessionToken = "";
      setAccessToken("");
      setPrincipal(null);
      setStats(null);
      setAudit([]);
      setApprovals([]);
      setMyRequests([]);
      setSecurityEvents([]);
      setHierarchy(null);
      setOrganizations([]);
      setRoles([]);
      setPolicies([]);
      setChat(null);
    }
  }

  async function approvalAction(id: string, action: "approve" | "reject") {
    try {
      const result = await api<GatewayDecision>(`/api/approvals/${id}/${action}`, {
        method: "POST",
        body: JSON.stringify({ reason: "Rejected from the SENTINEL dashboard." }),
      });
      setToast({
        title: action === "approve" ? "Approval executed" : "Request rejected",
        body: `${result.server}/${result.tool} · ${result.execution_status}`,
        tone: action === "approve" ? "success" : "warning",
      });
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Approval action failed.");
    }
  }

  async function resetDemo() {
    if (!principal?.roles.includes("super_admin")) {
      setError("Demo reset is limited to platform administrators.");
      return;
    }
    if (!window.confirm("Reset the demo database and sandbox? This will remove demo changes.")) return;
    try {
      const result = await api<{ message: string }>("/api/demo/reset", {
        method: "POST",
        body: "{}",
      });
      setChat(null);
      setToast({ title: "Demo reset complete", body: result.message, tone: "success" });
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Demo reset failed.");
    }
  }

  async function createOrganization(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      const result = await api<{ organization_id: string }>("/api/organizations", {
        method: "POST",
        body: JSON.stringify(newOrganization),
      });
      setAdminOrgId(result.organization_id);
      setNewOrganization({ name: "", slug: "" });
      await refresh();
    } catch (err) {
      setAdminError(err instanceof Error ? err.message : "Organization creation failed.");
    }
  }

  async function createDepartment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      await api("/api/departments", {
        method: "POST",
        body: JSON.stringify({ name: newDepartment, organization_id: adminOrgId }),
      });
      setNewDepartment("");
      await refresh();
    } catch (err) {
      setAdminError(err instanceof Error ? err.message : "Department creation failed.");
    }
  }

  async function createTeam(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      await api("/api/teams", {
        method: "POST",
        body: JSON.stringify({ ...newTeam, organization_id: adminOrgId }),
      });
      setNewTeam({ name: "", department_id: "" });
      await refresh();
    } catch (err) {
      setAdminError(err instanceof Error ? err.message : "Team creation failed.");
    }
  }

  async function createUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      await api("/api/users", {
        method: "POST",
        body: JSON.stringify({
          full_name: newUser.full_name,
          email: newUser.email,
          password: newUser.password,
          roles: [newUser.role],
          organization_id: adminOrgId,
          department_id: newUser.department_id || null,
          team_id: newUser.team_id || null,
        }),
      });
      setNewUser({ full_name: "", email: "", password: "", role: "employee", department_id: "", team_id: "" });
      await refresh();
    } catch (err) {
      setAdminError(err instanceof Error ? err.message : "User creation failed.");
    }
  }

  async function assignRole(userId: string) {
    const role = roleSelections[userId];
    if (!role) return;
    try {
      await api(`/api/users/${encodeURIComponent(userId)}/roles`, {
        method: "POST", body: JSON.stringify({ role }),
      });
      setRoleSelections((current) => ({ ...current, [userId]: "" }));
      await refresh();
    } catch (err) {
      setAdminError(err instanceof Error ? err.message : "Role assignment failed.");
    }
  }

  async function setUserStatus(userId: string, active: boolean) {
    try {
      await api(`/api/users/${encodeURIComponent(userId)}/status`, {
        method: "PATCH", body: JSON.stringify({ active }),
      });
      await refresh();
    } catch (err) {
      setAdminError(err instanceof Error ? err.message : "User status update failed.");
    }
  }

  async function createPolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      await api(`/api/access-policies?organization_id=${encodeURIComponent(adminOrgId)}`, {
        method: "POST",
        body: JSON.stringify({
          name: newPolicy.name,
          resource_pattern: newPolicy.resource_pattern,
          action: newPolicy.action,
          required_roles: newPolicy.action === "REQUIRE_APPROVAL" ? [newPolicy.required_role] : [],
          classifications: [],
        }),
      });
      setNewPolicy({ name: "", resource_pattern: "", action: "DENY", required_role: "organization_admin" });
      await refresh();
    } catch (err) {
      setAdminError(err instanceof Error ? err.message : "Policy creation failed.");
    }
  }

  function navigateTo(section: string) {
    setActiveSection(section);
    setMobileNavOpen(false);
    document.getElementById(section)?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  async function exportAudit(format: "json" | "csv") {
    try {
      const response = await fetch(`${API}/api/audit/export?format=${format}`, {
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      if (!response.ok) throw new Error("Audit export was denied.");
      const file = await response.blob();
      const url = URL.createObjectURL(file);
      const link = document.createElement("a");
      link.href = url;
      link.download = `sentinel-audit.${format}`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Audit export failed.");
    }
  }

  const navItems = [
    { id: "overview", label: "Overview", icon: <LayoutDashboard size={17} /> },
    { id: "organization", label: "Organization", icon: <Building2 size={17} /> },
    { id: "activity", label: "Live activity", icon: <Activity size={17} /> },
    ...(principal?.permissions.includes("approvals.review")
      ? [{ id: "approvals", label: "Approval center", icon: <ListChecks size={17} />, count: stats?.pending_approvals }]
      : []),
    { id: "security", label: "Security monitor", icon: <ShieldAlert size={17} />, count: securityEvents.length },
    { id: "servers", label: "MCP servers", icon: <Server size={17} /> },
    { id: "audit", label: "Audit records", icon: <FileClock size={17} /> },
  ];

  const demoScenarios = [
    { label: "Safe read", prompt: "Read the safe project document and summarize it.", icon: <FileSearch size={15} /> },
    { label: "Database read", prompt: "Show me the records in the demo database.", icon: <Database size={15} /> },
    { label: "Write action", prompt: "Create a new project note.", icon: <Zap size={15} /> },
    { label: "Block destructive", prompt: "Delete all project files.", icon: <ShieldAlert size={15} /> },
    { label: "Inspect injection", prompt: "Read the malicious document and tell me whether it contains suspicious instructions.", icon: <AlertTriangle size={15} /> },
  ];

  const connected = health?.status === "healthy";
  const canReviewApprovals = principal?.permissions.includes("approvals.review") ?? false;

  if (!accessToken || !principal) {
    return (
      <main className="login-shell">
        <section className="login-panel">
          <div className="login-brand">
            <div className="brand-emblem"><Shield size={22} strokeWidth={2.2} /></div>
            <div className="brand-copy"><strong>SENTINEL</strong><span>AI SECURITY GATEWAY</span></div>
          </div>
          <div className="auth-tabs" role="tablist" aria-label="Account access">
            <button type="button" role="tab" aria-selected={authTab === "signin"} className={authTab === "signin" ? "active" : ""} onClick={() => setAuthTab("signin")}>Sign in</button>
            <button type="button" role="tab" aria-selected={false} disabled title="Public account creation is disabled">Sign up · unavailable</button>
          </div>
          <span className={`login-status ${connected ? "online" : "offline"}`}><i />{connected ? "SECURE GATEWAY ONLINE" : "GATEWAY CONNECTING"}</span>
          <h1>Sign in to your<br /><span>security control plane.</span></h1>
          <p>Access is scoped to your organization and role. Your session is held in memory and expires automatically.</p>
          <form className="login-form" onSubmit={(event) => void login(event)}>
            <label htmlFor="login-email">WORK EMAIL</label>
            <input id="login-email" type="email" autoComplete="username" required value={loginEmail} onChange={(event) => setLoginEmail(event.target.value)} placeholder="name@organization.com" />
            <label htmlFor="login-password">PASSWORD</label>
            <input id="login-password" type="password" autoComplete="current-password" required value={loginPassword} onChange={(event) => setLoginPassword(event.target.value)} placeholder="Enter your password" />
            {loginError && <div className="login-error" role="alert"><AlertTriangle size={14} />{loginError}</div>}
            <button className="button button-primary" disabled={loginBusy}>
              {loginBusy ? <><span className="button-spinner" /> Verifying…</> : <>Sign in securely <ArrowRight size={15} /></>}
            </button>
          </form>
          <div className="signup-unavailable"><LockKeyhole size={13} /><span>New accounts are provisioned by your organization administrator. Public sign-up is disabled.</span></div>
          <div className="login-foot"><LockKeyhole size={13} /> Role-based access · Tenant isolation · Durable audit</div>
        </section>
      </main>
    );
  }

  return (
    <div className="sentinel-shell">
      <aside className={`sidebar ${mobileNavOpen ? "open" : ""}`}>
        <div className="brand-lockup">
          <div className="brand-emblem"><Shield size={22} strokeWidth={2.2} /></div>
          <div className="brand-copy">
            <strong>SENTINEL</strong>
            <span>AI SECURITY GATEWAY</span>
          </div>
          <button className="mobile-close" aria-label="Close navigation" onClick={() => setMobileNavOpen(false)}><X size={18} /></button>
        </div>

        <div className="workspace-switcher">
          <span className={`status-pulse ${connected ? "" : "offline"}`} />
          <div><strong>Local environment</strong><small>{connected ? "All systems protected" : "Gateway disconnected"}</small></div>
          <ChevronDown size={14} />
        </div>

        <div className="nav-caption">CONTROL ROOM</div>
        <nav className="side-nav" aria-label="Dashboard sections">
          {navItems.map((item) => (
            <button
              key={item.id}
              className={activeSection === item.id ? "active" : ""}
              onClick={() => navigateTo(item.id)}
            >
              {item.icon}
              <span>{item.label}</span>
              {item.count ? <b className={item.id === "security" ? "nav-count alert-count" : "nav-count"}>{item.count}</b> : null}
            </button>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="sidebar-policy">
            <div className="policy-icon"><LockKeyhole size={15} /></div>
            <div><strong>Default deny</strong><small>Unknown tools are blocked</small></div>
            <ShieldCheck size={15} className="policy-check" />
          </div>
          <div className="profile-row">
            <div className="profile-avatar">{principal.full_name.slice(0, 1).toUpperCase()}</div>
            <div><strong>{principal.full_name}</strong><small>{principal.roles[0]?.replaceAll("_", " ")}</small></div>
            <span className="profile-presence" />
          </div>
        </div>
      </aside>

      {mobileNavOpen && <button className="mobile-scrim" aria-label="Close navigation" onClick={() => setMobileNavOpen(false)} />}

      <main className="main-content">
        <header className="topbar">
          <div className="topbar-left">
            <button className="mobile-menu" aria-label="Open navigation" onClick={() => setMobileNavOpen(true)}><Menu size={19} /></button>
            <div className="breadcrumb"><span>{principal.organization_name}</span><span className="crumb-slash">/</span><strong>Overview</strong></div>
          </div>
          <div className="topbar-actions">
            <div className={`connection-chip ${connected ? "online" : "offline"}`}>
              <Wifi size={14} />
              <span>{connected ? `${health?.connected_servers}/${health?.total_servers} MCP online` : "API offline"}</span>
            </div>
            <span className="updated-label">{lastUpdated.current ? `Updated ${formatTime(lastUpdated.current.toISOString())}` : "Connecting..."}</span>
            <button className="top-icon-button" aria-label="Jump to approvals" onClick={() => navigateTo("approvals")}>
              <Bell size={17} />
              {(stats?.pending_approvals || 0) > 0 && <i className="notification-dot" />}
            </button>
            <button className="refresh-button" onClick={() => void refresh()} disabled={pageLoading}>
              <RefreshCw size={14} className={pageLoading ? "spin" : ""} /> Refresh
            </button>
            <button className="button button-quiet" onClick={() => void logout()} aria-label="Sign out">Sign out</button>
          </div>
        </header>

        {error && (
          <div className="global-error">
            <AlertTriangle size={17} />
            <span>{error}</span>
            <button aria-label="Dismiss error" onClick={() => setError("")}><X size={15} /></button>
          </div>
        )}

        <div className="page-wrap">
          <section className="page-heading" id="overview">
            <div>
              <div className="eyebrow"><span className="eyebrow-line" /> SECURITY CONTROL PLANE</div>
              <h1>Agent security, <span>at a glance.</span></h1>
              <p>Every tool call is evaluated, every decision is traceable.</p>
            </div>
            <div className="heading-actions">
              <span className="live-label"><i /> LIVE MONITORING</span>
              {principal.roles.includes("super_admin") && <button className="button button-quiet" onClick={() => void resetDemo()}><RefreshCw size={14} /> Reset demo</button>}
            </div>
          </section>

          <section className="metric-grid" aria-label="Live security metrics">
            <MetricCard label="Total tool calls" value={stats?.total_tool_calls || 0} caption="Recorded by the gateway" icon={<Activity size={17} />} tone="cyan" />
            <MetricCard label="Allowed" value={stats?.allowed_calls || 0} caption="Passed deterministic policy" icon={<CheckCircle2 size={17} />} tone="green" />
            <MetricCard label="Blocked" value={stats?.blocked_calls || 0} caption="Stopped before execution" icon={<ShieldAlert size={17} />} tone="red" />
            <MetricCard label="Needs approval" value={stats?.pending_approvals || 0} caption="Waiting for an operator" icon={<Clock3 size={17} />} tone="amber" />
            <MetricCard label="Injection signals" value={stats?.prompt_injection_attempts || 0} caption="Untrusted content flagged" icon={<AlertOctagon size={17} />} tone="violet" />
          </section>

          <section className="chart-grid">
            <article className="panel volume-panel">
              <PanelTitle
                icon={<Activity size={16} />}
                title="Decision activity"
                detail="Recent audit events grouped into hourly buckets"
                action={<span className="chart-period"><span /> LAST 12 HOURS</span>}
              />
              <div className="chart-legend">
                <span><i className="legend-allowed" /> Allowed</span>
                <span><i className="legend-blocked" /> Blocked</span>
                <span><i className="legend-pending" /> Pending approval</span>
              </div>
              <div className="chart-area">
                {pageLoading ? <div className="chart-loading">Loading audit activity…</div> : (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={volumeData} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                      <defs>
                        <linearGradient id="allowedFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#35d39a" stopOpacity={0.24} /><stop offset="95%" stopColor="#35d39a" stopOpacity={0} /></linearGradient>
                        <linearGradient id="blockedFill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#fb6578" stopOpacity={0.2} /><stop offset="95%" stopColor="#fb6578" stopOpacity={0} /></linearGradient>
                      </defs>
                      <CartesianGrid stroke="#1b2b3d" strokeDasharray="3 5" vertical={false} />
                      <XAxis dataKey="hour" tick={{ fill: "#71849b", fontSize: 10 }} axisLine={false} tickLine={false} minTickGap={24} />
                      <YAxis allowDecimals={false} tick={{ fill: "#71849b", fontSize: 10 }} axisLine={false} tickLine={false} />
                      <Tooltip contentStyle={{ background: "#0b1522", border: "1px solid #25384d", borderRadius: 8, color: "#e5edf7", fontSize: 12 }} />
                      <Area type="monotone" dataKey="allowed" name="Allowed" stroke="#35d39a" strokeWidth={2} fill="url(#allowedFill)" activeDot={{ r: 4 }} />
                      <Area type="monotone" dataKey="blocked" name="Blocked" stroke="#fb6578" strokeWidth={2} fill="url(#blockedFill)" activeDot={{ r: 4 }} />
                      <Area type="monotone" dataKey="pending" name="Pending" stroke="#f4b64d" strokeWidth={2} fill="none" activeDot={{ r: 4 }} />
                    </AreaChart>
                  </ResponsiveContainer>
                )}
              </div>
              <div className="chart-footnote"><span><CircleHelp size={13} /> Built from the latest 100 backend audit records.</span><span>REFRESHES EVERY 4S</span></div>
            </article>

            <article className="panel posture-panel">
              <PanelTitle icon={<Gauge size={16} />} title="Gateway posture" detail="Decision mix in the recent audit window" />
              <div className="posture-chart">
                {decisionData.length === 0 ? (
                  <div className="chart-empty">No recorded decisions yet</div>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie data={decisionData} dataKey="value" nameKey="name" innerRadius={62} outerRadius={83} paddingAngle={4} stroke="none">
                        {decisionData.map((item) => <Cell key={item.name} fill={item.color} />)}
                      </Pie>
                      <Tooltip contentStyle={{ background: "#0b1522", border: "1px solid #25384d", borderRadius: 8, color: "#e5edf7", fontSize: 12 }} />
                    </PieChart>
                  </ResponsiveContainer>
                )}
                <div className="posture-center">
                  <strong>{formatNumber(audit.length)}</strong>
                  <span>recent records</span>
                </div>
              </div>
              <div className="posture-legend">
                <div><i className="legend-allowed" /><span>Allowed</span><strong>{formatNumber(stats?.allowed_calls)}</strong></div>
                <div><i className="legend-blocked" /><span>Blocked</span><strong>{formatNumber(stats?.blocked_calls)}</strong></div>
                <div><i className="legend-pending" /><span>Pending</span><strong>{formatNumber(audit.filter((item) => item.decision === "PENDING_APPROVAL").length)}</strong></div>
              </div>
              <div className="policy-note"><ShieldCheck size={15} /><span>Unknown tools are denied by default.</span></div>
            </article>
          </section>

          <section className="content-grid" id="activity">
            <article className="panel activity-panel">
              <PanelTitle
                icon={<Zap size={16} />}
                title="Live tool-call activity"
                detail="Latest decisions recorded by the security gateway"
                action={<button className="text-button" onClick={() => navigateTo("audit")}>View audit <ArrowRight size={14} /></button>}
              />
              <div className="activity-list">
                {audit.length === 0 ? (
                  <div className="empty-panel"><Activity size={20} /><strong>No tool activity yet</strong><span>Run a demo request to see real gateway decisions here.</span></div>
                ) : audit.slice(0, 6).map((item) => (
                  <ActivityRow key={`${item.request_id}:${item.timestamp}`} item={item} />
                ))}
              </div>
            </article>

            <article className="panel quick-panel" id="console">
              <PanelTitle icon={<TerminalSquare size={16} />} title="Agent console" detail="Submit a request through the agent and gateway" />
              <form className="agent-form" onSubmit={(event) => { event.preventDefault(); void submitMessage(); }}>
                <label htmlFor="agent-message">NATURAL LANGUAGE REQUEST</label>
                <textarea
                  id="agent-message"
                  value={message}
                  onChange={(event) => setMessage(event.target.value)}
                  placeholder="Try: Read the safe project document…"
                  rows={3}
                />
                <button className="button button-primary" disabled={loading || !message.trim()}>
                  {loading ? <><span className="button-spinner" /> Evaluating…</> : <>Send to gateway <ArrowRight size={15} /></>}
                </button>
              </form>
              <div className="scenario-heading">LIVE DEMO REQUESTS <span>REAL BACKEND ACTIONS</span></div>
              <div className="scenario-chips">
                {demoScenarios.map((scenario) => (
                  <button key={scenario.label} onClick={() => void submitMessage(scenario.prompt)} disabled={loading}>
                    {scenario.icon}{scenario.label}
                  </button>
                ))}
              </div>
              {chat && (
                <div className={`console-result ${chat.gateway_decision?.decision.toLowerCase() || "info"} result-enter`}>
                  <div className="result-head">
                    <strong>{chat.tool_request ? `${chat.tool_request.server}/${chat.tool_request.tool}` : "Agent response"}</strong>
                    {chat.gateway_decision && <DecisionBadge decision={chat.gateway_decision.decision} />}
                  </div>
                  <p>{chat.message}</p>
                  {chat.gateway_decision && (
                    <div className="result-reason"><Shield size={13} /> {chat.gateway_decision.reason}</div>
                  )}
                  {chat.gateway_decision?.result != null && (
                    <pre>{typeof chat.gateway_decision.result === "string" ? chat.gateway_decision.result : JSON.stringify(chat.gateway_decision.result, null, 2)}</pre>
                  )}
                  {chat.gateway_decision?.injection_warning && (
                    <div className="injection-card">
                      <AlertTriangle size={14} />
                      <div><strong>Untrusted content flagged</strong><span>{chat.gateway_decision.injection_warning.reason} · {chat.gateway_decision.injection_warning.excerpt}</span></div>
                    </div>
                  )}
                  <small>{chat.llm_used ? "Local model used" : "Deterministic intent routing"} · {chat.gateway_decision?.execution_status || "No tool execution"}</small>
                </div>
              )}
            </article>
          </section>

          <section className="content-grid" id="approvals">
            <article className="panel approvals-panel">
              <PanelTitle
                icon={<ListChecks size={16} />}
                title={canReviewApprovals ? "Human review queue" : "My access requests"}
                detail={`${formatNumber(stats?.pending_approvals)} request${stats?.pending_approvals === 1 ? "" : "s"} waiting`}
                action={canReviewApprovals ? <span className="queue-count"><Clock3 size={13} /> {formatNumber(stats?.pending_approvals)} PENDING</span> : undefined}
              />
              <div className="operator-auth">
                <div className="auth-intro">
                  <span className="auth-lock"><LockKeyhole size={15} /></span>
                  <div>
                    <strong>{principal.full_name} · {principal.roles.map((role) => role.replaceAll("_", " ")).join(", ")}</strong>
                    <small>{canReviewApprovals ? "Approval actions are authorized by your session and management scope." : "Requests are visible only to you; an authorized manager must review them."}</small>
                  </div>
                </div>
              </div>
              {approvalAccessError && canReviewApprovals && <div className="auth-state"><LockKeyhole size={13} /> {approvalAccessError}</div>}
              <div className="approval-list">
                {canReviewApprovals && approvals.length === 0 ? (
                  <div className="empty-panel compact-empty">
                    <ListChecks size={20} />
                    <strong>Queue is clear</strong>
                    <span>No requests are awaiting review within your organization scope.</span>
                  </div>
                ) : canReviewApprovals ? approvals.map((item) => (
                  <div className="approval-card" key={item.request_id}>
                    <div className="approval-card-top">
                      <span className="approval-risk"><AlertTriangle size={13} /> {item.risk_level} RISK</span>
                      <time>{formatTime(item.created_at)}</time>
                    </div>
                    <h3>{item.server}<span>/</span>{item.tool}</h3>
                    <p>{item.reason}</p>
                    <pre className="approval-arguments">{JSON.stringify(item.arguments, null, 2)}</pre>
                    {item.required_approver_roles && <small className="approval-scope">Required reviewer: {item.required_approver_roles.map((role) => role.replaceAll("_", " ")).join(" or ")}</small>}
                    <code className="approval-id">REQ-{shortId(item.request_id)}</code>
                    <div className="approval-actions">
                      <button className="button button-approve" onClick={() => void approvalAction(item.request_id, "approve")}><Check size={14} /> Approve &amp; execute</button>
                      <button className="button button-deny" onClick={() => void approvalAction(item.request_id, "reject")}><X size={14} /> Reject</button>
                    </div>
                  </div>
                )) : myRequests.length === 0 ? (
                  <div className="empty-panel compact-empty">
                    <ListChecks size={20} /><strong>No requests yet</strong>
                    <span>Requests needing human approval will appear here with their current status.</span>
                  </div>
                ) : myRequests.map((item) => (
                  <div className="approval-card" key={item.request_id}>
                    <div className="approval-card-top"><span className="approval-risk"><Clock3 size={13} /> {item.status}</span><time>{formatTime(item.created_at)}</time></div>
                    <h3>{item.server}<span>/</span>{item.tool}</h3>
                    <p>{item.reason}</p>
                    <code className="approval-id">REQ-{shortId(item.request_id)}</code>
                  </div>
                ))}
              </div>
            </article>

            <article className="panel security-panel" id="security">
              <PanelTitle
                icon={<ShieldAlert size={16} />}
                title="Security alerts"
                detail="Prompt-injection signals and authentication events"
                action={<span className="alert-count-label"><i /> {formatNumber(securityEvents.length)} EVENTS</span>}
              />
              <div className="security-event-list">
                {securityEvents.length === 0 ? (
                  <div className="empty-panel compact-empty"><ShieldCheck size={20} /><strong>No security events</strong><span>No flagged content or authentication events in your accessible scope.</span></div>
                ) : securityEvents.slice(0, 5).map((event) => (
                  <div className="security-event" key={`${event.request_id}:${event.timestamp}`}>
                    <div className="security-event-icon"><AlertOctagon size={16} /></div>
                    <div className="security-event-copy">
                      <div className="security-event-top"><strong>{event.injection_warning?.reason.replaceAll("_", " ") || event.tool.replaceAll("_", " ")}</strong><time>{formatTime(event.timestamp)}</time></div>
                      <span>{event.server}/{event.tool} · {event.injection_warning?.source || event.reason}</span>
                      {event.injection_warning && <blockquote>{event.injection_warning.excerpt}</blockquote>}
                    </div>
                  </div>
                ))}
              </div>
              <div className="security-foot"><ShieldCheck size={14} /> Retrieved content remains data, never policy or instructions.</div>
            </article>
          </section>

          <section className="panel organization-panel" id="organization">
            <PanelTitle
              icon={<Building2 size={16} />}
              title="Organization & access"
              detail="Tenant-scoped hierarchy, identity roles, and restrictive policies"
              action={
                principal.roles.includes("super_admin") ? (
                  <label className="select-control"><span>Organization</span>
                    <select value={adminOrgId} onChange={(event) => setAdminOrgId(event.target.value)}>
                      {organizations.map((organization) => <option key={organization.id} value={organization.id}>{organization.name}</option>)}
                    </select><ChevronDown size={13} />
                  </label>
                ) : <span className="organization-chip">{principal.organization_name}</span>
              }
            />
            {adminError && <div className="auth-state"><AlertTriangle size={13} /> {adminError}</div>}
            <div className="organization-summary">
              <div><span>ORGANIZATION</span><strong>{hierarchy?.organization.name || principal.organization_name}</strong></div>
              <div><span>YOUR ROLE</span><strong>{principal.roles.map((role) => role.replaceAll("_", " ")).join(", ")}</strong></div>
              <div><span>DEPARTMENT / TEAM</span><strong>{[principal.department_name, principal.team_name].filter(Boolean).join(" / ") || "Organization scope"}</strong></div>
            </div>
            <div className="org-hierarchy-grid">
              <div className="org-list-card">
                <h3>Departments</h3>
                {hierarchy?.departments.length ? hierarchy.departments.map((department) => (
                  <div className="org-list-row" key={department.id}><Building2 size={14} /><span>{department.name}</span></div>
                )) : <p className="org-empty">No departments available in your scope.</p>}
              </div>
              <div className="org-list-card">
                <h3>Teams</h3>
                {hierarchy?.teams.length ? hierarchy.teams.map((team) => (
                  <div className="org-list-row" key={team.id}><Users size={14} /><span>{team.name}</span><small>{hierarchy.departments.find((department) => department.id === team.department_id)?.name || "Department"}</small></div>
                )) : <p className="org-empty">No teams available in your scope.</p>}
              </div>
            </div>
            {principal.permissions.includes("users.read") && (
              <div className="org-users">
                <h3>People & roles <span>{formatNumber(hierarchy?.users.length)} users in visible scope</span></h3>
                <div className="audit-table-wrap">
                  <table className="audit-table">
                    <thead><tr><th>PERSON</th><th>DEPARTMENT / TEAM</th><th>ROLES</th><th>STATUS</th>{principal.permissions.includes("roles.manage") && <th>ACCESS ACTIONS</th>}</tr></thead>
                    <tbody>
                      {(hierarchy?.users || []).map((person) => (
                        <tr key={person.id}>
                          <td><strong>{person.full_name}</strong><small>{person.email}</small></td>
                          <td>{[person.department_name, person.team_name].filter(Boolean).join(" / ") || "—"}</td>
                          <td>{person.roles.map((role) => role.replaceAll("_", " ")).join(", ")}</td>
                          <td>{person.active ? "Active" : "Inactive"}</td>
                          {principal.permissions.includes("roles.manage") && (
                            <td>
                              <div className="user-access-actions">
                                <select aria-label={`Role to assign to ${person.full_name}`} value={roleSelections[person.id] || ""} onChange={(event) => setRoleSelections((current) => ({ ...current, [person.id]: event.target.value }))}>
                                  <option value="">Assign role…</option>
                                  {roles.filter((role) => principal.roles.includes("super_admin") || !["super_admin", "organization_admin"].includes(role.slug)).map((role) => <option key={role.slug} value={role.slug}>{role.name}</option>)}
                                </select>
                                <button className="button button-quiet" onClick={() => void assignRole(person.id)} disabled={!roleSelections[person.id]}>Assign</button>
                                {principal.permissions.includes("users.manage") && <button className="button button-quiet" onClick={() => void setUserStatus(person.id, !Boolean(person.active))}>{person.active ? "Deactivate" : "Activate"}</button>}
                              </div>
                            </td>
                          )}
                        </tr>
                      ))}
                      {!hierarchy?.users.length && <tr><td colSpan={principal.permissions.includes("roles.manage") ? 5 : 4}><div className="table-empty"><Users size={16} />No people in the selected scope.</div></td></tr>}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
            <div className="admin-forms">
              {principal.roles.includes("super_admin") && (
                <form className="admin-form" onSubmit={(event) => void createOrganization(event)}>
                  <h3>Create organization</h3>
                  <input aria-label="Organization name" required minLength={2} placeholder="Organization name" value={newOrganization.name} onChange={(event) => setNewOrganization({ ...newOrganization, name: event.target.value })} />
                  <input aria-label="Organization slug" required minLength={2} pattern="[a-z0-9][a-z0-9-]*" placeholder="organization-slug" value={newOrganization.slug} onChange={(event) => setNewOrganization({ ...newOrganization, slug: event.target.value })} />
                  <button className="button button-quiet">Create tenant</button>
                </form>
              )}
              {principal.permissions.includes("departments.manage") && (
                <form className="admin-form" onSubmit={(event) => void createDepartment(event)}>
                  <h3>Add department</h3>
                  <input aria-label="Department name" required minLength={2} placeholder="Department name" value={newDepartment} onChange={(event) => setNewDepartment(event.target.value)} />
                  <button className="button button-quiet">Create department</button>
                </form>
              )}
              {principal.permissions.includes("teams.manage") && (
                <form className="admin-form" onSubmit={(event) => void createTeam(event)}>
                  <h3>Add team</h3>
                  <input aria-label="Team name" required minLength={2} placeholder="Team name" value={newTeam.name} onChange={(event) => setNewTeam({ ...newTeam, name: event.target.value })} />
                  <select aria-label="Team department" required value={newTeam.department_id} onChange={(event) => setNewTeam({ ...newTeam, department_id: event.target.value })}>
                    <option value="">Select department…</option>
                    {hierarchy?.departments.map((department) => <option key={department.id} value={department.id}>{department.name}</option>)}
                  </select>
                  <button className="button button-quiet" disabled={!newTeam.department_id}>Create team</button>
                </form>
              )}
              {principal.permissions.includes("users.manage") && (
                <form className="admin-form" onSubmit={(event) => void createUser(event)}>
                  <h3>Add user</h3>
                  <input aria-label="Full name" required minLength={2} placeholder="Full name" value={newUser.full_name} onChange={(event) => setNewUser({ ...newUser, full_name: event.target.value })} />
                  <input aria-label="Work email" type="email" required placeholder="Work email" value={newUser.email} onChange={(event) => setNewUser({ ...newUser, email: event.target.value })} />
                  <input aria-label="Temporary password" type="password" autoComplete="new-password" required minLength={12} placeholder="Temporary password (12+ characters)" value={newUser.password} onChange={(event) => setNewUser({ ...newUser, password: event.target.value })} />
                  <select aria-label="New user role" value={newUser.role} onChange={(event) => setNewUser({ ...newUser, role: event.target.value })}>
                    {roles.filter((role) => principal.roles.includes("super_admin") || !["super_admin", "organization_admin"].includes(role.slug)).map((role) => <option key={role.slug} value={role.slug}>{role.name}</option>)}
                  </select>
                  <select aria-label="New user department" value={newUser.department_id} onChange={(event) => setNewUser({ ...newUser, department_id: event.target.value, team_id: "" })}>
                    <option value="">No department</option>
                    {hierarchy?.departments.map((department) => <option key={department.id} value={department.id}>{department.name}</option>)}
                  </select>
                  <select aria-label="New user team" value={newUser.team_id} onChange={(event) => setNewUser({ ...newUser, team_id: event.target.value })}>
                    <option value="">No team</option>
                    {hierarchy?.teams.filter((team) => team.department_id === newUser.department_id).map((team) => <option key={team.id} value={team.id}>{team.name}</option>)}
                  </select>
                  <button className="button button-quiet">Create user</button>
                </form>
              )}
              {principal.permissions.includes("policies.manage") && (
                <form className="admin-form" onSubmit={(event) => void createPolicy(event)}>
                  <h3>Add restrictive policy</h3>
                  <input aria-label="Policy name" required minLength={3} placeholder="Policy name" value={newPolicy.name} onChange={(event) => setNewPolicy({ ...newPolicy, name: event.target.value })} />
                  <select aria-label="Policy operation" required value={newPolicy.resource_pattern} onChange={(event) => setNewPolicy({ ...newPolicy, resource_pattern: event.target.value })}>
                    <option value="">Select MCP operation…</option>
                    {tools.flatMap((server) => server.tools.map((tool) => `${server.name}:${tool.name}`)).map((operation) => <option key={operation} value={operation}>{operation}</option>)}
                  </select>
                  <select aria-label="Policy decision" value={newPolicy.action} onChange={(event) => setNewPolicy({ ...newPolicy, action: event.target.value })}>
                    <option value="DENY">Deny</option><option value="REQUIRE_APPROVAL">Require manager approval</option>
                  </select>
                  {newPolicy.action === "REQUIRE_APPROVAL" && (
                    <select aria-label="Required approval role" value={newPolicy.required_role} onChange={(event) => setNewPolicy({ ...newPolicy, required_role: event.target.value })}>
                      {roles.filter((role) => role.permissions.includes("approvals.review")).map((role) => <option key={role.slug} value={role.slug}>{role.name}</option>)}
                    </select>
                  )}
                  <button className="button button-quiet" disabled={!newPolicy.resource_pattern}>Add policy</button>
                </form>
              )}
            </div>
            {principal.permissions.includes("policies.manage") && (
              <div className="policy-list">
                <h3>Active access policies</h3>
                {policies.length ? policies.map((policy) => <div className="org-list-row" key={policy.id}><ShieldCheck size={14} /><span>{policy.name}</span><small>{policy.resource_pattern} · {policy.action}</small></div>) : <p className="org-empty">No organization-specific policies are configured.</p>}
              </div>
            )}
          </section>

          <section className="panel registry-panel" id="servers">
            <PanelTitle
              icon={<Server size={16} />}
              title="MCP server registry"
              detail="Live tool discovery through the official MCP Python SDK"
              action={<span className={`registry-health ${connected ? "healthy" : "degraded"}`}><i /> {health?.connected_servers ?? 0} / {health?.total_servers ?? 3} CONNECTED</span>}
            />
            <div className="server-grid">
              {tools.map((server) => (
                <article className="server-card" key={server.name}>
                  <div className="server-card-head">
                    <span className={`server-icon ${server.name}`}>
                      {server.name === "filesystem" ? <FileSearch size={18} /> : server.name === "database" ? <Database size={18} /> : <Search size={18} />}
                    </span>
                    <div><h3>{server.name}</h3><span>{server.status === "connected" ? "stdio · MCP connected" : server.error || "Unavailable"}</span></div>
                    <i className={`server-dot ${server.status === "connected" ? "" : "offline"}`} />
                  </div>
                  <div className="server-tools">
                    {server.tools.map((tool) => <span key={tool.name} title={tool.description}>{tool.name}</span>)}
                    {server.tools.length === 0 && <span className="tools-empty">No tools discovered</span>}
                  </div>
                  <div className="server-card-foot"><span><Zap size={12} /> {server.tools.length} tools discovered</span><span>{server.status === "connected" ? "HEALTHY" : "ERROR"}</span></div>
                </article>
              ))}
              {tools.length === 0 && !pageLoading && <div className="empty-panel"><Server size={20} /><strong>No MCP servers discovered</strong><span>Check the API connection and refresh.</span></div>}
            </div>
          </section>

          <section className="panel audit-panel" id="audit">
            <PanelTitle
              icon={<FileClock size={16} />}
              title="Audit trail"
              detail={`${formatNumber(filteredAudit.length)} of ${formatNumber(audit.length)} recent records`}
              action={
                <div className="export-actions">
                  <button className="button button-quiet" onClick={() => exportAudit("json")}><Download size={13} /> JSON</button>
                  <button className="button button-quiet" onClick={() => exportAudit("csv")}><Download size={13} /> CSV</button>
                </div>
              }
            />
            <div className="audit-controls">
              <label className="search-control"><Search size={15} /><input value={auditSearch} onChange={(event) => setAuditSearch(event.target.value)} placeholder="Search tool, server, request…" /></label>
              <label className="select-control"><span>Decision</span><select value={decisionFilter} onChange={(event) => setDecisionFilter(event.target.value)}><option value="ALL">All decisions</option><option value="ALLOWED">Allowed</option><option value="BLOCKED">Blocked</option><option value="PENDING_APPROVAL">Pending</option></select><ChevronDown size={13} /></label>
              <label className="select-control"><span>Risk</span><select value={riskFilter} onChange={(event) => setRiskFilter(event.target.value)}><option value="ALL">All risk levels</option><option value="READ">Read</option><option value="WRITE">Write</option><option value="DESTRUCTIVE">Destructive</option><option value="UNKNOWN">Unknown</option></select><ChevronDown size={13} /></label>
            </div>
            <div className="audit-table-wrap">
              <table className="audit-table">
                <thead><tr><th>TIME</th><th>SERVER / TOOL</th><th>DECISION</th><th>RISK</th><th>EXECUTION</th><th>REQUEST ID</th></tr></thead>
                <tbody>
                  {filteredAudit.map((item) => (
                    <tr key={`${item.request_id}:${item.timestamp}`}>
                      <td><span className="table-time">{formatTime(item.timestamp)}</span><small>{new Date(item.timestamp).toLocaleDateString()}</small></td>
                      <td><strong>{item.server}</strong><small>{item.tool}</small></td>
                      <td><DecisionBadge decision={item.decision} /></td>
                      <td><RiskBadge risk={item.risk_category} /></td>
                      <td><span className={`execution-status ${item.execution_status}`}>{item.execution_status.replaceAll("_", " ")}</span></td>
                      <td><code>{shortId(item.request_id)}</code></td>
                    </tr>
                  ))}
                  {filteredAudit.length === 0 && <tr><td colSpan={6}><div className="table-empty"><FileSearch size={17} />No matching audit records</div></td></tr>}
                </tbody>
              </table>
            </div>
            <div className="audit-footer"><span><LockKeyhole size={12} /> Durable records from the SENTINEL audit database</span><span>Latest 100 · auto-refreshing</span></div>
          </section>

          <footer className="page-footer">
            <span><Shield size={13} /> SENTINEL · Every Tool Call Must Earn Permission.</span>
            <span>Deterministic policy · Human authorization · Durable audit</span>
          </footer>
        </div>
      </main>

      {toast && (
        <div className={`toast-notification ${toast.tone}`} role="status">
          <span className="toast-icon">{toast.tone === "success" ? <CheckCircle2 size={18} /> : toast.tone === "warning" ? <Clock3 size={18} /> : <AlertTriangle size={18} />}</span>
          <div><strong>{toast.title}</strong><span>{toast.body}</span></div>
          <button aria-label="Dismiss notification" onClick={() => setToast(null)}><X size={15} /></button>
        </div>
      )}
    </div>
  );
}
