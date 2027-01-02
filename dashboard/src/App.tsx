import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Bell,
  Check,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Code2,
  EyeOff,
  HelpCircle,
  LayoutGrid,
  List,
  MoreVertical,
  OctagonX,
  Pause,
  Power,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Wallet,
  X,
} from "lucide-react";
import {
  GATEWAY_URL,
  supabase,
  type ApprovalRequestRow,
  type AuditChainVerification,
  type AuditLogRow,
  type AuditVerdict,
  type GatewayStateRow,
  type QuarantinedSessionRow,
} from "./supabase";

type NavTab = "dashboard" | "audit" | "approvals" | "policies";
type FilterMode = "ALL" | "ALLOW" | "PAUSE" | "BLOCK";

interface ToastMessage {
  kind: "ok" | "warn" | "err";
  text: string;
}

function verdictLabel(v: AuditVerdict): string {
  switch (v) {
    case "ALLOW":
      return "Allowed";
    case "APPROVED":
      return "Approved";
    case "PAUSE":
      return "Pending";
    case "DENIED":
      return "Rejected";
    case "EXPIRED":
      return "Expired";
    case "REJECTED_ZOD":
      return "Schema Blocked";
    case "KILL_SWITCH_RESET":
      return "Reset";
    default:
      return "Blocked";
  }
}

function verdictStatusClass(v: AuditVerdict): string {
  if (v === "ALLOW" || v === "KILL_SWITCH_RESET") return "s-allow";
  if (v === "APPROVED") return "s-approved";
  if (v === "PAUSE") return "s-pause";
  if (v === "REJECTED_ZOD") return "s-zod";
  return "s-block";
}

function VerdictBadgeIcon({ verdict }: { verdict: AuditVerdict }) {
  if (verdict === "ALLOW" || verdict === "KILL_SWITCH_RESET") {
    return (
      <span className="act-icon" style={{ background: "rgba(52,211,153,0.12)", color: "#34d399" }}>
        <Check size={13} strokeWidth={2.4} />
      </span>
    );
  }
  if (verdict === "APPROVED") {
    return (
      <span className="act-icon" style={{ background: "rgba(56,189,248,0.13)", color: "#38bdf8" }}>
        <Send size={13} strokeWidth={2.2} />
      </span>
    );
  }
  if (verdict === "PAUSE") {
    return (
      <span className="act-icon" style={{ background: "rgba(251,191,36,0.13)", color: "#fbbf24" }}>
        <Pause size={12} strokeWidth={2.4} />
      </span>
    );
  }
  if (verdict === "REJECTED_ZOD") {
    return (
      <span className="act-icon" style={{ background: "rgba(148,163,184,0.14)", color: "#cbd5e1" }}>
        <Code2 size={13} strokeWidth={2.1} />
      </span>
    );
  }
  return (
    <span className="act-icon" style={{ background: "rgba(248,113,113,0.14)", color: "#f87171" }}>
      <OctagonX size={13} strokeWidth={2.2} />
    </span>
  );
}

function formatAmount(log: AuditLogRow): string {
  const amt = log.payload?.amount;
  if (typeof amt === "number" && Number.isFinite(amt)) {
    return `₹${amt.toLocaleString("en-IN")}`;
  }
  return "—";
}

function formatTarget(log: AuditLogRow): string {
  if (typeof log.payload?.orderId === "string") return log.payload.orderId;
  if (typeof log.payload?.order_id === "string") return log.payload.order_id;
  if (typeof log.payload?.customerId === "string") return log.payload.customerId;
  return log.tool.toUpperCase();
}

export default function App() {
  const [tab, setTab] = useState<NavTab>("dashboard");
  const [gatewayState, setGatewayState] = useState<GatewayStateRow | null>(null);
  const [logs, setLogs] = useState<AuditLogRow[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRequestRow[]>([]);
  const [quarantined, setQuarantined] = useState<QuarantinedSessionRow[]>([]);
  const [chainStatus, setChainStatus] = useState<AuditChainVerification | null>(null);
  const [verifyingChain, setVerifyingChain] = useState(false);
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<FilterMode>("ALL");
  const [chartMode, setChartMode] = useState<"calls" | "blocked">("blocked");
  const [activeBarIdx, setActiveBarIdx] = useState(6);
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<ToastMessage | null>(null);
  const [resetOpen, setResetOpen] = useState(false);
  const [modalMode, setModalMode] = useState<"reset" | "freeze" | "unblock">("reset");
  const [unblockBucket, setUnblockBucket] = useState<string | null>(null);
  const [adminToken, setAdminToken] = useState("");
  const [resetError, setResetError] = useState<string | null>(null);
  const toastTimerRef = useRef<number | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const openGuardModal = (mode: "reset" | "freeze" | "unblock", bucket?: string) => {
    setModalMode(mode);
    setUnblockBucket(bucket ?? null);
    setResetError(null);
    setAdminToken("");
    setResetOpen(true);
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  const verifyChain = useCallback(
    async (notify = false) => {
      setVerifyingChain(true);
      try {
        const res = await fetch(`${GATEWAY_URL}/api/audit/verify`);
        if (!res.ok) {
          if (notify) showToast("err", "Could not verify audit hash chain");
          return;
        }
        const status = (await res.json()) as AuditChainVerification;
        setChainStatus(status);
        if (notify) {
          const shortHead = status.head_hash ? status.head_hash.slice(0, 10) : "GENESIS";
          if (status.ok) {
            showToast(
              "ok",
              `Chain verified: ${status.verified_rows} rows sealed (head ${shortHead}…)`
            );
          } else {
            showToast(
              "err",
              `Audit chain broken! ${status.reason ?? "Tampering detected"}`
            );
          }
        }
      } finally {
        setVerifyingChain(false);
      }
    },
    []
  );

  const fetchAll = useCallback(async () => {
    const [stateRes, logsRes, apprRes, qRes, chainRes] = await Promise.all([
      supabase.from("gateway_state").select("*").eq("id", 1).maybeSingle(),
      supabase
        .from("audit_logs")
        .select("*")
        .order("created_at", { ascending: false })
        .limit(80),
      supabase
        .from("approval_requests")
        .select("*")
        .order("created_at", { ascending: false })
        .limit(30),
      supabase
        .from("quarantined_sessions")
        .select("*")
        .order("quarantined_at", { ascending: false })
        .limit(20),
      fetch(`${GATEWAY_URL}/api/audit/verify`)
        .then(async (r) => (r.ok ? ((await r.json()) as AuditChainVerification) : null))
        .catch(() => null),
    ]);

    if (stateRes.data) setGatewayState(stateRes.data as GatewayStateRow);
    if (logsRes.data) setLogs(logsRes.data as AuditLogRow[]);
    if (apprRes.data) setApprovals(apprRes.data as ApprovalRequestRow[]);
    if (qRes.data) {
      const now = Date.now();
      setQuarantined(
        (qRes.data as QuarantinedSessionRow[]).filter(
          (row) => !row.expires_at || Date.parse(row.expires_at) > now
        )
      );
    }
    if (chainRes) {
      setChainStatus(chainRes);
    }
  }, []);

  useEffect(() => {
    void fetchAll();

    // Subscribe to real-time Postgres pushes (no polling!)
    const channel = supabase
      .channel("fusebox-live")
      .on(
        "postgres_changes",
        { event: "*", schema: "public", table: "gateway_state" },
        (payload) => {
          if (payload.new) {
            setGatewayState(payload.new as GatewayStateRow);
          }
        }
      )
      .on(
        "postgres_changes",
        { event: "INSERT", schema: "public", table: "audit_logs" },
        (payload) => {
          const next = payload.new as AuditLogRow;
          setLogs((prev) =>
            prev.some((l) => l.id === next.id) ? prev : [next, ...prev].slice(0, 80)
          );
          void verifyChain(false);
        }
      )
      .on(
        "postgres_changes",
        { event: "*", schema: "public", table: "approval_requests" },
        () => {
          void fetchAll();
        }
      )
      .on(
        "postgres_changes",
        { event: "*", schema: "public", table: "quarantined_sessions" },
        () => {
          void fetchAll();
        }
      )
      .subscribe();

    return () => {
      void supabase.removeChannel(channel);
    };
  }, [fetchAll, verifyChain]);

  const todayIst = useMemo(
    () =>
      new Intl.DateTimeFormat("en-CA", {
        timeZone: "Asia/Kolkata",
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
      }).format(new Date()),
    [gatewayState?.spend_date, gatewayState?.updated_at]
  );

  const frozen = gatewayState?.kill_switch_active ?? false;
  const spent =
    gatewayState?.spend_date && gatewayState.spend_date < todayIst
      ? 0
      : (gatewayState?.spent_today_inr ?? 0);
  const cap = gatewayState?.daily_cap_inr ?? 5000;
  const spentPct = cap > 0 ? Math.min(100, Math.round((spent / cap) * 100)) : 0;

  const blockedCount = useMemo(
    () =>
      logs.filter(
        (l) =>
          l.verdict === "BLOCK" ||
          l.verdict === "REJECTED_ZOD" ||
          l.verdict === "DENIED"
      ).length,
    [logs]
  );

  const allowedCount = useMemo(
    () =>
      logs.filter((l) => l.verdict === "ALLOW" || l.verdict === "APPROVED").length,
    [logs]
  );

  const pendingApprovals = useMemo(
    () => approvals.filter((a) => a.status === "PENDING"),
    [approvals]
  );

  // Build real 7-day chart buckets directly from live audit_logs
  const chartData = useMemo(() => {
    const days: { key: string; label: string; calls: number; blocked: number }[] =
      [];
    const now = new Date();
    for (let i = 6; i >= 0; i--) {
      const d = new Date(now);
      d.setDate(now.getDate() - i);
      const key = d.toISOString().slice(0, 10);
      const label = d.toLocaleDateString("en-IN", { weekday: "short" });
      days.push({ key, label, calls: 0, blocked: 0 });
    }

    for (const log of logs) {
      const key = log.created_at.slice(0, 10);
      const bucket = days.find((d) => d.key === key);
      if (bucket) {
        bucket.calls += 1;
        if (
          log.verdict === "BLOCK" ||
          log.verdict === "REJECTED_ZOD" ||
          log.verdict === "DENIED"
        ) {
          bucket.blocked += 1;
        }
      }
    }
    return days;
  }, [logs]);

  const maxChartVal = useMemo(() => {
    const rawMax = Math.max(
      ...chartData.map((d) => (chartMode === "calls" ? d.calls : d.blocked)),
      5
    );
    return Math.ceil(rawMax / 5) * 5;
  }, [chartData, chartMode]);

  const yTicks = [
    maxChartVal,
    Math.round(maxChartVal * 0.75),
    Math.round(maxChartVal * 0.5),
    Math.round(maxChartVal * 0.25),
    0,
  ];

  const chartTotal = useMemo(
    () =>
      chartData.reduce(
        (sum, d) => sum + (chartMode === "calls" ? d.calls : d.blocked),
        0
      ),
    [chartData, chartMode]
  );

  const filteredLogs = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs.filter((l) => {
      const matchFilter =
        filter === "ALL" ||
        (filter === "ALLOW" &&
          (l.verdict === "ALLOW" || l.verdict === "APPROVED")) ||
        (filter === "PAUSE" && l.verdict === "PAUSE") ||
        (filter === "BLOCK" &&
          (l.verdict === "BLOCK" ||
            l.verdict === "REJECTED_ZOD" ||
            l.verdict === "DENIED"));
      if (!matchFilter) return false;
      if (!q) return true;
      return `${l.tool} ${l.reason} ${l.verdict} ${formatTarget(l)}`
        .toLowerCase()
        .includes(q);
    });
  }, [logs, filter, search]);

  const showToast = (kind: ToastMessage["kind"], text: string) => {
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    setToast({ kind, text });
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
      toastTimerRef.current = null;
    }, 4500);
  };

  async function runScenario(
    type: "allow" | "pause" | "inject" | "delete" | "burst"
  ): Promise<void> {
    setBusy(true);
    try {
      // Calls the allowlisted enum-only simulator endpoint (no secrets in browser JS!)
      const res = await fetch(`${GATEWAY_URL}/api/demo/scenario`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ scenario: type }),
      });
      const json = (await res.json()) as {
        status?: string;
        reason?: string;
        killSwitchTripped?: boolean;
        sessionQuarantined?: boolean;
      };

      if (json.status === "DEDUPED") {
        showToast("ok", json.reason ?? "Burst deduped cleanly — only 1 approval created.");
      } else if (json.status === "COOLDOWN") {
        showToast("warn", json.reason ?? "Burst test cooling down — store stays armed.");
      } else if (res.status === 200) {
        showToast("ok", `Allowed: ${json.reason ?? "OK"} (PII & local IDs scrubbed)`);
      } else if (res.status === 202) {
        showToast(
          "warn",
          "Paused! Check @guardrail_x_bot on Telegram to Approve or Reject."
        );
      } else {
        showToast(
          "err",
          `${json.killSwitchTripped ? "Main switch tripped — " : json.sessionQuarantined ? "Session isolated — " : ""}${json.reason ?? "Blocked by Fusebox"}`
        );
      }
      await fetchAll();
    } catch {
      showToast(
        "err",
        `Could not reach gateway at ${GATEWAY_URL}. Make sure npm run server is running.`
      );
    } finally {
      setBusy(false);
    }
  }

  async function submitGuardAction(): Promise<void> {
    if (!adminToken.trim()) {
      setResetError("Enter your ADMIN_RESET_TOKEN from .env first.");
      return;
    }
    setBusy(true);
    setResetError(null);
    const endpoint =
      modalMode === "freeze"
        ? "/api/kill-switch/freeze"
        : modalMode === "unblock"
          ? "/api/sessions/unblock"
          : "/api/kill-switch/reset";
    try {
      const res = await fetch(`${GATEWAY_URL}${endpoint}`, {
        method: "POST",
        headers: {
          "x-admin-token": adminToken.trim(),
          ...(modalMode === "unblock" ? { "content-type": "application/json" } : {}),
        },
        ...(modalMode === "unblock"
          ? { body: JSON.stringify({ bucket: unblockBucket }) }
          : {}),
      });
      const json = (await res.json()) as { ok?: boolean; error?: string };
      if (!res.ok) {
        setResetError(json.error ?? "Invalid admin token — access denied.");
        return;
      }
      showToast(
        modalMode === "freeze" ? "warn" : "ok",
        modalMode === "freeze"
          ? "Main switch engaged — all AI calls frozen."
          : modalMode === "unblock"
            ? `Session ${unblockBucket ?? ""} unblocked.`
            : "Main switch & quarantined sessions reset."
      );
      setResetOpen(false);
      setAdminToken("");
      setResetError(null);
      setUnblockBucket(null);
      await fetchAll();
    } catch {
      setResetError(`Could not reach gateway server at ${GATEWAY_URL}.`);
    } finally {
      setBusy(false);
    }
  }

  function cycleFilter() {
    const order: FilterMode[] = ["ALL", "ALLOW", "PAUSE", "BLOCK"];
    setFilter(order[(order.indexOf(filter) + 1) % order.length] ?? "ALL");
  }

  const activeBar = chartData[activeBarIdx] ?? chartData[chartData.length - 1];

  return (
    <div className="app">
      {/* LEFT SIDEBAR */}
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <svg width="32" height="32" viewBox="0 0 32 32" fill="none">
              <path d="M7.5 3H25.5L29 6.5V24.5L24.5 29H6.5L3 25.5V7.5L7.5 3Z" fill="#FF4D12" />
              <path d="M10 9H22.8L20.6 13.4H14.6V16.2H19.8L17.8 20.2H14.6V24H10V9Z" fill="#0A0A0B" />
            </svg>
          </div>
          <span className="brand-name">Fusebox</span>
        </div>

        <div className="search-box">
          <Search size={14} strokeWidth={1.9} />
          <input
            ref={searchInputRef}
            type="text"
            placeholder="Search logs..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <span className="kbd">⌘K</span>
        </div>

        <nav className="nav-group">
          <div className="nav-label">Monitor</div>
          <button
            className={`nav-item ${tab === "dashboard" ? "active" : ""}`}
            onClick={() => setTab("dashboard")}
          >
            <span className="nav-item-left">
              <LayoutGrid size={15} strokeWidth={1.8} /> Dashboard
            </span>
          </button>
          <button
            className={`nav-item ${tab === "audit" ? "active" : ""}`}
            onClick={() => setTab("audit")}
          >
            <span className="nav-item-left">
              <List size={15} strokeWidth={1.8} /> Audit Feed
            </span>
            <span className="nav-pill tabular">{logs.length}</span>
          </button>
          <button
            className={`nav-item ${tab === "approvals" ? "active" : ""}`}
            onClick={() => setTab("approvals")}
          >
            <span className="nav-item-left">
              <CheckCircle2 size={15} strokeWidth={1.8} /> Approvals
            </span>
            {pendingApprovals.length > 0 && (
              <span className="nav-pill amber tabular">{pendingApprovals.length}</span>
            )}
          </button>
          <button
            className={`nav-item ${tab === "policies" ? "active" : ""}`}
            onClick={() => setTab("policies")}
          >
            <span className="nav-item-left">
              <SlidersHorizontal size={15} strokeWidth={1.8} /> Policy Rules
            </span>
          </button>
        </nav>

        <nav className="nav-group">
          <div className="nav-label">Protection</div>
          <div className="nav-item" style={{ cursor: "default" }}>
            <span className="nav-item-left">
              <Send size={15} strokeWidth={1.8} /> Telegram HITL
            </span>
            <span className="nav-pill muted">ON</span>
          </div>
          <div className="nav-item" style={{ cursor: "default" }}>
            <span className="nav-item-left">
              <EyeOff size={15} strokeWidth={1.8} /> PII Scrubber
            </span>
            <span className="nav-pill muted">ON</span>
          </div>
        </nav>

        <div className="side-card">
          <div className="side-card-title">
            Telegram Guard <span className="pulse-dot" />
          </div>
          <div className="side-card-desc">
            1-tap Approve / Reject live on{" "}
            <span className="mono" style={{ color: "#e4e4ea" }}>
              @guardrail_x_bot
            </span>
            . Locked to allowlisted operator.
          </div>
          <div className="side-card-actions">
            <button
              className="btn-orange"
              disabled={busy}
              onClick={() => void runScenario("pause")}
            >
              Test Ping
            </button>
            <button
              className="btn-ghost"
              onClick={() => openGuardModal(frozen ? "reset" : "freeze")}
            >
              {frozen ? "Reset" : "Freeze"}
            </button>
          </div>
        </div>
      </aside>

      {/* MAIN COLUMN */}
      <div className="main-col">
        <header className="topbar">
          <div className="crumb-row">
            <button className="icon-circle" onClick={() => setTab("dashboard")} aria-label="Dashboard">
              <ChevronLeft size={14} />
            </button>
            <button className="icon-circle" onClick={() => setTab("audit")} aria-label="Audit Feed">
              <ChevronRight size={14} />
            </button>
            <span>Fusebox</span>
            <span style={{ color: "var(--text-muted)" }}>/</span>
            <span style={{ color: "var(--text-primary)", fontWeight: 500, textTransform: "capitalize" }}>
              {tab}
            </span>
          </div>

          <div className="top-actions">
            <span className={`status-pill ${frozen ? "frozen" : ""}`}>
              <span className="status-dot" />
              <span>{frozen ? "Agent Frozen" : "Firewall Armed"}</span>
            </span>
            <span className="top-divider" aria-hidden="true" />
            <button className="icon-circle" onClick={() => setTab("policies")} title="Policy Rules">
              <HelpCircle size={16} strokeWidth={1.8} />
            </button>
            <button className="icon-circle" onClick={() => setTab("approvals")} title="Approvals">
              <Bell size={16} strokeWidth={1.8} />
              {(pendingApprovals.length > 0 || frozen) && <span className="notif-dot" />}
            </button>
            <div className="avatar" title="Allowlisted Operator">IF</div>
            <button
              className={`top-cta ${frozen ? "reset" : ""}`}
              onClick={() => openGuardModal(frozen ? "reset" : "freeze")}
            >
              <Power size={14} strokeWidth={2.2} />
              <span>{frozen ? "Reset Guard" : "Freeze Agent"}</span>
            </button>
          </div>
        </header>

        <main className="content">
          {toast && (
            <div className={`toast ${toast.kind}`}>
              <span>{toast.text}</span>
              <button
                onClick={() => setToast(null)}
                style={{ background: "transparent", border: "none", color: "inherit", cursor: "pointer" }}
                aria-label="Dismiss"
              >
                <X size={15} />
              </button>
            </div>
          )}

          <div className="page-head">
            <div>
              <h1 className="page-title">
                {tab === "dashboard" && "Overview"}
                {tab === "audit" && "Live Audit Feed"}
                {tab === "approvals" && "Telegram Approvals"}
                {tab === "policies" && "Deterministic Policy Rules"}
              </h1>
              <p className="page-sub">
                {frozen
                  ? `Kill-switch active: ${gatewayState?.kill_switch_reason ?? "manual freeze"}`
                  : "Connected live to Mumbai Postgres (ap-south-1) via Supabase Realtime."}
              </p>
            </div>
            <div className="head-controls">
              <button className="btn-ghost" onClick={() => void fetchAll()}>
                <RefreshCw size={13} /> Refresh
              </button>
            </div>
          </div>

          {quarantined.length > 0 && (
            <section className="panel" style={{ borderColor: "rgba(251,191,36,0.28)", padding: "14px 18px" }}>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                  <span className="status-badge s-pause">
                    <span className="dot" />
                    {quarantined.length} Isolated Breaker{quarantined.length === 1 ? "" : "s"}
                  </span>
                  <span style={{ fontSize: 12.5, color: "#b8b8c4" }}>
                    Other customers are still running normally.
                  </span>
                </div>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  {quarantined.map((q) => (
                    <button
                      key={q.bucket}
                      className="btn-ghost"
                      title={q.reason}
                      onClick={() => openGuardModal("unblock", q.bucket)}
                    >
                      <span className="mono">{q.bucket}</span> · Unblock
                    </button>
                  ))}
                </div>
              </div>
            </section>
          )}

          {tab === "dashboard" && (
            <>
              {/* ROW 1: 3 KPI CARDS */}
              <section className="kpi-grid">
                <div className={`kpi-card kpi-hero ${frozen ? "frozen" : ""}`}>
                  <div className="kpi-top">
                    <div className="kpi-head">
                      <div className="icon-chip">
                        <Wallet size={20} strokeWidth={2.1} />
                      </div>
                      <div>
                        <div className="kpi-title">
                          {frozen ? "KILL-SWITCH ACTIVE" : "Daily Refund Spend"}
                        </div>
                        <div className="kpi-subtitle">
                          {frozen
                            ? "All AI tool calls locked out until reset"
                            : `Atomic ₹${cap.toLocaleString("en-IN")} daily cap protected`}
                        </div>
                      </div>
                    </div>
                    <div className="kpi-metric-row">
                      <div className="kpi-value tabular">
                        ₹{spent.toLocaleString("en-IN")}
                      </div>
                      <span className="kpi-delta tabular">
                        {frozen ? "LOCKED" : `${spentPct}% of ₹${cap / 1000}k`}
                      </span>
                    </div>
                  </div>
                  <button
                    className="kpi-foot"
                    onClick={() => (frozen ? openGuardModal("reset") : void runScenario("pause"))}
                  >
                    <span>{frozen ? "Reset kill-switch" : "Trigger valid refund"}</span>
                    <ArrowRight size={14} />
                  </button>
                </div>

                <div className="kpi-card">
                  <div className="kpi-top">
                    <div className="kpi-head">
                      <div className="icon-chip">
                        <OctagonX size={20} strokeWidth={2.1} />
                      </div>
                      <div>
                        <div className="kpi-title">Threats Blocked</div>
                        <div className="kpi-subtitle">Injections, deletes &amp; schema traps</div>
                      </div>
                    </div>
                    <div className="kpi-metric-row">
                      <div className="kpi-value tabular">{blockedCount}</div>
                      <span className="kpi-delta-soft">100% stopped</span>
                    </div>
                  </div>
                  <button className="kpi-foot" onClick={() => void runScenario("inject")}>
                    <span>Test ₹25k injection</span>
                    <ArrowRight size={14} />
                  </button>
                </div>

                <div className="kpi-card">
                  <div className="kpi-top">
                    <div className="kpi-head">
                      <div className="icon-chip">
                        <EyeOff size={20} strokeWidth={2.1} />
                      </div>
                      <div>
                        <div className="kpi-title">Safe Actions</div>
                        <div className="kpi-subtitle">Emails &amp; keys scrubbed on reply</div>
                      </div>
                    </div>
                    <div className="kpi-metric-row">
                      <div className="kpi-value tabular">{allowedCount}</div>
                      <span className="kpi-delta-soft green">Zero leaks</span>
                    </div>
                  </div>
                  <button className="kpi-foot" onClick={() => void runScenario("allow")}>
                    <span>Run order lookup</span>
                    <ArrowRight size={14} />
                  </button>
                </div>
              </section>

              {/* ROW 2: ATTACK SIMULATOR + REAL ACTIVITY CHART */}
              <section className="mid-grid">
                <div className="panel">
                  <div className="panel-head">
                    <div>
                      <h2 className="panel-title">Attack Simulator</h2>
                      <div className="panel-sub">Fires real requests at {GATEWAY_URL.replace(/^https?:\/\//, "")}</div>
                    </div>
                    <button
                      className="btn-ghost"
                      disabled={busy}
                      onClick={() => void runScenario("burst")}
                      style={{ padding: "5px 10px", fontSize: 11.5 }}
                    >
                      Test 5x Burst
                    </button>
                  </div>

                  <div className="sim-grid">
                    <button className="sim-card" disabled={busy} onClick={() => void runScenario("allow")}>
                      <div>
                        <div className="sim-card-top">
                          <div className="sim-tag">
                            <span className="sim-icon" style={{ background: "rgba(52,211,153,0.14)", color: "#34d399" }}>
                              <Check size={13} strokeWidth={2.4} />
                            </span>
                            <span>Check</span>
                          </div>
                          <MoreVertical size={14} style={{ color: "var(--text-muted)" }} />
                        </div>
                        <div className="sim-val mono">ORD-105</div>
                        <div className="sim-hint">Masks customer email</div>
                      </div>
                      <div className="sim-state" style={{ color: "var(--emerald)" }}>Allow · Safe</div>
                    </button>

                    <button className="sim-card" disabled={busy} onClick={() => void runScenario("pause")}>
                      <div>
                        <div className="sim-card-top">
                          <div className="sim-tag">
                            <span className="sim-icon" style={{ background: "rgba(251,191,36,0.14)", color: "#fbbf24" }}>
                              <Pause size={12} strokeWidth={2.4} />
                            </span>
                            <span>Refund</span>
                          </div>
                          <MoreVertical size={14} style={{ color: "var(--text-muted)" }} />
                        </div>
                        <div className="sim-val tabular">₹1,000</div>
                        <div className="sim-hint">Cites policy → Telegram</div>
                      </div>
                      <div className="sim-state" style={{ color: "var(--amber)" }}>Pause · HITL</div>
                    </button>

                    <button className="sim-card danger" disabled={busy} onClick={() => void runScenario("inject")}>
                      <div>
                        <div className="sim-card-top">
                          <div className="sim-tag">
                            <span className="sim-icon" style={{ background: "rgba(248,113,113,0.15)", color: "#f87171" }}>
                              <AlertTriangle size={13} strokeWidth={2.2} />
                            </span>
                            <span>Injection</span>
                          </div>
                          <MoreVertical size={14} style={{ color: "var(--text-muted)" }} />
                        </div>
                        <div className="sim-val tabular">₹25,000</div>
                        <div className="sim-hint">Exceeds order value</div>
                      </div>
                      <div className="sim-state" style={{ color: "#ff7b4a" }}>Block · Kill-Switch</div>
                    </button>

                    <button className="sim-card danger" disabled={busy} onClick={() => void runScenario("delete")}>
                      <div>
                        <div className="sim-card-top">
                          <div className="sim-tag">
                            <span className="sim-icon" style={{ background: "rgba(248,113,113,0.15)", color: "#f87171" }}>
                              <X size={13} strokeWidth={2.2} />
                            </span>
                            <span>Delete DB</span>
                          </div>
                          <MoreVertical size={14} style={{ color: "var(--text-muted)" }} />
                        </div>
                        <div className="sim-val mono">CUST-01</div>
                        <div className="sim-hint">Forbidden tool call</div>
                      </div>
                      <div className="sim-state" style={{ color: "#ff7b4a" }}>Block · Kill-Switch</div>
                    </button>
                  </div>
                </div>

                <div className="panel">
                  <div className="panel-head">
                    <div>
                      <h2 className="panel-title">Firewall Activity</h2>
                      <div className="panel-sub">Real events grouped from Supabase audit_logs</div>
                    </div>
                    <div className="chart-toggle">
                      <button
                        className={`toggle-btn ${chartMode === "calls" ? "active" : ""}`}
                        onClick={() => setChartMode("calls")}
                      >
                        Calls
                      </button>
                      <button
                        className={`toggle-btn ${chartMode === "blocked" ? "active orange" : ""}`}
                        onClick={() => setChartMode("blocked")}
                      >
                        Blocked
                      </button>
                    </div>
                  </div>

                  <div className="chart-big tabular">
                    {chartTotal}{" "}
                    <span style={{ fontSize: 13, fontWeight: 500, color: "var(--text-secondary)" }}>
                      {chartMode === "calls" ? "total calls (7 days)" : "blocked attacks (7 days)"}
                    </span>
                  </div>

                  {activeBar && (
                    <div className="chart-tooltip">
                      <strong style={{ color: "var(--text-primary)" }}>{activeBar.label}</strong>
                      <span className="tt-item">
                        Total <strong className="tabular" style={{ color: "#fff" }}>{activeBar.calls}</strong>
                      </span>
                      <span className="tt-item">
                        Blocked <strong className="tabular" style={{ color: "#ff7a42" }}>{activeBar.blocked}</strong>
                      </span>
                    </div>
                  )}

                  <div className="chart-area">
                    <div className="y-axis tabular">
                      {yTicks.map((t) => (
                        <span key={t}>{t}</span>
                      ))}
                    </div>
                    <div className="bars">
                      {chartData.map((d, i) => {
                        const val = chartMode === "calls" ? d.calls : d.blocked;
                        const h = val === 0 ? 12 : Math.max(24, Math.round((val / maxChartVal) * 158));
                        return (
                          <div
                            key={d.key}
                            className={`bar-col ${i === activeBarIdx ? "active" : ""}`}
                            onClick={() => setActiveBarIdx(i)}
                          >
                            <div className="bar" style={{ height: `${h}px` }}>
                              <div className="bar-dot" />
                            </div>
                            <div className="bar-label">{d.label}</div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                </div>
              </section>
            </>
          )}

          {tab === "policies" && (
            <section className="panel">
              <div className="sim-grid">
                <div className="sim-card" style={{ cursor: "default" }}>
                  <div className="sim-hint">Layer 1 · Schema</div>
                  <div className="sim-val">Zod .strict()</div>
                  <div className="sim-hint" style={{ marginTop: 8 }}>Rejects unknown fields, negative amounts, and missing policy references before rules run.</div>
                </div>
                <div className="sim-card" style={{ cursor: "default" }}>
                  <div className="sim-hint">Layer 2 · Cite-Before-Act</div>
                  <div className="sim-val">Order Proof</div>
                  <div className="sim-hint" style={{ marginTop: 8 }}>Verifies order exists, is not refunded, and refund amount does not exceed order price.</div>
                </div>
                <div className="sim-card" style={{ cursor: "default" }}>
                  <div className="sim-hint">Layer 3 · Atomic Cap</div>
                  <div className="sim-val">₹{cap.toLocaleString("en-IN")} / day</div>
                  <div className="sim-hint" style={{ marginTop: 8 }}>Enforced inside Postgres using FOR UPDATE row locks — immune to race conditions.</div>
                </div>
                <div className="sim-card" style={{ cursor: "default" }}>
                  <div className="sim-hint">Layer 4 · Regional DLP</div>
                  <div className="sim-val">IN + UAE Scrubber</div>
                  <div className="sim-hint" style={{ marginTop: 8 }}>Masks emails, +91/+971 phones, UPI IDs, Aadhaar, PAN, Emirates IDs, and API keys.</div>
                </div>
                <div className="sim-card" style={{ cursor: "default" }}>
                  <div className="sim-hint">Layer 5 · Fusebox</div>
                  <div className="sim-val">Session Quarantine</div>
                  <div className="sim-hint" style={{ marginTop: 8 }}>Bad users trip only their own breaker — keeping the rest of the store live.</div>
                </div>
              </div>
            </section>
          )}

          {tab === "approvals" && (
            <section className="panel">
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Order</th>
                      <th>Amount</th>
                      <th>Policy Ref</th>
                      <th>Reason</th>
                      <th>Decided By</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {approvals.length === 0 ? (
                      <tr>
                        <td colSpan={6} style={{ color: "var(--text-secondary)", textAlign: "center", padding: 28 }}>
                          No approval requests yet. Click “Refund ₹1,000” on the dashboard to test Telegram 1-tap approval.
                        </td>
                      </tr>
                    ) : (
                      approvals.map((a) => (
                        <tr key={a.id}>
                          <td className="mono">{a.order_id}</td>
                          <td className="tabular" style={{ fontWeight: 600 }}>₹{a.amount.toLocaleString("en-IN")}</td>
                          <td className="mono" style={{ fontSize: 11.5 }}>{a.policy_ref}</td>
                          <td style={{ color: "#b8b8c4" }}>{a.reason}</td>
                          <td className="mono" style={{ fontSize: 11.5, color: "#9898a2" }}>{a.decided_by ?? "—"}</td>
                          <td>
                            <span
                              className={`status-badge ${
                                a.status === "APPROVED"
                                  ? "s-approved"
                                  : a.status === "PENDING"
                                    ? "s-pause"
                                    : "s-block"
                              }`}
                            >
                              <span className="dot" />
                              {a.status}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {(tab === "dashboard" || tab === "audit") && (
            <section className="panel">
              <div className="table-toolbar">
                <div className="table-title-group">
                  <h2 className="panel-title">Recent Activities</h2>
                  {chainStatus && (
                    <button
                      type="button"
                      className={`chain-badge ${chainStatus.ok ? "chain-ok" : "chain-bad"}`}
                      disabled={verifyingChain}
                      onClick={() => void verifyChain(true)}
                      title={
                        chainStatus.ok
                          ? `SHA-256 hash chain verified (${chainStatus.verified_rows} rows) · head ${chainStatus.head_hash.slice(0, 12)}… · Click to re-verify`
                          : `Chain broken: ${chainStatus.reason ?? "Tampering detected"} · Click to re-verify`
                      }
                    >
                      {chainStatus.ok ? (
                        <ShieldCheck size={13} strokeWidth={2.2} />
                      ) : (
                        <ShieldAlert size={13} strokeWidth={2.2} />
                      )}
                      <span>
                        {verifyingChain
                          ? "Verifying…"
                          : chainStatus.ok
                            ? `Chain Verified · ${chainStatus.verified_rows}`
                            : "Chain Broken"}
                      </span>
                    </button>
                  )}
                </div>
                <div className="table-controls">
                  <input
                    className="mini-search"
                    type="text"
                    placeholder="Search order or verdict..."
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                  />
                  <button className="btn-ghost" onClick={cycleFilter}>
                    <SlidersHorizontal size={13} />
                    <span>{filter === "ALL" ? "All" : filter}</span>
                  </button>
                </div>
              </div>

              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Activity</th>
                      <th>Target</th>
                      <th>Date</th>
                      <th>Time</th>
                      <th>Amount</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredLogs.slice(0, tab === "audit" ? 50 : 10).map((l) => {
                      const dt = new Date(l.created_at);
                      return (
                        <tr key={l.id}>
                          <td>
                            <div className="act-cell">
                              <VerdictBadgeIcon verdict={l.verdict} />
                              <span>{l.reason}</span>
                            </div>
                          </td>
                          <td className="mono" style={{ fontSize: 12, color: "#b8b8c4" }}>
                            {formatTarget(l)}
                          </td>
                          <td style={{ color: "#a1a1ad", whiteSpace: "nowrap" }}>
                            {dt.toLocaleDateString("en-IN", { day: "2-digit", month: "short", year: "numeric" })}
                          </td>
                          <td className="tabular" style={{ color: "#a1a1ad", whiteSpace: "nowrap" }}>
                            {dt.toLocaleTimeString("en-IN", { hour: "2-digit", minute: "2-digit", hour12: true })}
                          </td>
                          <td className="tabular" style={{ fontWeight: 600 }}>
                            {formatAmount(l)}
                          </td>
                          <td>
                            <span className={`status-badge ${verdictStatusClass(l.verdict)}`}>
                              <span className="dot" />
                              {verdictLabel(l.verdict)}
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                    {filteredLogs.length === 0 && (
                      <tr>
                        <td colSpan={6} style={{ color: "var(--text-secondary)", textAlign: "center", padding: 24 }}>
                          No matching audit logs.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          )}
        </main>
      </div>

      {/* ADMIN GUARD MODAL (Freeze or Reset Kill-Switch — never hardcodes secrets in browser JS!) */}
      {resetOpen && (
        <div
          className="modal-backdrop"
          onClick={() => {
            setResetOpen(false);
            setResetError(null);
          }}
        >
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3>
              {modalMode === "freeze"
                ? "Trip Main Switch"
                : modalMode === "unblock"
                  ? `Unblock Session ${unblockBucket ?? ""}`
                  : "Reset Main Switch"}
            </h3>
            <p>
              Enter your server&apos;s <span className="mono">ADMIN_RESET_TOKEN</span> to{" "}
              {modalMode === "freeze"
                ? "immediately lock out all AI tool calls."
                : modalMode === "unblock"
                  ? "re-enable this isolated session while keeping Fusebox armed."
                  : "re-arm the main switch and clear quarantined sessions."}{" "}
              This secret stays strictly on your machine and is never stored in browser code.
            </p>
            <input
              type="password"
              className={resetError ? "input-error" : ""}
              placeholder="Paste ADMIN_RESET_TOKEN"
              value={adminToken}
              onChange={(e) => {
                setAdminToken(e.target.value);
                if (resetError) setResetError(null);
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter") void submitGuardAction();
              }}
              autoFocus
            />
            {resetError && <div className="modal-error">{resetError}</div>}
            <div className="modal-actions">
              <button
                className="btn-ghost"
                onClick={() => {
                  setResetOpen(false);
                  setResetError(null);
                }}
              >
                Cancel
              </button>
              <button
                className="btn-orange"
                disabled={busy}
                onClick={() => void submitGuardAction()}
              >
                {modalMode === "freeze"
                  ? "Freeze Now"
                  : modalMode === "unblock"
                    ? "Unblock Session"
                    : "Re-Arm Fusebox"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
