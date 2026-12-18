import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Activity,
  ArrowUpRight,
  Bell,
  Cloud,
  Database,
  Download,
  Fingerprint,
  LayoutDashboard,
  LogOut,
  Play,
  Search,
  ShieldCheck,
  ShieldAlert,
  Trash2,
  UserCircle,
  X,
} from "lucide-react";

const API = (import.meta.env.VITE_API_URL || "/api").replace(/\/$/, "");
type Finding = {
  id: string;
  scan_id?: string;
  rule_id?: string;
  title: string;
  severity: string;
  service: string;
  resource_id: string;
  region: string;
  status: string;
  description: string;
  account_id: string;
  remediation: string;
  detected_at: string;
};
type Scan = { id: string; status: string; progress: number; stage: string; score: number | null; error: string | null; error_detail?: string | null; created_at: string; completed_at: string | null };
type Dashboard = {
  score: number;
  counts: Record<string, number>;
  active_accounts: number;
  last_scan: { id: string; status: string; progress: number; stage: string } | null;
  recent: Finding[];
  findings_by_service: Record<string, number>;
};
type Connection = {
  id: string;
  account_id: string;
  role_arn: string;
  region: string;
  status: string;
  last_error: string | null;
  last_verified_at: string | null;
  selected_regions: string[];
  selected_services: string[];
};
type UserProfile = {
  id: string;
  email: string;
  display_name: string;
  organization_id: string;
  organization_name: string;
  role: string;
  is_admin: boolean;
};
type Asset = {
  account_id: string;
  region: string;
  resource_type: string;
  resource_id: string;
  resource_arn: string | null;
  findings: number;
};
type AuditLog = {
  action: string;
  resource_type: string | null;
  created_at: string;
};
type Coverage = { service: string; region: string; status: string; resources_discovered: number; resources_scanned: number; findings_created: number; error_message: string | null };

const AWS_REGION_OPTIONS = [
  "us-east-1", "us-east-2", "us-west-1", "us-west-2",
  "af-south-1", "ap-east-1", "ap-south-1", "ap-south-2",
  "ap-northeast-1", "ap-northeast-2", "ap-northeast-3",
  "ap-southeast-1", "ap-southeast-2", "ap-southeast-3",
  "ca-central-1", "ca-west-1", "eu-central-1", "eu-central-2",
  "eu-west-1", "eu-west-2", "eu-west-3", "eu-north-1",
  "eu-south-1", "eu-south-2", "il-central-1", "me-central-1",
  "me-south-1", "sa-east-1",
];

const AWS_SERVICE_OPTIONS = [
  "ACM", "API Gateway", "Auto Scaling", "Backup", "CloudFront", "CloudTrail",
  "CloudWatch", "DynamoDB", "EBS", "EC2", "ECR", "ECS", "EKS", "ELB",
  "ElastiCache", "EventBridge", "Glue", "IAM", "KMS", "Kinesis", "Lambda",
  "OpenSearch", "RDS", "Redshift", "Route 53", "S3", "SNS", "SQS",
  "Step Functions", "VPC", "WAF",
];

async function api(path: string, options: RequestInit = {}) {
  const publicAuthEndpoint = path === "/auth/login" || path === "/auth/register";
  const requiresAuth = !publicAuthEndpoint && path !== "/health" && path !== "/ready";
  let response: Response;
  const storedToken = window["localStorage"].getItem("auth_token");
  const authToken = storedToken || "";
  if (requiresAuth && !authToken) {
    window["localStorage"].removeItem("auth_token");
    throw new Error("Your session is invalid. Please sign in again.");
  }
  try {
    response = await fetch(`${API}${path}`, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...(requiresAuth ? { Authorization: "Bearer " + authToken } : {}),
        ...options.headers,
      },
    });
  } catch {
    throw new Error(
      `CloudGuard API is unreachable at ${API}. Start the Flask backend on port 5000.`,
    );
  }
  const body = await response
    .json()
    .catch(() => ({
      error: { message: "The API returned an invalid response." },
    }));
  if (response.status === 401) {
    if (!path.startsWith("/auth/")) {
      window["localStorage"].removeItem("auth_token");
    }
    throw new Error(body.error?.message || "Your session has expired. Please sign in again.");
  }
  if (!response.ok) throw new Error(body.error?.message || "Request failed");
  return body.data;
}

function formatTimestamp(value: string) {
  const parsed = new Date(value.endsWith("Z") || /[+-]\d\d:\d\d$/.test(value) ? value : `${value}Z`);
  if (Number.isNaN(parsed.getTime())) return "Unknown time";
  return parsed.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function formatRelativeTimestamp(value: string) {
  const parsed = new Date(value.endsWith("Z") || /[+-]\d\d:\d\d$/.test(value) ? value : `${value}Z`);
  if (Number.isNaN(parsed.getTime())) return "Unknown time";
  const seconds = Math.round((parsed.getTime() - Date.now()) / 1000);
  const formatter = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
  const ranges: [Intl.RelativeTimeFormatUnit, number][] = [
    ["year", 31536000],
    ["month", 2592000],
    ["week", 60438],
    ["day", 86400],
    ["hour", 3600],
    ["minute", 60],
  ];
  for (const [unit, divisor] of ranges) {
    if (Math.abs(seconds) >= divisor) return formatter.format(Math.round(seconds / divisor), unit);
  }
  return "just now";
}

function App() {
  const [token, setToken] = useState(() => {
    const saved = window["localStorage"].getItem("auth_token");
    if (!saved) {
      return null;
    }
    // Accept any token that exists, don't validate format strictly
    return saved;
  });
  const [page, setPage] = useState("dashboard");
  const [dashboard, setDashboard] = useState<Dashboard | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [coverage, setCoverage] = useState<Coverage[]>([]);
  const [connections, setConnections] = useState<Connection[]>([]);
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [selectedAccount, setSelectedAccount] = useState("");
  const [selectedScan, setSelectedScan] = useState("");
  const [assets, setAssets] = useState<Asset[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [searchOpen, setSearchOpen] = useState(false);
  const [search, setSearch] = useState("");
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [message, setMessage] = useState("");
  const [showConnect, setShowConnect] = useState(false);
  const refresh = () => {
    const params = new URLSearchParams();
    if (search) params.set("search", search);
    if (selectedAccount) params.set("account_id", selectedAccount);
    if (selectedScan) params.set("scan_id", selectedScan);
    const query = params.toString() ? `?${params}` : "";
    const dashboardParams = new URLSearchParams();
    if (selectedAccount) dashboardParams.set("account_id", selectedAccount);
    if (selectedScan) dashboardParams.set("scan_id", selectedScan);
    const dashboardQuery = dashboardParams.toString() ? `?${dashboardParams.toString()}` : "";
    api(`/dashboard${dashboardQuery}`)
      .then(setDashboard)
      .catch((error) => {
        if (error.message !== "An internal error occurred") setMessage(error.message);
      });
    api(`/findings${query}`)
      .then(setFindings)
      .catch(() => undefined);
    api("/scans")
      .then((items: Scan[]) => {
        setScans(items);
        const running = items.find((item) => ["QUEUED", "RUNNING"].includes(item.status));
        if (running) {
          api(`/scans/${running.id}/continue`, { method: "POST" })
            .then((next) => setScans((current) => current.map((item) => item.id === next.id ? next : item)))
            .catch((error) => {
              if (error.message !== "An internal error occurred") setMessage(error.message);
            });
        }
      })
      .catch(() => undefined);
    api(`/coverage${selectedScan ? `?scan_id=${encodeURIComponent(selectedScan)}` : ""}`)
      .then(setCoverage)
      .catch(() => undefined);
    api("/aws-connections")
      .then(setConnections)
      .catch(() => undefined);
    api(`/assets${query}`)
      .then(setAssets)
      .catch(() => undefined);
    api("/audit-logs")
      .then(setAuditLogs)
      .catch(() => undefined);
    api("/auth/me")
      .then(setProfile)
      .catch(() => undefined);
  };
  useEffect(() => {
    if (token) refresh();
  }, [token]);
  useEffect(() => {
    if (!token) return;
    api("/auth/me")
      .then(() => undefined)
      .catch(() => setToken(null));
  }, []);
  useEffect(() => {
    if (token) refresh();
  }, [selectedAccount]);
  useEffect(() => {
    if (token) refresh();
  }, [selectedScan]);
  useEffect(() => {
    if (
      !token ||
      !dashboard?.last_scan ||
      !["QUEUED", "RUNNING"].includes(dashboard.last_scan.status)
    )
      return;
    const timer = window.setInterval(refresh, 2000);
    return () => window.clearInterval(timer);
  }, [token, dashboard?.last_scan?.status]);
  useEffect(() => {
    if (!selectedAccount && connections.length) {
      const connected = connections.find((connection) => connection.status === "CONNECTED");
      if (connected) setSelectedAccount(connected.account_id);
    }
  }, [connections, selectedAccount]);
  if (!token)
    return (
      <Auth
        onLogin={(value) => {
          window["localStorage"].setItem("auth_token", value);
          setToken(value);
        }}
      />
    );
  const startScan = async () => {
    const connected = connections.find((connection) =>
      connection.status === "CONNECTED" &&
      (!selectedAccount || connection.account_id === selectedAccount),
    );
    if (!connected) {
      setShowConnect(true);
      return;
    }
    try {
      await api("/scans", {
        method: "POST",
        body: JSON.stringify({ connection_id: connected.id }),
      });
      setMessage("Scan queued. Progress will update automatically.");
      refresh();
    } catch (error) {
      setMessage((error as Error).message);
    }
  };
  const deleteConnection = async (connection: Connection) => {
    if (!window.confirm(`Delete the connection for AWS account ${connection.account_id}?`)) return;
    try {
      await api(`/aws-connections/${connection.id}`, { method: "DELETE" });
      setMessage(`AWS account ${connection.account_id} disconnected.`);
      refresh();
    } catch (error) {
      setMessage((error as Error).message);
    }
  };

  return (
    <div className="app-shell">
      <aside>
        <div className="brand">
          <ShieldCheck size={22} /> CLOUDGUARD
        </div>
        <div className="org">SECURITY OPERATIONS</div>
        <nav>
          {[
            ["dashboard", LayoutDashboard, "Overview"],
            ["findings", ShieldAlert, "Findings"],
            ["scans", Activity, "Scanning"],
            ["assets", Database, "Assets"],
            ["connections", Cloud, "AWS connections"],
            ["profile", UserCircle, "Profile"],
          ].map(([id, Icon, label]) => (
            <button
              className={page === id ? "active" : ""}
              onClick={() => setPage(id as string)}
              key={id as string}
            >
              <Icon size={17} /> {label as string}
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="live">
            <span /> System operational
          </div>
          <button
            onClick={() => {
              window["localStorage"].removeItem("auth_token");
              setToken(null);
            }}
          >
            <LogOut size={16} /> Sign out
          </button>
        </div>
      </aside>
      <main>
        <header>
          <div>
            <div className="eyebrow">CLOUDGUARD / {page.toUpperCase()}</div>
            <h1>
              {page === "dashboard"
                ? "Security overview"
                : page === "findings"
                  ? "Findings"
                  : page === "scans"
                    ? "Scanning"
                  : page === "connections"
                    ? "AWS connections"
                    : page === "profile"
                      ? "Profile"
                      : page === "admin"
                        ? "Administration"
                        : "Assets"}
            </h1>
          </div>
          <div className="header-actions">
            {connections.length > 0 && (
              <select
                className="account-select"
                value={selectedAccount}
                onChange={(event) => setSelectedAccount(event.target.value)}
                aria-label="Selected AWS account"
              >
                <option value="">All AWS accounts</option>
                {connections.map((connection) => (
                  <option key={connection.id} value={connection.account_id}>
                    Account {connection.account_id}
                  </option>
                ))}
              </select>
            )}
            {scans.length > 0 && (
              <select
                className="account-select scan-select"
                value={selectedScan}
                onChange={(event) => setSelectedScan(event.target.value)}
                aria-label="Selected scan"
              >
                <option value="">Latest scan</option>
                {scans.map((scan) => (
                  <option key={scan.id} value={scan.id}>
                    Scan {scan.id.slice(0, 8)} · {scan.status}
                  </option>
                ))}
              </select>
            )}
            {searchOpen && (
              <input
                className="header-search"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === "Enter") {
                    refresh();
                  }
                }}
                placeholder="Search services, findings, assets"
                autoFocus
              />
            )}
            <button
              className="icon-button"
              title="Search findings"
              onClick={() => setSearchOpen(!searchOpen)}
            >
              <Search size={18} />
            </button>
            <button
              className="icon-button notification-button"
              title="Notifications"
              onClick={() => setNotificationsOpen(!notificationsOpen)}
            >
              <Bell size={18} />
              {auditLogs.length > 0 && <span>{auditLogs.length}</span>}
            </button>
            <button className="primary" onClick={startScan}>
              <Play size={15} fill="currentColor" /> Run scan
            </button>
          </div>
          {notificationsOpen && (
            <div className="notification-panel">
              <div className="notification-heading">
                <strong>Recent activity</strong>
                <button
                  className="notification-close"
                  title="Close notifications"
                  onClick={() => setNotificationsOpen(false)}
                >
                  <X size={15} />
                </button>
              </div>
              {auditLogs.length ? (
                auditLogs.slice(0, 6).map((log, index) => (
                  <small key={`${log.created_at}-${index}`}>
                    {log.action.replaceAll("_", " ")} ·{" "}
                    {formatRelativeTimestamp(log.created_at)}
                  </small>
                ))
              ) : (
                <small>No activity yet</small>
              )}
            </div>
          )}
        </header>
        {message && (
          <div className="notice" onClick={() => setMessage("")}>
            {message}
            <X size={16} />
          </div>
        )}
        {page === "dashboard" && (
          <>
            <DashboardView
              data={dashboard}
              onConnect={() => setShowConnect(true)}
              onViewScan={() => {
                setSelectedScan(selectedScan || dashboard?.last_scan?.id || "");
                setPage("scans");
              }}
            />
            <CoverageView coverage={coverage} />
          </>
        )}
        {page === "findings" && (
          <FindingsView
            findings={findings}
            scans={scans}
            selectedAccount={selectedAccount}
            selectedScan={selectedScan}
            onSelectScan={setSelectedScan}
            onStartScan={() => setPage("scans")}
            onRefresh={refresh}
            onMessage={setMessage}
          />
        )}
        {page === "scans" && (
          <ScanningView
            connections={connections}
            scans={scans}
            selectedAccount={selectedAccount}
            onSelectAccount={setSelectedAccount}
            selectedScan={selectedScan}
            onSelectScan={setSelectedScan}
          />
        )}
        {page === "connections" && (
          <Connections
            connections={connections}
            onConnect={() => setShowConnect(true)}
            onDelete={deleteConnection}
          />
        )}
        {page === "assets" && <AssetsView assets={assets} scans={scans} selectedScan={selectedScan} onSelectScan={setSelectedScan} />}
        {page === "profile" && (
          <ProfileView profile={profile} onUpdated={(next) => setProfile(next)} onMessage={setMessage} />
        )}
        {showConnect && (
          <ConnectModal
            close={() => setShowConnect(false)}
            onConnected={() => {
              setShowConnect(false);
              refresh();
            }}
          />
        )}
      </main>
    </div>
  );
}

function Auth({ onLogin }: { onLogin: (token: string) => void }) {
  const [register, setRegister] = useState(false);
  const [error, setError] = useState("");
  const [authOpen, setAuthOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError("");
    setSubmitting(true);
    const form = new FormData(event.currentTarget);
    const formData = Object.fromEntries(form);
    try {
      const data = await api(`/auth/${register ? "register" : "login"}`, {
        method: "POST",
        body: JSON.stringify(formData),
      });
      onLogin(data.token);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSubmitting(false);
    }
  };
  return (
    <div className="landing">
      <div className="landing-aurora aurora-one" />
      <div className="landing-aurora aurora-two" />
      <nav className="landing-nav">
        <button className="landing-brand" onClick={() => setAuthOpen(false)} aria-label="CloudGuard home">
          <span className="landing-brand-mark"><ShieldCheck size={18} /></span>
          <span>CLOUDGUARD</span>
        </button>
        <div className="landing-nav-links">
          <button onClick={() => document.getElementById("platform")?.scrollIntoView({ behavior: "smooth" })}>Platform</button>
          <button onClick={() => document.getElementById("coverage")?.scrollIntoView({ behavior: "smooth" })}>Coverage</button>
          <button onClick={() => document.getElementById("security")?.scrollIntoView({ behavior: "smooth" })}>Security</button>
        </div>
        <div className="landing-nav-actions">
          <button className="landing-login" onClick={() => { setRegister(false); setAuthOpen(true); }}>Sign in</button>
          <button className="landing-start" onClick={() => { setRegister(true); setAuthOpen(true); }}>
            Get started <ArrowUpRight size={15} />
          </button>
        </div>
      </nav>

      <main className="landing-main" id="platform">
        <section className="landing-hero">
          <motion.div
            className="landing-copy"
            initial={{ opacity: 0, y: 24 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.75, ease: [0.16, 1, 0.3, 1] }}
          >
            <div className="landing-kicker"><span /> AWS CLOUD SECURITY CONTROL PLANE</div>
            <h1>See every risk.<br /><em>Secure every account.</em></h1>
            <p>
              Discover exposure across AWS accounts, prioritize what matters,
              and turn cloud security findings into action from one executive workspace.
            </p>
            <div className="landing-ctas">
              <button className="landing-primary" onClick={() => { setRegister(true); setAuthOpen(true); }}>
                Start securing AWS <ArrowUpRight size={17} />
              </button>
              <button className="landing-secondary" onClick={() => document.getElementById("platform")?.scrollIntoView({ behavior: "smooth" })}>
                Explore the platform
              </button>
            </div>
            <div className="landing-proof">
              <span><ShieldCheck size={14} /> Read-only access</span>
              <span><Fingerprint size={14} /> External ID protection</span>
              <span><Cloud size={14} /> Cross-account STS</span>
            </div>
          </motion.div>

          <motion.div
            className="landing-visual"
            initial={{ opacity: 0, x: 32, scale: 0.96 }}
            animate={{ opacity: 1, x: 0, scale: 1 }}
            transition={{ duration: 1, delay: 0.12, ease: [0.16, 1, 0.3, 1] }}
          >
            <div className="visual-orbit orbit-one" />
            <div className="visual-orbit orbit-two" />
            <div className="security-console">
              <div className="console-top">
                <div className="console-brand"><ShieldCheck size={14} /> CloudGuard</div>
                <div className="console-status"><span /> Live posture</div>
              </div>
              <div className="console-grid">
                <div className="console-score">
                  <div className="console-label">SECURITY SCORE</div>
                  <motion.div
                    className="console-score-number"
                    initial={{ opacity: 0 }}
                    animate={{ opacity: 1 }}
                    transition={{ delay: 0.7 }}
                  >
                    84<span>/100</span>
                  </motion.div>
                  <div className="console-score-track"><motion.i initial={{ width: 0 }} animate={{ width: "84%" }} transition={{ duration: 1.2, delay: 0.7 }} /></div>
                </div>
                <div className="console-exposure">
                  <div className="console-label">EXPOSURE</div>
                  <div className="exposure-row"><span>Critical</span><b>2</b></div>
                  <div className="exposure-row"><span>High</span><b>7</b></div>
                  <div className="exposure-row"><span>Medium</span><b>14</b></div>
                </div>
              </div>
              <div className="console-findings">
                <div className="console-label">RECENT FINDINGS</div>
                {[
                  ["S3 public access", "HIGH", "us-east-1"],
                  ["Security group exposure", "CRITICAL", "eu-west-1"],
                  ["IAM MFA required", "MEDIUM", "ap-south-1"],
                ].map(([title, severity, region], index) => (
                  <motion.div
                    className="console-finding"
                    key={title}
                    initial={{ opacity: 0, x: 12 }}
                    animate={{ opacity: 1, x: 0 }}
                    transition={{ delay: 0.85 + index * 0.12 }}
                  >
                    <span className={`finding-dot ${severity.toLowerCase()}`} />
                    <div><strong>{title}</strong><small>{region}</small></div>
                    <b className={severity.toLowerCase()}>{severity}</b>
                  </motion.div>
                ))}
              </div>
            </div>
          </motion.div>
        </section>

        <section className="landing-trust" id="security">
          <span>BUILT FOR MODERN AWS TEAMS</span>
          <div><Cloud size={16} /> Cross-account visibility</div>
          <div><Activity size={16} /> Continuous posture</div>
          <div><ShieldCheck size={16} /> Least-privilege design</div>
          <div><Fingerprint size={16} /> Secure external ID</div>
        </section>

        <section className="landing-features" id="coverage">
          {[
            { icon: Cloud, number: "01", title: "Account intelligence", text: "Connect AWS accounts through a secure STS role and organize findings by account and region." },
            { icon: Database, number: "02", title: "Focused discovery", text: "Choose exact services and regions, from S3 exposure to IAM, EC2, networking and beyond." },
            { icon: ShieldAlert, number: "03", title: "Executive reporting", text: "Turn technical findings into prioritized evidence with professional downloadable PDF reports." },
          ].map(({ icon: Icon, number, title, text }, index) => (
            <motion.article
              key={title}
              initial={{ opacity: 0, y: 20 }}
              whileInView={{ opacity: 1, y: 0 }}
              viewport={{ once: true, amount: 0.35 }}
              transition={{ delay: index * 0.1 }}
            >
              <div className="feature-top"><span>{number}</span><Icon size={20} /></div>
              <h2>{title}</h2>
              <p>{text}</p>
              <button onClick={() => { setRegister(true); setAuthOpen(true); }}>Learn more <ArrowUpRight size={14} /></button>
            </motion.article>
          ))}
        </section>
      </main>

      <AnimatePresence>
        {authOpen && (
          <motion.div
            className="landing-auth-backdrop"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onMouseDown={(event) => {
              if (event.target === event.currentTarget) setAuthOpen(false);
            }}
          >
            <motion.div
              className="landing-auth-panel"
              initial={{ opacity: 0, x: 40, scale: 0.98 }}
              animate={{ opacity: 1, x: 0, scale: 1 }}
              exit={{ opacity: 0, x: 40, scale: 0.98 }}
              transition={{ duration: 0.35, ease: [0.16, 1, 0.3, 1] }}
            >
              <button className="landing-auth-close" onClick={() => setAuthOpen(false)} aria-label="Close"><X /></button>
              <div className="landing-auth-mark"><ShieldCheck size={22} /></div>
              <div className="eyebrow">SECURE WORKSPACE</div>
              <h2>{register ? "Create your workspace" : "Welcome back"}</h2>
              <p className="muted">{register ? "Begin monitoring your AWS security posture." : "Sign in to your security operations center."}</p>
              <form onSubmit={submit}>
                <label>Email<input name="email" type="email" required placeholder="you@company.com" /></label>
                <label>Password<input name="password" type="password" minLength={12} required placeholder="12+ characters" /></label>
                {register && <label>Organization<input name="organization_name" placeholder="Acme security" /></label>}
                {error && <div className="error">{error}</div>}
                <button className="landing-primary wide" disabled={submitting}>
                  {submitting ? "Please wait..." : register ? "Create account" : "Sign in"}
                  {!submitting && <ArrowUpRight size={16} />}
                </button>
              </form>
              <button className="landing-auth-switch" onClick={() => { setRegister(!register); setError(""); }}>
                {register ? "Already have an account? Sign in" : "New to CloudGuard? Create workspace"}
              </button>
            </motion.div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}
function DashboardView({
  data,
  onConnect,
  onViewScan,
}: {
  data: Dashboard | null;
  onConnect: () => void;
  onViewScan: () => void;
}) {
  if (!data)
    return <div className="loading">Loading security telemetry...</div>;
  const total = Object.values(data.counts).reduce((a, b) => a + b, 0);
  return (
    <>
      <section className="hero-grid">
        <div className="score-card">
          <div className="eyebrow">CURRENT SECURITY SCORE</div>
          <div className="score">
            {data.score}
            <span>/100</span>
          </div>
          <div className="score-line">
            <i style={{ width: `${data.score}%` }} />
          </div>
          <p>
            {data.last_scan
              ? `Last scan ${data.last_scan.status.toLowerCase()}`
              : "No scans yet"}
          </p>
          <small className="score-breakdown">
            {data.counts.CRITICAL || 0} critical · {data.counts.HIGH || 0} high · {data.counts.MEDIUM || 0} medium · {data.counts.LOW || 0} low
          </small>
        </div>
        <div className="scan-card">
          <div className="card-top">
            <span className="tag">
              <Activity size={13} /> {data.last_scan?.status || "READY"}
            </span>
            <span className="muted">{data.last_scan?.progress || 0}%</span>
          </div>
          <h2>{data.last_scan?.stage || "Connect your first AWS account"}</h2>
          <p>
            {data.last_scan
              ? "CloudGuard is monitoring the scan lifecycle."
              : "Deploy the least-privilege role to begin real discovery."}
          </p>
          <button className="outline" onClick={data.last_scan ? onViewScan : onConnect}>
            {data.last_scan ? "View scan details" : "Connect AWS"}{" "}
            <ArrowUpRight size={15} />
          </button>
        </div>
      </section>
      <div className="metric-grid">
        {[
          ["CRITICAL", "critical", ShieldAlert],
          ["HIGH", "high", ShieldAlert],
          ["MEDIUM", "medium", Activity],
          ["OPEN FINDINGS", "open", Fingerprint],
          ["AWS ACCOUNTS", "accounts", Cloud],
        ].map(([label, key, Icon]) => (
          <div className="metric" key={key as string}>
            <Icon size={17} />
            <span>{label as string}</span>
            <strong>
              {key === "open"
                ? total
                : key === "accounts"
                  ? data.active_accounts
                  : data.counts[(key as string).toUpperCase()] || 0}
            </strong>
          </div>
        ))}
      </div>
      <section className="content-grid">
        <div className="panel">
          <div className="panel-heading">
            <div>
              <div className="eyebrow">EXPOSURE MAP</div>
              <h2>Findings by service</h2>
            </div>
            <span className="muted">Open only</span>
          </div>
          {Object.keys(data.findings_by_service).length ? (
            Object.entries(data.findings_by_service).map(([service, count]) => (
              <div className="bar-row" key={service}>
                <span>{service}</span>
                <div>
                  <i style={{ width: `${Math.min(100, count * 16)}%` }} />
                </div>
                <b>{count}</b>
              </div>
            ))
          ) : (
            <div className="empty-small">
              No findings until a scan completes.
            </div>
          )}
        </div>
        <div className="panel">
          <div className="panel-heading">
            <div>
              <div className="eyebrow">RECENT SIGNALS</div>
              <h2>Critical attention</h2>
            </div>
            <ArrowUpRight size={16} />
          </div>
          {data.recent.length ? (
            data.recent.map((finding) => (
              <div className="finding-mini" key={finding.id}>
                <span
                  className={`severity ${finding.severity.toLowerCase()}`}
                />{" "}
                <div>
                  <strong>{finding.title}</strong>
                  <small>
                    {finding.service} / {finding.resource_id}
                  </small>
                </div>
              </div>
            ))
          ) : (
            <div className="empty-small">
              No scans yet. Your first real AWS result will appear here.
            </div>
          )}
        </div>
      </section>
    </>
  );
}
function CoverageView({ coverage }: { coverage: Coverage[] }) {
  if (!coverage.length) return null;
  const completed = coverage.filter((item) => item.status === "COMPLETED").length;
  return <section className="panel coverage-panel"><div className="panel-heading"><div><div className="eyebrow">SCAN COVERAGE</div><h2>{completed} of {coverage.length} direct scanners completed</h2></div><span className="muted">Regions are discovered before scanning</span></div><div className="coverage-grid">{coverage.map((item) => <div className="coverage-item" key={`${item.region}-${item.service}`}><strong>{item.service}</strong><small>{item.region} · {item.status} · {item.resources_scanned} resources</small></div>)}</div></section>;
}
function FindingsView({
  findings,
  scans,
  selectedAccount,
  selectedScan,
  onSelectScan,
  onStartScan,
  onRefresh,
  onMessage,
}: {
  findings: Finding[];
  scans: Scan[];
  selectedAccount: string;
  selectedScan: string;
  onSelectScan: (scanId: string) => void;
  onStartScan: () => void;
  onRefresh: () => void;
  onMessage: (message: string) => void;
}) {
  const latestScan = scans[0];
  const scanning = latestScan && ["QUEUED", "RUNNING"].includes(latestScan.status);
  const downloadReport = async () => {
    const reportParams = new URLSearchParams();
    if (selectedAccount) reportParams.set("account_id", selectedAccount);
    if (selectedScan) reportParams.set("scan_id", selectedScan);
    const reportQuery = reportParams.toString() ? `?${reportParams.toString()}` : "";
    const token = window["localStorage"].getItem("auth_token") || "";
    try {
      const response = await fetch(`${API}/findings/report.pdf${reportQuery}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!response.ok) throw new Error("The PDF report could not be generated.");
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `cloudguard-findings-${selectedScan || selectedAccount || "all"}.pdf`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (error) {
      onMessage((error as Error).message);
    }
  };
  const updateStatus = async (finding: Finding, status: string) => {
    try {
      await api(`/findings/${finding.id}`, {
        method: "PATCH",
        body: JSON.stringify({ status }),
      });
      onMessage(`Finding marked ${status.toLowerCase()}.`);
      onRefresh();
    } catch (error) {
      onMessage((error as Error).message);
    }
  };
  return (
    <section className="panel findings-panel">
      {latestScan && (
        <div className={`scan-progress ${scanning ? "active" : ""}`}>
          <div className="scan-progress-heading">
            <div>
              <div className="eyebrow">LIVE SCAN {latestScan.id.slice(0, 8)}</div>
              <strong>{scanning ? latestScan.stage : `Last scan ${latestScan.status.toLowerCase()}`}</strong>
            </div>
            <span>{latestScan.progress}%</span>
          </div>
          <div className="progress-track"><i style={{ width: `${latestScan.progress}%` }} /></div>
          {scanning && <small>Live AWS results will replace the previous finding state when this scan completes.</small>}
          {latestScan.status === "FAILED" && <small className="scan-error">{latestScan.error_detail || "This scan did not produce new findings. Check customer role permissions."}</small>}
        </div>
      )}
      <div className="panel-heading">
        <div>
          <div className="eyebrow">DETECTION STREAM</div>
          <h2>{findings.length} finding{findings.length === 1 ? "" : "s"}</h2>
          {selectedAccount && <small className="account-context">AWS account {selectedAccount}</small>}
        </div>
        <div className="findings-actions">
          <select
            className="account-select scan-select"
            value={selectedScan}
            onChange={(event) => onSelectScan(event.target.value)}
            aria-label="Findings scan"
          >
            <option value="">All completed scans</option>
            {scans.map((scan) => (
              <option key={scan.id} value={scan.id}>
                Scan {scan.id.slice(0, 8)} · {scan.status}
              </option>
            ))}
          </select>
          <button className="outline" onClick={onStartScan}>
            Configure scan <ArrowUpRight size={14} />
          </button>
          <button className="primary" onClick={downloadReport}>
            <Download size={14} /> Download PDF
          </button>
        </div>
      </div>
      {findings.length ? (
        <div className="finding-list">
          {findings.map((f) => (
            <article className="finding-card" key={f.id}>
              <div className="finding-card-heading">
                <div>
                  <div className="finding-rule">{f.rule_id || "Rule"} · {f.service}</div>
                  <h3>{f.title}</h3>
                </div>
                <span className={`severity-pill ${f.severity.toLowerCase()}`}>{f.severity}</span>
              </div>
              <p className="finding-description">{f.description}</p>
              <div className="finding-meta">
                <span><b>Account</b>{f.account_id}</span>
                <span><b>Region</b>{f.region || "Global"}</span>
                <span><b>Resource</b>{f.resource_id}</span>
                <span><b>Detected</b>{formatTimestamp(f.detected_at)}</span>
              </div>
              <div className="finding-footer">
                <span className={`finding-status ${f.status.toLowerCase()}`}>{f.status}</span>
                <div className="finding-controls">
                  {f.status !== "ACKNOWLEDGED" && (
                    <button className="outline" onClick={() => updateStatus(f, "ACKNOWLEDGED")}>Acknowledge</button>
                  )}
                  {f.status !== "RESOLVED" && (
                    <button className="primary" onClick={() => updateStatus(f, "RESOLVED")}>Resolve</button>
                  )}
                </div>
              </div>
            </article>
          ))}
        </div>
      ) : (
        <div className="empty">
          <ShieldCheck size={32} />
          <h2>No findings yet</h2>
          <p>
            Connect an AWS account and run a scan to populate this view from
            live AWS APIs.
          </p>
        </div>
      )}
    </section>
  );
}
function ScanningView({
  connections,
  scans,
  selectedAccount,
  onSelectAccount,
  selectedScan,
  onSelectScan,
}: {
  connections: Connection[];
  scans: Scan[];
  selectedAccount: string;
  onSelectAccount: (account: string) => void;
  selectedScan: string;
  onSelectScan: (scanId: string) => void;
}) {
  const [regions, setRegions] = useState<string[]>([]);
  const [services, setServices] = useState<string[]>([]);
  const [chosenRegions, setChosenRegions] = useState<string[]>([]);
  const [chosenServices, setChosenServices] = useState<string[]>([]);
  const selectedConnection = connections.find(
    (connection) => connection.account_id === selectedAccount && connection.status === "CONNECTED",
  );

  useEffect(() => {
    api("/aws/options").then((options: { regions: string[]; services: string[] }) => {
      setRegions(options.regions);
      setServices(options.services);
    }).catch(() => {
      setRegions(AWS_REGION_OPTIONS);
      setServices(AWS_SERVICE_OPTIONS);
    });
  }, []);

  useEffect(() => {
    if (selectedConnection) {
      setChosenRegions(selectedConnection.selected_regions || [selectedConnection.region]);
      setChosenServices(selectedConnection.selected_services || []);
    }
  }, [selectedConnection?.id]);

  const toggle = (
    value: string,
    values: string[],
    setter: (values: string[]) => void,
  ) => setter(values.includes(value) ? values.filter((item) => item !== value) : [...values, value]);

  const queueScan = async () => {
    if (!selectedConnection) return;
    await api("/scans", {
      method: "POST",
      body: JSON.stringify({
        connection_id: selectedConnection.id,
        selected_regions: chosenRegions,
        selected_services: chosenServices,
      }),
    }).catch((error) => window.alert(error.message));
  };

  return (
    <div className="scanning-layout">
      <section className="panel">
        <div className="panel-heading">
          <div>
            <div className="eyebrow">SCAN CONFIGURATION</div>
            <h2>Choose account, regions and services</h2>
          </div>
        </div>
        <label>
          AWS account
          <select value={selectedAccount} onChange={(event) => onSelectAccount(event.target.value)}>
            <option value="">Select an account</option>
            {connections.filter((item) => item.status === "CONNECTED").map((connection) => (
              <option key={connection.id} value={connection.account_id}>
                {connection.account_id} · {connection.region}
              </option>
            ))}
          </select>
        </label>
        {!selectedConnection ? (
          <div className="empty-small">Connect and verify an AWS account before configuring a scan.</div>
        ) : (
          <>
            <div className="scope-section">
              <div className="scope-heading">
                <div>
                  <div className="eyebrow">REGIONS</div>
                  <strong>{chosenRegions.length} selected</strong>
                </div>
                <button className="text-button" onClick={() => setChosenRegions(chosenRegions.length === regions.length ? [] : regions)}>
                  {chosenRegions.length === regions.length ? "Clear all" : "Select all"}
                </button>
              </div>
              <div className="checkbox-grid">
                {regions.map((region) => (
                  <label className="checkbox-option" key={region}>
                    <input type="checkbox" checked={chosenRegions.includes(region)} onChange={() => toggle(region, chosenRegions, setChosenRegions)} />
                    <span>{region}</span>
                  </label>
                ))}
              </div>
            </div>
            <div className="scope-section">
              <div className="scope-heading">
                <div>
                  <div className="eyebrow">AWS SERVICES</div>
                  <strong>{chosenServices.length} selected</strong>
                </div>
                <button className="text-button" onClick={() => setChosenServices(chosenServices.length === services.length ? [] : services)}>
                  {chosenServices.length === services.length ? "Clear all" : "Select all"}
                </button>
              </div>
              <div className="checkbox-grid">
                {services.map((service) => (
                  <label className="checkbox-option" key={service}>
                    <input type="checkbox" checked={chosenServices.includes(service)} onChange={() => toggle(service, chosenServices, setChosenServices)} />
                    <span>{service}</span>
                  </label>
                ))}
              </div>
            </div>
            <button
              className="primary wide"
              disabled={!chosenRegions.length || !chosenServices.length}
              onClick={queueScan}
            >
              <Play size={15} fill="currentColor" /> Run focused scan
            </button>
          </>
        )}
      </section>
      <section className="panel scan-history">
        <div className="panel-heading">
          <div><div className="eyebrow">SCAN HISTORY</div><h2>Recent runs</h2></div>
        </div>
        {selectedScan && (
          <div className="scan-detail-summary">
            <div>
              <div className="eyebrow">SELECTED SCAN</div>
              <strong>{selectedScan}</strong>
            </div>
            <button
              type="button"
              className="outline"
              onClick={() => {
                const params = selectedAccount ? `?account_id=${encodeURIComponent(selectedAccount)}&scan_id=${encodeURIComponent(selectedScan)}` : `?scan_id=${encodeURIComponent(selectedScan)}`;
                const token = window["localStorage"].getItem("auth_token") || "";
                fetch(`${API}/findings/report.pdf${params}`, { headers: { Authorization: `Bearer ${token}` } })
                  .then(async (response) => {
                    if (!response.ok) throw new Error("The PDF report could not be generated.");
                    const blob = await response.blob();
                    const url = URL.createObjectURL(blob);
                    const link = document.createElement("a");
                    link.href = url;
                    link.download = `cloudguard-scan-${selectedScan}.pdf`;
                    link.click();
                    URL.revokeObjectURL(url);
                  })
                  .catch((error) => window.alert(error.message));
              }}
            >
              <Download size={14} /> PDF report
            </button>
          </div>
        )}
        {scans.length ? scans.map((scan) => (
          <button
            type="button"
            className={`scan-history-row ${selectedScan === scan.id ? "selected" : ""}`}
            key={scan.id}
            onClick={() => onSelectScan(scan.id)}
          >
            <div>
              <strong>{scan.status}</strong>
              <small>{scan.stage}</small>
            </div>
            <span>{scan.progress}%</span>
            <small>{formatTimestamp(scan.created_at)}</small>
          </button>
        )) : <div className="empty-small">No scans have been run.</div>}
      </section>
    </div>
  );
}

function ProfileView({
  profile,
  onUpdated,
  onMessage,
}: {
  profile: UserProfile | null;
  onUpdated: (profile: UserProfile) => void;
  onMessage: (message: string) => void;
}) {
  const [displayName, setDisplayName] = useState(profile?.display_name || "");
  const [organizationName, setOrganizationName] = useState(profile?.organization_name || "");

  useEffect(() => {
    setDisplayName(profile?.display_name || "");
    setOrganizationName(profile?.organization_name || "");
  }, [profile]);

  const save = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    try {
      const next = await api("/auth/me", {
        method: "PATCH",
        body: JSON.stringify({ display_name: displayName, organization_name: organizationName }),
      });
      onUpdated(next);
      onMessage("Profile updated.");
    } catch (error) {
      onMessage((error as Error).message);
    }
  };

  return (
    <section className="panel profile-panel">
      <div className="profile-identity">
        <div className="profile-avatar">{(profile?.display_name || "U").slice(0, 1).toUpperCase()}</div>
        <div><div className="eyebrow">{profile?.role || "MEMBER"}</div><h2>{profile?.display_name || "User"}</h2><small>{profile?.email}</small></div>
      </div>
      <form onSubmit={save}>
        <label>Display name<input value={displayName} onChange={(event) => setDisplayName(event.target.value)} /></label>
        <label>Organization<input value={organizationName} onChange={(event) => setOrganizationName(event.target.value)} /></label>
        <button className="primary">Save profile</button>
      </form>
    </section>
  );
}

function AssetsView({
  assets,
  scans,
  selectedScan,
  onSelectScan,
}: {
  assets: Asset[];
  scans: Scan[];
  selectedScan: string;
  onSelectScan: (scanId: string) => void;
}) {
  return (
    <section className="panel findings-panel">
      <div className="panel-heading">
        <div>
          <div className="eyebrow">DISCOVERED RESOURCES</div>
          <h2>
            {assets.length} asset{assets.length === 1 ? "" : "s"}
          </h2>
        </div>
        <span className="muted">From latest scans</span>
        <select
          className="account-select scan-select"
          value={selectedScan}
          onChange={(event) => onSelectScan(event.target.value)}
          aria-label="Assets scan"
        >
          <option value="">All completed scans</option>
          {scans.map((scan) => (
            <option key={scan.id} value={scan.id}>
              Scan {scan.id.slice(0, 8)} · {scan.status}
            </option>
          ))}
        </select>
      </div>
      {assets.length ? (
        <div className="table">
          {assets.map((asset) => (
            <div
              className="table-row"
              key={`${asset.account_id}-${asset.region}-${asset.resource_type}-${asset.resource_id}`}
            >
              <Database size={18} />
              <div>
                <strong>{asset.resource_id}</strong>
                <small>
                  {asset.resource_type} · Account {asset.account_id} ·{" "}
                  {asset.region}
                </small>
              </div>
              <b className={asset.findings ? "text-high" : "text-low"}>
                {asset.findings} finding{asset.findings === 1 ? "" : "s"}
              </b>
            </div>
          ))}
        </div>
      ) : (
        <div className="empty-small">
          Run a scan to discover resources in a connected AWS account.
        </div>
      )}
    </section>
  );
}

function Connections({
  connections,
  onConnect,
  onDelete,
}: {
  connections: Connection[];
  onConnect: () => void;
  onDelete: (connection: Connection) => void;
}) {
  return connections.length ? (
    <section className="panel findings-panel">
      <div className="panel-heading">
        <div>
          <div className="eyebrow">TRUSTED ACCOUNTS</div>
          <h2>
            {connections.length} AWS account
            {connections.length === 1 ? "" : "s"}
          </h2>
        </div>
        <button className="primary" onClick={onConnect}>
          Add AWS account <ArrowUpRight size={15} />
        </button>
      </div>
      <div className="table">
        {connections.map((connection) => (
          <div className="table-row" key={connection.id}>
            <Cloud size={18} />
            <div>
              <strong>Account {connection.account_id}</strong>
              <small>
                {connection.role_arn || "Role ARN not submitted"} ·{" "}
                {connection.region}
              </small>
            </div>
            <b
              className={
                connection.status === "CONNECTED" ? "text-low" : "text-high"
              }
            >
              {connection.status}
            </b>
            <span className="muted">
              {connection.last_verified_at
                ? `Verified ${new Date(connection.last_verified_at).toLocaleString()}`
                : connection.last_error || "Awaiting role deployment"}
            </span>
            <button
              className="icon-button connection-delete"
              title={`Delete account ${connection.account_id}`}
              onClick={() => onDelete(connection)}
            >
              <Trash2 size={16} />
            </button>
          </div>
        ))}
      </div>
    </section>
  ) : (
    <section className="panel empty">
      <Cloud size={32} />
      <h2>Connect AWS</h2>
      <p>
        CloudGuard uses STS AssumeRole and an external ID. Customer credentials
        never enter this application.
      </p>
      <button className="primary" onClick={onConnect}>
        Add AWS account <ArrowUpRight size={15} />
      </button>
    </section>
  );
}
function ConnectModal({
  close,
  onConnected,
}: {
  close: () => void;
  onConnected: () => void;
}) {
  const [step, setStep] = useState<"account" | "verify">("account");
  const [packageData, setPackageData] = useState<{
    connection_id: string;
    external_id: string;
    template: string;
    selected_regions?: string[];
  } | null>(null);
  const [error, setError] = useState("");
  const [regionOptions, setRegionOptions] = useState<string[]>(AWS_REGION_OPTIONS);
  const [serviceOptions, setServiceOptions] = useState<string[]>(AWS_SERVICE_OPTIONS);
  const [selectedRegions, setSelectedRegions] = useState<string[]>(["us-east-1"]);
  const [selectedServices, setSelectedServices] = useState<string[]>([]);
  useEffect(() => {
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    api("/aws/options").then((options: { regions: string[]; services: string[] }) => {
      setRegionOptions(options.regions);
      setServiceOptions(options.services);
    }).catch(() => {
      setRegionOptions(AWS_REGION_OPTIONS);
      setServiceOptions(AWS_SERVICE_OPTIONS);
    });
    return () => {
      document.body.style.overflow = previousOverflow;
    };
  }, []);
  const prepare = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    try {
      const data = await api("/aws-connections/prepare", {
        method: "POST",
        body: JSON.stringify({
          ...Object.fromEntries(new FormData(event.currentTarget)),
          region: selectedRegions[0] || "us-east-1",
          selected_regions: selectedRegions,
          selected_services: selectedServices,
        }),
      });
      setPackageData(data);
      setStep("verify");
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const verify = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    try {
      const form = Object.fromEntries(new FormData(event.currentTarget));
      await api("/aws-connections/verify", {
        method: "POST",
        body: JSON.stringify({
          ...form,
          connection_id: packageData?.connection_id,
        }),
      });
      onConnected();
    } catch (e) {
      setError((e as Error).message);
    }
  };
  const download = () => {
    if (!packageData) return;
    const blob = new Blob([packageData.template], { type: "text/yaml" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "cloudguard-role.yaml";
    link.click();
    URL.revokeObjectURL(url);
  };
  return (
    <div className="modal-backdrop">
      <div className="modal">
        <button className="close" onClick={close}>
          <X />
        </button>
        <div className="eyebrow">
          CROSS-ACCOUNT TRUST / 0{step === "account" ? 1 : 2}
        </div>
        <h2>
          {step === "account"
            ? "Prepare AWS connection"
            : "Verify the deployed role"}
        </h2>
        {step === "account" ? (
          <>
            <p className="muted">
              Enter the account ID first. CloudGuard will generate a
              cryptographically random external ID and a least-privilege
              CloudFormation package.
            </p>
            <form onSubmit={prepare}>
              <label>
                Account ID
                <input
                  name="account_id"
                  required
                  pattern="[0-9]{12}"
                  placeholder="000000000000"
                />
              </label>
              <div className="connection-scopes">
              <div className="scope-section compact">
                <div className="scope-heading">
                  <div><div className="eyebrow">REGIONS</div><strong>{selectedRegions.length} selected</strong></div>
                  <button type="button" className="text-button" onClick={() => setSelectedRegions(selectedRegions.length === regionOptions.length ? [] : regionOptions)}>
                    {selectedRegions.length === regionOptions.length ? "Clear all" : "Select all"}
                  </button>
                </div>
                <div className="checkbox-grid">
                  {regionOptions.map((region) => (
                    <label className="checkbox-option" key={region}>
                      <input type="checkbox" checked={selectedRegions.includes(region)} onChange={() => setSelectedRegions((items) => items.includes(region) ? items.filter((item) => item !== region) : [...items, region])} />
                      <span>{region}</span>
                    </label>
                  ))}
                </div>
              </div>
              <div className="scope-section compact">
                <div className="scope-heading">
                  <div><div className="eyebrow">SERVICES</div><strong>{selectedServices.length} selected</strong></div>
                  <button type="button" className="text-button" onClick={() => setSelectedServices(selectedServices.length === serviceOptions.length ? [] : serviceOptions)}>
                    {selectedServices.length === serviceOptions.length ? "Clear all" : "Select all"}
                  </button>
                </div>
                <div className="checkbox-grid">
                  {serviceOptions.map((service) => (
                    <label className="checkbox-option" key={service}>
                      <input type="checkbox" checked={selectedServices.includes(service)} onChange={() => setSelectedServices((items) => items.includes(service) ? items.filter((item) => item !== service) : [...items, service])} />
                      <span>{service}</span>
                    </label>
                  ))}
                </div>
              </div>
              </div>
              {error && <div className="error">{error}</div>}
              <button className="primary wide" disabled={!selectedRegions.length || !selectedServices.length}>
                Generate setup package <ArrowUpRight size={16} />
              </button>
            </form>
          </>
        ) : (
          <>
            <p className="muted">
              Deploy the template in AWS CloudFormation, then paste the
              resulting role ARN. External ID:{" "}
              <strong>{packageData?.external_id}</strong>
            </p>
            <button className="outline" onClick={download}>
              Download CloudFormation template <ArrowUpRight size={15} />
            </button>
            <form onSubmit={verify}>
              <label>
                Role ARN
                <input
                  name="role_arn"
                  required
                  placeholder="arn:aws:iam::000000000000:role/CloudGuardSecurityRole"
                />
              </label>
              <label>
                Region
                <input name="region" defaultValue={packageData?.selected_regions?.[0] || "us-east-1"} required />
              </label>
              {error && <div className="error">{error}</div>}
              <button className="primary wide">
                Verify with STS <ArrowUpRight size={16} />
              </button>
            </form>
          </>
        )}
      </div>
    </div>
  );
}

export default App;
