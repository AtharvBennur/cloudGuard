import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import {
  Activity,
  ArrowUpRight,
  Bell,
  Cloud,
  Database,
  Fingerprint,
  LayoutDashboard,
  LogOut,
  Play,
  Search,
  ShieldCheck,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";

const API = import.meta.env.VITE_API_URL || "/api";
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
};
type Scan = { id: string; status: string; progress: number; stage: string; score: number | null; error: string | null; error_detail?: string | null; created_at: string; completed_at: string | null };
type Dashboard = {
  score: number;
  counts: Record<string, number>;
  active_accounts: number;
  last_scan: { status: string; progress: number; stage: string } | null;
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

async function api(path: string, options: RequestInit = {}) {
  const requiresAuth = !path.startsWith("/auth/") && path !== "/health" && path !== "/ready";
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
    window["localStorage"].removeItem("auth_token");
    window.location.reload();
    throw new Error("Your session expired. Please sign in again.");
  }
  if (!response.ok) throw new Error(body.error?.message || "Request failed");
  return body.data;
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
  const [assets, setAssets] = useState<Asset[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [searchOpen, setSearchOpen] = useState(false);
  const [search, setSearch] = useState("");
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [message, setMessage] = useState("");
  const [showConnect, setShowConnect] = useState(false);
  const refresh = () => {
    const query = search ? `?search=${encodeURIComponent(search)}` : "";
    api("/dashboard")
      .then(setDashboard)
      .catch((error) => setMessage(error.message));
    api(`/findings${query}`)
      .then(setFindings)
      .catch(() => undefined);
    api("/scans")
      .then(setScans)
      .catch(() => undefined);
    api("/coverage")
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
  };
  useEffect(() => {
    if (token) refresh();
  }, [token]);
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
    const connected = connections.find(
      (connection) => connection.status === "CONNECTED",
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
            ["assets", Database, "Assets"],
            ["connections", Cloud, "AWS connections"],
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
                  : page === "connections"
                    ? "AWS connections"
                    : "Assets"}
            </h1>
          </div>
          <div className="header-actions">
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
                    {new Date(log.created_at).toLocaleString()}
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
            <DashboardView data={dashboard} onConnect={() => setShowConnect(true)} />
            <CoverageView coverage={coverage} />
          </>
        )}
        {page === "findings" && <FindingsView findings={findings} scans={scans} />}
        {page === "connections" && (
          <Connections
            connections={connections}
            onConnect={() => setShowConnect(true)}
            onDelete={deleteConnection}
          />
        )}
        {page === "assets" && <AssetsView assets={assets} />}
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
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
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
    }
  };
  return (
    <div className="auth">
      <div className="auth-mark">
        <ShieldCheck size={30} />
        <span>CLOUDGUARD</span>
      </div>
      <div className="auth-card">
        <div className="eyebrow">AWS SECURITY POSTURE</div>
        <h1>{register ? "Create your workspace" : "Welcome back"}</h1>
        <p className="muted">
          {register
            ? "Start monitoring your cloud attack surface."
            : "Sign in to your security operations center."}
        </p>
        <form onSubmit={submit}>
          <label>
            Email
            <input
              name="email"
              type="email"
              required
              placeholder="you@company.com"
            />
          </label>
          <label>
            Password
            <input
              name="password"
              type="password"
              minLength={12}
              required
              placeholder="12+ characters"
            />
          </label>
          {register && (
            <label>
              Organization
              <input name="organization_name" placeholder="Acme security" />
            </label>
          )}
          {error && <div className="error">{error}</div>}
          <button className="primary wide">
            {register ? "Create account" : "Sign in"} <ArrowUpRight size={16} />
          </button>
        </form>
        <button className="text-button" onClick={() => setRegister(!register)}>
          {register
            ? "Already have an account? Sign in"
            : "Need an account? Register"}
        </button>
      </div>
    </div>
  );
}
function DashboardView({
  data,
  onConnect,
}: {
  data: Dashboard | null;
  onConnect: () => void;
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
          <button className="outline" onClick={onConnect}>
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
function FindingsView({ findings, scans }: { findings: Finding[]; scans: Scan[] }) {
  const latestScan = scans[0];
  const scanning = latestScan && ["QUEUED", "RUNNING"].includes(latestScan.status);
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
          <h2>{findings.length} findings</h2>
        </div>
        <div className="filter">
          All severities <ArrowUpRight size={14} />
        </div>
      </div>
      {findings.length ? (
        <div className="table">
          {findings.map((f) => (
            <div className="table-row" key={f.id}>
              <span className={`severity ${f.severity.toLowerCase()}`} />
              <div>
                <strong>{f.title}</strong>
                <small>
                  {f.rule_id || "Rule"} · {f.service} · {f.resource_id} · scan {f.scan_id?.slice(0, 8) || "unknown"}
                </small>
              </div>
              <b className={`text-${f.severity.toLowerCase()}`}>{f.severity}</b>
              <span className="muted">{f.status}</span>
            </div>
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
function AssetsView({ assets }: { assets: Asset[] }) {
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
  } | null>(null);
  const [error, setError] = useState("");
  const prepare = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    try {
      const data = await api("/aws-connections/prepare", {
        method: "POST",
        body: JSON.stringify(
          Object.fromEntries(new FormData(event.currentTarget)),
        ),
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
              <label>
                Region
                <input name="region" defaultValue="us-east-1" required />
              </label>
              {error && <div className="error">{error}</div>}
              <button className="primary wide">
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
                <input name="region" defaultValue="us-east-1" required />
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
