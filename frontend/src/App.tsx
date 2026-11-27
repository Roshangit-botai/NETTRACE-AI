import { useCallback, useEffect, useMemo, useRef, useState } from "react";

type TrafficLog = {
  id: number;
  created_at: string;
  method: string;
  host: string;
  path: string;
  status: number;
  duration_ms: number;
  bytes_in: number;
  bytes_out: number;
  source_ip: string;
  category: string;
};

type Alert = {
  id: number;
  created_at: string;
  rule: string;
  severity: string;
  message: string;
  traffic_id: number;
};

type Device = { ip: string; mac: string };
type Connection = {
  local_address: string;
  remote_address: string;
  state: string;
};
type CaptureInterface = { name: string; description?: string };
type HostSummary = {
  host: string;
  requests: number;
  blocked: number;
  bytes: number;
  last_seen: string;
};
type ConnectionSample = {
  captured_at: string;
  total: number;
  established: number;
  time_wait: number;
  other: number;
};

type Status = {
  summary: {
    requests: number;
    alerts: number;
    blocked: number;
    bytes_in: number;
    bytes_out: number;
  };
  capture: {
    enabled: boolean;
    interface?: string;
    packets: number;
    bytes: number;
    protocols: Record<string, number>;
    error?: string;
  };
  devices: Device[];
  device_error?: string;
  connections: Connection[];
  connection_error?: string;
  history_error?: string;
  inventory_source: string;
  proxy_enabled: boolean;
  allowed_host_count: number;
};

type LiveEvent = {
  type: "traffic" | "alert" | "logs_cleared";
  traffic?: TrafficLog;
  alert?: Alert;
};

type Theme = "dark" | "light";
type SiteSettings = {
  siteTitle: string;
  logoPath: string;
  defaultTheme: Theme;
  refreshIntervalMs: number;
  defaultLogLimit: number;
};

const defaultSiteSettings: SiteSettings = {
  siteTitle: "NetTrace AI",
  logoPath: "/nettrace-logo.png",
  defaultTheme: "dark",
  refreshIntervalMs: 10_000,
  defaultLogLimit: 50,
};

function parseSiteSettings(value: unknown): SiteSettings {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error("site-settings.json must contain a JSON object.");
  }
  const settings = value as Record<string, unknown>;
  const { siteTitle, logoPath, defaultTheme, refreshIntervalMs, defaultLogLimit } = settings;
  if (
    typeof siteTitle !== "string" || !siteTitle.trim() || siteTitle.length > 80 ||
    typeof logoPath !== "string" || !/^\/[A-Za-z0-9._/-]+$/.test(logoPath) || logoPath.split("/").includes("..") ||
    (defaultTheme !== "dark" && defaultTheme !== "light") ||
    typeof refreshIntervalMs !== "number" || !Number.isInteger(refreshIntervalMs) ||
    refreshIntervalMs < 5_000 || refreshIntervalMs > 120_000 ||
    typeof defaultLogLimit !== "number" || !Number.isInteger(defaultLogLimit) ||
    defaultLogLimit < 1 || defaultLogLimit > 200
  ) {
    throw new Error("site-settings.json contains invalid values. Check the documented setting ranges.");
  }
  return {
    siteTitle: siteTitle.trim(),
    logoPath,
    defaultTheme,
    refreshIntervalMs,
    defaultLogLimit,
  };
}

const sections = {
  overview: "Traffic overview",
  traffic: "Traffic logs",
  alerts: "Security alerts",
  devices: "Local devices",
  capture: "Capture metadata",
  connections: "TCP connections",
} as const;

const bytes = (value: number) => {
  if (!value) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const index = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
  return `${(value / 1024 ** index).toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
};

const time = (value: string) => new Date(value).toLocaleString();

async function getJSON<T>(path: string): Promise<T> {
  const response = await fetch(path, { cache: "no-store" });
  if (!response.ok) {
    const body = await response.json().catch(() => null) as { error?: string } | null;
    throw new Error(body?.error || `${response.status} ${response.statusText}`);
  }
  return response.json() as Promise<T>;
}

export default function App() {
  const [siteSettings, setSiteSettings] = useState(defaultSiteSettings);
  const [siteSettingsError, setSiteSettingsError] = useState("");
  const [status, setStatus] = useState<Status | null>(null);
  const [logs, setLogs] = useState<TrafficLog[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [hostSummaries, setHostSummaries] = useState<HostSummary[]>([]);
  const [connectionHistory, setConnectionHistory] = useState<ConnectionSample[]>([]);
  const [captureInterfaces, setCaptureInterfaces] = useState<CaptureInterface[]>([]);
  const [selectedInterface, setSelectedInterface] = useState("");
  const [captureInterfaceError, setCaptureInterfaceError] = useState("");
  const [retentionDays, setRetentionDays] = useState(0);
  const [retentionBusy, setRetentionBusy] = useState(false);
  const [logSearch, setLogSearch] = useState("");
  const [appliedLogSearch, setAppliedLogSearch] = useState("");
  const [logMethod, setLogMethod] = useState("");
  const [logStatus, setLogStatus] = useState("");
  const [logFrom, setLogFrom] = useState("");
  const [logTo, setLogTo] = useState("");
  const [connectionState, setConnectionState] = useState("Connecting");
  const [error, setError] = useState("");
  const [theme, setTheme] = useState<Theme>(() =>
    window.localStorage.getItem("nettrace-theme") === "light" ? "light" : "dark"
  );
  const themePreferenceSaved = useRef(
    window.localStorage.getItem("nettrace-theme") === "light" ||
    window.localStorage.getItem("nettrace-theme") === "dark"
  );
  const [explanations, setExplanations] = useState<Record<number, string>>({});
  const [alertExplanations, setAlertExplanations] = useState<Record<number, string>>({});
  const [busy, setBusy] = useState(false);
  const [captureBusy, setCaptureBusy] = useState(false);
  const [captureActionError, setCaptureActionError] = useState("");
  const [captureInterfaceBusy, setCaptureInterfaceBusy] = useState(false);
  const [chartNow, setChartNow] = useState(() => Date.now());
  const [activeSection, setActiveSection] = useState<keyof typeof sections>(() => {
    const section = window.location.hash.slice(1);
    return section in sections ? section as keyof typeof sections : "overview";
  });

  useEffect(() => {
    let active = true;
    void getJSON<unknown>("/site-settings.json")
      .then((value) => {
        const settings = parseSiteSettings(value);
        if (!active) return;
        setSiteSettings(settings);
        if (!themePreferenceSaved.current) setTheme(settings.defaultTheme);
      })
      .catch((cause) => {
        if (active) {
          setSiteSettingsError(cause instanceof Error ? cause.message : "Could not load site settings.");
        }
      });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    document.title = siteSettings.siteTitle;
  }, [siteSettings.siteTitle]);

  useEffect(() => {
    const syncSection = () => {
      const section = window.location.hash.slice(1);
      setActiveSection(section in sections ? section as keyof typeof sections : "overview");
    };
    window.addEventListener("hashchange", syncSection);
    return () => window.removeEventListener("hashchange", syncSection);
  }, []);

  useEffect(() => {
    const interval = window.setInterval(() => setChartNow(Date.now()), 5_000);
    return () => window.clearInterval(interval);
  }, []);

  useEffect(() => {
    const timeout = window.setTimeout(() => setAppliedLogSearch(logSearch), 250);
    return () => window.clearTimeout(timeout);
  }, [logSearch]);

  const logRequestPath = useMemo(() => {
    const query = new URLSearchParams({ limit: String(siteSettings.defaultLogLimit) });
    if (appliedLogSearch.trim()) query.set("q", appliedLogSearch.trim());
    if (logMethod) query.set("method", logMethod);
    if (logStatus) query.set("status", logStatus);
    if (logFrom) query.set("from", logFrom);
    if (logTo) query.set("to", logTo);
    return `/api/logs?${query}`;
  }, [siteSettings.defaultLogLimit, appliedLogSearch, logMethod, logStatus, logFrom, logTo]);

  const refresh = useCallback(async () => {
    try {
      const [nextStatus, logResponse, alertResponse, hostResponse, historyResponse, retentionResponse] = await Promise.all([
        getJSON<Status>("/api/status"),
        getJSON<{ items: TrafficLog[] }>(logRequestPath),
        getJSON<{ items: Alert[] }>("/api/alerts?limit=20"),
        getJSON<{ items: HostSummary[] }>("/api/hosts/summary"),
        getJSON<{ items: ConnectionSample[] }>("/api/connections/history?limit=1440"),
        getJSON<{ days: number }>("/api/settings/retention"),
      ]);
      setStatus(nextStatus);
      setLogs(logResponse.items);
      setAlerts(alertResponse.items);
      setHostSummaries(hostResponse.items);
      setConnectionHistory(historyResponse.items);
      setRetentionDays(retentionResponse.days);
      setSelectedInterface((current) => current || nextStatus.capture.interface || "");
      setError("");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to load NetTrace data.");
    }
  }, [logRequestPath]);

  useEffect(() => {
    const interval = window.setInterval(() => void refresh(), siteSettings.refreshIntervalMs);
    return () => window.clearInterval(interval);
  }, [refresh, siteSettings.refreshIntervalMs]);

  useEffect(() => { void refresh(); }, [refresh]);

  useEffect(() => {
    let active = true;
    void getJSON<{ items: CaptureInterface[] }>("/api/capture/interfaces")
      .then((response) => {
        if (active) {
          setCaptureInterfaces(response.items);
          setCaptureInterfaceError("");
        }
      })
      .catch((cause) => {
        if (active) setCaptureInterfaceError(cause instanceof Error ? cause.message : "Capture interface list is unavailable.");
      });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    let socket: WebSocket;
    let reconnect: number;
    let disposed = false;

    const connect = () => {
      if (disposed) return;
      const scheme = window.location.protocol === "https:" ? "wss:" : "ws:";
      socket = new WebSocket(`${scheme}//${window.location.host}/api/live`);
      socket.onopen = () => setConnectionState("Live");
      socket.onmessage = (message) => {
        const event = JSON.parse(message.data) as LiveEvent;
        if (event.type === "traffic" && event.traffic) {
          void refresh();
        } else if (event.type === "alert" && event.alert) {
          setAlerts((current) => [event.alert!, ...current].slice(0, 20));
          setStatus((current) => current ? {
            ...current,
            summary: { ...current.summary, alerts: current.summary.alerts + 1 },
          } : current);
        } else if (event.type === "logs_cleared") {
          setLogs([]);
          setAlerts([]);
          setExplanations({});
          void refresh();
        }
      };
      socket.onclose = () => {
        setConnectionState("Reconnecting");
        if (!disposed) reconnect = window.setTimeout(connect, 2000);
      };
      socket.onerror = () => socket.close();
    };

    connect();
    return () => {
      disposed = true;
      window.clearTimeout(reconnect);
      socket?.close();
    };
  }, [refresh]);

  const protocolEntries = useMemo(() => {
    const protocols = status?.capture.protocols ?? {};
    const total = Object.values(protocols).reduce((sum, count) => sum + count, 0);
    return ["TCP", "UDP", "DNS", "Other"].map((name) => ({
      name,
      count: protocols[name] ?? 0,
      percentage: total ? Math.round((protocols[name] ?? 0) * 100 / total) : 0,
    }));
  }, [status]);

  const trafficPoints = useMemo(() => {
    const bucketSize = 5_000;
    const currentBucket = Math.floor(chartNow / bucketSize) * bucketSize;
    return Array.from({ length: 12 }, (_, index) => {
      const start = currentBucket - (11 - index) * bucketSize;
      const total = logs.reduce((sum, entry) => {
        const createdAt = Date.parse(entry.created_at);
        return createdAt >= start && createdAt < start + bucketSize
          ? sum + entry.bytes_in + entry.bytes_out
          : sum;
      }, 0);
      return { start, total };
    });
  }, [chartNow, logs]);

  const trafficLine = useMemo(() => {
    const max = Math.max(1, ...trafficPoints.map((point) => point.total));
    return trafficPoints.map((point, index) => {
      const x = 24 + index * 672 / (trafficPoints.length - 1);
      const y = 132 - point.total / max * 100;
      return `${index === 0 ? "M" : "L"} ${x.toFixed(1)} ${y.toFixed(1)}`;
    }).join(" ");
  }, [trafficPoints]);

  const historyLine = useMemo(() => {
    const samples = connectionHistory.slice(-60);
    if (samples.length < 2) return "";
    const max = Math.max(1, ...samples.map((sample) => sample.total));
    return samples.map((sample, index) => {
      const x = 24 + index * 672 / (samples.length - 1);
      const y = 132 - sample.total / max * 100;
      return `${index === 0 ? "M" : "L"} ${x.toFixed(1)} ${y.toFixed(1)}`;
    }).join(" ");
  }, [connectionHistory]);

  async function explainLog(id: number) {
    try {
      const result = await getJSON<{ explanation: string }>(`/api/explain/${id}`);
      setExplanations((current) => ({ ...current, [id]: result.explanation }));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not explain this record.");
    }
  }

  async function explainAlert(id: number) {
    try {
      const result = await getJSON<{ explanation: string }>(`/api/explain-alert/${id}`);
      setAlertExplanations((current) => ({ ...current, [id]: result.explanation }));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not explain this alert.");
    }
  }

  async function updateCaptureInterface(value: string) {
    if (!value) return;
    setSelectedInterface(value);
    setCaptureInterfaceBusy(true);
    setCaptureActionError("");
    try {
      const response = await fetch("/api/capture", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: false, interface: value }),
      });
      if (!response.ok) {
        const body = await response.json().catch(() => null) as { error?: string } | null;
        throw new Error(body?.error || `Unable to select capture interface.`);
      }
      const snapshot = await response.json() as Status["capture"];
      setStatus((current) => current ? { ...current, capture: snapshot } : current);
    } catch (cause) {
      setSelectedInterface(status?.capture.interface || "");
      setCaptureActionError(cause instanceof Error ? cause.message : "Unable to select capture interface.");
    } finally {
      setCaptureInterfaceBusy(false);
    }
  }

  async function saveRetention(value: number) {
    setRetentionDays(value);
    setRetentionBusy(true);
    try {
      const response = await fetch("/api/settings/retention", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ days: value }),
      });
      if (!response.ok) {
        const body = await response.json().catch(() => null) as { error?: string } | null;
        throw new Error(body?.error || "Unable to update retention.");
      }
      const result = await response.json() as { days: number };
      setRetentionDays(result.days);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to update retention.");
      await refresh();
    } finally {
      setRetentionBusy(false);
    }
  }

  async function clearLogs() {
    if (!window.confirm("Permanently delete all stored traffic logs, their alerts, and connection history?")) return;
    setBusy(true);
    try {
      const response = await fetch("/api/logs", { method: "DELETE" });
      if (!response.ok) throw new Error(`Delete failed: ${response.status} ${response.statusText}`);
      setLogs([]);
      setAlerts([]);
      setExplanations({});
      setAlertExplanations({});
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to delete traffic logs.");
    } finally {
      setBusy(false);
    }
  }

  async function toggleCapture() {
    if (!status || captureBusy) return;
    const enabled = !status.capture.enabled;
    setCaptureBusy(true);
    setCaptureActionError("");
    try {
      const response = await fetch("/api/capture", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled, ...(enabled && selectedInterface ? { interface: selectedInterface } : {}) }),
      });
      if (!response.ok) {
        const body = await response.json().catch(() => null) as { error?: string } | null;
        throw new Error(body?.error || `Unable to ${enabled ? "start" : "stop"} capture.`);
      }
      const snapshot = await response.json() as Status["capture"];
      setStatus((current) => current ? { ...current, capture: snapshot } : current);
      await refresh();
    } catch (cause) {
      setCaptureActionError(cause instanceof Error ? cause.message : "Unable to update capture state.");
    } finally {
      setCaptureBusy(false);
    }
  }

  return (
    <div className="app-shell" data-theme={theme}>
      <header className="topbar">
        <a className="brand" href="#overview" aria-label={`${siteSettings.siteTitle} home`}>
          <img className="brand-logo" src={siteSettings.logoPath} alt={siteSettings.siteTitle} />
        </a>
        <nav className="primary-nav" aria-label="Dashboard sections">
          {(Object.entries(sections) as [keyof typeof sections, string][]).map(([section, title]) => (
            <a
              className={`nav-item ${activeSection === section ? "active" : ""}`}
              href={`#${section}`}
              key={section}
              aria-current={activeSection === section ? "page" : undefined}
            >
              {title}
            </a>
          ))}
        </nav>
      </header>

      <main className="main-content">
        <header className="page-header" id="overview">
          <div>
            <p className="eyebrow">NETWORK OBSERVABILITY</p>
            <h1>{sections[activeSection]}</h1>
            <p className="muted">Explicit proxy logs and local network metadata</p>
          </div>
          <div className="header-actions">
            <button
              className="button theme-toggle"
              onClick={() => {
                const nextTheme = theme === "dark" ? "light" : "dark";
                themePreferenceSaved.current = true;
                window.localStorage.setItem("nettrace-theme", nextTheme);
                setTheme(nextTheme);
              }}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
              title={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
            >
              <svg viewBox="0 0 24 24" aria-hidden="true">
                {theme === "dark" ? (
                  <>
                    <circle cx="12" cy="12" r="4" />
                    <path d="M12 2v2m0 16v2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M2 12h2m16 0h2M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42" />
                  </>
                ) : (
                  <path d="M20.5 15.4A8.5 8.5 0 0 1 8.6 3.5 8.5 8.5 0 1 0 20.5 15.4Z" />
                )}
              </svg>
              {theme === "dark" ? "Light mode" : "Dark mode"}
            </button>
            <span className={`connection-pill ${connectionState === "Live" ? "online" : ""}`}>
              <span className="status-dot" />{connectionState}
            </span>
            <button className="button" onClick={() => void refresh()} disabled={busy}>Refresh</button>
            <button className="button danger" onClick={() => void clearLogs()} disabled={busy}>Clear stored data</button>
          </div>
        </header>

        {error && <div className="error-banner" role="alert">{error}</div>}
        {siteSettingsError && (
          <div className="error-banner" role="alert">
            Dashboard settings could not be loaded: {siteSettingsError} Built-in defaults are active.
          </div>
        )}

        <section className="metric-grid" aria-label="Traffic and network summary">
          <Metric label="Proxy requests" value={status?.summary.requests ?? 0} note="stored in SQLite" />
          <Metric label="Blocked requests" value={status?.summary.blocked ?? 0} note="not in host allowlist" />
          <Metric label="Security alerts" value={status?.summary.alerts ?? 0} note="local rules only" />
          <Metric label="Traffic relayed" value={bytes((status?.summary.bytes_in ?? 0) + (status?.summary.bytes_out ?? 0))} note="content not stored" />
          <Metric label="Local devices" value={status?.devices.length ?? 0} note="from local neighbor table" />
          <Metric label="Active TCP connections" value={status?.connections.length ?? 0} note="reported by local OS" />
          <Metric label="Capture status" value={status?.capture.enabled ? "On" : "Off"} note="optional passive metadata" />
        </section>

        <section className="panel chart-panel" aria-labelledby="traffic-chart-title">
          <div className="panel-heading">
            <div><p className="eyebrow">RECENT PROXY ACTIVITY</p><h2 id="traffic-chart-title">Traffic volume</h2></div>
            <span className="count-label">5-second intervals · last minute</span>
          </div>
          <div className="traffic-chart">
            <svg viewBox="0 0 720 160" role="img" aria-label="Proxy traffic bytes recorded in five-second intervals">
              <line x1="24" y1="32" x2="696" y2="32" />
              <line x1="24" y1="82" x2="696" y2="82" />
              <line x1="24" y1="132" x2="696" y2="132" />
              <path className="chart-area" d={`${trafficLine} L 696 132 L 24 132 Z`} />
              <path className="chart-line" d={trafficLine} />
            </svg>
            <div className="chart-labels"><span>60 seconds ago</span><span>Now</span></div>
          </div>
          <p className="help-text">Based on the latest 50 recorded proxy requests. No traffic is shown until requests pass through the proxy.</p>
        </section>

        <section className="panel proxy-panel">
          <div className="panel-heading">
            <div><p className="eyebrow">EXPLICIT FORWARD PROXY</p><h2>Proxy status</h2></div>
            <span className={`badge ${status?.proxy_enabled ? "badge-good" : "badge-muted"}`}>
              {status?.proxy_enabled ? "ALLOWLIST CONFIGURED" : "FORWARDING DISABLED"}
            </span>
          </div>
          <div className="proxy-details">
            <div><span>Proxy address</span><strong>127.0.0.1:8081</strong></div>
            <div><span>Allowed hosts</span><strong>{status?.allowed_host_count ?? 0} exact entries</strong></div>
            <div><span>HTTPS behavior</span><strong>CONNECT tunnel only</strong></div>
            <div><span>Retention</span><strong>{retentionDays === 0 ? "Unlimited" : `${retentionDays} days`}</strong></div>
          </div>
          <div className="retention-control">
            <label htmlFor="retention-days">Stored data retention</label>
            <select id="retention-days" value={retentionDays} disabled={retentionBusy} onChange={(event) => void saveRetention(Number(event.target.value))}>
              <option value={0}>Unlimited (default)</option>
              <option value={7}>7 days</option>
              <option value={30}>30 days</option>
              <option value={90}>90 days</option>
            </select>
            <span className="help-text">Applies to proxy logs, related alerts, and connection history.</span>
          </div>
          <p className="help-text">
            Configure <code>ALLOWED_PROXY_HOSTS</code> with exact hostnames before forwarding. HTTPS is tunneled without decryption.
          </p>
        </section>

        <div className="content-grid">
          <section className="panel" id="traffic">
            <div className="panel-heading">
              <div><p className="eyebrow">PERSISTED REQUEST METADATA</p><h2>Recent traffic</h2></div>
              <span className="count-label">{logs.length} shown</span>
            </div>
            <div className="filter-bar" aria-label="Traffic log filters">
              <label>Search <input value={logSearch} onChange={(event) => setLogSearch(event.target.value)} maxLength={128} placeholder="Host, path, or method" /></label>
              <label>Method
                <select value={logMethod} onChange={(event) => setLogMethod(event.target.value)}>
                  <option value="">All methods</option><option>GET</option><option>POST</option><option>PUT</option>
                  <option>DELETE</option><option>HEAD</option><option>CONNECT</option><option>OPTIONS</option>
                </select>
              </label>
              <label>Status
                <select value={logStatus} onChange={(event) => setLogStatus(event.target.value)}>
                  <option value="">All statuses</option><option value="2xx">2xx</option><option value="3xx">3xx</option>
                  <option value="4xx">4xx</option><option value="5xx">5xx</option><option value="blocked">Blocked</option>
                </select>
              </label>
              <label>From <input type="date" value={logFrom} onChange={(event) => setLogFrom(event.target.value)} /></label>
              <label>To <input type="date" value={logTo} onChange={(event) => setLogTo(event.target.value)} /></label>
              <button className="text-button" onClick={() => { setLogSearch(""); setLogMethod(""); setLogStatus(""); setLogFrom(""); setLogTo(""); }}>Clear filters</button>
            </div>
            <div className="table-scroll">
              <table>
                <thead><tr><th>TIME</th><th>METHOD / DESTINATION</th><th>STATUS</th><th>BYTES</th><th>EXPLAIN</th></tr></thead>
                <tbody>
                  {logs.map((entry) => (
                    <tr key={entry.id}>
                      <td className="nowrap">{time(entry.created_at)}</td>
                      <td>
                        <strong>{entry.method} · {entry.host}</strong>
                        <small className="path">{entry.path || "TLS tunnel"}{entry.category === "blocked" ? " · blocked" : ""}</small>
                        {explanations[entry.id] && <small className="explanation">{explanations[entry.id]}</small>}
                      </td>
                      <td><span className={`status-code ${entry.status >= 400 ? "bad" : "good"}`}>{entry.status || "pending"}</span></td>
                      <td className="nowrap">{bytes(entry.bytes_in + entry.bytes_out)}</td>
                      <td><button className="text-button" onClick={() => void explainLog(entry.id)}>Explain</button></td>
                    </tr>
                  ))}
                  {logs.length === 0 && <tr><td colSpan={5} className="empty">No proxy traffic recorded yet.</td></tr>}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel" id="alerts">
            <div className="panel-heading">
              <div><p className="eyebrow">TRANSPARENT HEURISTICS</p><h2>Security alerts</h2></div>
              <span className="count-label">{alerts.length}</span>
            </div>
            <div className="alert-list">
              {alerts.map((alert) => (
                <article className="alert-item" key={alert.id}>
                  <span className={`severity ${alert.severity}`}>{alert.severity}</span>
                  <div>
                    <strong>{alert.rule.replaceAll("_", " ")}</strong><p>{alert.message}</p><small>{time(alert.created_at)}</small>
                    <button className="text-button alert-explain" onClick={() => void explainAlert(alert.id)}>Explain</button>
                    {alertExplanations[alert.id] && <small className="explanation">{alertExplanations[alert.id]}</small>}
                  </div>
                </article>
              ))}
              {alerts.length === 0 && <p className="empty">No rule alerts. This is not a guarantee that the network is threat-free.</p>}
            </div>
            <p className="help-text">Rules flag repeated blocked destinations and bursts of upstream errors. No automatic blocking or scanning.</p>
          </section>
        </div>

        <div className="content-grid lower-grid">
          <section className="panel" id="devices">
            <div className="panel-heading">
              <div><p className="eyebrow">OS NEIGHBOR TABLE · {status?.inventory_source === "windows_host" ? "WINDOWS HOST" : status?.inventory_source?.toUpperCase() ?? "LOADING"}</p><h2>Local devices</h2></div>
              <span className="count-label">{status?.devices.length ?? 0}</span>
            </div>
            {status?.device_error && <p className="inline-error">{status.device_error}</p>}
            <div className="device-list">
              {(status?.devices ?? []).slice(0, 12).map((device) => (
                <div className="device-row" key={`${device.ip}-${device.mac}`}><strong>{device.ip}</strong><span>{device.mac}</span></div>
              ))}
              {status && status.devices.length === 0 && !status.device_error && <p className="empty">No entries in the local neighbor table.</p>}
            </div>
          </section>

          <section className="panel" id="capture">
            <div className="panel-heading">
              <div><p className="eyebrow">OPTIONAL PASSIVE CAPTURE</p><h2>Capture metadata</h2></div>
              <div className="capture-controls">
                <span className={`badge ${status?.capture.enabled ? "badge-good" : "badge-muted"}`}>{status?.capture.enabled ? "ON" : "OFF"}</span>
                <button className="button" onClick={() => void toggleCapture()} disabled={!status || captureBusy}>
                  {captureBusy ? "Working..." : status?.capture.enabled ? "Stop capture" : "Start capture"}
                </button>
              </div>
            </div>
            <div className="interface-picker">
              <label htmlFor="capture-interface">Capture interface</label>
              <select
                id="capture-interface"
                value={selectedInterface}
                disabled={status?.capture.enabled || captureInterfaceBusy || captureInterfaces.length === 0}
                onChange={(event) => void updateCaptureInterface(event.target.value)}
              >
                <option value="" disabled>Select an interface</option>
                {captureInterfaces.map((item) => (
                  <option key={item.name} value={item.name}>{item.description ? `${item.description} (${item.name})` : item.name}</option>
                ))}
              </select>
              {captureInterfaceError && <small className="inline-hint">{captureInterfaceError}</small>}
              {status?.capture.enabled && <small className="inline-hint">Stop capture before changing interfaces.</small>}
            </div>
            <div className="capture-stats">
              <div><span>Packets</span><strong>{status?.capture.packets ?? 0}</strong></div>
              <div><span>Captured bytes</span><strong>{bytes(status?.capture.bytes ?? 0)}</strong></div>
              <div><span>Interface</span><strong>{status?.capture.interface || "not configured"}</strong></div>
            </div>
            {(captureActionError || status?.capture.error) && (
              <p className="inline-error" role="alert">{captureActionError || status?.capture.error}</p>
            )}
            <div className="protocol-bars">
              {protocolEntries.map((protocol) => (
                <div className="protocol-row" key={protocol.name}>
                  <span>{protocol.name}</span><div className="bar"><i style={{ width: `${protocol.percentage}%` }} /></div>
                  <small>{protocol.count} · {protocol.percentage}%</small>
                </div>
              ))}
            </div>
            {status?.connection_error && <p className="inline-error">{status.connection_error}</p>}
            <p className="help-text">
              A <code>pcap</code>-tagged build with <code>PACKET_CAPTURE_INTERFACE</code> configured starts capture at startup;
              use these controls to stop or restart it. Capture passively observes packets visible on this host's selected
              interface; it does not route traffic or monitor other devices. Only metadata is counted; payloads are never saved.
            </p>
          </section>

          <section className="panel connections-panel" id="connections">
            <div className="panel-heading">
              <div><p className="eyebrow">LOCAL OPERATING SYSTEM · {status?.inventory_source === "windows_host" ? "WINDOWS HOST" : status?.inventory_source?.toUpperCase() ?? "LOADING"}</p><h2>Active TCP connections</h2></div>
              <span className="count-label">{status?.connections.length ?? 0}</span>
            </div>
            {status?.connection_error && <p className="inline-error">{status.connection_error}</p>}
            <div className="table-scroll">
              <table>
                <thead><tr><th>LOCAL ADDRESS</th><th>REMOTE ADDRESS</th><th>STATE</th></tr></thead>
                <tbody>
                  {(status?.connections ?? []).map((connection, index) => (
                    <tr key={`${connection.local_address}-${connection.remote_address}-${index}`}>
                      <td className="nowrap">{connection.local_address}</td>
                      <td className="nowrap">{connection.remote_address}</td>
                      <td>{connection.state}</td>
                    </tr>
                  ))}
                  {status && status.connections.length === 0 && !status.connection_error && (
                    <tr><td colSpan={3} className="empty">No active TCP connections were reported.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel host-summary-panel">
            <div className="panel-heading">
              <div><p className="eyebrow">DESTINATIONS IN STORED PROXY LOGS</p><h2>Host activity · last 24 hours</h2></div>
              <span className="count-label">{hostSummaries.length} hosts</span>
            </div>
            <div className="table-scroll">
              <table>
                <thead><tr><th>HOST</th><th>REQUESTS</th><th>BLOCKED</th><th>BYTES</th><th>LAST SEEN</th></tr></thead>
                <tbody>
                  {hostSummaries.map((host) => (
                    <tr key={host.host}>
                      <td><strong>{host.host}</strong></td><td>{host.requests}</td><td>{host.blocked}</td>
                      <td>{bytes(host.bytes)}</td><td className="nowrap">{time(host.last_seen)}</td>
                    </tr>
                  ))}
                  {hostSummaries.length === 0 && <tr><td colSpan={5} className="empty">No proxy destinations recorded in the last 24 hours.</td></tr>}
                </tbody>
              </table>
            </div>
            <p className="help-text">Summaries include only destinations observed through this explicit proxy; they do not represent all device or network traffic.</p>
          </section>

          <section className="panel connection-history-panel">
            <div className="panel-heading">
              <div><p className="eyebrow">LOCAL TCP STATE COUNTS · SAMPLED EVERY MINUTE</p><h2>Connection history</h2></div>
              <span className="count-label">{connectionHistory.length} samples</span>
            </div>
            {status?.history_error && <p className="inline-error">{status.history_error}</p>}
            <div className="history-chart">
              <svg viewBox="0 0 720 160" role="img" aria-label="Local TCP connection counts over time">
                <line x1="24" y1="32" x2="696" y2="32" />
                <line x1="24" y1="82" x2="696" y2="82" />
                <line x1="24" y1="132" x2="696" y2="132" />
                {historyLine && <path className="chart-line" d={historyLine} />}
              </svg>
              <div className="chart-labels"><span>{connectionHistory.length ? time(connectionHistory[Math.max(0, connectionHistory.length - 60)].captured_at) : "No samples yet"}</span><span>{connectionHistory.length ? time(connectionHistory[connectionHistory.length - 1].captured_at) : ""}</span></div>
            </div>
            <p className="help-text">Only aggregate connection-state counts are stored; remote addresses and packet contents are not included. History is collected while the dashboard is running.</p>
          </section>
        </div>
        <footer className="privacy-footer">Local-only · no TLS decryption · no packet payload storage</footer>
      </main>
    </div>
  );
}

function Metric({ label, value, note }: { label: string; value: string | number; note: string }) {
  return <article className="metric-card"><span>{label}</span><strong>{value}</strong><small>{note}</small></article>;
}
