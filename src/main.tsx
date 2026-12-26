import React, { useState, useEffect } from "react";
import { createRoot } from "react-dom/client";
import {
  ShieldCheck,
  LayoutDashboard,
  TriangleAlert,
  BriefcaseBusiness,
  ScrollText,
  Globe2,
  FileCheck2,
  Sparkles,
  ChartNoAxesCombined,
  History,
  ChevronRight,
  ArrowRight,
  FlaskConical,
  Activity,
  ShieldAlert,
  Eye,
  Menu,
  X,
  Clock3,
  Download,
  Search,
  Play,
  RotateCcw,
  Bell,
  Radio,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  Tooltip,
  XAxis,
  YAxis,
  CartesianGrid,
  PieChart,
  Pie,
  Cell,
} from "recharts";
import "./style.css";

type Entry = { time: number; actor: string; action: string; target: string };
type Alert = {
  id: string;
  title: string;
  severity: string;
  source: string;
  time: number;
  status: string;
  evidence: string;
  account: string;
};
type Incident = Pick<Alert, "id" | "title" | "severity" | "time" | "status"> & {
  owner: string;
  alert: string;
  history: Entry[];
};
type Log = {
  id: string;
  event: string;
  source: string;
  account: string;
  time: number;
  new_device: boolean;
};
type State = {
  alerts: Alert[];
  incidents: Incident[];
  logs: Log[];
  audit: Entry[];
  files: { name: string; status: string; actual: string; expected: string }[];
  indicators: { value: string; category: string; confidence: number }[];
  role: string;
  sandbox: boolean;
  owners: string[];
  now: number;
};
const pages = [
  "Overview",
  "Security alerts",
  "Incidents",
  "Security logs",
  "Threat intelligence",
  "File integrity",
  "Investigation assistant",
  "Reports",
  "Audit history",
];
const icons = [
  LayoutDashboard,
  TriangleAlert,
  BriefcaseBusiness,
  ScrollText,
  Globe2,
  FileCheck2,
  Sparkles,
  ChartNoAxesCombined,
  History,
];
const colors = ["#ff607d", "#ff9857", "#f8cd59", "#579aff"];
const levels = ["Critical", "High", "Medium", "Low"];
const stamp = (t: number) =>
  new Date(t * 1000).toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
const tip = {
  background: "#15243c",
  border: "1px solid #30405c",
  borderRadius: 8,
  color: "#fff",
};
function Badge({ value }: { value: string }) {
  return (
    <span
      className="badge"
      style={{
        color:
          colors[levels.indexOf(value)] ||
          (
            {
              Resolved: "#3ddbab",
              Investigating: "#b39bff",
              Verified: "#3ddbab",
            } as Record<string, string>
          )[value] ||
          "#65bcff",
      }}
    >
      {value}
    </span>
  );
}
async function api(path: string, data?: object, method = "POST") {
  const token = sessionStorage.token;
  const r = await fetch("/api/" + path, {
    headers: {
      ...(token && path !== "session"
        ? { Authorization: "Bearer " + token }
        : {}),
      "Content-Type": "application/json",
    },
    method: data ? method : "GET",
    body: JSON.stringify(data),
  });
  if (sessionStorage.token !== token)
    throw Error("Workspace changed. Retry the action.");
  if (!r.ok) {
    if (r.status === 401) sessionStorage.removeItem("token");
    throw Error((await r.json()).error);
  }
  return path.startsWith("export/") ? r.blob() : r.json();
}
function HistoryList({ items }: { items: Entry[] }) {
  return (
    <div>
      {items.map((e, i) => (
        <div className="line" key={i}>
          <small>
            {stamp(e.time)} · {e.actor} {e.target}
          </small>
          <p>{e.action}</p>
        </div>
      ))}
    </div>
  );
}
function App() {
  const [s, set] = useState<State>(),
    [page, go] = useState(0),
    [modal, show] = useState(""),
    [mobile, toggle] = useState(false);
  const [q, query] = useState(""),
    [filter, choose] = useState(""),
    [limit, more] = useState(30),
    [range, hours] = useState(24);
  const [error, fail] = useState(""),
    [role, selectRole] = useState("Security Analyst"),
    [advice, answer] = useState<{ reason: string; advice: string }>(),
    [selected, pick] = useState("");
  const [busy, lock] = useState(false),
    [hover, highlight] = useState(-1);
  function nav(n: number) {
    go(n);
    show("");
    toggle(false);
    query("");
    choose("");
    more(30);
    window.scrollTo(0, 0);
  }
  async function run(fn: () => Promise<void>) {
    lock(true);
    fail("");
    try {
      await fn();
    } catch (e) {
      fail((e as Error).message);
    } finally {
      lock(false);
    }
  }
  async function refresh() {
    set(await api("state"));
  }
  async function start(sandbox = false) {
    sessionStorage.token = (
      await api("session", {
        mode: sandbox ? "sandbox" : "demo",
        role: sandbox ? role : "Viewer",
      })
    ).token;
    pick("");
    answer(undefined);
    set(undefined);
    await refresh();
    nav(0);
  }
  useEffect(() => {
    run(async () => {
      if (sessionStorage.token) {
        try {
          await refresh();
          return;
        } catch {
          if (sessionStorage.token) throw Error("Unable to load workspace");
        }
      }
      await start();
    });
  }, []);
  async function mutate(path: string, data: object, method?: string) {
    const result = await api(path, data, method);
    await refresh();
    if (path === "reset") {
      pick("");
      answer(undefined);
    }
    show(path === "incidents" ? result.target : "");
    if (path === "simulate") nav(3);
  }
  async function download(name: string) {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(await api("export/" + name));
    link.download = name + ".csv";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }
  const warning = error && (
    <div className="warning" role="alert">
      {error}{" "}
      <button
        onClick={() =>
          sessionStorage.token && s ? fail("") : location.reload()
        }
      >
        {sessionStorage.token && s ? "Dismiss" : "Reload"}
      </button>
    </div>
  );
  if (!s) return <center>{warning || "Loading CyberShield…"}</center>;
  const { alerts, logs, incidents, now } = s,
    can = s.role !== "Viewer";
  const a = alerts.find((x) => x.id === modal),
    c = incidents.find((x) => x.id === modal),
    linked = incidents.find((x) => x.alert === modal);
  const chosen = alerts.find((x) => x.id === selected) || alerts[0];
  function investigate(id: string) {
    pick(id);
    answer(undefined);
    run(async () => answer(await api("assistant/" + id)));
  }
  function open(id: string) {
    show(id);
    if (id.startsWith("ALT")) investigate(id);
  }
  function matches(x: object) {
    return Object.values(x)
      .join(" ")
      .toLowerCase()
      .includes(q.trim().toLowerCase());
  }
  const recent = (x: { time: number }) => now - x.time < range * 3600;
  const period = alerts.filter(recent);
  const severity = levels.map((name, i) => ({
    name,
    value: period.filter((x) => x.severity === name).length,
    fill: colors[i],
  }));
  const series = Array.from({ length: range }, (_, i) => {
    const t = now - (range - i) * 3600;
    const bucket = (x: { time: number }) =>
      x.time >= t && (x.time < t + 3600 || i === range - 1);
    return {
      hour: new Date(t * 1000).toTimeString().slice(0, 5),
      Events: logs.filter(bucket).length,
      Alerts: alerts.filter(bucket).length,
    };
  });
  const cards = [
    {
      title: "Security events",
      icon: Activity,
      items: logs.filter(recent),
      color: "#29d6c3",
      page: 3,
    },
    {
      title: "Total alerts",
      icon: TriangleAlert,
      items: period,
      color: "#6b9fff",
      page: 1,
    },
    {
      title: "Critical alerts",
      icon: ShieldAlert,
      items: period.filter((x) => x.severity === "Critical"),
      color: colors[0],
      page: 1,
    },
    {
      title: "Active incidents",
      icon: BriefcaseBusiness,
      items: incidents.filter((x) => recent(x) && x.status !== "Resolved"),
      color: "#ab8cff",
      page: 2,
    },
  ];
  const tools = (options: string[], label: string) => (
    <div className="tools">
      <label>
        <Search size={16} />
        <input
          placeholder={"Search " + pages[page].toLowerCase()}
          value={q}
          onChange={(e) => query(e.target.value)}
        />
      </label>
      <select
        aria-label={label}
        value={filter}
        onChange={(e) => choose(e.target.value)}
      >
        <option value="">All {label}</option>
        {options.map((x) => (
          <option key={x}>{x}</option>
        ))}
      </select>
    </div>
  );
  const table = (
    heads: string[],
    rows: React.ReactNode[][],
    ids?: string[],
  ) => (
    <>
      <div className="scroll">
        <table>
          <thead>
            <tr>
              {heads.map((h) => (
                <th key={h}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.slice(0, limit).map((row, i) => (
              <tr
                key={i}
                className={ids ? "click" : ""}
                onClick={() => ids && open(ids[i])}
              >
                {row.map((v, j) => (
                  <td key={j}>
                    {j === 0 && ids ? (
                      <button className="plain">{v}</button>
                    ) : (
                      v
                    )}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!rows.length && <p className="pad">No matching records</p>}
      {rows.length > limit && (
        <button className="pad" onClick={() => more(limit + 50)}>
          Load more ({rows.length - limit})
        </button>
      )}
    </>
  );
  const list =
    page === 0
      ? period.slice(0, 6)
      : alerts.filter((x) => matches(x) && (!filter || filter === x.severity));
  const cases = incidents.filter(
    (x) => matches(x) && (!filter || filter === x.status),
  );
  const recommendation = advice && (
    <div className="inset">
      <h3>Why this triggered</h3>
      <p>{advice.reason}</p>
      <h3>Recommended response</h3>
      <p>{advice.advice}</p>
    </div>
  );
  const sandbox = (
    <button className="primary" onClick={() => show("sandbox")}>
      <FlaskConical />
      Start sandbox
    </button>
  );
  const simulate = (
    <button className="primary" onClick={() => show("simulate")}>
      <Play />
      Simulate event
    </button>
  );
  return (
    <>
      {warning}
      {mobile && <div className="shade" onClick={() => toggle(false)} />}
      <aside className={mobile ? "visible" : ""}>
        <div className="brand">
          <ShieldCheck />
          Cyber<span>Shield</span>
        </div>
        <nav>
          {pages.map((name, i) => {
            const Icon = icons[i];
            return (
              <React.Fragment key={i}>
                {[0, 4, 7].includes(i) && (
                  <small>
                    {i === 0
                      ? "Monitoring"
                      : i === 4
                        ? "Investigation"
                        : "Governance"}
                  </small>
                )}
                <button
                  className={page === i ? "active" : ""}
                  onClick={() => nav(i)}
                >
                  <Icon />
                  {name}
                </button>
              </React.Fragment>
            );
          })}
        </nav>
        <div className="sidefoot">
          <div className="online">
            <i />
            System operational
          </div>
          <div className="profile">
            <b>{s.sandbox ? "SA" : "DV"}</b>
            <div>
              {s.sandbox ? "Sandbox user" : "Demo visitor"}
              <small>{s.role}</small>
            </div>
          </div>
        </div>
      </aside>
      <main>
        <header>
          <button
            className="hamb"
            aria-label="Menu"
            onClick={() => toggle(true)}
          >
            <Menu />
          </button>
          <span className="crumb">
            Workspace <ChevronRight />
          </span>
          {pages[page]}
          <div className="push" />
          <button className="mode" onClick={() => show("sandbox")}>
            {s.sandbox ? <Clock3 /> : <Eye />}
            {s.sandbox ? "Sandbox · " + s.role : "Read-only demo"}
          </button>
          <button
            aria-label="Critical alerts"
            className="bell"
            onClick={() => {
              nav(1);
              choose("Critical");
            }}
          >
            <Bell />
          </button>
        </header>
        <article>
          <div className="title">
            <div>
              <h1>{page === 0 ? "Security overview" : pages[page]}</h1>
              <small>
                {
                  [
                    "Monitor security activity and investigate threats.",
                    "Review detection evidence and open investigations.",
                    "Assign, investigate and resolve security incidents.",
                    "Search synthetic telemetry by source, event or account.",
                    "Fictional indicators for offline investigations.",
                    "SHA-256 checks for designated sample files only.",
                    "Rule-based guidance for individual alerts.",
                    "Session totals and CSV exports for offline analysis.",
                    "Review workspace activity in chronological order, newest first.",
                  ][page]
                }
              </small>
            </div>
            <div className="actions">
              {!page && (
                <label>
                  <Clock3 />
                  <select
                    aria-label="Time range"
                    value={range}
                    onChange={(e) => hours(+e.target.value)}
                  >
                    {[6, 12, 24].map((x) => (
                      <option key={x} value={x}>
                        Last {x} hours
                      </option>
                    ))}
                  </select>
                </label>
              )}
              {!s.sandbox
                ? sandbox
                : can && [0, 1, 3].includes(page)
                  ? simulate
                  : null}
            </div>
          </div>
          {!page && (
            <>
              <div className="cards">
                {cards.map(({ title, icon: Icon, items, color, page }, i) => {
                  const values = series.map(
                    (_, j) =>
                      items.filter(
                        (x) =>
                          Math.min(
                            range - 1,
                            Math.floor((now - x.time) / 3600),
                          ) ===
                          range - 1 - j,
                      ).length,
                  );
                  const points = values
                    .map(
                      (n, j) =>
                        (j * 108) / (range - 1) +
                        "," +
                        (32 - (29 * n) / Math.max(1, ...values)),
                    )
                    .join(" ");
                  return (
                    <button
                      key={title}
                      onClick={() => {
                        nav(page);
                        if (i === 2) choose("Critical");
                      }}
                    >
                      <div style={{ color }}>
                        <Icon />
                      </div>
                      {title}
                      <strong>{items.length.toLocaleString()}</strong>
                      <svg viewBox="0 0 108 36" className="spark">
                        <defs>
                          <linearGradient id={"s" + i} x2="0" y2="1">
                            <stop stopColor={color} stopOpacity=".32" />
                            <stop
                              offset="1"
                              stopColor={color}
                              stopOpacity="0"
                            />
                          </linearGradient>
                        </defs>
                        <polygon
                          points={"0,36 " + points + " 108,36"}
                          fill={"url(#s" + i + ")"}
                        />
                        <polyline
                          points={points}
                          stroke={color}
                          fill="none"
                          strokeWidth="2"
                          strokeLinejoin="round"
                        />
                      </svg>
                    </button>
                  );
                })}
              </div>
              <div className="charts">
                <section>
                  <h2>
                    Security activity <div className="push" />
                    <small className="legend">
                      <i />
                      Events <i />
                      Alerts
                    </small>
                  </h2>
                  <div className="graph">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart
                        data={series}
                        margin={{ right: 24, left: -12, top: 10 }}
                      >
                        <defs>
                          {["#2dd4bf", "#9881ff"].map((color, i) => (
                            <linearGradient key={i} id={"g" + i} x2="0" y2="1">
                              <stop stopColor={color} stopOpacity=".35" />
                              <stop
                                offset="1"
                                stopColor={color}
                                stopOpacity=".02"
                              />
                            </linearGradient>
                          ))}
                        </defs>
                        <CartesianGrid
                          vertical={false}
                          stroke="#253249"
                          strokeDasharray="4 4"
                        />
                        <XAxis dataKey="hour" tickMargin={10} minTickGap={23} />
                        <YAxis axisLine={false} />
                        <Tooltip
                          contentStyle={tip}
                          labelFormatter={(v) => v + " · hour starting"}
                        />
                        {["Events", "Alerts"].map((k, i) => (
                          <Area
                            key={k}
                            type="monotone"
                            dataKey={k}
                            fill={"url(#g" + i + ")"}
                            stroke={i ? "#9881ff" : "#2dd4bf"}
                            strokeWidth={2.4}
                            isAnimationActive={false}
                          />
                        ))}
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </section>
                <section>
                  <h2>Alerts by severity</h2>
                  <div className="distribution">
                    <div className="ring">
                      <PieChart width={164} height={164}>
                        <Pie
                          data={severity}
                          dataKey="value"
                          innerRadius={58}
                          outerRadius={77}
                          startAngle={90}
                          endAngle={-270}
                          stroke="#101a2b"
                          strokeWidth={3}
                          isAnimationActive={false}
                          onMouseEnter={(_, i) => highlight(i)}
                          onMouseLeave={() => highlight(-1)}
                          onClick={(_, i) => {
                            nav(1);
                            choose(levels[i]);
                          }}
                        >
                          {severity.map((v) => (
                            <Cell key={v.name} fill={v.fill} />
                          ))}
                        </Pie>
                      </PieChart>
                      <div>
                        {hover < 0 ? period.length : severity[hover].value}
                        <small>{levels[hover] || "Total alerts"}</small>
                      </div>
                    </div>
                    <div className="keys">
                      {severity.map((x) => (
                        <button
                          key={x.name}
                          onClick={() => {
                            nav(1);
                            choose(x.name);
                          }}
                        >
                          <i style={{ background: x.fill }} />
                          {x.name}
                          <b>{x.value}</b>
                        </button>
                      ))}
                    </div>
                  </div>
                </section>
              </div>
            </>
          )}
          {page <= 1 && (
            <section>
              {!page ? (
                <h2>
                  Recent alerts
                  <button className="link" onClick={() => nav(1)}>
                    View all alerts <ArrowRight />
                  </button>
                </h2>
              ) : (
                tools(levels, "severities")
              )}
              {table(
                ["Alert", "Severity", "Source", "Status", "Time", " "],
                list.map((x) => [
                  x.title,
                  <Badge value={x.severity} />,
                  <code>{x.source}</code>,
                  <Badge value={x.status} />,
                  stamp(x.time),
                  <ChevronRight />,
                ]),
                list.map((x) => x.id),
              )}
            </section>
          )}
          {page === 2 && (
            <section>
              {tools(["Open", "Investigating", "Resolved"], "statuses")}
              {table(
                [
                  "Incident",
                  "Title",
                  "Severity",
                  "Assignee",
                  "Status",
                  "Opened",
                ],
                cases.map((x) => [
                  x.id,
                  x.title,
                  <Badge value={x.severity} />,
                  x.owner,
                  <Badge value={x.status} />,
                  stamp(x.time),
                ]),
                cases.map((x) => x.id),
              )}
            </section>
          )}
          {page === 3 && (
            <section>
              {tools([...new Set(logs.map((x) => x.event))], "events")}
              {table(
                [
                  "Event ID",
                  "Time",
                  "Event",
                  "Account",
                  "Source",
                  "New device",
                ],
                logs
                  .filter((x) => matches(x) && (!filter || x.event === filter))
                  .map((x) => [
                    x.id,
                    stamp(x.time),
                    x.event,
                    x.account,
                    x.source,
                    x.new_device ? "Yes" : "No",
                  ]),
              )}
            </section>
          )}
          {page === 4 && (
            <section>
              {table(
                ["Indicator", "Category", "Confidence", "Evidence"],
                s.indicators.map((x) => [
                  <code>{x.value}</code>,
                  x.category,
                  x.confidence + "%",
                  <button
                    onClick={() => {
                      nav(3);
                      query(x.value);
                    }}
                  >
                    Related logs <ChevronRight />
                  </button>,
                ]),
              )}
            </section>
          )}
          {page === 5 && (
            <section>
              <h2>
                Sample baseline
                <button className="link" onClick={() => run(refresh)}>
                  <RotateCcw />
                  Recheck
                </button>
              </h2>
              {s.files.map((f) => (
                <div className="line" key={f.name}>
                  <h3>
                    {f.name} <Badge value={f.status} />
                  </h3>
                  Expected <code>{f.expected}</code>
                  <p>
                    Current <code>{f.actual}</code>
                  </p>
                </div>
              ))}
            </section>
          )}
          {page === 6 && (
            <section className="pad">
              <h2>Select an alert</h2>
              <select
                aria-label="Alert"
                value={chosen.id}
                onChange={(e) => {
                  pick(e.target.value);
                  answer(undefined);
                }}
              >
                {alerts.map((x) => (
                  <option key={x.id} value={x.id}>
                    {x.id} · {x.title}
                  </option>
                ))}
              </select>
              <p>
                {chosen.account} · {chosen.source} · {stamp(chosen.time)}
              </p>
              <button
                className="primary"
                disabled={busy}
                onClick={() => investigate(chosen.id)}
              >
                <Sparkles />
                Explain detection
              </button>
              {recommendation}
            </section>
          )}
          {page === 7 && (
            <section>
              <h2>Operations summary</h2>
              <p className="pad">
                {alerts.filter((x) => x.status === "Open").length} alerts
                awaiting triage ·{" "}
                {incidents.filter((x) => x.status === "Resolved").length}{" "}
                incidents resolved ·{" "}
                {logs.filter((x) => x.event === "Login failure").length} failed
                logins
              </p>
              {table(
                ["Dataset", "Records", "Report"],
                (["alerts", "incidents", "logs", "audit"] as const).map((k) => [
                  k,
                  s[k].length,
                  <button onClick={() => run(() => download(k))}>
                    <Download />
                    Export CSV
                  </button>,
                ]),
              )}
            </section>
          )}
          {page === 8 && (
            <section>
              <HistoryList items={s.audit} />
            </section>
          )}
          <footer>
            <Radio /> Synthetic data only ·{" "}
            {s.sandbox ? "Temporary sandbox" : "Public demo"} · Snapshot{" "}
            {stamp(now)}
          </footer>
        </article>
      </main>
      {modal && (
        <div
          className="overlay"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) show("");
          }}
        >
          <section className="dialog" role="dialog" aria-modal="true">
            <button
              className="close"
              aria-label="Close"
              onClick={() => show("")}
            >
              <X />
            </button>
            {modal === "sandbox" && (
              <>
                <h2>Temporary sandbox</h2>
                <p>
                  Each new workspace starts with fictional data and expires
                  after one hour. Switching leaves your current workspace. Use
                  fictional notes only.
                </p>
                <select
                  aria-label="Role"
                  value={role}
                  onChange={(e) => selectRole(e.target.value)}
                >
                  {["Security Analyst", "Admin", "Viewer"].map((x) => (
                    <option key={x}>{x}</option>
                  ))}
                </select>
                <p>
                  Analysts can simulate events and manage incidents. Admins can
                  also reset their sandbox. Viewers have read-only access.
                </p>
                <div className="actions">
                  <button
                    disabled={busy}
                    className="primary"
                    onClick={() => run(() => start(true))}
                  >
                    Create sandbox
                  </button>
                  {s.sandbox && (
                    <button onClick={() => run(() => start())}>
                      Exit to demo
                    </button>
                  )}
                  {s.role === "Admin" && (
                    <button
                      onClick={() =>
                        confirm("Reset this sandbox?") &&
                        run(() => mutate("reset", {}))
                      }
                    >
                      Reset data
                    </button>
                  )}
                </div>
              </>
            )}
            {modal === "simulate" && (
              <>
                <h2>Simulate event</h2>
                <p>
                  Generate synthetic telemetry in this sandbox. Five failures
                  from the same source within five minutes trigger one alert at
                  the threshold.
                </p>
                {["Login", "Failures", "Normal"].map((k, i) => (
                  <button
                    className="scenario"
                    key={k}
                    disabled={busy}
                    onClick={() =>
                      run(() => mutate("simulate", { scenario: k }))
                    }
                  >
                    {
                      [
                        "Suspicious login",
                        "Five failed logins",
                        "Normal login",
                      ][i]
                    }
                    <ChevronRight />
                  </button>
                ))}
              </>
            )}
            {a && (
              <>
                <small>
                  {a.id} · {stamp(a.time)}
                </small>
                <h2>{a.title}</h2>
                <Badge value={a.severity} /> <Badge value={a.status} />
                <p>
                  {a.account} · {a.source}
                </p>
                <button
                  onClick={() => {
                    nav(3);
                    query(a.evidence);
                  }}
                >
                  View evidence {a.evidence}
                  <ChevronRight />
                </button>
                {recommendation}
                {linked ? (
                  <button onClick={() => open(linked.id)}>
                    Open {linked.id}
                  </button>
                ) : can ? (
                  <button
                    disabled={busy}
                    className="primary"
                    onClick={() =>
                      run(() => mutate("incidents", { alert: a.id }))
                    }
                  >
                    Create incident
                  </button>
                ) : (
                  sandbox
                )}
              </>
            )}
            {c && (
              <>
                <small>{c.id}</small>
                <h2>{c.title}</h2>
                <button onClick={() => open(c.alert)}>
                  Source alert {c.alert}
                </button>
                {can ? (
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      const data = Object.fromEntries(
                        new FormData(e.currentTarget),
                      );
                      run(() => mutate("incidents/" + c.id, data, "PATCH"));
                    }}
                  >
                    <p>Assign to</p>
                    <select name="owner" defaultValue={c.owner}>
                      {s.owners.map((x) => (
                        <option key={x}>{x}</option>
                      ))}
                    </select>
                    <p>Status</p>
                    <select name="status" defaultValue={c.status}>
                      {["Open", "Investigating", "Resolved"].map((x) => (
                        <option key={x}>{x}</option>
                      ))}
                    </select>
                    <textarea
                      name="note"
                      maxLength={500}
                      placeholder="Fictional investigation note · required for resolution"
                    />
                    <button disabled={busy} className="primary">
                      Save changes
                    </button>
                  </form>
                ) : (
                  <p>
                    {c.owner} · {c.status}
                  </p>
                )}
                <h3>Activity history</h3>
                <HistoryList items={c.history} />
              </>
            )}
          </section>
        </div>
      )}
    </>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
