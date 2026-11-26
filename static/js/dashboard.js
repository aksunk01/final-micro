// Pi NIDS dashboard: polls the REST API and updates in place (no page reloads).
"use strict";

const REFRESH_MS = Number(document.body.dataset.refreshMs) || 2000;
const ACCENT = "#338ced";
const GRID = "rgba(255,255,255,0.06)";
const TICK = "#9c9c9c";
const state = { page: 1, pages: 1, filters: {} };

const $ = (id) => document.getElementById(id);
const fmtInt = (n) => (n ?? 0).toLocaleString();
function fmtBytes(n) {
  if (n == null) return "-";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
}
function fmtDuration(s) {
  if (s == null) return "-";
  s = Math.floor(s);
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d}d ${h}h ${m}m` : h ? `${h}h ${m}m` : `${m}m ${s % 60}s`;
}
const fmtMs = (v) => (v == null ? "-" : `${v < 1 ? v.toFixed(3) : v.toFixed(1)} ms`);
const fmtTime = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour12: false });

async function api(path) {
  const res = await fetch(path, { cache: "no-store" });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || body.status !== "ok") throw new Error(body.error?.message || `HTTP ${res.status}`);
  return body.data;
}

// ---- charts (single series each: no dual axes, no categorical palette needed) ----
Chart.defaults.color = TICK;
Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
Chart.defaults.animation = false;  // cheaper on a Pi-served page

function lineChart(id, label, formatter) {
  return new Chart($(id), {
    type: "line",
    data: { labels: [], datasets: [{ label, data: [], borderColor: ACCENT, backgroundColor: "rgba(51,140,237,0.15)",
      borderWidth: 2, fill: true, pointRadius: 0, pointHitRadius: 8, tension: 0.25 }] },
    options: {
      maintainAspectRatio: false,
      interaction: { mode: "index", intersect: false },
      plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c) => `${label}: ${formatter(c.parsed.y)}` } } },
      scales: {
        x: { grid: { color: GRID }, ticks: { maxTicksLimit: 6, maxRotation: 0 } },
        y: { beginAtZero: true, grid: { color: GRID }, ticks: { callback: formatter, maxTicksLimit: 5 } },
      },
    },
  });
}

function barChart(id, label) {
  return new Chart($(id), {
    type: "bar",
    data: { labels: [], datasets: [{ label, data: [], backgroundColor: ACCENT, borderRadius: 4, maxBarThickness: 18 }] },
    options: {
      indexAxis: "y", maintainAspectRatio: false,
      plugins: { legend: { display: false }, tooltip: { callbacks: { label: (c) => `${label}: ${fmtInt(c.parsed.x)}` } } },
      scales: { x: { beginAtZero: true, grid: { color: GRID }, ticks: { maxTicksLimit: 5 } },
                y: { grid: { display: false } } },
    },
  });
}

const charts = {
  pps: lineChart("c-pps", "Packets/s", (v) => Number(v).toFixed(v < 10 ? 1 : 0)),
  bps: lineChart("c-bps", "Bytes/s", (v) => `${fmtBytes(v)}/s`),
  proto: barChart("c-proto", "Packets"),
  top: barChart("c-top", "Packets"),
};

function setChart(chart, labels, values) {
  chart.data.labels = labels;
  chart.data.datasets[0].data = values;
  chart.update("none");
}

// ---- rendering helpers (textContent only: API strings are never parsed as HTML) ----
function cell(text, cls) {
  const td = document.createElement("td");
  td.textContent = text ?? "-";
  if (cls) td.className = cls;
  return td;
}
function sevCell(severity) {
  const td = document.createElement("td");
  const span = document.createElement("span");
  span.className = `sev sev-${severity}`;
  span.textContent = severity;
  td.appendChild(span);
  return td;
}
function emptyRow(tbody, text) {
  tbody.replaceChildren();
  const tr = document.createElement("tr");
  const td = cell(text, "empty");
  td.colSpan = 6;
  tr.appendChild(td);
  tbody.appendChild(tr);
}
function setMeter(id, pct) {
  const el = $(`m-${id}`);
  el.style.width = `${Math.min(100, pct ?? 0)}%`;
  el.classList.toggle("warn", (pct ?? 0) >= 85);
  $(`v-${id}`).textContent = pct == null ? "-" : `${pct.toFixed(0)}%`;
}

// ---- refreshers ----
async function refreshStatus() {
  const s = await api("/api/status");
  $("iface").textContent = s.interface;
  $("uptime").textContent = fmtDuration(s.uptime_seconds);
  const pill = $("status-pill");
  const label = s.synthetic ? `${s.monitoring_status} (synthetic)` : s.monitoring_status;
  pill.textContent = label.replace(/_/g, " ");
  pill.className = "pill " + ({ running: "running", capture_error: "error", replay_complete: "done" }[s.monitoring_status] || "");
  const box = $("error-box");
  box.hidden = !s.error;
  box.textContent = s.error ? `Capture problem: ${s.error}` : "";
}

async function refreshStatistics() {
  const s = await api("/api/statistics");
  $("t-packets").textContent = fmtInt(s.total_packets);
  $("t-bytes").textContent = fmtBytes(s.total_bytes);
  $("t-pps").textContent = s.packets_per_second.toFixed(1);
  $("t-events").textContent = fmtInt(s.suspicious_events);
  $("t-high").textContent = fmtInt(s.high_severity_events);
  $("t-devices").textContent = fmtInt(s.observed_devices);
  $("t-qdrops").textContent = fmtInt(s.app_queue_drops);
  $("t-kdrops").textContent = fmtInt(s.kernel_drops);
  $("t-latency").textContent = fmtMs(s.latency.processing_avg_ms);
  $("t-latency95").textContent = fmtMs(s.latency.processing_p95_ms);
  $("v-detlat").textContent = fmtMs(s.latency.detection_avg_ms);
  $("v-dbsize").textContent = fmtBytes(s.database_bytes);
}

async function refreshTraffic() {
  const [t, p] = await Promise.all([api("/api/traffic"), api("/api/protocols")]);
  const labels = t.history.map((h) => fmtTime(h.timestamp));
  setChart(charts.pps, labels, t.history.map((h) => h.packets_per_second));
  setChart(charts.bps, labels, t.history.map((h) => h.bytes_per_second));
  setChart(charts.top, t.top_sources.map((s) => s.ip), t.top_sources.map((s) => s.packets));
  const entries = Object.entries(p.protocols);
  setChart(charts.proto, entries.map((e) => e[0]), entries.map((e) => e[1]));
}

function queryString(extra = {}) {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries({ ...state.filters, ...extra })) if (v) params.set(k, v);
  return params.toString();
}

async function refreshEvents() {
  const data = await api(`/api/events?${queryString({ page: state.page, page_size: 25 })}`);
  state.pages = data.pages;
  const tbody = $("events-body");
  if (!data.events.length) {
    emptyRow(tbody, "No alerts match the current filters.");
  } else {
    tbody.replaceChildren(...data.events.map((e) => {
      const tr = document.createElement("tr");
      tr.append(cell(e.time, "mono"), cell(e.src_ip, "mono"), cell(e.dst_ip, "mono"),
                cell(e.detection_type, "mono"), sevCell(e.severity), cell(e.description));
      return tr;
    }));
  }
  $("page-info").textContent = `Page ${data.page} of ${data.pages} · ${fmtInt(data.total)} events`;
  $("prev-page").disabled = state.page <= 1;
  $("next-page").disabled = state.page >= data.pages;
}

async function refreshDevices() {
  const data = await api("/api/devices?limit=200");
  const tbody = $("devices-body");
  if (!data.devices.length) return emptyRow(tbody, "No devices observed yet.");
  tbody.replaceChildren(...data.devices.map((d) => {
    const tr = document.createElement("tr");
    tr.append(cell(d.ip, "mono"), cell(d.mac, "mono"), cell(d.first_seen_time, "mono"), cell(d.last_seen_time, "mono"),
              cell(fmtInt(d.packet_count)), cell(d.suspicious_count ? `${d.alert_count} (${d.suspicious_count} suspicious)` : String(d.alert_count)));
    return tr;
  }));
}

async function refreshSystem() {
  const s = await api("/api/system");
  setMeter("cpu", s.cpu.percent);
  setMeter("mem", s.memory.percent);
  setMeter("disk", s.disk.percent);
  $("v-temp").textContent = s.temperature_c == null ? "unavailable on this platform" : `${s.temperature_c.toFixed(1)} °C`;
  $("v-load").textContent = s.cpu.load_average ? s.cpu.load_average.join(" / ") : "-";
  $("v-sysup").textContent = fmtDuration(s.system_uptime_seconds);
  $("v-app").textContent = `${s.application.cpu_percent.toFixed(1)}% / ${s.application.rss_mb.toFixed(1)} MB`;
  $("v-threads").textContent = s.application.threads;
  $("v-helper").textContent = s.capture_helper ? `${s.capture_helper.rss_mb.toFixed(1)} MB` : "n/a (no helper process)";
}

async function refreshAll() {
  const results = await Promise.allSettled([refreshStatus(), refreshStatistics(), refreshTraffic(),
                                            refreshEvents(), refreshDevices(), refreshSystem()]);
  const failed = results.find((r) => r.status === "rejected");
  if (failed && !results.every((r) => r.status === "fulfilled")) {
    const pill = $("status-pill");
    if (results.every((r) => r.status === "rejected")) { pill.textContent = "dashboard offline"; pill.className = "pill error"; }
    console.warn("refresh error:", failed.reason);
  }
}

// ---- filters, paging, export ----
$("filters").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const form = new FormData(ev.target);
  state.filters = Object.fromEntries([...form.entries()].map(([k, v]) => [k, String(v).trim()]));
  if (state.filters.since) state.filters.since = String(new Date(state.filters.since).getTime() / 1000);
  state.page = 1;
  refreshEvents().catch((err) => emptyRow($("events-body"), `Filter error: ${err.message}`));
});
$("prev-page").addEventListener("click", () => { if (state.page > 1) { state.page--; refreshEvents(); } });
$("next-page").addEventListener("click", () => { if (state.page < state.pages) { state.page++; refreshEvents(); } });
$("export-btn").addEventListener("click", () => { window.location = `/api/events/export?${queryString()}`; });

refreshAll();
setInterval(refreshAll, REFRESH_MS);
