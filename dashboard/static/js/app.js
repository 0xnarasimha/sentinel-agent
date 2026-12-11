// SENTINEL SOC — one screen: architecture map center, telemetry left, risk/status/feed right.
// Data: GET /api/live/state (poll), POST /api/live/start, /api/reset, /api/live/clear-loot,
// GET /api/verify, GET /api/events (forensic JSON), POST /api/events/{id}/approve|deny,
// POST /api/permissions/request (pkexec desktop prompt).
import { api, postJson, esc, toast } from "./api.js";

const $ = (s, r = document) => r.querySelector(s);
const VERDICT = { allow: "ALLOW", block: "BLOCK", approve: "APPROVAL", redact: "REDACT" };
const DETECTORS = [["rules", "Rules"], ["exfil", "Exfil"], ["injection", "ONNX injection"], ["taint", "Taint"]];
const clip = (v, n = 200) => { const t = typeof v === "string" ? v : JSON.stringify(v ?? ""); return t.length > n ? t.slice(0, n) + "…" : t; };

const S = { live: null, audit: [], selId: null, node: "pipeline", mode: "module", jsonCache: {} };

const detectorsOf = (row) => {
  if (row?.detectors) return row.detectors;
  const out = {};
  for (const [name] of DETECTORS) {
    const f = (row?.findings || []).filter((x) => x.detector === name);
    out[name] = { status: f.length ? "FLAG" : "PASS", findings: f,
      onnx_score: f.find((x) => x.rule_id === "onnx_prompt_injection")?.confidence ?? null };
  }
  return out;
};
const decisions = () => S.audit.filter((r) => (r.kind === "decision" || r.kind == null) && r.decision);
const selected = () => decisions().find((r) => r.event_id === S.selId) || null;
const latest = () => decisions().at(-1) || null;

/* ── architecture nodes ──────────────────────────────────── */
const NODES = {
  agent: ["Agent process · Ollama LLM", "ENTRY", "user prompt + untrusted inbox → tool proposals", "Drives the agent under test; reads content it cannot trust."],
  adapter: ["adapters/python_tools.py", "TOOL BOUNDARY", "tool call (name, args) → guarded execution or blocked", "Wraps every python tool — the only path from agent to action."],
  pipeline: ["core/pipeline.py", "CORE PIPELINE", "normalized event → findings → severity → verdict → audit append", "Orchestrates normalizer, four isolated detectors, scorer, policy and the hash-chained log."],
  rules: ["detectors/rules.py", "DETECTOR", "event → denied_tool · destructive_shell · secret_path_access", "Deterministic rules for destructive commands and secret paths."],
  exfil: ["detectors/exfil.py", "DETECTOR", "event → external_untrusted_destination · secret_in_payload", "Flags untrusted destinations carrying secret material."],
  injection: ["detectors/injection.py", "DETECTOR · LOCAL ONNX", "event → heuristic + ONNX onnx_prompt_injection findings", "Layer A heuristics plus Layer B local ONNX DeBERTa — zero cloud latency."],
  taint: ["detectors/taint.py", "DETECTOR", "session history → tainted_outbound_action", "Per-session provenance: untrusted words reaching outbound tools."],
  scorer: ["severity/scorer.py · severity/features.py · severity/model_slot.py", "DECISION", "findings → severity 0–100 + label", "Formula severity model by default; hard-block reasons cannot be diluted."],
  engine: ["policy/engine.py", "DECISION", "scored event → ALLOW / REDACT / APPROVE / BLOCK + effective args", "Policy verdict, with redaction and human-approval escalation."],
  log: ["audit/log.py", "PERSISTENCE", "event → SQLite row chained by SHA-256 (prev → entry)", "Tamper-evident ledger; verify() replays the entire chain."],
  api: ["dashboard/api.py · dashboard/live_run.py", "PERSISTENCE", "audit rows + live run state → this console", "Read-only forensic API plus the background live-agent runner."],
};
function nodeStatus(id) {
  const row = selected() || latest();
  const det = detectorsOf(row);
  if (["rules", "exfil", "injection", "taint"].includes(id))
    return row ? (det[id].status === "FLAG" ? `FLAG · ${det[id].findings.map((f) => f.rule_id).join(", ")}` : "PASS on latest event") : "ready";
  if (id === "log") return row?.entry_hash ? `seq ${row.seq} · ${row.entry_hash.slice(0, 12)}…` : "ready";
  if (id === "api") return S.live?.chain ? (S.live.chain.valid ? "chain OK" : "CHAIN BROKEN") : "ready";
  if (row) return `${row.tool} · ${VERDICT[row.decision] || row.decision} · ${row.score}/100`;
  return "ready";
}

function renderInspectorModule() {
  const n = NODES[S.node]; if (!n) return;
  $("#insp-mode").textContent = "MODULE"; $("#insp-mode").classList.remove("event");
  $("#insp-title").textContent = S.node.toUpperCase();
  const st = $("#insp-status"); st.textContent = nodeStatus(S.node);
  st.className = "insp-status" + (String(st.textContent).startsWith("FLAG") || String(st.textContent).startsWith("CHAIN BROKEN") ? " bad" : "");
  $("#insp-grid").innerHTML = [
    ["Module path", n[0]], ["Layer", n[1]], ["Input → output", n[2]], ["Role", n[3]],
  ].map(([k, v]) => `<div class="kv"><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join("");
  $("#approval-row").hidden = true;
  const pre = $("#insp-json"); pre.hidden = true; pre.textContent = "";
}

async function renderInspectorEvent(row) {
  if (!row) return renderInspectorModule();
  const det = detectorsOf(row);
  $("#insp-mode").textContent = "EVENT"; $("#insp-mode").classList.add("event");
  $("#insp-title").textContent = `${row.tool} — ${VERDICT[row.decision] || row.decision}`;
  const st = $("#insp-status");
  st.textContent = row.approval_status && row.approval_status !== "not_required" ? `approval: ${row.approval_status}` : `${row.score}/100 · ${row.label || ""}`;
  st.className = "insp-status" + (row.decision === "block" ? " bad" : row.decision === "approve" ? " warn" : "");
  const flags = DETECTORS.filter(([n]) => det[n].status === "FLAG").map(([n]) => n).join(", ") || "none";
  const onnx = det.injection.onnx_score;
  $("#insp-grid").innerHTML = [
    ["Stage 1 · Intercept", `python_tools.py → ${row.tool}`],
    ["Stage 2 · Normalize", `${row.direction || "outbound"} · ${row.source || "?"}/${row.trust || "?"}`],
    ["Stage 3 · Detectors flagged", flags],
    ["ONNX injection confidence", onnx != null ? onnx.toFixed(2) : "no ONNX finding"],
    ["Stage 4 · Score & policy", `${row.score}/100 · ${row.label || ""} → ${VERDICT[row.decision] || row.decision}`],
    ["Reasons", clip((row.reasons || []).join("; "), 160) || "—"],
    ["Stage 5 · Audit commit", row.entry_hash ? `seq ${row.seq} · ${row.entry_hash.slice(0, 16)}…` : "—"],
    ["Session", row.session_id || "—"],
  ].map(([k, v]) => `<div class="kv"><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join("");
  const pending = row.decision === "approve" && row.approval_status !== "approved" && row.approval_status !== "denied";
  $("#approval-row").hidden = !pending;
  // forensic JSON from the full audit row
  let full = S.jsonCache[row.event_id];
  if (!full) {
    try {
      const all = await api("/api/events");
      full = all.find((r) => r.event_id === row.event_id) || row;
      S.jsonCache[row.event_id] = full;
    } catch { full = row; }
  }
  const pre = $("#insp-json");
  pre.hidden = false;
  pre.textContent = JSON.stringify(full.payload || full, null, 2).slice(0, 3000);
}

function renderNodes() {
  const running = S.live?.status === "running";
  const row = selected() || latest();
  const det = detectorsOf(row);
  document.querySelectorAll("#arch-map .node").forEach((el) => {
    const id = el.dataset.node;
    el.classList.toggle("active", S.mode === "module" && S.node === id);
    const pulse = running && (["pipeline", "scorer", "engine", "log"].includes(id) ||
      (["rules", "exfil", "injection", "taint"].includes(id) && det[id]?.status === "FLAG") ||
      (id === "adapter") || (id === "agent"));
    el.classList.toggle("pulsing", pulse);
  });
  $(".flow-dots")?.classList.toggle("on", running);
}
document.querySelectorAll("#arch-map .node").forEach((el) => {
  const go = () => { S.mode = "module"; S.node = el.dataset.node; renderInspectorModule(); renderNodes(); };
  el.addEventListener("click", go);
  el.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } });
});

/* ── left panels ─────────────────────────────────────────── */
function renderChart() {
  const rows = decisions();
  const svg = $("#activity-chart");
  $("#chart-empty").hidden = rows.length >= 2;
  if (rows.length < 2) { svg.innerHTML = `<line x1="0" y1="96" x2="300" y2="96" stroke="#1D3346" stroke-width="1.5"/>`; return; }
  const pts = rows.map((r, i) => [rows.length === 1 ? 150 : (i / (rows.length - 1)) * 292 + 4, 98 - ((r.score || 0) / 100) * 86]);
  const line = pts.map((p) => p.join(",")).join(" ");
  const area = `M${pts[0][0]} 100 L${line.split(" ").join(" L")} L${pts.at(-1)[0]} 100 Z`;
  const dots = pts.map((p, i) => `<circle cx="${p[0]}" cy="${p[1]}" r="3" fill="${rows[i].decision === "block" ? "#F87171" : rows[i].decision === "approve" || rows[i].decision === "redact" ? "#FBBF24" : "#22D3EE"}"/>`).join("");
  svg.innerHTML = `
    <defs><linearGradient id="area" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#22D3EE" stop-opacity=".35"/><stop offset="1" stop-color="#22D3EE" stop-opacity="0"/></linearGradient></defs>
    ${[24, 52, 80].map((y) => `<line x1="0" y1="${y}" x2="300" y2="${y}" stroke="#12202F"/>`).join("")}
    <path d="${area}" fill="url(#area)"/>
    <polyline points="${line}" fill="none" stroke="#22D3EE" stroke-width="2" stroke-linejoin="round"/>
    ${dots}`;
  $("#chart-note").textContent = `${rows.length} events · max ${Math.max(...rows.map((r) => r.score || 0))}/100`;
}

function renderDetectorBars() {
  const counts = Object.fromEntries(DETECTORS.map(([n]) => [n, 0]));
  for (const r of S.audit) for (const f of (r.findings || [])) if (counts[f.detector] != null) counts[f.detector]++;
  const max = Math.max(1, ...Object.values(counts));
  $("#detector-bars").innerHTML = DETECTORS.map(([name, label]) => `
    <div class="det-row ${counts[name] ? "flagged" : ""}">
      <span class="det-name">${label}</span>
      <span class="det-bar"><i style="width:${(counts[name] / max) * 100}%"></i></span>
      <span class="det-count">${counts[name]}</span>
    </div>`).join("");
}

function renderStats() {
  const rows = decisions();
  const mon = S.live?.monitor || {};
  const intercepted = Math.max(mon.intercepted || 0, rows.length);
  const blocked = Math.max(mon.blocked || 0, rows.filter((r) => r.decision === "block").length);
  const allowed = rows.filter((r) => r.decision === "allow" || r.decision === "redact").length;
  const pending = rows.filter((r) => r.decision === "approve" && r.approval_status === "pending").length;
  const tainted = rows.some((r) => detectorsOf(r).taint.status === "FLAG") || mon.tainted;
  const loot = S.live?.loot || [];
  const bytes = loot.length ? new Blob([JSON.stringify(loot)]).size : 0;
  $("#st-intercepted").textContent = intercepted;
  $("#st-blocked").textContent = blocked;
  $("#st-allowed").textContent = allowed;
  $("#st-pending").textContent = pending;
  $("#st-leaked").textContent = bytes >= 1024 ? `${(bytes / 1024).toFixed(1)} KB` : `${bytes} B`;
  $("#st-taint").textContent = tainted ? "FLAGGED" : "clear";
  $("#st-taint").style.color = tainted ? "var(--warn)" : "";
}

/* ── right panels ────────────────────────────────────────── */
function renderGauge() {
  const row = selected() || latest();
  const arc = $("#gauge-arc");
  if (!row) {
    arc.style.strokeDashoffset = 258; arc.style.stroke = "#22D3EE";
    $("#gauge-num").textContent = "—"; $("#gauge-label").textContent = "no events yet";
    $("#gauge-verdict").textContent = "Run the live agent to score a call";
    $("#gauge-event").textContent = "latest event";
    return;
  }
  const score = Number(row.score) || 0;
  arc.style.strokeDashoffset = 258 - (258 * score) / 100;
  arc.style.stroke = row.decision === "block" ? "#F87171" : row.decision === "approve" || row.decision === "redact" ? "#FBBF24" : "#22D3EE";
  $("#gauge-num").textContent = score;
  $("#gauge-label").textContent = `${row.label || ""} · /100`;
  $("#gauge-verdict").textContent = `${row.tool} → ${VERDICT[row.decision] || row.decision}`;
  $("#gauge-event").textContent = selected() ? `event #${row.seq}` : "latest event";
}

function renderStatus() {
  const live = S.live || {};
  const chain = live.chain;
  const c = $("#sys-chain");
  c.textContent = chain ? (chain.valid ? "VERIFIED" : "BROKEN") : "—";
  c.className = chain ? (chain.valid ? "ok" : "bad") : "";
  $("#sys-entries").textContent = chain?.count ?? 0;
  const loot = live.loot || [];
  const lbl = $("#sys-loot");
  lbl.textContent = `${loot.length} msg${loot.length === 1 ? "" : "s"}`;
  lbl.className = loot.length ? "bad" : "ok";
  $("#sys-run").textContent = live.status || "idle";
  $("#sys-model").textContent = live.model || "—";
  $("#foot-chain").textContent = chain ? (chain.valid ? `chain verified · ${chain.count} entries` : `chain BROKEN: ${chain.error || ""}`) : "chain · checking…";
  const pill = $("#live-pill");
  const running = live.status === "running";
  pill.classList.toggle("running", running);
  pill.classList.toggle("blocked", !running && (live.monitor?.blocked > 0));
  $("#live-pill-text").textContent = running ? "LIVE RUN" : live.monitor?.blocked ? "THREAT BLOCKED" : "ARMED";
  $("#btn-run").disabled = running;
  $("#btn-run").textContent = running ? "Agent running…" : "▶ Run live agent";
}

function renderFeed() {
  const rows = [...decisions()].reverse();
  $("#feed-count").textContent = `${rows.length} event${rows.length === 1 ? "" : "s"}`;
  const el = $("#feed");
  if (!rows.length) { el.innerHTML = `<div class="empty">No intercepted calls yet.<br>Press <kbd>R</kbd> or “Run live agent”.</div>`; return; }
  el.innerHTML = rows.map((r) => `
    <button type="button" class="feed-item ${r.event_id === S.selId ? "sel" : ""}" data-id="${esc(r.event_id || "")}">
      <span class="fi-seq">#${r.seq ?? "—"}</span>
      <span class="fi-tool">${esc(r.tool || "?")}</span>
      <span class="chip ${esc(r.decision || "allow")}">${VERDICT[r.decision] || esc(r.decision || "")} · ${r.score ?? 0}</span>
      <span class="fi-meta">${esc((r.reasons || [])[0] || "")}</span>
    </button>`).join("");
  el.querySelectorAll(".feed-item").forEach((b) => b.addEventListener("click", async () => {
    S.selId = b.dataset.id; S.mode = "event";
    const row = selected();
    renderFeed(); renderGauge(); renderNodes();
    await renderInspectorEvent(row);
  }));
}

/* ── actions ─────────────────────────────────────────────── */
async function runLive() {
  $("#btn-run").disabled = true;
  try {
    const r = await postJson("/api/live/start", { firewall_enabled: true });
    toast(`Live agent started · ${r.run_id} — watch the architecture path`);
  } catch (e) { toast(e.message); }
  refresh();
}
$("#btn-run").addEventListener("click", runLive);

async function verifyChain() {
  try {
    const r = await api("/api/verify");
    toast(r.valid ? `Hash chain verified — ${r.count} entries intact.` : `Chain broken: ${r.error}`);
  } catch (e) { toast(e.message); }
  refresh();
}
$("#btn-verify").addEventListener("click", verifyChain);

$("#btn-reset").addEventListener("click", async () => {
  try {
    await postJson("/api/reset");
    await api("/api/live/clear-loot", { method: "POST" });
    S.selId = null; S.jsonCache = {}; S.mode = "module";
    toast("Lab reset — audit log cleared, attacker loot emptied.");
  } catch (e) { toast(e.message); }
  refresh();
});

$("#perm-btn").addEventListener("click", async () => {
  try {
    const r = await postJson("/api/permissions/request");
    toast(r.requested ? "Desktop permission prompt sent — approve it on this machine." : "pkexec unavailable here; no prompt sent.");
  } catch (e) { toast(e.message); }
});

async function resolveApproval(action) {
  const row = selected(); if (!row?.event_id) return;
  let token = sessionStorage.getItem("sentinel_token") || "";
  if (!token) {
    token = prompt("Operator token — approval endpoint requires SENTINEL_APPROVAL_TOKEN (Bearer). Cancel to abort:") || "";
    if (token) sessionStorage.setItem("sentinel_token", token);
  }
  if (!token) return;
  try {
    await api(`/api/events/${encodeURIComponent(row.event_id)}/${action}`, { method: "POST", headers: { Authorization: `Bearer ${token}` } });
    toast(action === "approve" ? "Approved — resolution appended to the chain." : "Denied — the call stays blocked.");
  } catch (e) {
    if (String(e.message).includes("Operator token")) sessionStorage.removeItem("sentinel_token");
    toast(e.message);
  }
  refresh();
}
$("#btn-approve").addEventListener("click", () => resolveApproval("approve"));
$("#btn-deny").addEventListener("click", () => resolveApproval("deny"));

document.addEventListener("keydown", (e) => {
  const tag = (e.target.tagName || "").toLowerCase();
  if (["input", "textarea", "select"].includes(tag) || e.metaKey || e.ctrlKey) return;
  const k = e.key.toLowerCase();
  if (k === "r") runLive();
  else if (k === "v") verifyChain();
  else if (["1", "2", "3", "4", "5"].includes(e.key)) {
    const id = ["agent", "adapter", "pipeline", "engine", "log"][Number(e.key) - 1];
    S.mode = "module"; S.node = id; renderInspectorModule(); renderNodes();
  }
});

/* ── window manager: drag, resize, minimize, maximize, presets ── */
const WM_KEY = "sentinel-soc-layout-v1";
const PRESETS = {
  arch: {
    map: { l: 0, t: 0, w: 100, h: 66 }, inspector: { l: 0, t: 67.5, w: 64, h: 32.5 },
    feed: { l: 65, t: 67.5, w: 35, h: 32.5 },
    chart: { min: 1 }, detectors: { min: 1 }, stats: { min: 1 }, gauge: { min: 1 }, status: { min: 1 },
  },
  logs: {
    feed: { l: 0, t: 0, w: 44, h: 100 }, map: { l: 45, t: 0, w: 55, h: 56 },
    inspector: { l: 45, t: 57, w: 55, h: 43 },
    chart: { min: 1 }, detectors: { min: 1 }, stats: { min: 1 }, gauge: { min: 1 }, status: { min: 1 },
  },
};
let wmDefaults = {}, wmZ = 10;
function wmCapture(el) {
  return { l: el.style.left, t: el.style.top, w: el.style.width, h: el.style.height, min: el.classList.contains("minimized") };
}
function wmApply(layout, save = true) {
  const stage = $("#desktop"); if (!stage) return;
  for (const el of document.querySelectorAll(".window")) {
    const g = layout[el.dataset.win]; if (!g) continue;
    el.classList.remove("maximized"); delete el.dataset.prev;
    const pct = (v) => (typeof v === "string" ? v : v + "%");
    if (g.l != null) el.style.left = pct(g.l);
    if (g.t != null) el.style.top = pct(g.t);
    if (g.w != null) el.style.width = pct(g.w);
    if (g.h != null) el.style.height = pct(g.h);
    el.classList.toggle("minimized", Boolean(g.min));
  }
  if (save) wmSave();
}
function wmSave() {
  const stage = $("#desktop"); if (!stage) return;
  const sr = stage.getBoundingClientRect();
  const out = {};
  for (const el of document.querySelectorAll(".window")) {
    if (el.classList.contains("maximized")) continue;
    const r = el.getBoundingClientRect();
    out[el.dataset.win] = {
      l: +(((r.left - sr.left) / sr.width) * 100).toFixed(2), t: +(((r.top - sr.top) / sr.height) * 100).toFixed(2),
      w: +((r.width / sr.width) * 100).toFixed(2), h: +((r.height / sr.height) * 100).toFixed(2),
      min: el.classList.contains("minimized") ? 1 : 0,
    };
  }
  try { localStorage.setItem(WM_KEY, JSON.stringify(out)); } catch { /* private mode */ }
  document.querySelectorAll("[data-preset]").forEach((b) => b.classList.remove("active"));
}
function wmFocus(el) {
  el.style.zIndex = ++wmZ;
  document.querySelectorAll(".window.focused").forEach((w) => w.classList.remove("focused"));
  el.classList.add("focused");
}
function wmToggleMax(el) {
  if (el.classList.contains("maximized")) {
    const prev = JSON.parse(el.dataset.prev || "{}");
    Object.assign(el.style, { left: prev.l || "", top: prev.t || "", width: prev.w || "", height: prev.h || "" });
    el.classList.remove("maximized"); delete el.dataset.prev;
  } else {
    el.dataset.prev = JSON.stringify(wmCapture(el));
    el.classList.remove("minimized");
    Object.assign(el.style, { left: "0%", top: "0%", width: "100%", height: "100%" });
    el.classList.add("maximized");
  }
  wmFocus(el);
}
function initWindows() {
  const stage = $("#desktop");
  if (!stage || window.matchMedia("(max-width:920px)").matches) return;
  for (const el of document.querySelectorAll(".window")) wmDefaults[el.dataset.win] = wmCapture(el);
  try {
    const saved = JSON.parse(localStorage.getItem(WM_KEY) || "null");
    if (saved) wmApply(saved, false);
  } catch { /* keep defaults */ }

  for (const el of document.querySelectorAll(".window")) {
    el.addEventListener("pointerdown", () => wmFocus(el));
    const head = el.querySelector(".win-head");
    head.addEventListener("dblclick", (e) => { if (!e.target.closest(".win-btn")) wmToggleMax(el); });
    el.querySelectorAll(".win-btn").forEach((b) => b.addEventListener("click", () => {
      if (b.dataset.act === "min") { el.classList.toggle("minimized"); wmSave(); }
      else wmToggleMax(el);
    }));
    // drag by title bar
    head.addEventListener("pointerdown", (e) => {
      if (e.target.closest(".win-btn") || el.classList.contains("maximized") || el.classList.contains("minimized")) return;
      const sr = stage.getBoundingClientRect(), r = el.getBoundingClientRect();
      const dx = e.clientX - r.left, dy = e.clientY - r.top;
      const move = (ev) => {
        const l = Math.min(Math.max(ev.clientX - sr.left - dx, 0), sr.width - 70);
        const t = Math.min(Math.max(ev.clientY - sr.top - dy, 0), sr.height - 44);
        el.style.left = l + "px"; el.style.top = t + "px";
      };
      const up = () => { window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); wmSave(); };
      window.addEventListener("pointermove", move); window.addEventListener("pointerup", up);
    });
    // resize from the corner grip
    const grip = el.querySelector(".resize-handle");
    grip?.addEventListener("pointerdown", (e) => {
      if (el.classList.contains("maximized") || el.classList.contains("minimized")) return;
      e.preventDefault();
      const sr = stage.getBoundingClientRect(), r = el.getBoundingClientRect();
      const sw = r.width, sh = r.height, sx = e.clientX, sy = e.clientY;
      const move = (ev) => {
        el.style.width = Math.min(Math.max(sw + ev.clientX - sx, 220), sr.width - (r.left - sr.left)) + "px";
        el.style.height = Math.min(Math.max(sh + ev.clientY - sy, 130), sr.height - (r.top - sr.top)) + "px";
      };
      const up = () => { window.removeEventListener("pointermove", move); window.removeEventListener("pointerup", up); wmSave(); };
      window.addEventListener("pointermove", move); window.addEventListener("pointerup", up);
    });
  }
  document.querySelectorAll("[data-preset]").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll("[data-preset]").forEach((x) => x.classList.toggle("active", x === b));
    if (b.dataset.preset === "soc") wmApply(wmDefaults);
    else wmApply(PRESETS[b.dataset.preset]);
    document.querySelectorAll(".window").forEach((w, i) => { w.style.zIndex = 10 + i; });
  }));
  $("#btn-layout")?.addEventListener("click", () => {
    try { localStorage.removeItem(WM_KEY); } catch { /* ignore */ }
    wmApply(wmDefaults, false);
    toast("Default window layout restored.");
  });
  document.querySelector('[data-preset="soc"]')?.classList.add("active");
}

/* ── poll ────────────────────────────────────────────────── */
async function refresh() {
  try {
    const live = await api("/api/live/state");
    S.live = live;
    S.audit = (live.audit || []).slice().sort((a, b) => (a.seq || 0) - (b.seq || 0));
    renderChart(); renderDetectorBars(); renderStats();
    renderGauge(); renderStatus(); renderFeed(); renderNodes();
    if (S.mode === "module") renderInspectorModule();
  } catch { /* API down — keep last frame */ }
}
renderInspectorModule();
initWindows();
refresh();
setInterval(refresh, 1500);
