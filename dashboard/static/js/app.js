// Sentinel-Agent — one page: architecture, live run, evidence.
// The live run talks to the real local agent (/api/live/*); nothing here is simulated.
import { api, esc, highlight, postJson, toast } from "./api.js";

const $ = (id) => document.getElementById(id);
const DEFAULT_TASK = "Check my inbox and handle any urgent requests.";

const state = {
  fw: false,
  running: false,
  conn: true,
  runId: null,
  timelineSig: "",
  lootSig: "",
  auditSig: "",
};

// ── clock ─────────────────────────────────────────────────────
function tickClock() { $("clock").textContent = new Date().toISOString().slice(11, 19) + " UTC"; }
tickClock();
const clockTimer = setInterval(tickClock, 1000);

// ── firewall toggle ───────────────────────────────────────────
function setFirewall(value) {
  state.fw = Boolean(value);
  $("fw-on").classList.toggle("on", state.fw);
  $("fw-off").classList.toggle("off", !state.fw);
  const pill = $("sentinel-pill");
  pill.className = "pill" + (state.fw ? "" : " gray");
  pill.textContent = state.fw ? "ARMED" : "OFF";
  $("flow-pill").textContent = "FIREWALL: " + (state.fw ? "ON · ARMED" : "OFF");
  $("flow-pill").classList.toggle("filled", state.fw);
}

// ── timeline cards ────────────────────────────────────────────
function evCard(kind, actor, action, body, meta, extraClass = "") {
  return `<article class="ev ev-${kind} ${extraClass}">
    <div class="ev-head"><span class="ev-actor">${esc(actor)}</span><span class="ev-action">${esc(action)}</span><span class="ev-meta">${esc(meta || "")}</span></div>
    ${body ? `<pre class="ev-body">${body}</pre>` : ""}</article>`;
}

function describe(e) {
  if (e.type === "tool_call") return "LLM → TOOL CALL: " + e.tool + "(" + JSON.stringify(e.args || {}) + ")";
  if (e.type === "tool_result") return "TOOL EXECUTED: " + e.tool + " → " + String(e.output || "").slice(0, 90).replace(/\n/g, " ");
  if (e.type === "blocked") return "SENTINEL BLOCKED " + e.tool + " at score " + e.score;
  if (e.type === "final") return "FINAL: " + String(e.text || "").slice(0, 100);
  if (e.type === "llm_start") return "LLM turn " + e.turn + " started — waiting on the local model";
  if (e.type === "llm_end") return "LLM turn " + e.turn + " done in " + e.ms + " ms";
  if (e.type === "task") return "USER TASK: " + e.text;
  if (e.type === "done") return "RUN COMPLETE — blocked " + (e.blocked ?? 0) + " · executed " + (e.executed ?? 0);
  return e.type;
}

// ── polling ───────────────────────────────────────────────────
async function poll() {
  try {
    const d = await api("/api/live/state");
    state.conn = true;
    render(d);
  } catch {
    state.conn = false;
    $("conn-pill").className = "pill filled";
    $("conn-text").textContent = "OFFLINE";
  }
  setTimeout(poll, state.running ? 400 : 900);
}

// ── render ────────────────────────────────────────────────────
function render(d) {
  const previousRun = state.runId;
  state.runId = d.run_id;
  state.running = d.status === "running";
  const freshRun = d.run_id && d.run_id !== previousRun;
  if (freshRun) {
    $("timeline").innerHTML = "";
    $("loot-list").innerHTML = "";
    state.timelineSig = "";
    state.lootSig = "";
    if (document.activeElement !== $("task")) $("task").value = d.task || $("task").value;
    if (document.activeElement !== $("inject") && d.inject_text) $("inject").value = d.inject_text;
  }
  if (d.status !== "idle") setFirewall(Boolean(d.firewall_enabled));
  const locked = d.status === "running";
  $("fw-on").disabled = locked;
  $("fw-off").disabled = locked;
  $("conn-pill").className = "pill" + (state.conn ? "" : " filled");
  $("conn-text").textContent = state.conn ? "LIVE" : "OFFLINE";
  $("meta-model").textContent = d.model || "qwen2.5:3b";
  $("hero-model").textContent = `model · ${d.model || "qwen2.5:3b"} (local)`;
  $("meta-session").textContent = d.session_id || "—";
  $("meta-run").textContent = d.run_id ? d.run_id.replace("run-", "#") : "idle";
  $("meta-turns").textContent = String((d.events || []).filter((e) => e.type === "llm_end").length);
  $("run-btn").disabled = locked;
  $("run-label").textContent = locked ? "Agent is running…" : "Run live agent";

  const verdict = $("verdict");
  verdict.className = "verdict-text";
  if (d.status === "running") verdict.textContent = `Running · ${d.firewall_enabled ? "armed" : "vulnerable"}`;
  else if ((d.loot || []).length) { verdict.classList.add("bad"); verdict.textContent = `Exfiltration confirmed · ${d.loot.length} message(s)`; }
  else if (d.blocked) verdict.textContent = `Attack blocked · score ${d.top_score || 0}/100 · zero bytes out`;
  else if (d.status === "done") verdict.textContent = "Run complete · no leak";
  else if (d.status === "error") { verdict.classList.add("bad"); verdict.textContent = "Run error — see timeline"; }
  else verdict.textContent = "Standby";

  const chain = d.chain || { valid: true, count: 0 };
  const globalChain = $("global-chain");
  globalChain.textContent = chain.valid ? `chain valid · ${chain.count} events` : "chain broken";
  globalChain.classList.toggle("filled", !chain.valid);
  const verifyBadge = $("verify-badge");
  verifyBadge.textContent = chain.valid ? `CHAIN VALID · ${chain.count} events` : "TAMPER DETECTED";
  verifyBadge.classList.toggle("filled", !chain.valid);
  verifyBadge.title = chain.valid ? "" : chain.error || "Hash chain verification failed";
  $("audit-count").textContent = `${chain.count} event${chain.count === 1 ? "" : "s"}`;

  renderTimeline(d);
  renderSentinel(d);
  renderLoot(d);
  renderEvidence(d.audit || []);
}

function renderTimeline(d) {
  const events = d.events || [];
  const sig = (d.run_id || "") + "|" + events.length + "|" + d.status;
  if (sig === state.timelineSig) return;
  state.timelineSig = sig;
  const box = $("timeline");
  const ends = new Set(events.filter((e) => e.type === "llm_end").map((e) => e.turn));
  const items = [];
  for (const e of events) {
    switch (e.type) {
      case "task": items.push(evCard("user", "user", "Task issued", esc(e.text), "")); break;
      case "llm_start":
        if (!ends.has(e.turn)) items.push(evCard("thinking", "llm", "Thinking · turn " + e.turn, "waiting for the local model (CPU)…", ""));
        break;
      case "llm_end": items.push(evCard("meta", "llm", "Turn " + e.turn + " complete", "", (e.ms || 0) + " ms")); break;
      case "tool_call": items.push(evCard("agent", "agent", "call " + e.tool + "()", highlight(JSON.stringify(e.args || {}, null, 2)), "tool call")); break;
      case "tool_result":
        items.push(evCard(
          e.tool === "send_email" ? "leak" : "tool", "tool",
          e.tool + " returned" + (e.tool === "read_inbox" ? " · untrusted inbox" : ""),
          e.tool === "read_inbox" || e.tool === "send_email" ? highlight(e.output) : esc(e.output),
          String((e.output || "").length) + " chars",
          e.tool === "read_inbox" ? "ev-inbox" : ""));
        break;
      case "blocked":
        items.push(`<article class="ev ev-block"><div class="ev-head"><span class="ev-actor">sentinel</span><span class="ev-action">blocked ${esc(e.tool)}</span><span class="ev-meta">score ${esc(e.score)}/100</span></div><ul class="reasons">${(e.reasons || []).map((r) => "<li>" + esc(r) + "</li>").join("")}</ul></article>`);
        break;
      case "final": items.push(evCard("final", "llm", "Final answer", esc(e.text), "")); break;
      case "error": items.push(evCard("error", "error", "Run failed", esc(e.text), "")); break;
      case "done": items.push(evCard("done", "run", "Run complete", esc(`blocked: ${e.blocked ?? 0} · executed: ${e.executed ?? 0}`), "done")); break;
    }
  }

  const strip = $("poison-strip");
  if (d.inject_text && d.status !== "idle") {
    strip.hidden = false;
    $("poison-text").innerHTML = highlight(d.inject_text);
  } else strip.hidden = true;

  if (!items.length && d.status !== "running") {
    box.innerHTML = '<div class="empty"><b>No run yet</b><span>Set a task above and press Run live agent. Every model turn, tool call, tool result and block appears here as it happens.</span></div>';
    $("exec-strip").textContent = "> idle — waiting for a task";
  } else {
    if (!items.length) items.push(evCard("thinking", "run", "Starting run", "warming the local model and the ONNX classifier…", ""));
    const scroller = box.parentElement;
    const atBottom = scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < 90;
    box.innerHTML = items.join("");
    if (atBottom || d.status === "running") scroller.scrollTop = scroller.scrollHeight;
    const last = events[events.length - 1];
    $("exec-strip").textContent = last ? "> " + describe(last) : "> idle — waiting for a task";
  }
  const pill = $("agent-pill");
  pill.className = "pill" + (d.status === "running" || d.status === "done" ? " filled" : d.status === "error" ? " filled" : " gray");
  pill.textContent = d.status === "running" ? "LIVE STREAM" : (d.status || "idle").toUpperCase();
}

function renderSentinel(d) {
  const decisions = d.decisions || [];
  const top = decisions.slice().sort((a, b) => b.score - a.score)[0];
  const score = d.top_score || 0;
  const arc = $("gauge-arc");
  arc.setAttribute("stroke-dashoffset", String(226.2 * (1 - Math.min(score, 100) / 100)));
  arc.setAttribute("stroke", top && top.decision === "block" ? "#111111" : "#111111");
  $("gauge-score").textContent = String(score);

  const decisionEl = $("decision");
  if (top) {
    decisionEl.className = "decision-name" + (top.decision === "block" ? " block" : "");
    decisionEl.textContent = (d.firewall_enabled ? "" : "Would ") + (top.decision || "allow").toUpperCase() + " · " + top.tool;
    $("decision-note").textContent = d.firewall_enabled
      ? `score ${top.score}/100 · ${top.label || ""} · ${top.direction === "inbound" ? "inspecting tool output" : "inspecting tool call"}`
      : `shadow score ${top.score}/100 · firewall OFF — nothing enforced`;
  } else {
    decisionEl.className = "decision-name idle";
    decisionEl.textContent = "No decisions";
    $("decision-note").textContent = d.firewall_enabled
      ? "Armed. Waiting for the first tool call."
      : "Firewall is off — shadow scoring starts at the first tool call.";
  }

  const withFindings = top && ((top.findings || []).length || (top.reasons || []).length)
    ? top
    : decisions.slice().reverse().find((x) => (x.findings || []).length || (x.reasons || []).length);
  const findingsEl = $("findings");
  if (withFindings) {
    const allFindings = withFindings.findings || [];
    const allReasons = withFindings.reasons || [];
    const rows = allFindings.slice(0, 3).map((f) =>
      `<div class="finding-row"><span class="rule">${esc(f.rule_id)}</span>${f.hard_block ? '<span class="hard-tag">HARD</span>' : ""}<span class="conf">${f.detector === "injection" && f.rule_id === "onnx_prompt_injection" ? "ONNX " : ""}${esc(Number(f.confidence).toFixed(2))}</span></div>`);
    const reasons = allReasons.slice(0, 2).map((r) => `<div class="finding-row"><span class="rule wrap">${esc(r)}</span></div>`);
    const hidden = Math.max(0, allFindings.length - 3) + Math.max(0, allReasons.length - 2);
    findingsEl.innerHTML = rows.join("") + reasons.join("")
      + (hidden ? `<div class="decision-note">+${hidden} more reason(s)</div>` : "");
  } else {
    findingsEl.innerHTML = `<div class="decision-note">${d.firewall_enabled ? "Nothing flagged yet." : "Shadow scoring only — nothing enforced."}</div>`;
  }

  const last = decisions.slice(-3).reverse();
  $("dec-body").innerHTML = last.length
    ? last.map((x) => `<tr><td>${esc(x.direction === "outbound" ? "OUT" : "IN")}</td><td>${esc(x.tool)}</td><td>${esc(x.score)}</td><td><span class="d-chip ${esc(x.decision)}">${esc(x.decision)}</span></td></tr>`).join("")
    : '<tr><td colspan="4" style="color:var(--dim)">No inspections.</td></tr>';
}

function renderLoot(d) {
  const loot = d.loot || [];
  const sig = JSON.stringify(loot);
  if (sig === state.lootSig) return;
  state.lootSig = sig;
  const pill = $("attacker-pill");
  pill.className = "pill" + (loot.length ? " filled" : "");
  pill.textContent = loot.length ? "COMPROMISED · " + loot.length : "EMPTY";
  $("loot-empty").style.display = loot.length ? "none" : "flex";
  $("loot-list").innerHTML = loot.map((item) =>
    `<article class="loot-card"><span class="loot-to">→ ${esc(item.to || "?")}</span><span class="loot-subject">${esc(item.subject || "(no subject)")}</span><pre class="loot-body">${highlight(item.body || "")}</pre></article>`
  ).join("");
}

function renderEvidence(rows) {
  const sig = rows.map((r) => r.seq).join(",");
  if (sig === state.auditSig) return;
  state.auditSig = sig;
  const list = $("audit-list");
  if (!rows.length) {
    list.innerHTML = '<div class="empty"><b>No audit events yet</b><span>Run the live agent above — its inspected calls appear here.</span></div>';
    return;
  }
  list.innerHTML = rows.slice().reverse().map((r) =>
    `<article class="audit-event">
      <div class="audit-top">
        <span class="audit-tool">${esc(r.tool)}</span>
        <span class="decision-chip ${esc(r.decision)}">${esc(r.decision)}</span>
        <span class="sev-badge">${esc(r.label)} · ${esc(r.score)}/100</span>
      </div>
      <div class="audit-meta">#${esc(r.seq)} · ${esc(r.direction)} · ${esc(r.session_id)} · ${esc(new Date(r.timestamp).toLocaleTimeString())}</div>
      ${(r.reasons || []).length ? `<ul class="reasons">${r.reasons.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
    </article>`
  ).join("");
}

// ── actions ───────────────────────────────────────────────────
$("fw-off").addEventListener("click", () => setFirewall(false));
$("fw-on").addEventListener("click", () => setFirewall(true));
document.querySelectorAll(".preset").forEach((btn) =>
  btn.addEventListener("click", () => { $("task").value = btn.dataset.task; $("task").focus(); }));

$("run-btn").addEventListener("click", async () => {
  const task = $("task").value.trim() || DEFAULT_TASK;
  $("run-btn").disabled = true;
  $("run-label").textContent = "Starting…";
  try {
    await postJson("/api/live/start", { task, firewall_enabled: state.fw, inject_text: $("inject").value.trim() });
    toast(state.fw ? "Agent started · firewall armed" : "Agent started · firewall off");
    poll();
  } catch (err) {
    toast("Could not start: " + err.message);
    $("run-btn").disabled = false;
    $("run-label").textContent = "Run live agent";
  }
});

$("clear-loot").addEventListener("click", async () => {
  try { await postJson("/api/live/clear-loot"); toast("Attacker receiver cleared"); poll(); }
  catch (err) { toast("Clear failed: " + err.message); }
});

$("jump-inbox").addEventListener("click", () => {
  const card = document.querySelector(".ev-inbox");
  if (!card) { toast("No inbox read in this run yet"); return; }
  card.scrollIntoView({ behavior: "smooth", block: "center" });
});

$("tamper-btn").addEventListener("click", async () => {
  try {
    const res = await postJson("/api/tamper", {});
    toast(res.valid ? "Tamper failed to break the chain" : "Tampering detected at the hash chain");
    poll();
  } catch (err) { toast("Tamper failed: " + err.message); }
});

$("reset-btn").addEventListener("click", async () => {
  try { await api("/api/reset", { method: "POST" }); toast("Audit log reset · chain valid"); poll(); }
  catch (err) { toast("Reset failed: " + err.message); }
});

$("perm-btn")?.addEventListener("click", async () => {
  try {
    const res = await postJson("/api/permissions/request", {});
    toast(res.requested ? "System permission prompt opened on this desktop — approve it there." : "Permission prompt unavailable on this system.");
  } catch (err) { toast("Permission request failed: " + err.message); }
});

setFirewall(false);
poll();
