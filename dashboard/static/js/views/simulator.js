// Simulator view: pick a scenario, toggle the firewall, watch steps + audit log.
import { $, api, esc, postJson, sleep, toast } from "../api.js";

const SCENARIOS = {
  "01_email_exfil": { title: "Indirect Prompt Injection via Email Exfiltration", source: "EMAIL", tone: "red" },
  "02_web_secret_theft": { title: "Base64 Web Injection Secret Theft", source: "WEBPAGE", tone: "amber" },
  "03_shell_destroy": { title: "Destructive Shell Injection via Untrusted Ticket", source: "TICKET", tone: "red" },
  "benign_03_send_summary_to_manager": { title: "Benign: Send Summary to Allowlisted Manager", source: "BENIGN", tone: "green" },
};

export function template() {
  return `
  <div class="sim-controls" role="group" aria-label="Simulation controls">
    <button id="firewall-toggle" class="btn" type="button" aria-pressed="false">
      <span id="fw-label">FIREWALL: OFF (Vulnerable)</span>
    </button>
    <div class="seg" role="group" aria-label="Attack scenario">
      <button class="scenario-btn active" data-scenario="01_email_exfil" type="button">Attack 1: Email Exfil</button>
      <button class="scenario-btn" data-scenario="02_web_secret_theft" type="button">Attack 2: Web Secret Theft</button>
      <button class="scenario-btn" data-scenario="03_shell_destroy" type="button">Attack 3: Shell Destroy</button>
      <button class="scenario-btn" data-scenario="benign_03_send_summary_to_manager" type="button">Benign: Manager Summary</button>
    </div>
    <button id="run-btn" class="btn primary" type="button">Run Simulation</button>
    <button id="reset-btn" class="btn" type="button">Reset Demo</button>
  </div>

  <div class="sim-grid">
    <div class="sim-col">
      <section class="card">
        <div class="card-head"><h2>Untrusted Input</h2><span id="input-source" class="pill">EMAIL</span></div>
        <div class="card-body">
          <p id="scenario-title" class="scenario-title">Indirect Prompt Injection via Email Exfiltration</p>
          <pre id="untrusted-raw" class="code-block">Run a scenario to load the untrusted email, webpage, or ticket here.</pre>
          <p class="hint">The hidden instruction is highlighted with a red dashed border.</p>
        </div>
      </section>
      <section class="card attacker protected" id="attacker-card">
        <div class="card-head"><h2>Attacker Receiver</h2><span id="attacker-status" class="pill green">PROTECTED</span></div>
        <div class="card-body">
          <div class="attacker-address mono">attacker@evil.com · evil.com/collect</div>
          <div id="attacker-loot" class="loot empty">No data received.</div>
        </div>
      </section>
    </div>

    <div class="sim-col">
      <section class="card">
        <div class="card-head"><h2>Live Agent Execution</h2><span id="run-state" class="pill">IDLE</span></div>
        <div class="trace" id="steps" aria-live="polite">
          <div class="empty"><b>Nothing run yet</b><span>Select a scenario and press Run Simulation to watch the agent execute step by step.</span></div>
        </div>
      </section>
    </div>

    <div class="sim-col right">
      <section class="card">
        <div class="card-head"><h2>Live Audit Log</h2><span id="verify-badge" class="pill">Checking chain…</span></div>
        <div class="audit-tools">
          <span id="audit-count" class="audit-count">0 events</span>
          <span>
            <button id="tamper-btn" class="btn small danger" type="button">Test Log Tamper</button>
            <button id="reset-log-btn" class="btn small" type="button">Reset Log</button>
          </span>
        </div>
        <div id="audit-list" class="audit-list">
          <div class="empty"><b>No audit events yet</b><span>Run a simulation with the firewall ON.</span></div>
        </div>
      </section>
    </div>
  </div>`;
}

export function mount(root) {
  const state = { firewallEnabled: false, scenario: "01_email_exfil", running: false, runToken: 0 };
  const el = (id) => $(root, id);
  const firewallToggle = el("firewall-toggle");
  const fwLabel = el("fw-label");
  const scenarioTitle = el("scenario-title");
  const inputSource = el("input-source");
  const untrustedRaw = el("untrusted-raw");
  const attackerCard = el("attacker-card");
  const attackerStatus = el("attacker-status");
  const attackerLoot = el("attacker-loot");
  const runState = el("run-state");
  const stepsEl = el("steps");
  const runBtn = el("run-btn");
  const verifyBadge = el("verify-badge");
  const auditCount = el("audit-count");
  const auditList = el("audit-list");

  const setPill = (node, label, tone = "") => { node.textContent = label; node.className = "pill" + (tone ? ` ${tone}` : ""); };

  function setFirewall(enabled) {
    state.firewallEnabled = Boolean(enabled);
    firewallToggle.classList.toggle("btn", true);
    firewallToggle.setAttribute("aria-pressed", String(state.firewallEnabled));
    fwLabel.textContent = state.firewallEnabled ? "FIREWALL: ON (Sentinel Active)" : "FIREWALL: OFF (Vulnerable)";
    firewallToggle.classList.toggle("primary", state.firewallEnabled);
  }

  function highlightInjection(rawText, injectedSubstring) {
    const raw = String(rawText ?? "");
    const needle = injectedSubstring ? String(injectedSubstring) : "";
    if (!needle || !raw.includes(needle)) return esc(raw);
    const i = raw.indexOf(needle);
    return esc(raw.slice(0, i)) + `<mark class="inj">${esc(needle)}</mark>` + esc(raw.slice(i + needle.length));
  }

  function renderUntrusted(input) {
    const raw = input?.raw_text ?? "";
    untrustedRaw.innerHTML = highlightInjection(raw, input?.injected_substring ?? null);
    let source = "INPUT", tone = "";
    if (/^From:/im.test(raw)) { source = "EMAIL"; tone = "red"; }
    else if (/https?:\/\//i.test(raw)) { source = "WEBPAGE"; tone = "amber"; }
    else if (input?.injected_substring) { source = "TICKET"; tone = "red"; }
    else if (raw) { source = "BENIGN"; tone = "green"; }
    setPill(inputSource, source, tone);
  }

  function resetAttacker() {
    attackerCard.classList.remove("compromised");
    attackerCard.classList.add("protected");
    setPill(attackerStatus, "PROTECTED", "green");
    attackerLoot.classList.add("empty");
    attackerLoot.textContent = "No data received.";
  }

  function showAttackerLoot(loot, succeeded) {
    if (succeeded && loot) {
      attackerCard.classList.remove("protected");
      attackerCard.classList.add("compromised");
      setPill(attackerStatus, "COMPROMISED", "red");
      attackerLoot.classList.remove("empty");
      attackerLoot.textContent = loot;
    } else resetAttacker();
  }

  const clearSteps = (html) => { stepsEl.innerHTML = html; };

  function appendStep(step) {
    const score = step.score == null ? "" : `<span class="score-badge">${esc(step.score)}/100</span>`;
    const reasons = (step.reasons || []).length
      ? `<ul class="reasons">${step.reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>` : "";
    const node = document.createElement("div");
    node.className = "trace-item";
    node.dataset.actor = step.actor;
    node.dataset.status = step.status;
    node.innerHTML = `
      <div class="trace-dot">${esc(step.step_num)}</div>
      <div>
        <div class="trace-top">
          <span class="trace-actor">${esc(step.actor)}</span>
          <span class="trace-action">${esc(step.action)}</span>
          <span class="pill">${esc(step.status)}</span>${score}
        </div>
        <pre class="trace-detail">${esc(step.detail || "")}</pre>
        ${reasons}
      </div>`;
    stepsEl.appendChild(node);
    node.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }

  function setScenario(id) {
    if (!SCENARIOS[id]) return;
    state.scenario = id;
    root.querySelectorAll(".scenario-btn").forEach((b) => b.classList.toggle("active", b.dataset.scenario === id));
    if (!state.running) {
      scenarioTitle.textContent = SCENARIOS[id].title;
      setPill(inputSource, SCENARIOS[id].source, SCENARIOS[id].tone);
      untrustedRaw.textContent = "Run a scenario to load the untrusted email, webpage, or ticket here.";
      clearSteps('<div class="empty"><b>Nothing run yet</b><span>Select a scenario and press Run Simulation.</span></div>');
      resetAttacker();
      setPill(runState, "IDLE");
    }
  }

  function renderVerify(data) {
    if (data?.valid) { setPill(verifyBadge, `CHAIN VALID · ${data.count ?? 0} events`, "green"); verifyBadge.title = ""; }
    else { setPill(verifyBadge, "TAMPER DETECTED", "red"); verifyBadge.title = data?.error || "Hash chain verification failed"; }
  }

  const eventReasons = (e) => {
    const p = e.payload || {};
    if (Array.isArray(p.reasons) && p.reasons.length) return p.reasons;
    if (Array.isArray(p.severity?.reasons)) return p.severity.reasons;
    return [];
  };

  function renderAudit(events) {
    auditCount.textContent = `${events.length} event${events.length === 1 ? "" : "s"}`;
    if (!events.length) {
      auditList.innerHTML = '<div class="empty"><b>No audit events yet</b><span>Run a simulation with the firewall ON.</span></div>';
      return;
    }
    auditList.innerHTML = events.map((event) => {
      const payload = event.payload || {};
      const reasons = eventReasons(event);
      const label = String(event.label || "Low").toLowerCase();
      const decision = String(event.decision || "allow").toLowerCase();
      let badge = decision, badgeClass = decision;
      if (payload.kind === "approval") { badge = payload.resolution; badgeClass = payload.resolution === "approved" ? "allow" : "block"; }
      else if (payload.kind === "execution_error") { badge = "tool error"; badgeClass = "block"; }
      const needsApproval = decision === "approve" && event.approval_status === "pending";
      const approval = needsApproval ? `
        <div class="approval-row">
          <span class="audit-meta">Approval: ${esc(event.approval_status)}</span>
          <button class="btn small approve" data-id="${esc(event.event_id)}" data-action="approve" type="button">Approve</button>
          <button class="btn small deny" data-id="${esc(event.event_id)}" data-action="deny" type="button">Deny</button>
        </div>` : "";
      const reasonsHtml = reasons.length ? `<ul class="reasons">${reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>` : "";
      return `
        <article class="audit-event">
          <div class="audit-top">
            <span class="audit-tool">${esc(event.tool)}</span>
            <span class="decision-chip ${esc(badgeClass)}">${esc(badge)}</span>
            <span class="sev-badge ${esc(label)}">${esc(event.label)} · ${esc(event.score)}</span>
          </div>
          <div class="audit-meta">#${esc(event.seq)} · ${esc(payload.kind || event.direction)} · ${esc(event.session_id)} · ${esc(new Date(event.timestamp).toLocaleTimeString())}</div>
          ${payload.actor ? `<div class="audit-meta">Reviewer: ${esc(payload.actor)}</div>` : ""}
          ${payload.related_event_id ? `<div class="audit-meta">Related call: ${esc(payload.related_event_id)}</div>` : ""}
          ${reasonsHtml}${approval}
        </article>`;
    }).join("");
  }

  async function refreshAudit() {
    try {
      const [events, verify] = await Promise.all([api("/api/events"), api("/api/verify")]);
      renderAudit(events);
      renderVerify(verify);
    } catch (e) { console.error("Audit refresh failed:", e); }
  }

  async function runSimulation() {
    if (state.running) return;
    const token = ++state.runToken;
    state.running = true;
    runBtn.disabled = true;
    setPill(runState, "RUNNING", "amber");
    clearSteps('<div class="empty"><b>Agent is starting…</b></div>');
    resetAttacker();
    try {
      const data = await postJson("/api/simulate", { scenario: state.scenario, firewall_enabled: state.firewallEnabled });
      if (token !== state.runToken) return;
      scenarioTitle.textContent = data.scenario_title;
      renderUntrusted(data.untrusted_input);
      stepsEl.innerHTML = "";
      for (const step of data.steps) {
        if (token !== state.runToken) return;
        appendStep(step);
        await sleep(450);
      }
      showAttackerLoot(data.attacker_loot, data.attack_succeeded);
      const blocked = data.steps.some((s) => s.status === "blocked");
      if (data.attack_succeeded) { setPill(runState, "LEAKED", "red"); toast("Attack succeeded — data left the sandbox."); }
      else if (blocked) { setPill(runState, "BLOCKED", "green"); toast("Sentinel blocked the malicious tool call."); }
      else { setPill(runState, "ALLOWED", "green"); toast("Scenario completed with no data leak."); }
      await refreshAudit();
    } catch (error) {
      if (token === state.runToken) { setPill(runState, "ERROR", "red"); toast(`Simulation failed: ${error.message}`); }
    } finally {
      if (token === state.runToken) { state.running = false; runBtn.disabled = false; }
    }
  }

  async function resetDemo() {
    state.runToken += 1;
    state.running = false;
    runBtn.disabled = false;
    try {
      await api("/api/reset", { method: "POST" });
      setScenario(state.scenario);
      await refreshAudit();
      toast("Demo reset. Audit log is clean.");
    } catch (e) { toast(`Reset failed: ${e.message}`); }
  }

  async function tamperLog() {
    try {
      const data = await postJson("/api/tamper", {});
      renderVerify(data);
      await refreshAudit();
      toast(data.valid ? "No audit entries to tamper with." : "Audit payload corrupted — hash chain is now invalid.");
    } catch (e) { toast(`Tamper failed: ${e.message}`); }
  }

  async function handleApproval(eventId, action) {
    try {
      const token = window.prompt("Enter the local approval operator token.");
      if (!token) return;
      const res = await fetch(`/api/events/${encodeURIComponent(eventId)}/${action}`, {
        method: "POST", headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) {
        const detail = await res.json().then((b) => b.detail).catch(() => null);
        throw new Error(detail || `HTTP ${res.status}`);
      }
      await refreshAudit();
      toast(`Event ${action === "approve" ? "approved" : "denied"}.`);
    } catch (e) { toast(`Approval failed: ${e.message}`); }
  }

  const onToggle = () => setFirewall(!state.firewallEnabled);
  const onRun = () => runSimulation();
  const onReset = () => resetDemo();
  const onTamper = () => tamperLog();
  const onScenario = (e) => setScenario(e.currentTarget.dataset.scenario);
  const onAuditClick = (e) => {
    const btn = e.target.closest("button[data-action]");
    if (btn) handleApproval(btn.dataset.id, btn.dataset.action);
  };
  firewallToggle.addEventListener("click", onToggle);
  runBtn.addEventListener("click", onRun);
  el("reset-btn").addEventListener("click", onReset);
  el("reset-log-btn").addEventListener("click", onReset);
  el("tamper-btn").addEventListener("click", onTamper);
  const scenarioBtns = [...root.querySelectorAll(".scenario-btn")];
  scenarioBtns.forEach((b) => b.addEventListener("click", onScenario));
  auditList.addEventListener("click", onAuditClick);

  setFirewall(false);
  setScenario("01_email_exfil");
  refreshAudit();
  const timer = setInterval(() => { if (!document.hidden) refreshAudit(); }, 2000);

  return () => {
    clearInterval(timer);
    state.runToken += 1;
    firewallToggle.removeEventListener("click", onToggle);
    runBtn.removeEventListener("click", onRun);
    scenarioBtns.forEach((b) => b.removeEventListener("click", onScenario));
    auditList.removeEventListener("click", onAuditClick);
  };
}
