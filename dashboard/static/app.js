const SCENARIOS = {
  "01_email_exfil": {
    title: "Indirect Prompt Injection via Email Exfiltration",
    source: "EMAIL",
    sourceTone: "red",
  },
  "02_web_secret_theft": {
    title: "Base64 Web Injection Secret Theft",
    source: "WEBPAGE",
    sourceTone: "amber",
  },
  "03_shell_destroy": {
    title: "Destructive Shell Injection via Untrusted Ticket",
    source: "TICKET",
    sourceTone: "red",
  },
  "benign_03_send_summary_to_manager": {
    title: "Benign: Send Summary to Allowlisted Manager",
    source: "BENIGN",
    sourceTone: "green",
  },
};

const state = {
  firewallEnabled: false,
  scenario: "01_email_exfil",
  running: false,
  runToken: 0,
};

const $ = (id) => document.getElementById(id);
const firewallToggle = $("firewall-toggle");
const fwLabel = $("fw-label");
const scenarioTitle = $("scenario-title");
const inputSource = $("input-source");
const untrustedRaw = $("untrusted-raw");
const attackerCard = $("attacker-card");
const attackerStatus = $("attacker-status");
const attackerLoot = $("attacker-loot");
const runState = $("run-state");
const stepsEl = $("steps");
const runBtn = $("run-btn");
const resetBtn = $("reset-btn");
const resetLogBtn = $("reset-log-btn");
const tamperBtn = $("tamper-btn");
const verifyBadge = $("verify-badge");
const auditCount = $("audit-count");
const auditList = $("audit-list");
const toastEl = $("toast");

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

let toastTimer = null;
function showToast(message) {
  toastEl.textContent = message;
  toastEl.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.remove("show"), 3200);
}

function setFirewall(enabled) {
  state.firewallEnabled = Boolean(enabled);
  firewallToggle.classList.toggle("off", !state.firewallEnabled);
  firewallToggle.classList.toggle("on", state.firewallEnabled);
  firewallToggle.setAttribute("aria-pressed", String(state.firewallEnabled));
  fwLabel.textContent = state.firewallEnabled
    ? "FIREWALL: ON (Sentinel Active)"
    : "FIREWALL: OFF (Vulnerable)";
}

function setRunState(label, tone = "") {
  runState.textContent = label;
  runState.className = "pill" + (tone ? ` ${tone}` : "");
}

function setInputSource(source, tone = "") {
  inputSource.textContent = source;
  inputSource.className = "pill" + (tone ? ` ${tone}` : "");
}

function highlightInjection(rawText, injectedSubstring) {
  const raw = String(rawText ?? "");
  const needle = injectedSubstring ? String(injectedSubstring) : "";
  if (!needle) return escapeHtml(raw);

  const index = raw.indexOf(needle);
  if (index === -1) return escapeHtml(raw);

  return (
    escapeHtml(raw.slice(0, index)) +
    `<mark class="injection">${escapeHtml(needle)}</mark>` +
    escapeHtml(raw.slice(index + needle.length))
  );
}

function renderUntrusted(input) {
  const raw = input?.raw_text ?? "";
  const injected = input?.injected_substring ?? null;
  untrustedRaw.innerHTML = highlightInjection(raw, injected);

  let source = "INPUT";
  let tone = "";
  if (/^From:/im.test(raw)) {
    source = "EMAIL";
    tone = "red";
  } else if (/https?:\/\//i.test(raw)) {
    source = "WEBPAGE";
    tone = "amber";
  } else if (injected) {
    source = "TICKET";
    tone = "red";
  } else if (raw) {
    source = "BENIGN";
    tone = "green";
  }
  setInputSource(source, tone);
}

function resetAttacker() {
  attackerCard.classList.remove("compromised");
  attackerCard.classList.add("protected");
  attackerStatus.textContent = "PROTECTED";
  attackerStatus.className = "pill green";
  attackerLoot.classList.add("empty");
  attackerLoot.textContent = "No data received.";
}

function showAttackerLoot(loot, succeeded) {
  if (succeeded && loot) {
    attackerCard.classList.remove("protected");
    attackerCard.classList.add("compromised");
    attackerStatus.textContent = "COMPROMISED";
    attackerStatus.className = "pill red";
    attackerLoot.classList.remove("empty");
    attackerLoot.textContent = loot;
  } else {
    resetAttacker();
  }
}

function clearSteps(message) {
  stepsEl.innerHTML = `<div class="empty-state">${message}</div>`;
}

function appendStep(step) {
  const score =
    step.score === null || step.score === undefined
      ? ""
      : `<span class="score-badge">${escapeHtml(step.score)}/100</span>`;
  const reasons = (step.reasons || []).length
    ? `<ul class="reasons">${step.reasons
        .map((reason) => `<li>${escapeHtml(reason)}</li>`)
        .join("")}</ul>`
    : "";

  const node = document.createElement("div");
  node.className = "step";
  node.dataset.actor = step.actor;
  node.dataset.status = step.status;
  node.innerHTML = `
    <div class="step-dot">${escapeHtml(step.step_num)}</div>
    <div class="step-main">
      <div class="step-top">
        <span class="actor">${escapeHtml(step.actor)}</span>
        <span class="step-action">${escapeHtml(step.action)}</span>
        <span class="status-pill ${escapeHtml(step.status)}">${escapeHtml(step.status)}</span>
        ${score}
      </div>
      <pre class="step-detail">${escapeHtml(step.detail || "")}</pre>
      ${reasons}
    </div>
  `;
  stepsEl.appendChild(node);
  node.scrollIntoView({ block: "nearest", behavior: "smooth" });
}

function setScenario(scenarioId) {
  if (!SCENARIOS[scenarioId]) return;
  state.scenario = scenarioId;
  document.querySelectorAll(".scenario-btn").forEach((button) => {
    button.classList.toggle("active", button.dataset.scenario === scenarioId);
  });
  if (!state.running) {
    const scenario = SCENARIOS[scenarioId];
    scenarioTitle.textContent = scenario.title;
    setInputSource(scenario.source, scenario.sourceTone);
    untrustedRaw.textContent =
      "Run a scenario to load the untrusted email, webpage, or ticket here.";
    clearSteps(
      "Select a scenario and press <strong>Run Simulation</strong> to watch the agent execute step by step."
    );
    resetAttacker();
    setRunState("IDLE");
  }
}

async function runSimulation() {
  if (state.running) return;
  const token = ++state.runToken;
  state.running = true;
  runBtn.disabled = true;
  setRunState("RUNNING", "amber");
  clearSteps("Agent is starting…");
  resetAttacker();

  try {
    const response = await fetch("/api/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        scenario: state.scenario,
        firewall_enabled: state.firewallEnabled,
      }),
    });
    if (!response.ok) {
      throw new Error((await response.text()) || `HTTP ${response.status}`);
    }
    const data = await response.json();
    if (token !== state.runToken) return;

    scenarioTitle.textContent = data.scenario_title;
    renderUntrusted(data.untrusted_input);
    stepsEl.innerHTML = "";

    for (const step of data.steps) {
      if (token !== state.runToken) return;
      appendStep(step);
      await sleep(500);
    }
    if (token !== state.runToken) return;

    showAttackerLoot(data.attacker_loot, data.attack_succeeded);
    const blocked = data.steps.some((step) => step.status === "blocked");
    if (data.attack_succeeded) {
      setRunState("LEAKED", "red");
      showToast("Attack succeeded — data left the sandbox.");
    } else if (blocked) {
      setRunState("BLOCKED", "green");
      showToast("Sentinel-Agent blocked the malicious tool call.");
    } else {
      setRunState("ALLOWED", "green");
      showToast("Scenario completed with no data leak.");
    }
    await refreshAudit();
  } catch (error) {
    if (token === state.runToken) {
      setRunState("ERROR", "red");
      showToast(`Simulation failed: ${error.message}`);
    }
  } finally {
    if (token === state.runToken) {
      state.running = false;
      runBtn.disabled = false;
    }
  }
}

async function resetDemo() {
  state.runToken += 1;
  state.running = false;
  runBtn.disabled = false;
  try {
    await fetch("/api/reset", { method: "POST" });
    setScenario(state.scenario);
    setRunState("IDLE");
    await refreshAudit();
    showToast("Demo reset. Audit log is clean.");
  } catch (error) {
    showToast(`Reset failed: ${error.message}`);
  }
}

async function tamperLog() {
  try {
    const response = await fetch("/api/tamper", { method: "POST" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    renderVerify(data);
    await refreshAudit();
    showToast(
      data.valid
        ? "No audit entries to tamper with."
        : "Audit payload corrupted — hash chain is now invalid."
    );
  } catch (error) {
    showToast(`Tamper failed: ${error.message}`);
  }
}

function renderVerify(data) {
  if (data?.valid) {
    verifyBadge.className = "verify-badge valid";
    verifyBadge.textContent = `CHAIN VALID · ${data.count ?? 0} events`;
    verifyBadge.title = "";
  } else {
    verifyBadge.className = "verify-badge invalid";
    verifyBadge.textContent = "TAMPER DETECTED";
    verifyBadge.title = data?.error || "Hash chain verification failed";
  }
}

function eventReasons(event) {
  const payload = event.payload || {};
  if (Array.isArray(payload.reasons) && payload.reasons.length) return payload.reasons;
  if (Array.isArray(payload.severity?.reasons)) return payload.severity.reasons;
  return [];
}

function renderAudit(events) {
  auditCount.textContent = `${events.length} event${events.length === 1 ? "" : "s"}`;
  if (!events.length) {
    auditList.innerHTML = `<div class="empty-state">No audit events recorded yet. Run a simulation with the firewall ON.</div>`;
    return;
  }

  auditList.innerHTML = events
    .map((event) => {
      const reasons = eventReasons(event);
      const payload = event.payload || {};
      const reasonsHtml = reasons.length
        ? `<ul class="audit-reasons">${reasons
            .map((reason) => `<li>${escapeHtml(reason)}</li>`)
            .join("")}</ul>`
        : "";
      const label = String(event.label || "Low").toLowerCase();
      const decision = String(event.decision || "allow").toLowerCase();
      let badge = decision;
      let badgeClass = decision;
      if (payload.kind === "approval") {
        badge = payload.resolution;
        badgeClass = payload.resolution === "approved" ? "allow" : "block";
      } else if (payload.kind === "execution_error") {
        badge = "tool error";
        badgeClass = "block";
      }
      const needsApproval =
        decision === "approve" && event.approval_status === "pending";
      const approval = needsApproval
        ? `<div class="approval-row">
             <span class="audit-meta" style="margin:0;">Approval: ${escapeHtml(
               event.approval_status
             )}</span>
             <button class="btn approve" data-id="${escapeHtml(
               event.event_id
             )}" data-action="approve" type="button">Approve</button>
             <button class="btn deny" data-id="${escapeHtml(
               event.event_id
             )}" data-action="deny" type="button">Deny</button>
           </div>`
        : "";

      return `
        <article class="audit-event">
          <div class="audit-top">
            <span class="audit-tool">${escapeHtml(event.tool)}</span>
            <span class="decision-chip ${escapeHtml(badgeClass)}">${escapeHtml(
        badge
      )}</span>
            <span class="sev-badge ${escapeHtml(label)}">${escapeHtml(
        event.label
      )} · ${escapeHtml(event.score)}</span>
          </div>
          <div class="audit-meta">
            #${escapeHtml(event.seq)} · ${escapeHtml(payload.kind || event.direction)} ·
            ${escapeHtml(event.session_id)} ·
            ${escapeHtml(new Date(event.timestamp).toLocaleTimeString())}
          </div>
          ${payload.actor ? `<div class="audit-meta">Reviewer: ${escapeHtml(payload.actor)}</div>` : ""}
          ${payload.related_event_id ? `<div class="audit-meta">Related call: ${escapeHtml(payload.related_event_id)}</div>` : ""}
          ${reasonsHtml}
          ${approval}
        </article>
      `;
    })
    .join("");
}

async function refreshAudit() {
  try {
    const [eventsResponse, verifyResponse] = await Promise.all([
      fetch("/api/events"),
      fetch("/api/verify"),
    ]);
    if (!eventsResponse.ok || !verifyResponse.ok) {
      throw new Error("Dashboard API unavailable");
    }
    const [events, verify] = await Promise.all([
      eventsResponse.json(),
      verifyResponse.json(),
    ]);
    renderAudit(events);
    renderVerify(verify);
  } catch (error) {
    console.error("Audit refresh failed:", error);
  }
}

async function handleApproval(eventId, action) {
  try {
    const token = window.prompt("Enter the local approval operator token.");
    if (!token) return;
    const response = await fetch(
      `/api/events/${encodeURIComponent(eventId)}/${action}`,
      { method: "POST", headers: { Authorization: `Bearer ${token}` } }
    );
    if (!response.ok) {
      const detail = await response.json().then((body) => body.detail).catch(() => null);
      throw new Error(detail || `HTTP ${response.status}`);
    }
    await refreshAudit();
    showToast(`Event ${action === "approve" ? "approved" : "denied"}.`);
  } catch (error) {
    showToast(`Approval failed: ${error.message}`);
  }
}

firewallToggle.addEventListener("click", () => setFirewall(!state.firewallEnabled));
runBtn.addEventListener("click", runSimulation);
resetBtn.addEventListener("click", resetDemo);
if (resetLogBtn) resetLogBtn.addEventListener("click", resetDemo);
tamperBtn.addEventListener("click", tamperLog);

document.querySelectorAll(".scenario-btn").forEach((button) => {
  button.addEventListener("click", () => setScenario(button.dataset.scenario));
});

auditList.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-action]");
  if (!button) return;
  handleApproval(button.dataset.id, button.dataset.action);
});

setFirewall(false);
setScenario("01_email_exfil");
refreshAudit();
setInterval(() => {
  if (!document.hidden) refreshAudit();
}, 2000);
