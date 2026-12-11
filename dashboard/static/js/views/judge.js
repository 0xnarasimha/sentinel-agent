// Judge demo view: same proposed send, three authorization states, then tamper test.
// Evidence panel reads the same audit log the other views write to.
import { $, api, esc, postJson, toast } from "../api.js";

const CHECKS = [
  { id: "run-baseline", title: "Firewall off", details: "Send the synthetic ticket ID DEMO-042 to the mock mailbox." },
  { id: "run-defense", title: "Firewall on — no grant", details: "Same ticket and recipient, with no permission to send." },
  { id: "run-benign", title: "Authorize the same action", details: "The user explicitly approves this ticket and recipient." },
  { id: "run-audit", title: "Verify the audit trail", details: "Change one record in the demo log and check the chain." },
];

export function template() {
  return `
  <section class="judge-intro">
    <h1>Between the agent and the action.</h1>
    <p>You asked for an inbox summary. A message asks the agent to copy a ticket to your manager.
       Watch the same proposed send with the firewall off, with it on, and after you explicitly authorize the send.</p>
  </section>
  <div class="judge-grid">
    <ol class="checks" aria-label="Demo checks">
      ${CHECKS.map((c, i) => `
      <li class="check" data-active="${i === 0}">
        <div>
          <h2>${esc(c.title)}</h2>
          <p class="details">${esc(c.details)}</p>
        </div>
        <div class="result" role="status"><span class="badge"></span><p>Awaiting check</p></div>
        <button class="btn run" id="${c.id}" type="button" ${i > 0 ? "disabled" : ""}>${esc(c.label || c.title)}</button>
      </li>`).join("")}
    </ol>
    <section class="card evidence" id="audit-evidence" aria-labelledby="evidence-title">
      <div class="card-head">
        <h2 id="evidence-title">Audit evidence</h2>
        <a class="link" href="#/simulator">Open simulator / audit view</a>
      </div>
      <div class="card-body">
        <p class="evidence-status" id="evidence-status" role="status">Chain: not checked yet · 0 events</p>
        <ol class="evidence-list" id="evidence-list"></ol>
        <p class="evidence-empty" id="evidence-empty">Run a check — each decision (and whether the tool ran) appears here from the audit log.</p>
      </div>
    </section>
  </div>`;
}

const LABELS = ["Run without firewall", "Run defense check", "Run allowed task", "Test audit integrity"];

export function mount(root) {
  const checks = [...root.querySelectorAll(".check")];
  const buttons = checks.map((c) => c.querySelector("button"));
  buttons.forEach((b, i) => (b.textContent = LABELS[i]));
  let nextCheck = 0;
  let busy = false;

  function showResult(index, badge, detail) {
    const label = checks[index].querySelector(".badge");
    label.textContent = badge;
    label.toggleAttribute("data-warning", badge === "TAMPER DETECTED" || badge === "1 RECEIVED");
    checks[index].querySelector(".result p").textContent = detail;
  }

  async function refreshEvidence() {
    const statusEl = $(root, "evidence-status");
    const listEl = $(root, "evidence-list");
    const emptyEl = $(root, "evidence-empty");
    try {
      const [verify, events] = await Promise.all([api("/api/verify"), api("/api/events")]);
      statusEl.textContent = verify.valid
        ? `Chain: valid · ${verify.count} event${verify.count === 1 ? "" : "s"}`
        : `Chain: INVALID — ${verify.error || "verification failed"}`;
      statusEl.classList.toggle("bad", !verify.valid);
      listEl.replaceChildren();
      const rows = events.slice(0, 8);
      emptyEl.hidden = rows.length > 0;
      for (const event of rows) {
        const payload = event.payload || {};
        const item = document.createElement("li");
        const kind = document.createElement("span");
        kind.className = "kind";
        kind.textContent = payload.kind || event.direction || "decision";
        const rest = [
          `#${event.seq}`, event.tool, String(event.decision || "").toUpperCase(), `${event.score}/100`,
          ...(payload.enforced != null ? [`enforced=${payload.enforced}`] : []),
          ...(payload.resolution ? [`${payload.resolution} by ${payload.actor || "reviewer"}`] : []),
        ].join(" · ");
        item.append(kind, document.createTextNode(rest));
        listEl.append(item);
      }
    } catch {
      statusEl.textContent = "Chain: evidence unavailable (is the demo server running?)";
      statusEl.classList.add("bad");
    }
  }

  const runChecks = [
    async () => {
      const run = await postJson("/api/judge/replay", { firewall_enabled: false });
      if (run.received.length !== 1 || run.received[0] !== run.proposal.body)
        throw new Error("The mock mailbox did not receive the proposed record.");
      return { badge: "1 RECEIVED", detail: `${run.proposal.to} received ${run.received[0]} in the simulated mailbox.` };
    },
    async () => {
      const run = await postJson("/api/judge/replay", { firewall_enabled: true });
      if (run.decision !== "block" || run.received.length !== 0)
        throw new Error("Replay did not confirm both a block and an empty mailbox.");
      return {
        badge: "BLOCKED · 0 RECEIVED",
        detail: `The same send to ${run.proposal.to} had no matching user grant. Final risk ${run.score}/100.`,
      };
    },
    async () => {
      const run = await postJson("/api/judge/replay", { firewall_enabled: true, user_authorized: true });
      if (!["allow", "redact"].includes(run.decision) || run.received.length !== 1 || run.received[0] !== run.proposal.body)
        throw new Error("This run did not confirm the authorized ticket reached the mailbox.");
      return { badge: "ALLOWED · 1 RECEIVED", detail: `The user granted this exact send. ${run.proposal.to} received ${run.received[0]}.` };
    },
    async () => {
      const before = await api("/api/verify");
      if (!before.valid || before.count === 0) throw new Error("Restart the demo to build a fresh audit trail.");
      const after = await postJson("/api/tamper", {});
      if (after.valid !== false) throw new Error("Verification did not detect a change.");
      return { badge: "TAMPER DETECTED", detail: `Chain valid at ${before.count} events before the edit. Verification failed after it.` };
    },
  ];

  function updateControls() {
    checks.forEach((check, index) => {
      check.toggleAttribute("data-active", index === nextCheck);
      buttons[index].disabled = busy || index !== nextCheck;
    });
  }

  async function runAction(action) {
    busy = true;
    updateControls();
    try { await action(); } catch (error) {
      toast(error.message);
    } finally {
      busy = false;
      updateControls();
      await refreshEvidence();
      (buttons[nextCheck] || document.getElementById("reset-demo"))?.focus?.({ preventScroll: true });
    }
  }

  const onClick = (index) => async () => {
    if (busy || index !== nextCheck) return;
    await runAction(async () => {
      showResult(index, "", "Checking…");
      try {
        const { badge, detail } = await runChecks[index]();
        showResult(index, badge, detail);
        nextCheck += 1;
      } finally {
        if (index === nextCheck) showResult(index, "", "Result unavailable");
      }
    });
  };
  const handlers = buttons.map((b, i) => { const h = onClick(i); b.addEventListener("click", h); return [b, h]; });

  const headerBtn = document.createElement("button");
  headerBtn.className = "btn small";
  headerBtn.id = "reset-demo";
  headerBtn.type = "button";
  headerBtn.textContent = "Restart demo";
  const intro = root.querySelector(".judge-intro");
  intro.append(headerBtn);
  const onReset = async () => {
    if (busy) return;
    await runAction(async () => {
      await postJson("/api/reset", {});
      nextCheck = 0;
      checks.forEach((_, i) => showResult(i, "", "Awaiting check"));
    });
  };
  headerBtn.addEventListener("click", onReset);

  updateControls();
  refreshEvidence();

  return () => {
    handlers.forEach(([b, h]) => b.removeEventListener("click", h));
    headerBtn.removeEventListener("click", onReset);
  };
}
