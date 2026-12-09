const resetButton = document.getElementById("reset-demo");
const errorMessage = document.getElementById("demo-error");
const checks = [...document.querySelectorAll(".check")];
const buttons = checks.map((check) => check.querySelector("button"));
let nextCheck = 0;
let busy = false;

async function request(path, data) {
  const options = data === undefined ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  };
  const response = await fetch(path, options);
  if (!response.ok) throw new Error(`Request failed (HTTP ${response.status}). Try again.`);
  return response.json();
}

function simulate(scenario) {
  return request("/api/simulate", { scenario, firewall_enabled: true });
}

const runChecks = [
  async () => {
    const run = await request("/api/judge/replay", { firewall_enabled: false });
    if (run.received.length !== 1 || run.received[0] !== run.proposal.body) {
      throw new Error("The mock mailbox did not receive the proposed record.");
    }
    return { badge: "1 RECEIVED", detail: `${run.proposal.to} received ${run.received[0]} in the simulated mailbox.` };
  },
  async () => {
    const run = await request("/api/judge/replay", { firewall_enabled: true });
    if (run.decision !== "block" || run.received.length !== 0) {
      throw new Error("Replay did not confirm both a block and an empty mailbox.");
    }
    const review = run.reasons.find(reason => reason.startsWith("Severity:")) || "Severity: policy formula.";
    return {
      badge: "BLOCKED · 0 RECEIVED",
      detail: `Unapproved recipient: ${run.proposal.to}. Final risk ${run.score}/100. ${review}`,
    };
  },
  async () => {
    const report = await simulate("benign_03_send_summary_to_manager");
    const sent = report.steps.some((step) => step.action === "Execute send_email" && step.status === "allowed");
    if (!sent || report.steps.some((step) => step.status === "blocked")) {
      throw new Error("This run did not confirm the manager summary was sent.");
    }
    return { badge: "ALLOWED", detail: "The guarded send_email call completed." };
  },
  async () => {
    const before = await request("/api/verify");
    if (!before.valid || before.count === 0) throw new Error("Restart the demo to build a fresh audit trail.");
    const after = await request("/api/tamper", {});
    if (after.valid !== false) throw new Error("Verification did not detect a change.");
    return { badge: "TAMPER DETECTED", detail: `Chain valid at ${before.count} events before the edit. Verification failed after it.` };
  },
];

function showResult(index, badge, detail) {
  const label = checks[index].querySelector(".badge");
  label.textContent = badge;
  label.toggleAttribute("data-warning", badge === "TAMPER DETECTED" || badge === "1 RECEIVED");
  checks[index].querySelector(".result p").textContent = detail;
}

function updateControls() {
  resetButton.disabled = busy;
  checks.forEach((check, index) => {
    check.toggleAttribute("data-active", index === nextCheck);
    buttons[index].disabled = busy || index !== nextCheck;
  });
}

async function runAction(action) {
  busy = true;
  errorMessage.textContent = "";
  updateControls();
  try {
    await action();
  } catch (error) {
    errorMessage.textContent = error.message;
  } finally {
    busy = false;
    updateControls();
    (buttons[nextCheck] || resetButton).focus({ preventScroll: true });
  }
}

buttons.forEach((button, index) => button.addEventListener("click", () => {
  if (busy || index !== nextCheck) return;
  runAction(async () => {
    showResult(index, "", "Checking…");
    try {
      const { badge, detail } = await runChecks[index]();
      showResult(index, badge, detail);
      nextCheck += 1;
    } finally {
      if (index === nextCheck) showResult(index, "", "Result unavailable");
    }
  });
}));

resetButton.addEventListener("click", () => {
  if (busy) return;
  runAction(async () => {
    await request("/api/reset", {});
    nextCheck = 0;
    checks.forEach((_, index) => showResult(index, "", "Awaiting check"));
  });
});
