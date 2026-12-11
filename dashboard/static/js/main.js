// App shell router: one page, three hash-routed views.
// Legacy paths (/judge, /live, /) deep-link into the matching view.
import { api } from "./api.js";
import * as judge from "./views/judge.js";
import * as simulator from "./views/simulator.js";
import * as live from "./views/live.js";

const VIEWS = { judge, simulator, live };
const viewEl = document.getElementById("view");
let cleanup = null;
let current = null;

function routeFromLocation() {
  const hash = location.hash.replace(/^#\/?/, "");
  if (VIEWS[hash]) return hash;
  const path = location.pathname.replace(/^\//, "");
  if (VIEWS[path]) return path;
  return "judge";
}

function render(route) {
  cleanup?.();
  cleanup = null;
  current = route;
  document.querySelectorAll(".tab").forEach((t) =>
    t.classList.toggle("active", t.dataset.route === route));
  const view = VIEWS[route];
  viewEl.innerHTML = view.template();
  cleanup = view.mount(viewEl) || null;
  if (document.title !== `Sentinel-Agent — ${route}`) {
    document.title = `Sentinel-Agent Firewall — ${route[0].toUpperCase()}${route.slice(1)}`;
  }
  viewEl.focus({ preventScroll: true });
  window.scrollTo({ top: 0 });
}

function navigate() {
  const route = routeFromLocation();
  if (route !== current) render(route);
  else if (!viewEl.innerHTML.trim()) render(route);
}

window.addEventListener("hashchange", navigate);

// Global chain pill in the header.
const chainPill = document.getElementById("global-chain");
async function refreshChain() {
  try {
    const v = await api("/api/verify");
    chainPill.className = "pill chain-pill " + (v.valid ? "green" : "red");
    chainPill.textContent = v.valid ? `chain valid · ${v.count}` : "chain broken";
    chainPill.title = v.valid ? "Audit hash chain verified" : (v.error || "Hash chain verification failed");
  } catch {
    chainPill.className = "pill chain-pill red";
    chainPill.textContent = "chain unavailable";
  }
}
refreshChain();
setInterval(() => { if (!document.hidden) refreshChain(); }, 3000);

navigate();
