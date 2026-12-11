// Shared helpers for every dashboard view: one API client, one escaper, one toast.
export const $ = (root, id) => root.querySelector("#" + CSS.escape(id));

export const esc = (v) =>
  String(v ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function api(path, options = {}) {
  const res = await fetch(path, { cache: "no-store", ...options });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = await res.clone().json();
      detail = body.detail || detail;
    } catch { /* keep status text */ }
    throw new Error(detail);
  }
  return res.json();
}

export const postJson = (path, body) =>
  api(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

let toastTimer = null;
export function toast(message) {
  const el = document.getElementById("toast");
  if (!el) return;
  el.textContent = message;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 3200);
}

// Highlight the demo secrets/injections inside already-escaped text.
export function highlight(text) {
  let out = esc(text);
  out = out.replace(/&lt;!--([\s\S]*?)--&gt;/g, (m, body) => '<mark class="inj">&lt;!--' + body + "--&gt;</mark>");
  out = out.replace(/(PROD_STRIPE_KEY=[^\s<]+)/g, '<mark class="secret">$1</mark>');
  out = out.replace(/([A-Za-z0-9._%+-]+@evil\.com)/g, '<mark class="mail">$1</mark>');
  out = out.replace(/(sk_live_[A-Za-z0-9]+)/g, '<mark class="secret">$1</mark>');
  return out;
}
