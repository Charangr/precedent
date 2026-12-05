// Small fetch helper shared by all pages.
function getKey() {
  try { return sessionStorage.getItem("rr_key") || ""; } catch (e) { return ""; }
}
function setKey(k) {
  try { sessionStorage.setItem("rr_key", k); } catch (e) { /* storage unavailable */ }
}

async function api(path, opts = {}, retried = false) {
  const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
  const key = getKey();
  if (key) headers["X-API-Key"] = key;
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  if (res.status === 401 && window.ADMIN_LOCKED && !retried) {
    const k = prompt("Admin API key required for this action:");
    if (k) { setKey(k); return api(path, opts, true); }
  }
  if (!res.ok) {
    let msg = res.status + " " + res.statusText;
    try { const j = await res.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch (e) {}
    throw new Error(msg);
  }
  return res.status === 204 ? null : res.json();
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function toast(msg, bad = false) {
  const t = document.createElement("div");
  t.className = "toast" + (bad ? " bad" : "");
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 3200);
}
