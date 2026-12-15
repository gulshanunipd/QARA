"use strict";
(() => {
  const $ = (s) => document.querySelector(s);
  let token = sessionStorage.getItem("aisemes_token") || "";
  let nodes = [];
  let timer = null;

  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
  const ago = (t) => {
    if (!t) return "—";
    const d = Date.now() / 1000 - t, a = Math.abs(d), s = d >= 0 ? " ago" : "";
    const pre = d < 0 ? "in " : "";
    if (a < 60) return pre + Math.round(a) + "s" + s;
    if (a < 3600) return pre + Math.round(a / 60) + "m" + s;
    return pre + Math.round(a / 3600) + "h" + s;
  };
  const toast = (m) => { const t = $("#toast"); t.textContent = m; t.classList.add("show"); setTimeout(() => t.classList.remove("show"), 2600); };

  async function api(path, opts = {}) {
    const r = await fetch(path, {...opts, headers: {"Authorization": "Bearer " + token, "Content-Type": "application/json", ...(opts.headers || {})}});
    if (r.status === 401) { logout(); throw new Error("Token rejected"); }
    if (!r.ok) { let d = r.statusText; try { d = (await r.json()).detail || d; } catch (e) {} throw new Error(d); }
    const ct = r.headers.get("content-type") || "";
    return ct.includes("json") ? r.json() : r.text();
  }

  function renderNodes() {
    const f = ($("#filter").value || "").toLowerCase();
    const rows = nodes.filter((n) => !f || n.node_id.toLowerCase().includes(f) || n.risk_band.includes(f) || n.last_status.toLowerCase().includes(f));
    $("#nodes tbody").innerHTML = rows.map((n) => `
      <tr>
        <td><a href="#" data-node="${esc(n.node_id)}">${esc(n.node_id)}</a><div class="muted">${esc(n.platform)}</div></td>
        <td><span class="badge b-${esc(n.status)}">${esc(n.status)}</span></td>
        <td><span class="badge b-${esc(n.last_status)}">${esc(n.last_status)}</span></td>
        <td><div class="risk band-${esc(n.risk_band)}"><div class="bar"><i style="width:${Math.round(100 * n.risk_score)}%"></i></div>${n.risk_score.toFixed(2)} <span class="muted">${esc(n.risk_band)}</span></div></td>
        <td>${ago(n.last_attested_at)}</td><td>${ago(n.next_attestation_at)}</td>
        <td><button data-recheck="${esc(n.node_id)}" title="Issue an immediate deep attestation challenge">Deep re-attest</button></td>
      </tr>`).join("") || `<tr><td colspan="7" class="muted">No nodes enrolled yet. Use <code>aisemes node enrol</code>.</td></tr>`;
  }

  async function refresh() {
    try {
      const [ns, al, pr, au, lg] = await Promise.all([
        api("/api/v1/nodes"), api("/api/v1/alerts" + ($("#alert-filter").value ? "?status=open" : "")),
        api("/api/v1/proposals?limit=30"), api("/api/v1/audit?limit=60"), api("/api/v1/ledger")]);
      nodes = ns;
      renderNodes();
      $("#k-nodes").textContent = ns.length;
      $("#k-pass").textContent = ns.filter((n) => n.last_status === "PASS").length;
      $("#k-fail").textContent = ns.filter((n) => n.last_status === "FAIL").length;
      $("#k-inc").textContent = ns.filter((n) => n.last_status !== "PASS" && n.last_status !== "FAIL").length;
      $("#k-alerts").textContent = al.filter((a) => a.status === "open").length;
      $("#k-ledger").textContent = lg.commitments;
      $("#k-audit").textContent = au.chain_ok ? "intact ✓" : "BROKEN at #" + au.first_bad_seq;
      $("#alerts").innerHTML = al.slice(0, 100).map((a) => `<li><span class="sev-${esc(a.severity)}">${esc(a.severity)}</span>
        <span>${esc(a.node_id)} · ${esc(a.category)}</span><span class="muted">${esc((a.detail.reasons || [a.detail.action || ""]).slice(0, 2).join(", "))}</span>
        <span class="muted" style="margin-left:auto">${ago(a.created_at)}</span>${a.status === "open" ? `<button data-ack="${esc(a.alert_id)}">Ack</button>` : ""}</li>`).join("") || `<li class="muted">No alerts.</li>`;
      $("#proposals").innerHTML = pr.map((p) => `<li><span class="badge b-${p.status === "final" ? "PASS" : p.status === "rejected" ? "FAIL" : "UNKNOWN"}">${esc(p.status)}</span>
        <span>${esc(p.node_id)} v${p.version}</span><span class="muted">verdict ${esc(p.verdict)}</span><span class="muted" style="margin-left:auto">${ago(p.created_at)}</span></li>`).join("") || `<li class="muted">No proposals.</li>`;
      $("#audit").innerHTML = au.entries.map((e) => `<li>#${e.seq} <span class="muted">${new Date(e.ts * 1000).toLocaleTimeString()}</span> <b>${esc(e.action)}</b> ${esc(e.subject)} <span class="muted">by ${esc(e.actor)}</span></li>`).join("");
      $("#refreshed").textContent = "updated " + new Date().toLocaleTimeString();
    } catch (e) { toast(e.message); }
  }

  async function showNode(id) {
    const s = await api("/api/v1/nodes/" + encodeURIComponent(id) + "/status");
    const rc = s.risk_components;
    $("#detail-body").innerHTML = `<h2>${esc(s.node_id)}</h2>
      <div class="kv"><b>Status</b><span class="badge b-${esc(s.status)}">${esc(s.status)}</span>
      <b>Last verdict</b><span class="badge b-${esc(s.last_status)}">${esc(s.last_status)}</span>
      <b>Risk</b><span>${s.risk_score.toFixed(3)} (${esc(s.risk_band)})${s.contained ? " · contained" : ""}</span>
      <b>Risk components</b><span class="mono">A=${rc.A_host.toFixed(2)} F=${rc.F_file.toFixed(2)} N=${rc.N_network.toFixed(2)} H=${rc.H_history.toFixed(2)}</span>
      <b>State version</b><span>${s.state_version}</span><b>GHV</b><span class="mono">${esc(s.ghv.slice(0, 32))}…</span>
      <b>Manifest</b><span>${s.manifest ? esc(s.manifest.id) + " v" + s.manifest.version : "none"}</span>
      <b>Next attestation</b><span>${ago(s.next_attestation_at)}</span></div>
      <h3>Recent decisions</h3><ul class="list">${s.recent_decisions.map((d) => `<li><span class="badge b-${esc(d.status)}">${esc(d.status)}</span>
        <span class="mono">${esc(d.reasons.slice(0, 3).join(", ") || "all checks passed")}</span><span class="muted" style="margin-left:auto">${ago(d.created_at)}</span></li>`).join("")}</ul>
      <p>${s.status === "quarantined" ? `<button class="primary" data-release="${esc(s.node_id)}">Release containment</button>` : ""}
      <button data-recheck="${esc(s.node_id)}">Deep re-attest</button></p>`;
    $("#detail").hidden = false;
  }

  document.addEventListener("click", async (ev) => {
    const t = ev.target;
    try {
      if (t.dataset.node) { ev.preventDefault(); await showNode(t.dataset.node); }
      else if (t.dataset.recheck) { await api(`/api/v1/attestations/${encodeURIComponent(t.dataset.recheck)}/recheck`, {method: "POST"}); toast("Deep attestation challenge issued"); refresh(); }
      else if (t.dataset.ack) { await api(`/api/v1/alerts/${t.dataset.ack}/ack`, {method: "POST"}); refresh(); }
      else if (t.dataset.release) { await api(`/api/v1/nodes/${encodeURIComponent(t.dataset.release)}/release`, {method: "POST"}); toast("Containment released"); $("#detail").hidden = true; refresh(); }
    } catch (e) { toast(e.message); }
  });
  $("#close-detail").onclick = () => { $("#detail").hidden = true; };
  $("#filter").oninput = renderNodes;
  $("#alert-filter").onchange = refresh;
  $("#export-decisions").onclick = async (ev) => {
    ev.preventDefault();
    try {
      const csv = await api("/api/v1/experiments/export?table=decisions&fmt=csv");
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([csv], {type: "text/csv"}));
      a.download = "decisions.csv"; a.click();
    } catch (e) { toast(e.message); }
  };

  function login() {
    $("#app").hidden = false; $("#welcome").hidden = true; $("#logout").hidden = false; $("#token").value = "";
    refresh(); clearInterval(timer); timer = setInterval(refresh, 3000);
  }
  function logout() {
    token = ""; sessionStorage.removeItem("aisemes_token"); clearInterval(timer);
    $("#app").hidden = true; $("#welcome").hidden = false; $("#logout").hidden = true;
  }
  $("#login").onsubmit = (ev) => { ev.preventDefault(); token = $("#token").value.trim(); if (!token) return; sessionStorage.setItem("aisemes_token", token); login(); };
  $("#logout").onclick = logout;
  if (token) login();
})();
