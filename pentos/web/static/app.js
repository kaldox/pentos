// PentOS Console — Frontend (vanilla JS, offline, kein CDN).
const SEV = ["critical", "high", "medium", "low", "info"];
const SEV_COLOR = {
  critical: "var(--crit)", high: "var(--high)", medium: "var(--med)",
  low: "var(--low)", info: "var(--info)",
};
const state = { project: null, view: "overview" };

const $ = (s, r = document) => r.querySelector(s);
const el = (tag, cls, html) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (html != null) e.innerHTML = html;
  return e;
};
const esc = (s) => (s == null ? "" : String(s).replace(/[&<>"]/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])));

// Zugriffs-Token: einmalig als ?token=... in der URL (von "pentos serve" beim
// Start ausgegeben), danach in sessionStorage gemerkt und aus der sichtbaren
// URL entfernt. Ohne gültigen Token lehnt der Server jede /api/-Anfrage mit
// 401 ab (siehe pentos/web/server.py) -- auch lesende, wegen Loot/Credentials.
const TOKEN = (() => {
  const url = new URL(window.location.href);
  const fromUrl = url.searchParams.get("token");
  if (fromUrl) {
    sessionStorage.setItem("pentos_token", fromUrl);
    url.searchParams.delete("token");
    history.replaceState({}, "", url.pathname + url.search + url.hash);
    return fromUrl;
  }
  return sessionStorage.getItem("pentos_token") || "";
})();

async function api(path) {
  const r = await fetch(path, { headers: { "X-Pentos-Token": TOKEN } });
  if (!r.ok) throw new Error(await _apiError(r, path));
  return r.json();
}

async function apiPost(path, body) {
  const r = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Pentos-Token": TOKEN },
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error(await _apiError(r, path));
  return r.json();
}

async function _apiError(r, path) {
  if (r.status === 401) {
    return "Kein gültiger Zugriffs-Token. Dashboard über den beim Start " +
           "ausgegebenen Link neu öffnen (pentos serve).";
  }
  let msg = `${r.status} ${path}`;
  try { msg = (await r.json()).detail || msg; } catch (e) { /* ignore */ }
  return typeof msg === "string" ? msg : JSON.stringify(msg);
}

let STATUSES = ["Zu verifizieren", "Bestätigt", "Ausgenutzt", "False Positive", "Geschlossen"];

// ── Boot ───────────────────────────────────────────────────────────────
async function boot() {
  try {
    const { projects, active } = await api("/api/projects");
    try { STATUSES = (await api("/api/meta")).statuses || STATUSES; } catch (e) { /* ok */ }
    const sel = $("#project-select");
    sel.innerHTML = "";
    projects.forEach((p) => {
      const o = el("option"); o.value = p; o.textContent = p;
      sel.appendChild(o);
    });
    state.project = active && projects.includes(active) ? active : projects[0];
    if (state.project) sel.value = state.project;
    sel.onchange = () => { state.project = sel.value; render(); };
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.onclick = () => switchView(b.dataset.view);
    });
    initPalette();
    if (!state.project) { $("#content").innerHTML = emptyState("Kein Projekt", "Lege eins mit <code>pentos project new</code> an."); return; }
    render();
  } catch (e) {
    $("#conn").textContent = "offline";
    $("#content").innerHTML = emptyState("Backend nicht erreichbar", esc(e.message));
  }
}

function emptyState(title, sub) {
  return `<div class="empty"><b>${title}</b>${sub || ""}</div>`;
}

function switchView(view) {
  document.querySelectorAll(".nav-item").forEach((x) => x.classList.toggle("active", x.dataset.view === view));
  const btn = document.querySelector(`.nav-item[data-view="${view}"]`);
  state.view = view;
  $("#view-title").textContent = btn ? btn.lastChild.textContent.trim() : view;   // ohne das Symbol davor
  render();
}

// ── Render-Dispatch ────────────────────────────────────────────────────
async function render() {
  $("#proj-name").textContent = state.project || "—";
  const c = $("#content");
  c.innerHTML = `<div class="loading">Lade …</div>`;
  try {
    if (state.view === "overview") return renderOverview(c);
    if (state.view === "findings") return renderFindings(c);
    if (state.view === "hosts") return renderHosts(c);
    if (state.view === "graph") return renderGraph(c);
    if (state.view === "loot") return renderLoot(c);
    if (state.view === "notes") return renderNotes(c);
    if (state.view === "ai") return renderAI(c);
  } catch (e) {
    c.innerHTML = emptyState("Fehler beim Laden", esc(e.message));
  }
}

// ── Lagebild ───────────────────────────────────────────────────────────
async function renderOverview(c) {
  const s = await api(`/api/project/${encodeURIComponent(state.project)}/summary`);
  const k = s.counts;
  const cards = [
    ["Hosts", k.hosts, ""],
    ["Dienste", k.services, ""],
    ["Findings", k.findings, ""],
    ["Loot", k.loot, ""],
    ["Aufgaben", `${k.tasks_done}/${k.tasks_total}`, "erledigt"],
  ].map(([l, v, sub]) => `
    <div class="card stat">
      <div class="stat-label">${l}</div>
      <div class="stat-val">${v}</div>
      <div class="stat-sub">${sub}</div>
    </div>`).join("");

  const total = SEV.reduce((a, x) => a + (s.severity[capitalize(x)] || 0), 0);
  const donut = donutSVG(s.severity);
  const legend = SEV.map((x) => {
    const n = s.severity[capitalize(x)] || 0;
    return `<div class="legend-row">
      <span class="sw" style="background:${SEV_COLOR[x]}"></span>
      <span class="lg-name">${x}</span><span class="lg-count">${n}</span></div>`;
  }).join("");

  const feed = (s.activity || []).map((a) => `
    <div class="feed-item">
      <span class="feed-tick">${esc((a.at || "").slice(5, 16))}</span>
      <span class="feed-body"><span class="fa">${esc(a.action)}</span>
        ${a.detail ? `<div class="fd">${esc(a.detail)}</div>` : ""}</span>
    </div>`).join("") || `<div class="fd" style="color:var(--muted)">Noch keine Aktivität.</div>`;

  const risk = s.risk || { score: 0, level: "Minimal", color: "#95a5a6", active_count: 0 };
  const riskBox = `
    <div class="risk-box" style="border-left-color:${risk.color}">
      <div class="risk-score" style="color:${risk.color}">${risk.score}</div>
      <div class="risk-text">
        <div class="risk-level" style="color:${risk.color}">${esc(risk.level)}</div>
        <div class="stat-sub">Risk-Score aus ${risk.active_count} offenen Findings</div>
      </div>
    </div>`;

  c.innerHTML = `
    ${riskBox}
    <div class="stat-grid">${cards}</div>
    <div class="grid-2">
      <div class="card">
        <div class="panel-h"><h2>Severity-Verteilung</h2><span class="mono" style="color:var(--muted)">${total}</span></div>
        <div class="donut-wrap">${donut}<div class="legend">${legend}</div></div>
      </div>
      <div class="card">
        <div class="panel-h"><h2>Letzte Aktivität</h2></div>
        <div class="feed">${feed}</div>
      </div>
    </div>`;
}

function donutSVG(sevObj) {
  const segs = SEV.map((x) => ({ key: x, val: sevObj[capitalize(x)] || 0 }));
  const total = segs.reduce((a, s) => a + s.val, 0);
  const R = 58, C = 2 * Math.PI * R, cx = 74, cy = 74;
  if (total === 0) {
    return `<svg class="donut" viewBox="0 0 148 148">
      <circle cx="${cx}" cy="${cy}" r="${R}" fill="none" stroke="var(--line)" stroke-width="16"/>
      <text x="${cx}" y="${cy + 5}" text-anchor="middle" fill="var(--muted)" font-size="13" font-family="var(--mono)">leer</text></svg>`;
  }
  let off = 0, arcs = "";
  segs.forEach((s) => {
    if (!s.val) return;
    const len = (s.val / total) * C;
    arcs += `<circle cx="${cx}" cy="${cy}" r="${R}" fill="none"
      stroke="${SEV_COLOR[s.key]}" stroke-width="16"
      stroke-dasharray="${len} ${C - len}" stroke-dashoffset="${-off}"
      transform="rotate(-90 ${cx} ${cy})"/>`;
    off += len;
  });
  return `<svg class="donut" viewBox="0 0 148 148">
    <circle cx="${cx}" cy="${cy}" r="${R}" fill="none" stroke="var(--line)" stroke-width="16"/>
    ${arcs}
    <text x="${cx}" y="${cy - 2}" text-anchor="middle" fill="var(--text)" font-size="26" font-weight="700" font-family="var(--mono)">${total}</text>
    <text x="${cx}" y="${cy + 16}" text-anchor="middle" fill="var(--muted)" font-size="10" letter-spacing="1.5">FINDINGS</text>
  </svg>`;
}

// ── Findings ───────────────────────────────────────────────────────────
let _findings = [], _filter = "all";
async function renderFindings(c) {
  const { findings } = await api(`/api/project/${encodeURIComponent(state.project)}/findings`);
  _findings = findings;
  const chips = ["all", ...SEV].map((f) =>
    `<button class="chip ${_filter === f ? "active" : ""}" data-f="${f}">${f === "all" ? "Alle" : f}</button>`).join("");
  c.innerHTML = `<div class="filters">${chips}</div><div id="ftable"></div>`;
  c.querySelectorAll(".chip").forEach((ch) => ch.onclick = () => {
    _filter = ch.dataset.f;
    c.querySelectorAll(".chip").forEach((x) => x.classList.toggle("active", x === ch));
    drawFindings();
  });
  drawFindings();
}
function drawFindings() {
  const list = _findings.filter((f) => _filter === "all" || f.severity.toLowerCase() === _filter);
  const rows = list.map((f) => {
    const cvss = f.cvss_score != null ? `<span class="mono">${f.cvss_score}</span>` : "<span style='color:var(--faint)'>—</span>";
    const opts = STATUSES.map((s) => `<option value="${esc(s)}"${s === f.status ? " selected" : ""}>${esc(s)}</option>`).join("");
    return `<tr>
      <td><span class="badge sev-${f.severity.toLowerCase()}">${esc(f.severity)}</span></td>
      <td><a class="f-link" data-id="${f.id}">${esc(f.title)}</a>${f.description ? `<div style="color:var(--muted);font-size:12.5px;margin-top:3px">${esc(f.description.length > 160 ? f.description.slice(0, 159) + "…" : f.description)}</div>` : ""}</td>
      <td>${esc(f.category)}</td>
      <td><select class="status-sel" data-id="${f.id}">${opts}</select></td>
      <td>${cvss}</td>
    </tr>`;
  }).join("");
  $("#ftable").innerHTML = rows
    ? `<table class="tbl"><thead><tr><th>Severity</th><th>Titel</th><th>Kategorie</th><th>Status</th><th>CVSS</th></tr></thead><tbody>${rows}</tbody></table>`
    : emptyState("Keine Findings", "in dieser Auswahl.");
  // Status-Änderung speichern (optimistic)
  $("#ftable").querySelectorAll(".status-sel").forEach((sel) => {
    sel.onchange = async () => {
      const id = +sel.dataset.id, val = sel.value, prev = sel.dataset.prev || "";
      sel.disabled = true;
      try {
        await apiPost(`/api/project/${encodeURIComponent(state.project)}/finding/${id}/status`, { status: val });
        const f = _findings.find((x) => x.id === id);
        if (f) f.status = val;
        flash(sel, "ok");
      } catch (e) {
        flash(sel, "err");
        if (prev) sel.value = prev;
        alert("Speichern fehlgeschlagen: " + e.message);
      } finally {
        sel.disabled = false;
        sel.dataset.prev = sel.value;
      }
    };
    sel.dataset.prev = sel.value;
  });
  $("#ftable").querySelectorAll(".f-link").forEach((a) => {
    a.onclick = () => openFindingDetail(+a.dataset.id);
  });
}

function flash(el, kind) {
  el.style.transition = "box-shadow .2s";
  el.style.boxShadow = kind === "ok" ? "0 0 0 2px var(--brand)" : "0 0 0 2px var(--crit)";
  setTimeout(() => { el.style.boxShadow = "none"; }, 700);
}

// ── Hosts ──────────────────────────────────────────────────────────────
async function renderHosts(c) {
  const { hosts } = await api(`/api/project/${encodeURIComponent(state.project)}/hosts`);
  if (!hosts.length) { c.innerHTML = emptyState("Keine Hosts", "Scanne ein Ziel mit <code>pentos sweep</code>."); return; }
  c.innerHTML = hosts.map((h) => {
    const ports = h.services.map((s) => `
      <div class="port"><span class="pn">${s.port}/${esc(s.protocol)}</span>
      <span class="ps">${esc(s.name || "")} ${esc(s.product || "")} ${esc(s.version || "")}</span></div>`).join("")
      || `<div class="ps" style="color:var(--muted);padding:4px 4px">keine Dienste erfasst</div>`;
    return `<div class="host-card">
      <div class="host-head">
        <a class="host-ip h-link" data-id="${h.id}">${esc(h.address)}</a>
        <span class="host-meta">${esc(h.hostname || "")} ${h.os_guess ? "· " + esc(h.os_guess) : ""}</span>
        <span class="host-status">${esc(h.status || "")}</span>
      </div>
      <div class="ports">${ports}</div>
    </div>`;
  }).join("");
  c.querySelectorAll(".h-link").forEach((a) => { a.onclick = () => openHostDetail(+a.dataset.id); });
}

// ── Loot ───────────────────────────────────────────────────────────────
async function renderLoot(c) {
  const { loot } = await api(`/api/project/${encodeURIComponent(state.project)}/loot`);
  if (!loot.length) { c.innerHTML = emptyState("Kein Loot", "Erfasse Funde mit <code>pentos loot add</code>."); return; }
  const rows = loot.map((l) => `<tr>
    <td><span class="badge" style="color:var(--brand);background:rgba(45,212,191,.1)">${esc(l.type)}</span></td>
    <td>${esc(l.label)}</td>
    <td class="mono">${esc(l.value || "")}</td>
    <td>${esc(l.source || "")}</td></tr>`).join("");
  c.innerHTML = `<table class="tbl"><thead><tr><th>Typ</th><th>Label</th><th>Wert</th><th>Quelle</th></tr></thead><tbody>${rows}</tbody></table>`;
}

// ── Notizen ────────────────────────────────────────────────────────────
async function renderNotes(c) {
  const { notes } = await api(`/api/project/${encodeURIComponent(state.project)}/notes`);
  const form = `<div class="note-form card">
    <input id="nf-title" placeholder="Titel der Notiz" />
    <textarea id="nf-body" placeholder="Inhalt …" rows="3"></textarea>
    <div class="nf-row">
      <input id="nf-cat" placeholder="Kategorie (optional)" />
      <button id="nf-save" class="btn">Notiz speichern</button>
    </div>
  </div>`;
  const list = notes.length
    ? notes.map((n) => `<div class="note-card">
        <h3>${esc(n.title)}</h3>
        <div class="nmeta">${esc(n.category || "—")} · ${esc(n.created_at || "")}</div>
        <pre>${esc(n.body || "")}</pre></div>`).join("")
    : `<div class="empty"><b>Noch keine Notizen</b>Leg oben die erste an.</div>`;
  c.innerHTML = form + list;
  $("#nf-save").onclick = async () => {
    const title = $("#nf-title").value.trim();
    if (!title) { $("#nf-title").focus(); return; }
    const btn = $("#nf-save"); btn.disabled = true; btn.textContent = "Speichere …";
    try {
      await apiPost(`/api/project/${encodeURIComponent(state.project)}/notes`, {
        title, body: $("#nf-body").value, category: $("#nf-cat").value.trim() || null,
      });
      renderNotes(c);  // neu laden
    } catch (e) {
      alert("Speichern fehlgeschlagen: " + e.message);
      btn.disabled = false; btn.textContent = "Notiz speichern";
    }
  };
}

// ── Finding-Detail (Drawer mit Status-Historie) ────────────────────────
async function openFindingDetail(fid) {
  const drawer = $("#drawer"), panel = $("#drawer-panel");
  drawer.hidden = false;
  panel.innerHTML = `<div class="loading">Lade …</div>`;
  $("#drawer-back").onclick = closeDrawer;
  document.onkeydown = (e) => { if (e.key === "Escape") closeDrawer(); };
  let d;
  try {
    d = await api(`/api/project/${encodeURIComponent(state.project)}/finding/${fid}`);
  } catch (e) { panel.innerHTML = emptyState("Fehler", esc(e.message)); return; }

  const timeline = (d.history || []).map((h) => {
    const arrow = h.old ? `${esc(h.old)} → <b>${esc(h.new)}</b>` : `<b>${esc(h.new)}</b>`;
    return `<div class="tl-item">
      <span class="tl-dot"></span>
      <div class="tl-body">
        <div class="tl-head"><span class="tl-arrow">${arrow}</span>
          <span class="tl-ts mono">${esc((h.ts || "").slice(0, 16))}</span></div>
        ${h.note ? `<div class="tl-note">${esc(h.note)}</div>` : ""}
      </div></div>`;
  }).join("") || `<div class="fd" style="color:var(--muted)">Keine Historie.</div>`;

  const ev = (d.evidence || []).map((e) =>
    `<div class="ev-row"><span class="badge">${esc(e.kind)}</span> ${esc(e.description || e.path)}</div>`
  ).join("") || `<div class="fd" style="color:var(--muted)">Keine Belege.</div>`;

  const cvss = d.cvss_score != null
    ? `<span class="mono">${d.cvss_score}</span>${d.cvss_vector ? ` <span style="color:var(--muted)">${esc(d.cvss_vector)}</span>` : ""}`
    : "—";
  const opts = STATUSES.map((s) => `<option value="${esc(s)}"${s === d.status ? " selected" : ""}>${esc(s)}</option>`).join("");

  panel.innerHTML = `
    <div class="dr-head">
      <span class="badge sev-${d.severity.toLowerCase()}">${esc(d.severity)}</span>
      <button class="dr-close" id="dr-x">✕</button>
    </div>
    <h2 class="dr-title">${esc(d.title)}</h2>
    <div class="dr-meta">
      <span>${esc(d.category)}</span>${d.location ? ` · <span class="mono">${esc(d.location)}</span>` : ""}
      · <span>${d.auto ? "automatisch" : "manuell"}</span> · CVSS ${cvss}
    </div>
    ${d.description ? `<p class="dr-desc">${esc(d.description)}</p>` : ""}
    ${d.remediation ? `<div class="dr-rem"><b>Remediation</b><p>${esc(d.remediation)}</p></div>` : ""}

    <div class="dr-section"><h3>Status ändern</h3>
      <div class="dr-status">
        <select id="dr-status">${opts}</select>
        <input id="dr-note" placeholder="Notiz (z.B. 'Retest ok, gefixt')" />
        <button id="dr-save" class="btn">Setzen</button>
      </div>
    </div>

    <div class="dr-section"><h3>Status-Verlauf</h3><div class="timeline">${timeline}</div></div>
    <div class="dr-section"><h3>Belege</h3>${ev}</div>`;

  $("#dr-x").onclick = closeDrawer;
  $("#dr-save").onclick = async () => {
    const status = $("#dr-status").value, note = $("#dr-note").value.trim();
    const btn = $("#dr-save"); btn.disabled = true; btn.textContent = "…";
    try {
      await apiPost(`/api/project/${encodeURIComponent(state.project)}/finding/${fid}/status`,
        { status, note: note || null });
      openFindingDetail(fid);           // neu laden -> Timeline aktualisiert
      const f = _findings.find((x) => x.id === fid); if (f) f.status = status;
    } catch (e) {
      alert("Speichern fehlgeschlagen: " + e.message);
      btn.disabled = false; btn.textContent = "Setzen";
    }
  };
}
function closeDrawer() {
  $("#drawer").hidden = true;
  document.onkeydown = null;
  if (state.view === "findings" || state.view === "hosts") render();
}

// ── Host-Detail (Drawer mit Diensten, Findings, Notizen, Loot) ─────────
async function openHostDetail(hid) {
  const drawer = $("#drawer"), panel = $("#drawer-panel");
  drawer.hidden = false;
  panel.innerHTML = `<div class="loading">Lade …</div>`;
  $("#drawer-back").onclick = closeDrawer;
  document.onkeydown = (e) => { if (e.key === "Escape") closeDrawer(); };
  let d;
  try {
    d = await api(`/api/project/${encodeURIComponent(state.project)}/host/${hid}`);
  } catch (e) { panel.innerHTML = emptyState("Fehler", esc(e.message)); return; }

  const services = (d.services || []).map((s) => `
    <div class="port"><span class="pn">${s.port}/${esc(s.protocol)}</span>
    <span class="ps">${esc(s.name || "")} ${esc(s.product || "")} ${esc(s.version || "")}</span></div>`
  ).join("") || `<div class="fd" style="color:var(--muted)">Keine Dienste erfasst.</div>`;

  const findings = (d.findings || []).map((f) => `
    <div class="ev-row"><span class="badge sev-${f.severity.toLowerCase()}">${esc(f.severity)}</span>
    <a class="f-link" data-id="${f.id}">${esc(f.title)}</a>
    ${f.service ? `<span class="mono" style="color:var(--muted)"> · ${esc(f.service)}</span>` : ""}</div>`
  ).join("") || `<div class="fd" style="color:var(--muted)">Keine Findings.</div>`;

  const notes = (d.notes || []).map((n) => `
    <div class="ev-row">${esc(n.title)}${n.category ? ` <span style="color:var(--muted)">· ${esc(n.category)}</span>` : ""}</div>`
  ).join("") || `<div class="fd" style="color:var(--muted)">Keine Notizen.</div>`;

  const loot = (d.loot || []).map((l) => `
    <div class="ev-row"><span class="badge" style="color:var(--brand);background:rgba(45,212,191,.1)">${esc(l.type)}</span> ${esc(l.label)}</div>`
  ).join("");

  panel.innerHTML = `
    <div class="dr-head">
      <span class="badge">${esc(d.status || "")}</span>
      <button class="dr-close" id="dr-x">✕</button>
    </div>
    <h2 class="dr-title mono">${esc(d.address)}</h2>
    <div class="dr-meta">${esc(d.hostname || "")}${d.os_guess ? ` · ${esc(d.os_guess)}` : ""}</div>
    ${d.notes_text ? `<p class="dr-desc">${esc(d.notes_text)}</p>` : ""}

    <div class="dr-section"><h3>Dienste (${(d.services || []).length})</h3><div class="ports">${services}</div></div>
    <div class="dr-section"><h3>Findings (${(d.findings || []).length})</h3>${findings}</div>
    <div class="dr-section"><h3>Notizen (${(d.notes || []).length})</h3>${notes}</div>
    ${(d.loot || []).length ? `<div class="dr-section"><h3>Loot (${d.loot.length})</h3>${loot}</div>` : ""}`;

  $("#dr-x").onclick = closeDrawer;
  panel.querySelectorAll(".f-link").forEach((a) => {
    a.onclick = () => openFindingDetail(+a.dataset.id);
  });
}

// SVG-Bausteine, gemeinsam genutzt vom Host/Service/Finding-Graph und dem
// AD-Angriffspfad-Ausschnitt (siehe unten).
function gpEdge(x1, y1, x2, y2, dashed) {
  const mx = (x1 + x2) / 2;
  return `<path d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}"
    fill="none" stroke="var(--line)" stroke-width="1.5"${dashed ? ' stroke-dasharray="4 3"' : ""}/>`;
}
function gpClip(s, px) { const max = Math.floor(px / 6.2); return s.length > max ? s.slice(0, max - 1) + "…" : s; }
function gpNode(x, yy, w, label, cls, accent, fid) {
  const click = fid != null ? ` class="g-node ${cls}" data-fid="${fid}" style="cursor:pointer"` : ` class="g-node ${cls}"`;
  const bar = accent ? `<rect x="${x}" y="${yy}" width="4" height="22" rx="2" fill="${accent}"/>` : "";
  const tx = accent ? x + 12 : x + 10;
  return `<g${click}>
    <rect x="${x}" y="${yy}" width="${w}" height="22" rx="5" fill="var(--surface-2)" stroke="var(--line)"/>
    ${bar}
    <text x="${tx}" y="${yy + 15}" font-size="11.5" fill="var(--text)">${gpClip(label, w - 18)}</text>
  </g>`;
}

// ── AD-Angriffspfad-Ausschnitt (aus dem letzten BloodHound-Import) ──────
// Zeigt Domain -> Kategorie (Domain Admins/Kerberoastable/...) -> einzelne
// Konten als drei Spalten, analog zum Host/Service/Finding-Graph. Keine
// echten Kanten zwischen z.B. 'Kerberoastable' und 'Domain Admins', weil
// PentOS diese Beziehung nicht selbst berechnet (das bleibt BloodHounds Job)
// -- nur die Rohkategorien aus dem Import, ehrlich als solche dargestellt.
function buildAdGraphSvg(ad) {
  if (!ad) return null;
  const cats = [
    { key: "domain_admins", label: "Domain Admins", color: "var(--crit)" },
    { key: "kerberoastable", label: "Kerberoastable", color: "var(--high)" },
    { key: "asrep_roastable", label: "AS-REP-roastbar", color: "var(--high)" },
    { key: "unconstrained_delegation", label: "Uneingeschr. Delegation", color: "var(--med)" },
  ].filter((c) => (ad[c.key] || []).length > 0);
  if (!cats.length) return null;

  const COLX = { dom: 90, cat: 330, mem: 590 };
  const rowH = 28, padY = 40, gapCat = 16;
  let y = padY;
  const catY = {}, memY = {};
  cats.forEach((c) => {
    catY[c.key] = y;
    (ad[c.key] || []).forEach((m, i) => { memY[`${c.key}:${i}`] = y + i * rowH; });
    y += Math.max(rowH, (ad[c.key] || []).length * rowH) + gapCat;
  });
  const domY = Math.max(padY, padY + (y - padY) / 2 - rowH / 2);
  const W = 900, H = Math.max(y, domY + rowH) + padY / 2;

  let svg = `<svg viewBox="0 0 ${W} ${H}" class="apgraph" preserveAspectRatio="xMidYMin meet">`;
  cats.forEach((c) => {
    svg += gpEdge(COLX.dom + 120, domY + 11, COLX.cat, catY[c.key] + 11);
    (ad[c.key] || []).forEach((_m, i) => {
      svg += gpEdge(COLX.cat + 190, catY[c.key] + 11, COLX.mem, memY[`${c.key}:${i}`] + 11);
    });
  });
  svg += gpNode(COLX.dom, domY, 120, esc(ad.domain || "Domäne"), "g-host");
  cats.forEach((c) => {
    svg += gpNode(COLX.cat, catY[c.key], 190, `${esc(c.label)} (${ad[c.key].length})`, "g-svc", c.color);
    (ad[c.key] || []).forEach((m, i) => {
      svg += gpNode(COLX.mem, memY[`${c.key}:${i}`], 240, esc(m), "g-find", c.color);
    });
  });
  svg += `</svg>`;
  return svg;
}

// ── Angriffspfad (SVG, drei Spalten: Host -> Dienst -> Finding) ─────────
async function renderGraph(c) {
  const g = await api(`/api/project/${encodeURIComponent(state.project)}/graph`);
  if (!g.hosts.length && !g.findings.length) {
    c.innerHTML = emptyState("Kein Angriffspfad", "Scanne ein Ziel und erfasse Findings."); return;
  }
  // Spalten-Layout
  const COLX = { host: 90, svc: 360, find: 660 };
  const rowH = 34, padY = 40;
  const nodes = {}; const lines = [];
  let y = { host: padY, svc: padY, find: padY };

  const hostY = {}, svcY = {};
  g.hosts.forEach((h) => { hostY[h.id] = y.host; y.host += rowH * Math.max(1, countChildren(g, h.id)); });
  function countChildren(g, hid) {
    const svc = g.services.filter((s) => s.host_id === hid).length;
    const fh = g.findings.filter((f) => f.host_id === hid && !f.service_id).length;
    return Math.max(1, svc + fh);
  }
  g.services.forEach((s) => { svcY[s.id] = y.svc; y.svc += rowH; });
  const findY = {};
  g.findings.forEach((f) => { findY[f.id] = y.find; y.find += rowH; });

  const W = 860, H = Math.max(y.host, y.svc, y.find) + padY;
  let svg = `<svg viewBox="0 0 ${W} ${H}" class="apgraph" preserveAspectRatio="xMidYMin meet">`;
  // Kanten host->svc
  g.services.forEach((s) => {
    if (hostY[s.host_id] == null) return;
    svg += gpEdge(COLX.host + 120, hostY[s.host_id] + 11, COLX.svc, svcY[s.id] + 11);
  });
  // Kanten svc/host -> finding
  g.findings.forEach((f) => {
    if (f.service_id != null && svcY[f.service_id] != null)
      svg += gpEdge(COLX.svc + 150, svcY[f.service_id] + 11, COLX.find, findY[f.id] + 11);
    else if (f.host_id != null && hostY[f.host_id] != null)
      svg += gpEdge(COLX.host + 120, hostY[f.host_id] + 11, COLX.find, findY[f.id] + 11, true);
  });
  // Knoten
  g.hosts.forEach((h) => {
    svg += gpNode(COLX.host, hostY[h.id], 120, esc(h.label), "g-host");
  });
  g.services.forEach((s) => {
    svg += gpNode(COLX.svc, svcY[s.id], 150, esc(s.label), "g-svc");
  });
  g.findings.forEach((f) => {
    svg += gpNode(COLX.find, findY[f.id], 190, esc(f.title), "g-find",
      SEV_COLOR[f.severity.toLowerCase()] || "var(--line)", f.id);
  });
  svg += `</svg>`;

  const adSvg = buildAdGraphSvg(g.ad);
  const adBlock = adSvg ? `
    <div class="panel-h" style="margin-top:22px"><h2>Active-Directory-Angriffspfad</h2>
      <span class="mono" style="color:var(--muted)">${esc(g.ad.domain || "")}</span></div>
    <div class="ap-legend">
      <span><span class="sw" style="background:var(--brand)"></span>Domain</span>
      <span><span class="sw" style="background:var(--crit)"></span>Domain Admins</span>
      <span><span class="sw" style="background:var(--high)"></span>Kerberoastable / AS-REP-roastbar</span>
      <span style="color:var(--muted)">· aus dem letzten BloodHound-Import, keine berechneten Kanten dazwischen</span>
    </div>
    <div class="ap-scroll">${adSvg}</div>` : "";

  c.innerHTML = `<div class="ap-legend">
      <span><span class="sw" style="background:var(--brand)"></span>Host</span>
      <span><span class="sw" style="background:var(--med)"></span>Dienst</span>
      <span><span class="sw" style="background:var(--high)"></span>Finding (Severity-Farbe)</span>
      <span style="color:var(--muted)">· Finding anklicken für Details</span>
    </div>
    <div class="ap-scroll">${svg}</div>
    ${adBlock}`;
  c.querySelectorAll("[data-fid]").forEach((n) =>
    n.addEventListener("click", () => openFindingDetail(+n.dataset.fid)));
}



// ── KI: Frag dein Projekt + Einstellungen ──────────────────────────────
const LANGS = { de: "Deutsch", en: "English", es: "Español", fr: "Français",
  zh: "中文", hi: "हिन्दी", ar: "العربية", pt: "Português", ru: "Русский", ja: "日本語" };
async function renderAI(c) {
  let cfg;
  try { cfg = await api("/api/ai/config"); }
  catch (e) { c.innerHTML = emptyState("KI-Status nicht ladbar", esc(e.message)); return; }

  if (!cfg.available) {
    c.innerHTML = emptyState("Kein KI-Backend",
      "Konfiguriere es mit <code>pentos ai config --provider ollama --base-url http://&lt;ip&gt;:11434</code>.");
    return;
  }
  const langOpts = Object.entries(LANGS).map(([k, v]) =>
    `<option value="${k}"${k === cfg.language ? " selected" : ""}>${v}</option>`).join("");
  const verbOpts = ["concise", "normal", "detailed"].map((v) =>
    `<option value="${v}"${v === cfg.verbosity ? " selected" : ""}>${v}</option>`).join("");

  c.innerHTML = `
    <div class="grid-2 ai-grid">
      <div class="card">
        <div class="panel-h"><h2>Frag dein Projekt</h2>
          <span class="mono" style="color:var(--muted)">${esc(cfg.model || "")}</span></div>
        <div class="ai-ask">
          <textarea id="ai-q" rows="3" placeholder="z.B. Welche Dienste laufen und was wäre der erste Angriffsweg?"></textarea>
          <button id="ai-send" class="btn">Fragen</button>
        </div>
        <div id="ai-out" class="ai-out"></div>
      </div>
      <div class="card">
        <div class="panel-h"><h2>KI-Einstellungen</h2></div>
        <div class="ai-set">
          <label>Sprache<select id="set-lang">${langOpts}</select></label>
          <label>Verbosity<select id="set-verb">${verbOpts}</select></label>
          <label>Temperatur <span id="temp-val" class="mono">${cfg.temperature}</span>
            <input id="set-temp" type="range" min="0" max="1" step="0.1" value="${cfg.temperature}"/></label>
          <label class="ai-check"><input id="set-auto" type="checkbox" ${cfg.auto_model ? "checked" : ""}/> Auto-Modell (bestes je Aufgabe)</label>
          <label>Persona<textarea id="set-persona" rows="2" placeholder="z.B. knapper OSCP-Mentor">${esc(cfg.persona || "")}</textarea></label>
          <button id="set-save" class="btn">Einstellungen speichern</button>
          <div id="set-msg" class="ai-msg"></div>
        </div>
      </div>
    </div>`;

  $("#set-temp").oninput = (e) => { $("#temp-val").textContent = e.target.value; };
  $("#ai-send").onclick = async () => {
    const q = $("#ai-q").value.trim();
    if (!q) { $("#ai-q").focus(); return; }
    const btn = $("#ai-send"); btn.disabled = true; btn.textContent = "Denkt nach …";
    $("#ai-out").innerHTML = `<div class="loading">KI arbeitet …</div>`;
    try {
      const r = await apiPost(`/api/project/${encodeURIComponent(state.project)}/ai/ask`, { question: q });
      const src = (r.sources || []).map((s) => `<span class="ai-src">${esc(s.label)} <span class="mono">${s.score}</span></span>`).join("");
      $("#ai-out").innerHTML = `<div class="ai-answer">${esc(r.answer).replace(/\n/g, "<br>")}</div>
        ${src ? `<div class="ai-srcs">Quellen: ${src}</div>` : ""}
        <div class="ai-model mono">${esc(r.model || "")}</div>`;
    } catch (e) {
      $("#ai-out").innerHTML = emptyState("Fehler", esc(e.message));
    } finally { btn.disabled = false; btn.textContent = "Fragen"; }
  };
  $("#set-save").onclick = async () => {
    const body = {
      language: $("#set-lang").value, verbosity: $("#set-verb").value,
      temperature: parseFloat($("#set-temp").value), auto_model: $("#set-auto").checked,
      persona: $("#set-persona").value.trim(),
    };
    const btn = $("#set-save"); btn.disabled = true;
    try {
      await apiPost("/api/ai/config", body);
      $("#set-msg").innerHTML = `<span style="color:var(--brand)">Gespeichert.</span>`;
    } catch (e) {
      $("#set-msg").innerHTML = `<span style="color:var(--crit)">${esc(e.message)}</span>`;
    } finally { btn.disabled = false; setTimeout(() => { $("#set-msg").innerHTML = ""; }, 2500); }
  };
}

// ── Befehlspalette (Strg+K) ──────────────────────────────────────────────
// Springt per Fuzzy-Suche zu Hosts/Findings/Notizen oder löst eine
// Schnellaktion aus. Daten werden bei jedem Öffnen frisch geladen, damit
// Palette und Projektstand nicht auseinanderlaufen.
const NAV_COMMANDS = [
  { view: "overview", ic: "◉", label: "Lagebild" },
  { view: "findings", ic: "⚑", label: "Findings" },
  { view: "hosts", ic: "⊞", label: "Hosts & Dienste" },
  { view: "graph", ic: "⌖", label: "Angriffspfad" },
  { view: "loot", ic: "⚿", label: "Loot" },
  { view: "notes", ic: "≡", label: "Notizen" },
  { view: "ai", ic: "✦", label: "KI" },
];
const pal = { items: [], filtered: [], sel: 0, loaded: false };

// Subsequenz-Fuzzy-Match: alle Query-Zeichen müssen in Reihenfolge vorkommen,
// zusammenhängende Treffer zählen mehr. -1 = kein Treffer.
function fuzzyScore(query, text) {
  if (!query) return 0;
  const q = query.toLowerCase(), t = (text || "").toLowerCase();
  let qi = 0, score = 0, last = -1;
  for (let ti = 0; ti < t.length && qi < q.length; ti++) {
    if (t[ti] === q[qi]) {
      score += last === ti - 1 ? 3 : 1;
      last = ti;
      qi++;
    }
  }
  return qi === q.length ? score : -1;
}

function initPalette() {
  $("#palette-trigger").onclick = openPalette;
  $("#palette-back").onclick = closePalette;
  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      $("#palette").hidden ? openPalette() : closePalette();
    }
  });
  const input = $("#palette-input");
  input.addEventListener("input", () => filterPalette(input.value));
  input.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { closePalette(); return; }
    if (e.key === "ArrowDown") { e.preventDefault(); moveSel(1); return; }
    if (e.key === "ArrowUp") { e.preventDefault(); moveSel(-1); return; }
    if (e.key === "Enter") { e.preventDefault(); runSelected(); }
  });
}

async function openPalette() {
  $("#palette").hidden = false;
  const input = $("#palette-input");
  input.value = "";
  input.focus();
  await loadPaletteItems();
  filterPalette("");
}

function closePalette() {
  $("#palette").hidden = true;
}

async function loadPaletteItems() {
  const items = NAV_COMMANDS.map((c) => ({
    kind: "nav", ic: c.ic, label: c.label, sub: "Ansicht wechseln", run: () => switchView(c.view),
  }));
  items.push({
    kind: "action", ic: "+", label: "Neue Notiz anlegen", sub: "Schnellaktion",
    run: () => { switchView("notes"); setTimeout(() => $("#nf-title")?.focus(), 80); },
  });
  if (state.project) {
    const p = encodeURIComponent(state.project);
    try {
      const [f, h, n] = await Promise.all([
        api(`/api/project/${p}/findings`).catch(() => ({ findings: [] })),
        api(`/api/project/${p}/hosts`).catch(() => ({ hosts: [] })),
        api(`/api/project/${p}/notes`).catch(() => ({ notes: [] })),
      ]);
      (f.findings || []).forEach((x) => items.push({
        kind: "finding", ic: "⚑", label: x.title, sub: `${x.severity} · ${x.status}`,
        run: () => openFindingDetail(x.id),
      }));
      (h.hosts || []).forEach((x) => items.push({
        kind: "host", ic: "⊞", label: x.address, sub: x.hostname || "Host",
        run: () => openHostDetail(x.id),
      }));
      (n.notes || []).forEach((x) => items.push({
        kind: "note", ic: "≡", label: x.title, sub: x.category || "Notiz",
        run: () => switchView("notes"),
      }));
    } catch (e) { /* Palette bleibt mit den statischen Einträgen nutzbar */ }
  }
  pal.items = items;
  pal.loaded = true;
}

function filterPalette(query) {
  const q = query.trim();
  let list;
  if (!q) {
    list = pal.items.filter((x) => x.kind === "nav" || x.kind === "action");
  } else {
    // Subtitle-Treffer zaehlen weniger als Label-Treffer, aber ein Treffer
    // bleibt ein Treffer: ein multiplikativer statt additiver Abschlag,
    // damit ein echter kurzer Subtitle-Match (Score 1) nicht unter 0 faellt
    // und aus der Liste verschwindet.
    list = pal.items
      .map((x) => {
        const labelScore = fuzzyScore(q, x.label);
        const subScore = fuzzyScore(q, x.sub);
        const score = subScore >= 0 ? Math.max(labelScore, subScore * 0.5) : labelScore;
        return { x, score };
      })
      .filter((r) => r.score >= 0)
      .sort((a, b) => b.score - a.score)
      .map((r) => r.x);
  }
  pal.filtered = list.slice(0, 40);
  pal.sel = 0;
  drawPalette();
}

const PAL_GROUP_LABEL = {
  nav: "Ansichten", action: "Aktionen", finding: "Findings", host: "Hosts", note: "Notizen",
};

function drawPalette() {
  const box = $("#palette-list");
  if (!pal.filtered.length) {
    box.innerHTML = `<div class="pal-empty">Keine Treffer.</div>`;
    return;
  }
  let html = "", lastKind = null;
  pal.filtered.forEach((item, i) => {
    if (item.kind !== lastKind) {
      html += `<div class="pal-group">${PAL_GROUP_LABEL[item.kind] || item.kind}</div>`;
      lastKind = item.kind;
    }
    html += `<div class="pal-item${i === pal.sel ? " sel" : ""}" data-i="${i}">
      <span class="pal-ic">${item.ic}</span>
      <span class="pal-main">
        <div class="pal-label">${esc(item.label)}</div>
        <div class="pal-sub">${esc(item.sub || "")}</div>
      </span>
      <span class="pal-enter">Enter ↵</span>
    </div>`;
  });
  box.innerHTML = html;
  box.querySelectorAll(".pal-item").forEach((el) => {
    el.onmouseenter = () => { pal.sel = +el.dataset.i; highlightSel(); };
    el.onclick = () => runSelected();
  });
}

function highlightSel() {
  $("#palette-list").querySelectorAll(".pal-item").forEach((el) => {
    el.classList.toggle("sel", +el.dataset.i === pal.sel);
  });
  const active = $("#palette-list").querySelector(".pal-item.sel");
  if (active) active.scrollIntoView({ block: "nearest" });
}

function moveSel(delta) {
  if (!pal.filtered.length) return;
  pal.sel = (pal.sel + delta + pal.filtered.length) % pal.filtered.length;
  highlightSel();
}

function runSelected() {
  const item = pal.filtered[pal.sel];
  if (!item) return;
  closePalette();
  item.run();
}

const capitalize = (s) => s.charAt(0).toUpperCase() + s.slice(1);
boot();
