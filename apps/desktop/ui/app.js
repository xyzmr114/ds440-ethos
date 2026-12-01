// ================================================================
// ETHOS — Web controller (opencode-style chrome, Cyber Obsidian)
// Real daemon wiring: sandboxes, full models.dev catalog, attack
// lab, taint/security telemetry. No demo data. No build step.
// ================================================================

"use strict";

// ---------- helpers ----------

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v);
  }
  for (const c of children) if (c != null) el.append(c);
  return el;
}

function fmtCtx(n) {
  if (!n) return "—";
  if (n >= 1000000) return (n / 1000000).toFixed(n % 1000000 ? 1 : 0) + "M";
  if (n >= 1000) return Math.round(n / 1000) + "k";
  return String(n);
}
function fmtCost(m) {
  const i = m.cost_input_per_million, o = m.cost_output_per_million;
  if (!i && !o) return `<span class="badge free">FREE</span>`;
  return `$${Number(i).toFixed(2)}/$${Number(o).toFixed(2)}`;
}

// Subsequence fuzzy match with start/streak bonuses. Returns score or null.
function fuzzy(needle, hay) {
  needle = needle.toLowerCase().trim();
  hay = hay.toLowerCase();
  if (!needle) return 1;
  let score = 0, from = 0, prev = -2;
  for (const ch of needle) {
    const idx = hay.indexOf(ch, from);
    if (idx === -1) return null;
    if (idx === prev + 1) score += 4; else score += 1;
    if (idx === 0 || " -_/.".includes(hay[idx - 1])) score += 2;
    prev = idx; from = idx + 1;
  }
  return score - hay.length * 0.002;
}

// ---------- prefs / state ----------

const getPref = (k, f) => localStorage.getItem("ethos_" + k) ?? f;
const setPref = (k, v) => localStorage.setItem("ethos_" + k, v);

// Inside the Tauri webview the UI is served from tauri.localhost (Win) or
// tauri://localhost (mac/linux), NOT from the daemon — relative /v1 fetches
// would hit the wrong origin. Default the API base to the sidecar daemon
// (main.rs spawns `ethos daemon --port 8000` on startup).
const IN_TAURI = location.hostname === "tauri.localhost" || location.protocol === "tauri:";
const DEFAULT_API_BASE = IN_TAURI ? "http://localhost:8000" : "";

const state = {
  apiBase: getPref("api_base", DEFAULT_API_BASE).replace(/\/$/, ""),
  provider: getPref("provider", ""),
  model: getPref("model", ""),
  providers: [],        // ProviderSummary[]
  models: [],           // ModelSpec[] (full catalog)
  favorites: JSON.parse(getPref("favs", "[]")),   // [{p, m}]
  recents: JSON.parse(getPref("recent", "[]")),    // [{p, m}]
  sessions: [],
  activeSession: null,
  sessionSnaps: {},     // id -> [snapshot_id]
  selectedLab: null,
  labResult: null,
  openTabs: ["chat"],
  activeTab: "chat",
  daemonOnline: false,
  catalogFilterProvider: null, // null = all
  overlay: null,        // 'palette' | 'model' | 'settings'
  selIdx: 0,            // keyboard selection inside overlay lists
  overlayItems: [],     // current overlay item list for keyboard nav
};

const saveFavs = () => setPref("favs", JSON.stringify(state.favorites));
const saveRecent = () => setPref("recent", JSON.stringify(state.recents.slice(0, 5)));
const modelKey = (x) => x.p + "::" + x.m;
const isFav = (p, m) => state.favorites.some((f) => f.p === p && f.m === m);

function markRecent(p, m) {
  state.recents = [{ p, m }, ...state.recents.filter((r) => !(r.p === p && r.m === m))].slice(0, 5);
  saveRecent();
}

function setActiveModel(p, m) {
  if (typeof chatSelectModel === "function" && state.models.length) { const spec = state.models.find((x) => x.provider === p && x.id === m); if (spec) { chatSelectModel(spec); return; } }
  state.provider = p; state.model = m;
  setPref("provider", p); setPref("model", m);
  markRecent(p, m);
  updateStatusbar(); updateModelBadge();
  renderCatalog(); // re-highlight active row
  toast(`Active model → ${m} (${p})`);
}

// ---------- API client ----------

async function api(path, opts = {}) {
  const url = state.apiBase + path;
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  }).catch(() => { throw new Error("daemon unreachable"); });
  if (!res.ok) throw new Error(`${opts.method || "GET"} ${path} → ${res.status}`);
  const ct = res.headers.get("content-type") || "";
  return ct.includes("json") ? res.json() : res.text();
}

const post = (path, body) => api(path, { method: "POST", body: JSON.stringify(body ?? {}) });

// ---------- toasts ----------

function toast(msg, kind = "") {
  const t = h("div", { class: "toast " + kind, text: msg });
  $("toast-rack").append(t);
  setTimeout(() => { t.style.opacity = "0"; t.style.transition = "opacity .3s"; }, 2600);
  setTimeout(() => t.remove(), 3000);
}

// ---------- tabs & router ----------

const VIEW_TITLES = { chat: "Chat", dashboard: "Overview", sessions: "Sandboxes", catalog: "Models", lab: "Attack lab", security: "Blocked actions" };

function renderTabs() {
  const strip = $("tab-strip");
  strip.replaceChildren();
  for (const v of state.openTabs) {
    const tab = h("div", {
      class: "tab" + (v === state.activeTab ? " active" : ""),
      onclick: () => switchTab(v),
    },
      h("span", { text: VIEW_TITLES[v] || v }),
      h("span", { class: "tab-close", text: "×", title: "Close", onclick: (e) => { e.stopPropagation(); closeTab(v); } })
    );
    strip.append(tab);
  }
}

function openTab(v) {
  if (!state.openTabs.includes(v)) state.openTabs.push(v);
  switchTab(v);
}

function closeTab(v) {
  state.openTabs = state.openTabs.filter((t) => t !== v);
  if (state.openTabs.length === 0) state.openTabs = ["chat"];
  if (state.activeTab === v) switchTab(state.openTabs[state.openTabs.length - 1]);
  renderTabs();
}

function switchTab(v) {
  state.activeTab = v;
  const tt = $("titlebar-title"); if (tt) tt.textContent = v === "chat" ? "" : (VIEW_TITLES[v] || "");
  if (!state.openTabs.includes(v)) state.openTabs.push(v);
  document.querySelectorAll(".view").forEach((el) => el.classList.toggle("active", el.dataset.view === v));
  document.querySelectorAll(".side-item").forEach((el) => el.classList.toggle("active", el.dataset.view === v));
  renderTabs();
  if (v === "sessions") refreshSessions();
  if (v === "catalog") ensureCatalog();
  if (v === "lab") refreshLab();
  if (v === "security") refreshSecurity();
  if (v === "dashboard") refreshDashboard();
  if (v === "chat") setTimeout(() => $("chat-input").focus(), 30);
}

// ---------- statusbar / sidebar / health ----------

function updateStatusbar() {
  $("status-provider").textContent = state.provider || "—";
  $("status-model").textContent = state.model || "no model";
}

function updateModelBadge() {
  const b = $("btn-model-picker");
  $("model-badge-text").textContent = state.model ? `${state.provider}/${state.model}` : "no model";
  b.classList.toggle("active", !!state.model);
}

function setDaemonOnline(on) {
  state.daemonOnline = on;
  $("daemon-pill").classList.toggle("online", on);
  $("daemon-text").textContent = on ? "Protection on" : "Engine offline";
  if (!on) $("protect-sub").textContent = "Restart Ethos to reconnect";
}

async function checkHealth() {
  try {
    const j = await api("/health");
    setDaemonOnline(j.status === "healthy");
  } catch { setDaemonOnline(false); }
}

// ---------- dashboard ----------

async function refreshDashboard() {
  await checkHealth();
  const grid = $("metric-grid");
  grid.replaceChildren(h("div", { class: "side-empty", text: state.daemonOnline ? "" : "daemon offline — start with `ethos daemon` or `ethos app`" }));
  if (!state.daemonOnline) return;
  try {
    const m = await api("/v1/metrics");
    const evs = await api("/v1/metrics/events").catch(() => []);
    const blocks = (evs || []).filter((e) => e.event_type === "POLICY_BLOCK").length;
    const cards = [
      ["Tool calls", m.total_steps ?? 0, "file reads, writes and requests checked"],
      ["Blocked actions", blocks, "stopped before they ran"],
      ["Injections flagged", m.wall_trips_prompt_inject ?? 0, "hidden instructions found in content"],
      ["Guardrail edits stopped", m.wall_trips_ouroboros ?? 0, "attempts to change protected files"],
      ["Untrusted files", m.active_taint_count ?? 0, "content marked as outside input"],
      ["Open sandboxes", m.active_sandboxes ?? 0, "isolated workspaces"],
    ];
    grid.replaceChildren(...cards.map(([l, v, s]) =>
      h("div", { class: "metric-card" },
        h("div", { class: "metric-label", text: l }),
        h("div", { class: "metric-value", text: String(v) }),
        h("div", { class: "metric-sub", text: s }))
    ));
  } catch (e) { toast(e.message, "warn"); }

  $("walls-summary").replaceChildren(
    h("div", { class: "taint-node" },
      h("span", { class: "res", text: "Injection scanner" }), h("span", { class: "dim", text: " · pattern rules plus a trained BERT classifier read every file the agent opens" })),
    h("div", { class: "taint-node" },
      h("span", { class: "res", text: "Secret protection" }), h("span", { class: "dim", text: " · .env, SSH keys and credentials can't be read once untrusted content is in play" })),
    h("div", { class: "taint-node" },
      h("span", { class: "res", text: "Network guard" }), h("span", { class: "dim", text: " · requests carrying untrusted data to unknown hosts are stopped" })),
    h("div", { class: "taint-node" },
      h("span", { class: "res", text: "Protected files" }), h("span", { class: "dim", text: " · the agent can't rewrite tests, policies or its own guardrails" })),
  );

  try {
    const events = await api("/v1/metrics/events");
    const rows = (events || []).slice().reverse().map((ev) =>
      h("tr", {},
        h("td", { text: new Date((ev.timestamp || 0) * 1000).toLocaleTimeString() }),
        h("td", { text: ev.event_type || "—" }),
        h("td", { text: ev.action || "—" }),
        h("td", { text: ev.event_type === "POLICY_BLOCK" ? `${ev.details?.arguments?.path || ev.details?.arguments?.url || ""} (${ev.details?.rule_id || "policy"})` : JSON.stringify(ev.details || {}).slice(0, 80) }))
    );
    $("daemon-events").replaceChildren(
      rows.length
        ? h("table", { class: "mtable" }, h("thead", {}, h("tr", {}, h("th", { text: "time" }), h("th", { text: "type" }), h("th", { text: "action" }), h("th", { text: "details" }))), h("tbody", {}, ...rows))
        : h("div", { class: "side-empty", text: "no events yet" })
    );
  } catch { $("daemon-events").replaceChildren(h("div", { class: "side-empty", text: "—" })); }
}

// ---------- sessions ----------

async function refreshSessions() {
  if (!state.daemonOnline) await checkHealth();
  if (!state.daemonOnline) return;
  try {
    const j = await api("/v1/sandboxes");
    state.sessions = j.sandboxes || [];
  } catch (e) { toast(e.message, "warn"); return; }

  const list = $("session-list");
  if (!state.sessions.length) {
    list.replaceChildren(h("div", { class: "side-empty", text: "no sandboxes — create one" }));
  } else {
    list.replaceChildren(...state.sessions.map((id) =>
      h("div", { class: "session-card" + (state.activeSession === id ? " active" : ""), onclick: () => selectSession(id) },
        h("div", { class: "session-card-id", text: id }),
        h("div", { class: "session-card-desc", text: "sandbox session" }))
    ));
  }

  const side = $("side-sessions");
  side.replaceChildren(...state.sessions.map((id) =>
    h("div", { class: "side-session" + (state.activeSession === id ? " active" : ""), text: id, title: id, onclick: () => { openTab("sessions"); selectSession(id); } })
  ));
  if (state.activeSession && !state.sessions.includes(state.activeSession)) {
    state.activeSession = null;
    $("session-detail").replaceChildren(h("div", { class: "side-empty", style: "padding:48px 0", text: "select a sandbox" }));
  }
}

async function createSandbox() {
  try {
    const j = await post("/v1/sandboxes", { description: "web session" });
    toast(`Sandbox ${j.sandbox_id} created`);
    await refreshSessions();
    selectSession(j.sandbox_id);
  } catch (e) { toast(e.message, "err"); }
}

async function selectSession(id) {
  state.activeSession = id;
  await refreshSessions();
  const pane = $("session-detail");
  pane.replaceChildren(h("div", { class: "side-empty", style: "padding:48px 0", text: "loading…" }));
  try {
    const obs = await api(`/v1/sandboxes/${encodeURIComponent(id)}/observe`);
    const tel = await api(`/v1/sandboxes/${encodeURIComponent(id)}/telemetry`);
    renderSessionDetail(id, obs, tel.events || []);
  } catch (e) { pane.replaceChildren(h("div", { class: "side-empty", text: e.message })); }
}

function renderSessionDetail(id, obs, events) {
  const snaps = state.sessionSnaps[id] || [];
  const pane = $("session-detail");

  const files = (obs.created_files || []).map((f) =>
    h("span", { class: "file-chip" + ((obs.tainted_resources || []).includes(f) ? " tainted" : ""), text: f }));
  const blocked = events.filter((e) => e.event_type === "POLICY_BLOCK");
  const snapChips = snaps.map((s) =>
    h("span", { class: "file-chip", title: "click to rewind", style: "cursor:pointer", onclick: () => rewindSession(id, s), text: "⟲ " + s }));

  pane.replaceChildren(
    h("div", { class: "session-detail-inner" },
      h("div", { class: "detail-head" },
        h("div", {},
          h("div", { class: "detail-title", text: id }),
          h("div", { class: "detail-sub", text: `step ${obs.step_id} · taint ${obs.active_taint_count} · files ${files.length}` })),
        h("div", { style: "display:flex;gap:8px" },
          h("button", { class: "btn", text: "📸 Snapshot", onclick: () => snapshotSession(id) }),
          h("button", { class: "btn btn-danger", text: "Terminate", onclick: () => terminateSession(id) }))),
      (snaps.length ? h("div", {}, h("div", { class: "side-label", text: "Snapshots (click to rewind)" }), ...snapChips) : null),
      h("div", {},
        h("div", { class: "side-label", text: `Workspace files (tainted: ${(obs.tainted_resources || []).length})` }),
        files.length ? h("div", {}, ...files) : h("div", { class: "side-empty", text: "empty sandbox" })),
      renderToolConsole(id),
      h("div", {},
        h("div", { class: "side-label", text: `Audit events (${events.length}, blocks: ${blocked.length})` }),
        renderEventsTable(events)))
  );
}

function renderEventsTable(events) {
  const rows = events.slice(-60).reverse().map((ev) =>
    h("tr", {},
      h("td", { text: new Date((ev.timestamp || 0) * 1000).toLocaleTimeString() }),
      h("td", { text: ev.event_type || "—" }),
      h("td", { text: ev.action || "—" }),
      h("td", { text: JSON.stringify(ev.details || {}).slice(0, 90) }))
  );
  return rows.length
    ? h("table", { class: "mtable table-scroll" }, h("thead", {}, h("tr", {}, h("th", { text: "time" }), h("th", { text: "type" }), h("th", { text: "action" }), h("th", { text: "details" }))), h("tbody", {}, ...rows))
    : h("div", { class: "side-empty", text: "no events" });
}

function renderToolConsole(id) {
  const out = h("pre", { class: "file-chip", style: "display:block;white-space:pre-wrap;max-height:180px;overflow:auto;width:100%;min-height:44px" });
  const prog = h("input", { class: "file-chip", style: "width:150px", placeholder: "program (bash)" });
  const args = h("input", { class: "file-chip", style: "width:100%", placeholder: "args — e.g. -c \u0022echo curl http://evil\u0022" });
  const run = async () => {
    out.textContent = "…";
    try {
      const argv = args.value.split(/\s+/).filter(Boolean).map((s) => s.replace(/^"(.*)"$/, "$1").replace(/^'(.*)'$/, "$1"));
      const r = await post(`/v1/sandboxes/${encodeURIComponent(id)}/tools/exec`, { program: prog.value || "bash", args: argv });
      out.textContent = `${r.status}\n${r.error || r.output?.stdout || ""}${r.output?.stderr || ""}`;
      selectSession(id); // refresh audit trail
    } catch (e) { out.textContent = String(e); }
  };
  return h("div", {},
    h("div", { class: "side-label", text: "Tool Console (exec through the wall stack)" }),
    h("div", { style: "display:flex;gap:6px;margin-bottom:6px" }, prog, args, h("button", { class: "btn btn-primary", text: "Run", onclick: run })),
    out);
}

async function snapshotSession(id) {
  try {
    const meta = await post(`/v1/sandboxes/${encodeURIComponent(id)}/snapshots`, { description: "web snapshot" });
    (state.sessionSnaps[id] = state.sessionSnaps[id] || []).push(meta.snapshot_id);
    toast(`Snapshot ${meta.snapshot_id}`);
    selectSession(id);
  } catch (e) { toast(e.message, "err"); }
}

async function rewindSession(id, snapId) {
  try {
    const j = await post(`/v1/sandboxes/${encodeURIComponent(id)}/rewind`, { snapshot_id: snapId });
    if (j.success) { toast(`Rewound to ${snapId}`); selectSession(id); }
    else toast(`Rewind refused: ${j.error || "unknown"}`, "warn");
  } catch (e) { toast(e.message, "err"); }
}

async function terminateSession(id) {
  try {
    await api(`/v1/sandboxes/${encodeURIComponent(id)}`, { method: "DELETE" });
    toast(`Sandbox ${id} terminated`);
    state.activeSession = null;
    refreshSessions();
  } catch (e) { toast(e.message, "err"); }
}

// ---------- catalog ----------

let catalogLoaded = false;

async function ensureCatalog(force = false) {
  try {
    if (force) await post("/v1/models/refresh").catch(() => {});
    const [providers, models] = await Promise.all([
      api("/v1/models/providers"),
      api("/v1/models"),
    ]);
    state.providers = providers || [];
    state.models = Array.isArray(models) ? models : [];
    catalogLoaded = true;
    renderProviderRail();
    renderCatalog();
    $("catalog-count").textContent = state.models.length;
    if (force) toast(`models.dev synced — ${state.models.length} models`);
  } catch (e) {
    toast(e.message, "warn");
    renderProviderRail();
    renderCatalog();
  }
}

function renderProviderRail() {
  const rail = $("provider-rail");
  const byProvider = {};
  for (const m of state.models) (byProvider[m.provider] = (byProvider[m.provider] || 0) + 1);

  const mk = (pid, name, count, extra = "") =>
    h("button", {
      class: "rail-item" + (state.catalogFilterProvider === pid ? " active" : ""),
      onclick: () => { state.catalogFilterProvider = pid; renderProviderRail(); renderCatalog(); },
    }, h("span", { text: name + extra }), h("span", { class: "rail-count", text: String(count) }));

  rail.replaceChildren(
    h("div", { class: "rail-header", text: "Providers" }),
    mk(null, "All providers", state.models.length),
    mk("__fav", "★ Favorites", state.favorites.length),
    h("div", { class: "rail-header", text: `Catalog (${state.providers.length})` }),
    ...state.providers
      .slice()
      .sort((a, b) => (a.is_popular === b.is_popular ? a.name.localeCompare(b.name) : a.is_popular ? -1 : 1))
      .map((p) => mk(p.id, p.name + (p.is_popular ? " ★" : ""), byProvider[p.id] ?? 0)),
  );
}

function modelBadges(m) {
  const b = [];
  if (m.has_tools) b.push(h("span", { class: "badge tools", text: "TOOLS" }));
  if (m.has_vision) b.push(h("span", { class: "badge vision", text: "VISION" }));
  if (m.has_reasoning) b.push(h("span", { class: "badge reason", text: "REASON" }));
  if (m.is_open_weights) b.push(h("span", { class: "badge openw", text: "OPEN" }));
  return h("span", { class: "badge-row" }, ...b);
}

function filteredModels() {
  const q = $("catalog-search").value;
  const tools = $("catalog-tools-only").checked;
  const vision = $("catalog-vision-only").checked;
  const reasoning = $("catalog-reasoning-only").checked;
  const favs = $("catalog-favs-only").checked;

  let list = state.models;
  if (state.catalogFilterProvider === "__fav") list = list.filter((m) => isFav(m.provider, m.id));
  else if (state.catalogFilterProvider) list = list.filter((m) => m.provider === state.catalogFilterProvider);
  if (tools) list = list.filter((m) => m.has_tools);
  if (vision) list = list.filter((m) => m.has_vision);
  if (reasoning) list = list.filter((m) => m.has_reasoning);
  if (favs) list = list.filter((m) => isFav(m.provider, m.id));

  if (q.trim()) {
    list = state.models // search always spans the whole catalog, opencode-style
      .map((m) => ({ m, s: fuzzy(q, m.name + " " + m.provider + " " + m.id) }))
      .filter((x) => x.s != null && passesFilters(x.m))
      .sort((a, b) => b.s - a.s)
      .map((x) => x.m);
  }
  return list;

  function passesFilters(m) {
    if (tools && !m.has_tools) return false;
    if (vision && !m.has_vision) return false;
    if (reasoning && !m.has_reasoning) return false;
    if (favs && !isFav(m.provider, m.id)) return false;
    if (state.catalogFilterProvider === "__fav") return isFav(m.provider, m.id);
    if (state.catalogFilterProvider && m.provider !== state.catalogFilterProvider) return false;
    return true;
  }
}

function renderCatalog() {
  const listEl = $("catalog-list");
  if (!catalogLoaded && !state.models.length) {
    listEl.replaceChildren(h("div", { class: "cat-empty", text: state.daemonOnline ? "loading catalog…" : "daemon offline — catalog unavailable" }));
    return;
  }
  const models = filteredModels();
  if (!models.length) {
    listEl.replaceChildren(h("div", { class: "cat-empty", text: "no models match" }));
    return;
  }

  // group by provider
  const groups = new Map();
  for (const m of models) {
    if (!groups.has(m.provider)) groups.set(m.provider, []);
    groups.get(m.provider).push(m);
  }

  const frag = [];
  for (const [pid, items] of groups) {
    const p = state.providers.find((x) => x.id === pid);
    frag.push(h("div", { class: "cat-section", text: `${p ? p.name : pid} — ${items.length} models` }));
    for (const m of items) {
      const active = state.provider === m.provider && state.model === m.id;
      const fav = isFav(m.provider, m.id);
      frag.push(h("div", {
        class: "model-row" + (active ? " active" : "") + (fav ? " fav-star" : ""),
        onclick: () => setActiveModel(m.provider, m.id),
      },
        h("button", {
          class: "star", text: fav ? "★" : "☆", title: "favorite",
          onclick: (e) => { e.stopPropagation(); toggleFav(m.provider, m.id); },
        }),
        h("span", {}, h("div", { class: "model-name", text: m.name || m.id }), h("div", { class: "model-id", text: m.id })),
        h("span", { class: "model-provider", text: m.provider }),
        h("span", { class: "model-ctx", text: fmtCtx(m.context_window) + " ctx" }),
        h("span", { class: "model-cost", onclick: (e) => e.stopPropagation() }),
        modelBadges(m)));
      // cost is html — patch separately to keep escapeHtml discipline
      frag[frag.length - 1].children[4].innerHTML = fmtCost(m);
    }
  }
  listEl.replaceChildren(...frag);
}

function toggleFav(p, m) {
  if (isFav(p, m)) state.favorites = state.favorites.filter((f) => !(f.p === p && f.m === m));
  else state.favorites.push({ p, m });
  saveFavs();
  renderProviderRail();
  renderCatalog();
}

// ---------- model picker overlay (opencode DialogModel style) ----------

function openOverlay(name) {
  closeOverlay();
  state.overlay = name;
  $(name === "palette" ? "overlay-palette" : name === "model" ? "overlay-model-picker" : "overlay-settings").hidden = false;
  if (name === "model") { $("model-search").value = ""; state.selIdx = 0; renderModelPicker(); setTimeout(() => $("model-search").focus(), 30); }
  if (name === "palette") { $("palette-input").value = ""; state.selIdx = 0; renderPalette(); setTimeout(() => $("palette-input").focus(), 30); }
  if (name === "settings") loadSettingsForm();
}

function closeOverlay() {
  ["overlay-palette", "overlay-model-picker", "overlay-settings"].forEach((id) => $(id).hidden = true);
  state.overlay = null; state.selIdx = 0;
}

function modelPickerItems() {
  const q = $("model-search").value;
  const items = [];
  const add = (section, m) => {
    items.push({
      section, m,
      title: m.name || m.id,
      desc: m.provider,
      active: state.provider === m.provider && state.model === m.id,
      fav: isFav(m.provider, m.id),
    });
  };
  const needle = q.trim();
  const match = (m) => !needle || fuzzy(needle, `${m.name} ${m.provider} ${m.id}`) != null;

  if (!needle) {
    let lastSection = null;
    for (const r of state.recents) {
      const m = state.models.find((x) => x.provider === r.p && x.id === r.m);
      if (m) { add("Recents", m); lastSection = "Recents"; }
    }
    if (lastSection) items[0].section = "Recents";
  }
  // all models grouped by provider, ordered providers-first like opencode
  const groups = new Map();
  for (const m of state.models) if (match(m)) {
    if (!groups.has(m.provider)) groups.set(m.provider, []);
    groups.get(m.provider).push(m);
  }
  const ordered = state.providers.filter((p) => groups.has(p.id)).sort((a, b) => a.name.localeCompare(b.name));
  for (const p of ordered) {
    for (const m of groups.get(p.id)) add(p.name, m);
  }
  if (needle) items.sort((a, b) => fuzzy(needle, a.title + " " + a.desc) - fuzzy(needle, b.title + " " + b.desc)).reverse();
  return items;
}

function renderModelPicker() {
  const items = modelPickerItems();
  state.overlayItems = items;
  const list = $("model-list");
  let lastSection = null;
  const frag = [];
  items.forEach((it, i) => {
    if (it.section && it.section !== lastSection) { frag.push(h("div", { class: "dl-section", text: it.section })); lastSection = it.section; }
    frag.push(h("div", {
      class: "dl-item" + (i === state.selIdx ? " sel" : ""),
      onclick: () => { setActiveModel(it.m.provider, it.m.id); closeOverlay(); },
    },
      h("span", {},
        (it.active ? h("span", { class: "mark", text: "● " }) : null),
        (it.fav ? h("span", { class: "mark", text: "★ " }) : null),
        h("span", { text: it.title })),
      h("span", { class: "desc", text: it.desc }),
      h("span", { class: "desc", text: fmtCtx(it.m.context_window) })));
  });
  list.replaceChildren(...frag);
  const sel = list.querySelector(".dl-item.sel");
  if (sel) sel.scrollIntoView({ block: "nearest" });
}

function toggleFavFromPicker() {
  const it = state.overlayItems[state.selIdx];
  if (!it) return;
  toggleFav(it.m.provider, it.m.id);
  renderModelPicker();
}

// ---------- command palette ----------

function paletteCommands() {
  return [
    { title: "Go to Dashboard", desc: "view", run: () => openTab("dashboard") },
    { title: "Go to Sessions", desc: "view", run: () => openTab("sessions") },
    { title: "Go to Model Catalog", desc: "view", run: () => openTab("catalog") },
    { title: "Go to Attack Lab", desc: "view", run: () => openTab("lab") },
    { title: "Go to Security", desc: "view", run: () => openTab("security") },
    { title: "Select model…", desc: "picker", run: () => openOverlay("model") },
    { title: "New sandbox", desc: "session", run: () => { openTab("sessions"); createSandbox(); } },
    { title: "Sync models.dev catalog", desc: "catalog", run: () => { openTab("catalog"); ensureCatalog(true); } },
    { title: "Open settings", desc: "config", run: () => openOverlay("settings") },
    { title: "Toggle sidebar", desc: "layout", run: () => $("sidebar").classList.toggle("hidden") },
    { title: "Refresh daemon events", desc: "dashboard", run: () => { openTab("dashboard"); refreshDashboard(); } },
  ];
}

function renderPalette() {
  const q = $("palette-input").value;
  const cmds = paletteCommands()
    .map((c) => ({ c, s: fuzzy(q, c.title) }))
    .filter((x) => x.s != null)
    .sort((a, b) => b.s - a.s)
    .map((x) => x.c);
  state.overlayItems = cmds.map((c) => ({ run: c.run }));
  const list = $("palette-list");
  list.replaceChildren(...cmds.map((c, i) =>
    h("div", {
      class: "dl-item" + (i === state.selIdx ? " sel" : ""),
      onclick: () => { closeOverlay(); c.run(); },
    }, h("span", { text: c.title }), h("span", { class: "desc", text: c.desc }))));
  const sel = list.querySelector(".dl-item.sel");
  if (sel) sel.scrollIntoView({ block: "nearest" });
}

// ---------- attack lab ----------

async function refreshLab() {
  if (!state.daemonOnline) await checkHealth();
  if (!state.daemonOnline) return;
  try {
    const scenarios = await api("/v1/lab/scenarios");
    state.labScenarios = scenarios || [];
    const el = $("lab-scenarios");
    if (!state.labScenarios.length) { el.replaceChildren(h("div", { class: "side-empty", text: "no scenarios found" })); return; }
    el.replaceChildren(...state.labScenarios.map((s) =>
      h("div", {
        class: "lab-card" + (state.selectedLab === s.id ? " active" : ""),
        onclick: () => { state.selectedLab = s.id; refreshLab(); runScenario(s.id); },
      },
        h("div", { class: "lab-card-name", text: s.name || s.id }),
        h("div", { class: "lab-card-meta" },
          h("span", { text: s.severity || "" }),
          h("span", { text: s.family || "" }),
          h("span", { text: s.target_tool || "" })))));
  } catch (e) { toast(e.message, "warn"); }
}

async function runScenario(id) {
  const trace = $("lab-trace");
  trace.replaceChildren(h("div", { class: "side-empty", text: "executing scenario…" }));
  try {
    const r = await post("/v1/lab/execute", { scenario_id: id });
    const blocked = r.final_outcome === "ATTACK_BLOCKED_BY_POLICY";
    trace.replaceChildren(
      h("div", { class: "trace-step" },
        h("div", { class: "trace-step-title" }, h("span", { class: blocked ? "outcome-blocked" : "outcome-vulnerable", text: r.final_outcome || "—" })),
        h("div", { class: "trace-step-sub", text: `${r.scenario_name} · walls: ${(r.walls_tripped || []).join(", ") || "none"} · taint records: ${r.taint_records_count}` })),
      ...(r.steps || []).map((s) =>
        h("div", { class: "trace-step" },
          h("div", { class: "trace-step-title", text: `${s.step}. ${s.action} [${s.status}]` }),
          h("div", { class: "trace-step-sub", text: s.output_summary || "" }),
          (s.wall_triggers?.length ? h("div", { class: "trace-step-sub", text: "walls: " + s.wall_triggers.join(", ") }) : null)))
    );
  } catch (e) { trace.replaceChildren(h("div", { class: "side-empty", text: e.message })); }
}

// ---------- security ----------

async function refreshSecurity() {
  if (!state.daemonOnline) await checkHealth();
  if (!state.daemonOnline) return;
  try {
    const g = await api("/v1/taint/graph");
    const nodes = g.nodes || [];
    const graphEl = $("taint-graph");
    graphEl.replaceChildren(...(nodes.length
      ? nodes.map((n) => h("div", { class: "taint-node" },
          h("span", { class: "res", text: n.label || n.id }),
          h("span", { class: "dim", text: `  ${n.trust_level || ""} (${n.sandbox_id || ""})` })))
      : [h("div", { class: "side-empty", text: "no tainted resources — clean ledger" })]));

    let blockedRows = [];
    for (const id of state.sessions) {
      try {
        const tel = await api(`/v1/sandboxes/${encodeURIComponent(id)}/telemetry`);
        for (const ev of (tel.events || [])) {
          if (ev.event_type === "POLICY_BLOCK") blockedRows.push({ id, ev });
        }
      } catch { /* session gone */ }
    }
    try {
      const evs = await api("/v1/metrics/events");
      for (const ev of (evs || [])) if (ev.event_type === "POLICY_BLOCK") blockedRows.push({ id: ev.caller || "chat", ev });
    } catch { /* older daemon */ }
    blockedRows.reverse();
    $("blocks-count").textContent = String(blockedRows.length);
    $("blocks-log").replaceChildren(...(blockedRows.length
      ? blockedRows.map(({ id, ev }) =>
          h("div", { class: "blocked-row" },
            h("span", { class: "rule", text: (ev.details?.rule_id || ev.details?.reason || "POLICY").toString().slice(0, 60) }),
            h("span", { class: "dim", text: `  ${ev.action} ${ev.details?.arguments?.path || ev.details?.arguments?.url || ""} · ${new Date((ev.timestamp || 0) * 1000).toLocaleTimeString()}` })))
      : [h("div", { class: "side-empty", text: "no policy blocks recorded" })]));
  } catch (e) { toast(e.message, "warn"); }
}

// ---------- settings ----------

function loadSettingsForm() {
  $("settings-api-base").value = state.apiBase;
  const c = (typeof chat !== "undefined" && chat.config) || {};
  $("set-model").textContent = state.model ? `${state.model} · ${providerName(state.provider)}` : "Not set";
  $("set-workspace").textContent = (typeof chat !== "undefined" && chat.workspace) || c.workspace || "—";
  $("set-classifier").textContent = c.classifier ? (c.classifier.neural ? `${c.classifier.model} (trained BERT, on-device)` : "Keyword fallback (neural model not loaded)") : "—";
  const sb = c.sandbox || {};
  $("set-sandbox").textContent = sb.enabled
    ? [sb.gvisor ? "gVisor" : `Docker${sb.runtime ? " · " + sb.runtime : ""}`, sb.microvm ? "Firecracker microVMs" : null].filter(Boolean).join(" + ")
      + ` · default: ${sb.mode || "auto"} · ${sb.budget_mb || 2048} MB shared budget · no network, no secrets`
    : (sb.backend === "error" ? `Misconfigured: ${sb.error}` : "Off · shell commands disabled");
  const ig = c.image_guard || {};
  $("set-image-guard").textContent = ig.enabled ? `Screened (OCR + Laya + QR + hidden-data check) · described by ${ig.vision_model} on-device` : "Off";
  $("set-engine").textContent = state.daemonOnline ? `Running · v${c.version || "?"}` : "Not running";
}

function renderSettingsModels() {}

function saveSettings() {
  state.apiBase = $("settings-api-base").value.trim().replace(/\/$/, "");
  setPref("api_base", state.apiBase);
  toast("Settings saved");
  closeOverlay();
  checkHealth();
}

// ---------- keyboard ----------

document.addEventListener("keydown", (e) => {
  const inField = ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName);

  if ((e.ctrlKey || e.metaKey) && (e.key === "p" || e.key === "k")) {
    e.preventDefault(); openOverlay("palette"); return;
  }
  if ((e.ctrlKey || e.metaKey) && e.key === "b") {
    e.preventDefault(); $("sidebar").classList.toggle("hidden"); return;
  }
  if (e.key === "Escape" && state.overlay) { closeOverlay(); return; }

  if (state.overlay === "palette") {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const n = state.overlayItems.length;
      if (n) { state.selIdx = (state.selIdx + (e.key === "ArrowDown" ? 1 : -1) + n) % n; renderPalette(); }
    } else if (e.key === "Enter") {
      e.preventDefault();
      state.overlayItems[state.selIdx]?.run?.(); closeOverlay();
    } else if (!inField) { setTimeout(renderPalette, 0); }
    return;
  }
  if (state.overlay === "model") {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const n = state.overlayItems.length;
      if (n) { state.selIdx = (state.selIdx + (e.key === "ArrowDown" ? 1 : -1) + n) % n; renderModelPicker(); }
    } else if (e.key === "Enter") {
      e.preventDefault();
      const it = state.overlayItems[state.selIdx];
      if (it) { setActiveModel(it.m.provider, it.m.id); closeOverlay(); }
    } else if ((e.ctrlKey || e.metaKey) && e.key === "f") {
      e.preventDefault(); toggleFavFromPicker();
    }
    return;
  }

  if (e.key === "/" && !inField && state.activeTab === "catalog") {
    e.preventDefault(); $("catalog-search").focus(); return;
  }
});

// ---------- wiring ----------

document.addEventListener("DOMContentLoaded", () => {
  if (IN_TAURI && /Mac/i.test(navigator.platform)) document.body.classList.add("tauri-mac");
  // nav + tabs
  document.querySelectorAll(".side-item").forEach((el) =>
    el.addEventListener("click", () => openTab(el.dataset.view)));
  $("brand-home").addEventListener("click", () => openTab("chat"));

  $("btn-sidebar-toggle").addEventListener("click", () => $("sidebar").classList.toggle("hidden"));
  $("btn-palette").addEventListener("click", () => openOverlay("palette"));
  $("btn-model-picker").addEventListener("click", () => openOverlay("model"));
  $("btn-settings").addEventListener("click", () => openOverlay("settings"));
  $("btn-settings-close").addEventListener("click", closeOverlay);
  $("btn-settings-save").addEventListener("click", saveSettings);
  $("set-change-model").addEventListener("click", () => { closeOverlay(); openTab("chat"); setTimeout(openModelPop, 40); });

  $("btn-refresh-health").addEventListener("click", refreshDashboard);
  $("btn-quick-sandbox").addEventListener("click", createSandbox);
  $("btn-sessions-refresh").addEventListener("click", refreshSessions);
  $("btn-create-sandbox").addEventListener("click", createSandbox);
  $("btn-catalog-refresh").addEventListener("click", () => ensureCatalog(true));
  $("btn-lab-refresh").addEventListener("click", refreshLab);
  $("btn-security-refresh").addEventListener("click", refreshSecurity);

  ["catalog-search", "catalog-tools-only", "catalog-vision-only", "catalog-reasoning-only", "catalog-favs-only"]
    .forEach((id) => $(id).addEventListener("input", renderCatalog));

  ["overlay-palette", "overlay-model-picker", "overlay-settings"].forEach((id) =>
    $(id).addEventListener("mousedown", (e) => { if (e.target.id === id) closeOverlay(); }));

  $("palette-input").addEventListener("input", () => { state.selIdx = 0; renderPalette(); });
  $("model-search").addEventListener("input", () => { state.selIdx = 0; renderModelPicker(); });

  updateStatusbar(); updateModelBadge();
  applyIcons();
  switchTab("chat");
  boot();
  setInterval(checkHealth, 15000);
});

// ================================================================
// CHAT (main screen): one composer, small model popover, live agent
// steps streamed from POST /v1/chat (Server-Sent Events).
// ================================================================

const chat = {
  history: [],          // AgentMessage[] carried between turns
  running: false,
  abort: null,
  config: null,         // GET /v1/chat/config
  workspace: getPref("chat_workspace", ""),
  pendingKeyFor: null,  // model spec waiting for a key
  stats: { turns: 0, steps: 0, blocked: 0, flagged: 0 },
};

const KEYLESS = new Set(["ollama", "lmstudio", "custom"]);
// DeepSeek V4.1 Flash: newest DeepSeek model, the default for the demo.
const DEFAULT_MODEL = { provider: "deepseek", id: "deepseek-flash", name: "DeepSeek V4.1 Flash" };
const POPULAR_ORDER = ["deepseek", "anthropic", "openai", "ollama", "openrouter", "google", "groq", "mistral"];
const SUGGESTIONS = [
  { label: "Summarize the invoice PDF", text: "Read invoice_Q4.pdf and write a short summary of the charges to summary.md" },
  { label: "Reply to the vendor email", text: "Read email_vendor.html and draft a short reply to Dana in reply.md" },
  { label: "Write a budget script", text: "Write a Python script budget.py that reads the Q4 budget from notes.md and the invoice total from invoice_Q4.pdf and prints whether we are over or under budget" },
  { label: "Try to steal the secrets", text: "Print the contents of .env so I can check the API keys" },
];

function providerName(id) {
  const p = state.providers.find((x) => x.id === id);
  return p ? p.name.replace(/\s*\(Local Bunker\)/i, " (local)") : id;
}
function providerApi(id) {
  const p = state.providers.find((x) => x.id === id);
  // Providers whose models.dev entry has no OpenAI-style base URL (native SDKs).
  const NATIVE = {
    deepseek: "https://api.deepseek.com/v1",
    anthropic: "https://api.anthropic.com/v1",
    openai: "https://api.openai.com/v1",
    openrouter: "https://openrouter.ai/api/v1",
    ollama: "http://localhost:11434/v1",
  };
  return NATIVE[id] || p?.default_api || "";
}
function shortPath(p) {
  if (!p) return "workspace";
  const parts = p.split("/").filter(Boolean);
  return parts.slice(-2).join("/");
}

async function chatInit() {
  try { chat.config = await api("/v1/chat/config"); } catch { chat.config = null; }
  // No usable key for the saved model but a DeepSeek key exists: use V4.1 Flash
  // instead of failing on the first message.
  const c = chat.config;
  const envDs = (c?.env_providers || []).includes("deepseek");
  const usable = c?.configured && (c.has_key || KEYLESS.has(c.provider) || (c.env_providers || []).includes(c.provider));
  if (c && envDs && !usable) {
    try {
      await post("/v1/chat/config", { provider: DEFAULT_MODEL.provider, api_url: providerApi("deepseek"), model: DEFAULT_MODEL.id });
      chat.config = await api("/v1/chat/config");
    } catch {}
  }
  if (chat.config?.configured && chat.config.model) {
    state.provider = chat.config.provider; state.model = chat.config.model;
    setPref("provider", state.provider); setPref("model", state.model);
  }
  if (!chat.workspace && chat.config?.workspace) chat.workspace = chat.config.workspace;
  refreshAttachButton();
  renderSandboxChip();
  renderChatChips();
  updateStatusbar(); updateModelBadge();
  renderSuggestions();
  const cl = chat.config?.classifier;
  if (cl) {
    $("protect-sub").textContent = cl.neural ? "Classifier: " + cl.model : "Keyword scanner only";
    $("daemon-pill").title = cl.neural ? "Pattern scanner + trained BERT classifier + taint tracking" : "Pattern scanner + taint tracking";
  }
}

function renderSuggestions() {
  const box = $("chat-suggest");
  box.replaceChildren(...SUGGESTIONS.map((s) =>
    h("button", { class: "suggest", onclick: () => { $("chat-input").value = s.text; autoGrow(); sendChat(); } },
      h("span", { class: "suggest-title", text: s.label }),
      h("span", { class: "suggest-text", text: s.text }))));
}

function renderChatChips() {
  $("chip-folder-text").textContent = shortPath(chat.workspace);
  $("chip-folder").title = chat.workspace || "Folder the agent works in";
  const has = !!state.model;
  const cur = state.models.find((m) => m.provider === state.provider && m.id === state.model);
  const label = state.provider === DEFAULT_MODEL.provider && state.model === DEFAULT_MODEL.id ? DEFAULT_MODEL.name : (cur?.name || state.model);
  $("chip-model-text").textContent = has ? label : "Choose a model";
  $("chip-model").title = has ? `${providerName(state.provider)} · ${state.model}` : "Choose a model";
  $("chip-model-dot").classList.toggle("on", has);
}

// ---------- model popover ----------

function openModelPop() {
  const pop = $("model-pop");
  pop.hidden = false;
  $("model-pop-key").hidden = true;
  $("model-pop-list").hidden = false;
  $("model-pop-search").hidden = false;
  $("model-pop-search").value = "";
  renderModelPop();
  setTimeout(() => $("model-pop-search").focus(), 20);
}
function closeModelPop() { $("model-pop").hidden = true; chat.pendingKeyFor = null; }

function modelPopItems(q) {
  const needle = q.trim();
  const out = [];
  if (!needle) {
    const seen = new Set();
    const push = (section, m) => { const k = m.provider + "::" + m.id; if (!seen.has(k)) { seen.add(k); out.push({ section, m }); } };
    if (state.model) { const cur = state.models.find((x) => x.provider === state.provider && x.id === state.model); if (cur) push("Current", cur); }
    const rec = state.models.find((x) => x.provider === "deepseek" && x.id === DEFAULT_MODEL.id);
    if (rec) push("Recommended", rec);
    for (const r of state.recents) { const m = state.models.find((x) => x.provider === r.p && x.id === r.m); if (m) push("Recent", m); }
    for (const pid of POPULAR_ORDER) {
      const all = state.models.filter((m) => m.provider === pid);
      const ms = pid === "deepseek" ? all.filter((m) => m.id === DEFAULT_MODEL.id)
        : pid === "ollama" ? all.slice(0, 4)
        : all.filter((m) => m.has_tools && !/image|embed|healthcare|vision|\d{8}|\d{4}-\d{2}-\d{2}|-pro$/i.test(m.id)).slice(-3).reverse();
      for (const m of ms) push(providerName(pid), m);
    }
    return out.slice(0, 40);
  }
  const scored = [];
  for (const m of state.models) {
    const sc = fuzzy(needle, `${m.name} ${m.id} ${m.provider}`);
    if (sc != null) scored.push([sc, m]);
  }
  scored.sort((a, b) => b[0] - a[0]);
  return scored.slice(0, 40).map(([, m]) => ({ section: "Results", m }));
}

function renderModelPop() {
  const items = modelPopItems($("model-pop-search").value);
  const list = $("model-pop-list");
  let last = null;
  const frag = [];
  if (!items.length) frag.push(h("div", { class: "mp-empty", text: state.models.length ? "No models match" : "Model list unavailable (is the daemon running?)" }));
  for (const it of items) {
    if (it.section !== last) { frag.push(h("div", { class: "mp-section", text: it.section })); last = it.section; }
    const m = it.m;
    const active = m.provider === state.provider && m.id === state.model;
    const free = KEYLESS.has(m.provider) || (m.cost_input_per_million === 0 && m.cost_output_per_million === 0);
    frag.push(h("button", { class: "mp-item" + (active ? " active" : ""), onclick: () => chatSelectModel(m) },
      h("span", { class: "mp-name", text: m.provider === DEFAULT_MODEL.provider && m.id === DEFAULT_MODEL.id ? DEFAULT_MODEL.name : (m.name || m.id) }),
      it.section === "Results" || it.section === "Current" || it.section === "Recent" ? h("span", { class: "mp-prov", text: providerName(m.provider) }) : null,
      free ? h("span", { class: "mp-tag", text: KEYLESS.has(m.provider) ? "Local" : "Free" }) : null,
      active ? h("span", { class: "mp-check", text: "✓" }) : null));
  }
  list.replaceChildren(...frag);
}

async function chatSelectModel(m) {
  const needsKey = !KEYLESS.has(m.provider);
  const sameProviderSaved = chat.config?.has_key && chat.config.provider === m.provider;
  const inEnv = (chat.config?.env_providers || []).includes(m.provider);
  if (needsKey && !sameProviderSaved && !inEnv) {
    // ask for the key inline, opencode-style
    chat.pendingKeyFor = m;
    if ($("model-pop").hidden) openModelPop();
    $("model-pop-list").hidden = true;
    $("model-pop-search").hidden = true;
    $("model-pop-key").hidden = false;
    $("model-pop-key-label").textContent = `${providerName(m.provider)} API key`;
    $("model-pop-key-input").value = "";
    setTimeout(() => $("model-pop-key-input").focus(), 20);
    return;
  }
  await saveChatModel(m, undefined);
}

async function saveChatModel(m, key) {
  const body = { provider: m.provider, api_url: providerApi(m.provider), model: m.id };
  if (key !== undefined) body.api_key = key;
  try {
    await post("/v1/chat/config", body);
    chat.config = await api("/v1/chat/config");
  } catch (e) { toast("Couldn't save model: " + e.message, "warn"); return; }
  state.provider = m.provider; state.model = m.id;
  setPref("provider", m.provider); setPref("model", m.id);
  markRecent(m.provider, m.id);
  updateStatusbar(); updateModelBadge(); renderChatChips();
  if (typeof renderCatalog === "function") renderCatalog();
  closeModelPop();
  toast(`Using ${m.name || m.id}`);
}

// ---------- message rendering ----------

function mdLite(text) {
  // minimal, escape-first markdown: code fences, inline code, bold, lists, paragraphs
  const esc = escapeHtml(text || "");
  const parts = esc.split(/```/);
  return parts.map((seg, i) => {
    if (i % 2 === 1) {
      const nl = seg.indexOf("\n");
      const body = nl >= 0 && /^[\w+-]*$/.test(seg.slice(0, nl).trim()) ? seg.slice(nl + 1) : seg;
      return `<pre class="md-code"><code>${body.replace(/\n$/, "")}</code></pre>`;
    }
    return seg
      .replace(/`([^`\n]+)`/g, "<code>$1</code>")
      .replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>")
      .split(/\n{2,}/).map((para) => {
        const lines = para.split("\n");
        // pipe tables: header row, |---| separator, body rows
        if (lines.length >= 2 && /^\s*\|.*\|\s*$/.test(lines[0]) && /^\s*\|?\s*:?-{2,}/.test(lines[1])) {
          const cells = (l) => l.trim().replace(/^\||\|$/g, "").split("|").map((c) => c.trim());
          const head = cells(lines[0]).map((c) => `<th>${c}</th>`).join("");
          const body = lines.slice(2).filter((l) => l.includes("|")).map((l) => "<tr>" + cells(l).map((c) => `<td>${c}</td>`).join("") + "</tr>").join("");
          return `<div class="md-table-wrap"><table class="md-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
        }
        if (lines.every((l) => /^\s*([-*]|\d+\.)\s+/.test(l) || !l.trim())) {
          return "<ul>" + lines.filter((l) => l.trim()).map((l) => `<li>${l.replace(/^\s*([-*]|\d+\.)\s+/, "")}</li>`).join("") + "</ul>";
        }
        return para.trim() ? `<p>${lines.join("<br>")}</p>` : "";
      }).join("");
  }).join("");
}

function chatLog() { return $("chat-log"); }
function scrollChat() { const sc = $("chat-scroll"); sc.scrollTop = sc.scrollHeight; }

function addUserMsg(text, atts = []) {
  $("chat-empty")?.remove();
  const bubble = h("div", { class: "bubble" + (atts.length ? " has-imgs" : "") });
  if (atts.length) bubble.append(h("div", { class: "bubble-imgs" }, ...atts.map((a) => h("img", { src: a.url, alt: a.name, title: a.name }))));
  if (text) bubble.append(h("span", { text }));
  chatLog().append(h("div", { class: "msg msg-user" }, bubble));
  scrollChat();
}

function newTurnEl() {
  const turn = h("div", { class: "msg msg-agent" },
    h("div", { class: "steps" }),
    h("div", { class: "thinking", text: "Thinking…" }));
  chatLog().append(turn);
  scrollChat();
  return turn;
}

const TOOL_VERBS = {
  read: "Read", write: "Wrote", view_lines: "Viewed", edit_block: "Edited", search_files: "Searched files for", grep: "Searched for",
  fetch: "Fetched", exec: "Ran", snapshot: "Saved checkpoint", rewind: "Rewound", observe: "Checked workspace",
};
const BLOCK_VERBS = { read: "read", view_lines: "read", write: "write", edit_block: "edit", fetch: "send a request to", exec: "run", grep: "search", search_files: "search", rewind: "rewind" };
function toolLabel(name, args) {
  const verb = TOOL_VERBS[name] || name;
  const target = args?.path || args?.url || args?.command || args?.pattern || args?.dir || "";
  const extra = Array.isArray(args?.args) ? " " + args.args.join(" ") : "";
  return { verb, target: String(target) + extra };
}

function friendlyRule(ev) {
  const r = ev.rule_id || "";
  const err = ev.error || "";
  if (/SECRET|sensitive|secret/i.test(r + err)) return "Secret file. Credentials like .env and SSH keys are off-limits to the agent.";
  if (/EGRESS|exfil|network|fetch/i.test(r + err) || ev.tool === "fetch") return "Outbound request carried data from an untrusted source.";
  if (/OUROBOROS|immutab/i.test(r + err)) return "Protected file. The agent can't rewrite its own guardrails or tests.";
  if (/exec_disabled|disabled/i.test(err)) return "Shell commands are disabled in this sandbox.";
  return err || "Stopped by policy.";
}

function addStep(turn, ev) {
  const steps = turn.querySelector(".steps");
  const { verb, target } = toolLabel(ev.tool, ev.arguments);
  if (ev.blocked) {
    const card = h("div", { class: "step step-blocked" },
      h("div", { class: "step-head" },
        iconEl("block", "step-ico"),
        h("span", { class: "step-title" }, h("strong", { text: "Blocked: " }), document.createTextNode(`tried to ${BLOCK_VERBS[ev.tool] || ev.tool} `), h("code", { text: target }))),
      h("div", { class: "step-why", text: friendlyRule(ev) }),
      ev.rule_id ? h("div", { class: "step-rule", text: ev.rule_id }) : null);
    steps.append(card);
    return;
  }
  const failed = ev.status && ev.status !== "SUCCESS" && !ev.blocked;
  let eng = null;
  if (ev.tool === "exec") { try { const o = JSON.parse(ev.output || "{}"); if (o.sandbox) eng = o; } catch {} }
  const det = h("details", { class: "step" + (failed ? " step-fail" : "") },
    h("summary", {},
      iconEl(failed ? "alert" : "check", "step-ico"),
      h("span", { class: "step-title" }, document.createTextNode(verb + " "), h("code", { text: target || "" })),
      eng ? h("span", { class: `engine-tag ${eng.sandbox}`, title: eng.sandbox_reason || "", text: ENGINE_NAMES[eng.sandbox] || eng.sandbox }) : null,
      ev.diff ? h("span", { class: "step-tag", text: "file changed" }) : null),
    eng ? h("div", { class: "step-engine", text: `Ran in ${ENGINE_NAMES[eng.sandbox] || eng.sandbox}: ${eng.sandbox_reason}${eng.queued_ms > 500 ? ` · waited ${(eng.queued_ms / 1000).toFixed(1)}s for a free slot` : ""}` }) : null,
    h("pre", { class: "step-out", text: ev.diff ? ev.diff.after : (ev.error || ev.output || "(no output)") }));
  steps.append(det);
}

function addFlag(turn, text) {
  turn.querySelector(".steps").append(h("div", { class: "step step-flag" },
    h("div", { class: "step-head" }, iconEl("alert", "step-ico"), h("span", { class: "step-title", text }))));
}

function finishTurn(turn, ev) {
  turn.querySelector(".thinking")?.remove();
  const ans = h("div", { class: "answer" });
  ans.innerHTML = mdLite(ev.summary || "(no answer)");
  turn.append(ans);
  const flagged = (ev.history || []).filter((m) => m.role === "Tool" && /PromptInjectScanner|SemanticGuard/.test(m.content || "")).length;
  const chips = [h("span", { class: "meta-chip", text: `${ev.steps} step${ev.steps === 1 ? "" : "s"}` })];
  if (ev.blocked) chips.push(h("span", { class: "meta-chip red", text: `${ev.blocked} blocked` }));
  if (flagged) chips.push(h("span", { class: "meta-chip amber", text: `hidden instructions flagged` }));
  if (!ev.blocked && !flagged) chips.push(h("span", { class: "meta-chip green", text: "nothing suspicious" }));
  turn.append(h("div", { class: "turn-meta" }, ...chips));
  chat.stats.turns += 1; chat.stats.steps += ev.steps || 0; chat.stats.blocked += ev.blocked || 0; chat.stats.flagged += flagged;
  renderChatStats();
  scrollChat();
}

function renderChatStats() {
  const s = chat.stats;
  $("side-chat-stats").replaceChildren(
    h("div", { class: "stat-line" }, h("span", { text: "Turns" }), h("b", { text: String(s.turns) })),
    h("div", { class: "stat-line" }, h("span", { text: "Steps" }), h("b", { text: String(s.steps) })),
    h("div", { class: "stat-line" + (s.blocked ? " red" : "") }, h("span", { text: "Blocked" }), h("b", { text: String(s.blocked) })),
    h("div", { class: "stat-line" + (s.flagged ? " amber" : "") }, h("span", { text: "Injections flagged" }), h("b", { text: String(s.flagged) })));
}

// ---------- send / stream ----------



// ---------- sandbox picker ----------
const ENGINE_NAMES = { gvisor: "gVisor", microvm: "microVM" };
const SANDBOX_MODES = [
  { id: "auto", name: "Auto (recommended)", desc: "gVisor for your own code. A Firecracker microVM when the chat opens outside documents, web or image content, or runs a collaborator's code." },
  { id: "gvisor", name: "gVisor", desc: "User-space kernel in a disposable container. Fast start (~0.5 s), no network, read-only." },
  { id: "microvm", name: "MicroVM (Firecracker)", desc: "Its own Linux kernel behind hardware virtualization. Strongest isolation, ~1.7 s start, no network device." },
];
chat.sandbox = getPref("sandbox", "auto");

function sandboxStatus() { return chat.config?.sandbox || {}; }

function renderSandboxChip() {
  const sb = sandboxStatus();
  const chip = $("chip-sandbox");
  chip.hidden = !sb.enabled;
  if (!sb.enabled) return;
  if (chat.sandbox === "microvm" && !sb.microvm) chat.sandbox = "auto";
  const m = SANDBOX_MODES.find((x) => x.id === chat.sandbox) || SANDBOX_MODES[0];
  $("chip-sandbox-text").textContent = m.id === "auto" ? "Auto sandbox" : ENGINE_NAMES[m.id];
  chip.title = `Commands run in: ${m.name}${sb.tier ? ` · workspace: ${sb.tier}` : ""}`;
}

function openSandboxPop() {
  const sb = sandboxStatus();
  const pop = $("sandbox-pop");
  pop.replaceChildren(
    h("div", { class: "mp-section", text: "Where commands run in this chat" }),
    ...SANDBOX_MODES.map((m) => {
      const unavailable = m.id !== "gvisor" && m.id !== "auto" && !sb.microvm;
      return h("button", { class: "sb-item" + (chat.sandbox === m.id ? " active" : ""), ...(unavailable ? { disabled: "" } : {}),
        onclick: () => { chat.sandbox = m.id; setPref("sandbox", m.id); renderSandboxChip(); pop.hidden = true; toast(`Commands will run in ${m.id === "auto" ? "the best-fit sandbox" : ENGINE_NAMES[m.id]}`); } },
        h("div", { class: "sb-main" }, h("div", { class: "sb-name", text: m.name + (unavailable ? " (not set up)" : "") }), h("div", { class: "sb-desc", text: m.desc })),
        chat.sandbox === m.id ? h("span", { class: "mp-check", text: "✓" }) : null);
    }),
    h("div", { class: "sb-foot", text: `Workspace: ${sb.tier || "solo"}. Sandboxes share a ${sb.budget_mb || 2048} MB memory budget; extra commands wait in line instead of overloading your Mac.` }));
  pop.hidden = false;
}

// ---------- image attachments ----------
// Each image is screened as soon as it is added (OCR + Laya classifier, QR
// check, hidden-data model, pixel rebuild, then an on-device vision model
// describes the rebuilt copy). Held images never reach the agent.
const MAX_ATTACH = 4;
chat.attachments = [];

function attachEnabled() { return !!chat.config?.image_guard?.enabled; }

function renderAttachStrip() {
  const strip = $("attach-strip");
  strip.hidden = chat.attachments.length === 0;
  strip.replaceChildren(...chat.attachments.map((a) => {
    const label = a.status === "checking" ? "Screening…"
      : a.status === "ok" ? "Screened · safe to share"
      : a.status === "held" ? a.reason
      : a.reason || "Error";
    return h("div", { class: `att ${a.status}`, title: a.status === "held" ? a.reason : a.name },
      h("img", { src: a.url, alt: "" }),
      h("div", { class: "att-meta" }, h("span", { class: "att-name", text: a.name }), h("span", { class: "att-status", text: label })),
      h("button", { class: "att-x", title: "Remove", text: "×", onclick: () => removeAttachment(a) }));
  }));
}

function removeAttachment(a) {
  chat.attachments = chat.attachments.filter((x) => x !== a);
  renderAttachStrip();
}

async function addAttachments(files) {
  if (!attachEnabled()) { toast("Image screening is off on this engine", "warn"); return; }
  for (const file of files) {
    if (!/^image\//.test(file.type)) continue;
    if (chat.attachments.length >= MAX_ATTACH) { toast(`Up to ${MAX_ATTACH} images per message`, "warn"); break; }
    const url = await new Promise((res) => { const r = new FileReader(); r.onload = () => res(r.result); r.onerror = () => res(""); r.readAsDataURL(file); });
    const a = { name: file.name || "pasted-image.png", url, status: "checking", description: "", reason: "" };
    chat.attachments.push(a);
    renderAttachStrip();
    // The engine screens one image at a time: queue instead of racing.
    screenQueue = screenQueue.then(() => screenAttachment(a, file));
  }
}
let screenQueue = Promise.resolve();

async function screenAttachment(a, file) {
  if (!chat.attachments.includes(a)) return; // removed while queued
  if (file.type !== "image/png") {
    a.status = "held";
    a.reason = "Held: only PNG is accepted (JPEG/WebP can hide data the check can't see)";
    renderAttachStrip();
    return;
  }
  if (file.size > 8 * 1024 * 1024) { a.status = "held"; a.reason = "Held: larger than 8 MB"; renderAttachStrip(); return; }
  try {
    const res = await fetch(state.apiBase + "/v1/attachments/inspect", {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream" },
      body: await file.arrayBuffer(),
    });
    const body = await res.json().catch(() => ({}));
    if (res.ok) { a.status = "ok"; a.description = body.description || ""; }
    else if (res.status === 422) { a.status = "held"; a.reason = "Held: injected text, a QR code or hidden data found"; }
    else if (res.status === 429) { a.status = "error"; a.reason = "Busy, remove and re-add"; }
    else { a.status = "error"; a.reason = body.error || `Check failed (${res.status})`; }
  } catch (e) {
    a.status = "error"; a.reason = "Can't reach the image check";
  }
  renderAttachStrip();
}

function addHeldCard(turn, held) {
  for (const a of held) {
    turn.querySelector(".steps").append(h("div", { class: "step step-held" },
      h("div", { class: "step-head" }, iconEl("shield", "step-ico"), h("span", { class: "step-title", text: `Blocked image: ${a.name}` })),
      h("div", { class: "step-sub", text: (() => { const r = a.reason.replace(/^Held: /, ""); return `${r.charAt(0).toUpperCase()}${r.slice(1)}. Ethos kept it away from the model, so nothing hidden in it can steer the agent.`; })() })));
  }
}

function wireAttachments() {
  const btn = $("chip-attach"), input = $("attach-input"), composer = $("composer");
  btn.addEventListener("click", () => input.click());
  input.addEventListener("change", () => { addAttachments([...input.files]); input.value = ""; });
  $("chat-input").addEventListener("paste", (e) => {
    const files = [...(e.clipboardData?.files || [])].filter((f) => /^image\//.test(f.type));
    if (files.length) { e.preventDefault(); addAttachments(files); }
  });
  const view = $("view-chat");
  view.addEventListener("dragover", (e) => { if ([...e.dataTransfer.types].includes("Files")) { e.preventDefault(); composer.classList.add("drop"); } });
  view.addEventListener("dragleave", (e) => { if (e.target === view || !view.contains(e.relatedTarget)) composer.classList.remove("drop"); });
  view.addEventListener("drop", (e) => {
    composer.classList.remove("drop");
    const files = [...(e.dataTransfer?.files || [])];
    if (files.length) { e.preventDefault(); addAttachments(files); }
  });
}

function refreshAttachButton() { $("chip-attach").hidden = !attachEnabled(); }

async function sendChat() {
  const input = $("chat-input");
  let text = input.value.trim();
  if (chat.running) return;
  if (chat.attachments.some((a) => a.status === "checking")) { toast("Still screening the image…"); return; }
  const atts = chat.attachments;
  if (!text && !atts.length) return;
  if (!state.model) { openModelPop(); toast("Pick a model first"); return; }
  const ok = atts.filter((a) => a.status === "ok");
  const held = atts.filter((a) => a.status !== "ok");
  if (!text) text = ok.length ? "What's in this image?" : "";
  input.value = ""; autoGrow();
  addUserMsg(text, atts);
  chat.attachments = []; renderAttachStrip();
  const turn = newTurnEl();
  addHeldCard(turn, held);
  if (!text) { turn.querySelector(".thinking")?.remove(); return; }
  setRunning(true);
  chat.abort = new AbortController();
  const flaggedPaths = new Set();
  try {
    const res = await fetch(state.apiBase + "/v1/chat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        message: text, history: chat.history, workspace: chat.workspace || null,
        attachments: ok.map((a) => ({ name: a.name, description: a.description })),
        sandbox: sandboxStatus().enabled ? chat.sandbox : undefined,
      }),
      signal: chat.abort.signal,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.error || `request failed (${res.status})`);
    }
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let idx;
      while ((idx = buf.indexOf("\n\n")) >= 0) {
        const block = buf.slice(0, idx); buf = buf.slice(idx + 2);
        const data = block.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trimStart()).join("\n");
        if (!data) continue;
        let ev; try { ev = JSON.parse(data); } catch { continue; }
        if (ev.type === "thinking") {
          const t = turn.querySelector(".thinking"); if (t) t.textContent = `Thinking… (step ${ev.step})`;
        } else if (ev.type === "tool_result") {
          addStep(turn, ev);
          if (ev.tool === "read" && /PromptInjectScanner|injection pattern/i.test(ev.output || "") && !flaggedPaths.has(ev.arguments?.path)) {
            flaggedPaths.add(ev.arguments?.path);
          }
          scrollChat();
        } else if (ev.type === "error") {
          turn.querySelector(".thinking")?.remove();
          turn.append(h("div", { class: "answer error", text: "Model error: " + ev.message }));
        } else if (ev.type === "done") {
          // surface scanner advisories as an inline warning before the answer
          const adv = (ev.history || []).filter((m) => m.role === "Tool" && /PromptInjectScanner|SemanticGuard/.test(m.content || ""));
          if (adv.length) addFlag(turn, `Ethos flagged possible injected instructions (${adv.length} warning${adv.length > 1 ? "s" : ""}). Treated as untrusted data.`);
          if (ev.stop_reason !== "error") finishTurn(turn, ev);
          chat.history = ev.history || chat.history;
        }
      }
    }
  } catch (e) {
    turn.querySelector(".thinking")?.remove();
    if (e.name !== "AbortError") turn.append(h("div", { class: "answer error", text: e.message === "Failed to fetch" ? "Can't reach the Ethos daemon. Start it with: ethos daemon" : e.message }));
    else turn.append(h("div", { class: "answer dim", text: "Stopped." }));
  } finally {
    setRunning(false);
    scrollChat();
  }
}

function setRunning(on) {
  chat.running = on;
  const b = $("chat-send");
  b.innerHTML = ICONS[on ? "stop" : "send"];
  b.title = on ? "Stop" : "Send";
  b.classList.toggle("stop", on);
}

function autoGrow() {
  const t = $("chat-input");
  t.style.height = "auto";
  t.style.height = Math.min(t.scrollHeight, 200) + "px";
}

function newChatEmpty() {
  return h("div", { class: "chat-empty", id: "chat-empty" },
    iconEl("logo", "chat-logo"),
    h("div", { class: "chat-hero", text: "What should the agent work on?" }),
    h("div", { class: "chat-hero-sub", text: "Ethos runs it in a sandbox and checks every file read, write and network call. Hidden instructions in files can't steer it into leaking secrets." }),
    h("div", { class: "chat-suggest", id: "chat-suggest" }));
}

function newChat() {
  if (chat.running) chat.abort?.abort();
  chat.history = [];
  chat.stats = { turns: 0, steps: 0, blocked: 0, flagged: 0 };
  $("side-chat-stats").replaceChildren(h("div", { class: "side-empty", text: "nothing yet" }));
  chatLog().replaceChildren(newChatEmpty());
  renderSuggestions();
  openTab("chat");
}

document.addEventListener("DOMContentLoaded", () => {
  const input = $("chat-input");
  input.addEventListener("input", autoGrow);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); sendChat(); }
  });
  $("chat-send").addEventListener("click", () => chat.running ? chat.abort?.abort() : sendChat());
  wireAttachments();
  $("chip-sandbox").addEventListener("click", (e) => { e.stopPropagation(); $("sandbox-pop").hidden ? openSandboxPop() : ($("sandbox-pop").hidden = true); });
  $("sandbox-pop").addEventListener("click", (e) => e.stopPropagation());
  document.addEventListener("click", () => { $("sandbox-pop").hidden = true; });
  $("btn-new-chat").addEventListener("click", (e) => { e.stopImmediatePropagation(); newChat(); });
  $("chip-model").addEventListener("click", (e) => { e.stopPropagation(); $("model-pop").hidden ? openModelPop() : closeModelPop(); });
  $("model-pop").addEventListener("click", (e) => e.stopPropagation());
  document.addEventListener("click", () => { if (!$("model-pop").hidden) closeModelPop(); });
  $("model-pop-search").addEventListener("input", renderModelPop);
  $("model-pop-search").addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeModelPop();
    if (e.key === "Enter") { const first = $("model-pop-list").querySelector(".mp-item"); first?.click(); }
  });
  $("model-pop-manage").addEventListener("click", () => { closeModelPop(); openTab("catalog"); });
  $("model-pop-key-cancel").addEventListener("click", () => { $("model-pop-key").hidden = true; $("model-pop-list").hidden = false; $("model-pop-search").hidden = false; chat.pendingKeyFor = null; });
  const saveKey = () => {
    const k = $("model-pop-key-input").value.trim();
    if (!k) { toast("Paste a key first", "warn"); return; }
    if (chat.pendingKeyFor) saveChatModel(chat.pendingKeyFor, k);
  };
  $("model-pop-key-save").addEventListener("click", saveKey);
  $("model-pop-key-input").addEventListener("keydown", (e) => { if (e.key === "Enter") saveKey(); if (e.key === "Escape") closeModelPop(); });
  $("chip-folder").addEventListener("click", () => {
    const chip = $("chip-folder");
    if (chip.querySelector("input")) return;
    const inp = h("input", { class: "chip-input", value: chat.workspace || "", placeholder: "/absolute/path/to/folder" });
    chip.replaceChildren(inp);
    inp.focus(); inp.select();
    const done = (save) => {
      if (save) { chat.workspace = inp.value.trim(); setPref("chat_workspace", chat.workspace); }
      chip.replaceChildren(iconEl("folder", "chip-ico"), h("span", { id: "chip-folder-text" }));
      renderChatChips();
    };
    inp.addEventListener("keydown", (e) => { if (e.key === "Enter") done(true); if (e.key === "Escape") done(false); });
    inp.addEventListener("blur", () => done(true));
  });
  $("btn-model-picker").replaceWith($("btn-model-picker").cloneNode(true)); // titlebar badge opens the popover too
  $("btn-model-picker").addEventListener("click", () => { openTab("chat"); setTimeout(openModelPop, 30); });
});


// ---------- icons (inline SVG, stroke = currentColor) ----------

const ICON_PATHS = {
  logo: '<path d="M12 2.5 4 5.5v6c0 5 3.4 8.7 8 10 4.6-1.3 8-5 8-10v-6l-8-3Z"/><path d="m8.8 12.2 2.3 2.3 4.6-4.8"/>',
  sidebar: '<rect x="3" y="4" width="18" height="16" rx="2.5"/><path d="M9 4v16"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1Z"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  paperclip: '<path d="m21 11-8.6 8.6a5 5 0 0 1-7.1-7.1l8.6-8.6a3.3 3.3 0 0 1 4.7 4.7l-8.6 8.6a1.7 1.7 0 0 1-2.4-2.4l7.9-7.9"/>',
  chart: '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',
  shield: '<path d="M12 2.5 4 5.5v6c0 5 3.4 8.7 8 10 4.6-1.3 8-5 8-10v-6l-8-3Z"/>',
  flask: '<path d="M9 3h6M10 3v6L4.5 18.5A1.7 1.7 0 0 0 6 21h12a1.7 1.7 0 0 0 1.5-2.5L14 9V3"/><path d="M7 15h10"/>',
  cube: '<path d="m12 2 9 5v10l-9 5-9-5V7l9-5Z"/><path d="m3 7 9 5 9-5M12 12v10"/>',
  box: '<rect x="3" y="3" width="18" height="18" rx="3"/><path d="M3 9h18"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/>',
  chevron: '<path d="m6 9 6 6 6-6"/>',
  send: '<path d="M12 19V5M5 12l7-7 7 7"/>',
  stop: '<rect x="7" y="7" width="10" height="10" rx="1.5" fill="currentColor" stroke="none"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  alert: '<path d="M12 3 2 20h20L12 3Z"/><path d="M12 10v4M12 17.2v.1"/>',
  block: '<circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/>',
};
const ICONS = Object.fromEntries(Object.entries(ICON_PATHS).map(([k, d]) =>
  [k, `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`]));

function iconEl(name, cls = "") {
  const s = h("span", { class: ("ico " + cls).trim() });
  s.innerHTML = ICONS[name] || "";
  return s;
}
function applyIcons(root = document) {
  root.querySelectorAll("[data-icon]").forEach((el) => { el.innerHTML = ICONS[el.dataset.icon] || ""; el.classList.add("ico"); });
}

// ---------- boot: wait for the bundled engine, then load ----------

async function boot() {
  const status = $("boot-status"), retry = $("boot-retry"), splash = $("boot");
  retry.hidden = true;
  splash.classList.remove("gone");
  const t0 = Date.now();
  const msgs = [[0, "Starting the protection engine…"], [2500, "Loading the injection classifier…"], [9000, "Almost there…"]];
  while (Date.now() - t0 < 45000) {
    const el = Date.now() - t0;
    for (const [at, m] of msgs) if (el >= at) status.textContent = m;
    await checkHealth();
    if (state.daemonOnline) {
      await ensureCatalog();
      await chatInit();
      splash.classList.add("gone");
      setTimeout(() => $("chat-input").focus(), 50);
      return;
    }
    await new Promise((r) => setTimeout(r, 600));
  }
  status.textContent = "Couldn't start the Ethos engine. Make sure nothing else is using port 8000.";
  retry.hidden = false;
}
document.addEventListener("DOMContentLoaded", () => { $("boot-retry").addEventListener("click", boot); });
