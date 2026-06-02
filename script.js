const demoIncidents = [
  {
    id: "TG-2041",
    title: "Admin login from new region",
    asset: "Staff Portal",
    severity: "critical",
    status: "open",
    time: "09:19",
    user: "admin@kiagoimports.com",
    ip: "197.248.12.91",
    location: "Unknown region",
    action: "Freeze session and require MFA",
    explainer: "This account usually signs in from Nairobi. The session changed security settings immediately after login.",
    story: [
      ["09:14", "Three failed attempts against the admin account."],
      ["09:17", "Login from a new ASN detected."],
      ["09:19", "Password policy and invoice export opened."]
    ]
  },
  {
    id: "TG-2042",
    title: "Repeated failed sign-ins",
    asset: "Staff Portal",
    severity: "high",
    status: "investigating",
    time: "09:02",
    user: "sales@kiagoimports.com",
    ip: "102.67.18.44",
    location: "Nairobi, KE",
    action: "Monitor and rate-limit account",
    explainer: "The same account failed five times in under four minutes. This often precedes credential stuffing.",
    story: [
      ["08:57", "Failed login burst began."],
      ["09:00", "Password reset page opened twice."],
      ["09:02", "Activity paused after rate limiting."]
    ]
  },
  {
    id: "TG-2043",
    title: "Suspicious file export",
    asset: "Finance App",
    severity: "high",
    status: "open",
    time: "08:41",
    user: "accounts@kiagoimports.com",
    ip: "41.90.12.86",
    location: "Mombasa, KE",
    action: "Review export and confirm business need",
    explainer: "A bulk export started immediately after a permissions change. That combination is worth checking.",
    story: [
      ["08:37", "Permissions page viewed."],
      ["08:39", "Export of invoice data requested."],
      ["08:41", "Bulk download completed."]
    ]
  },
  {
    id: "TG-2044",
    title: "MFA challenge refused",
    asset: "Mail Relay",
    severity: "medium",
    status: "resolved",
    time: "08:05",
    user: "support@kiagoimports.com",
    ip: "196.201.88.22",
    location: "Kisumu, KE",
    action: "Confirmed legitimate after callback",
    explainer: "The location was unusual, but the device matched a known staff phone and the user verified the session.",
    story: [
      ["08:00", "New device requested access."],
      ["08:03", "MFA push denied."],
      ["08:05", "Helpdesk confirmed the user."]
    ]
  },
  {
    id: "TG-2045",
    title: "Outbound traffic spike",
    asset: "File Server",
    severity: "medium",
    status: "investigating",
    time: "Yesterday",
    user: "backup-service",
    ip: "10.12.0.19",
    location: "Internal",
    action: "Check scheduled backup window",
    explainer: "The spike aligns with a backup job, but the file pattern is slightly different from the normal nightly archive.",
    story: [
      ["23:18", "New transfer burst began."],
      ["23:24", "Archive job exceeded baseline by 18%."],
      ["23:31", "On-call analyst flagged the delta."]
    ]
  },
  {
    id: "TG-2046",
    title: "Privilege elevation request",
    asset: "Inventory App",
    severity: "low",
    status: "resolved",
    time: "Yesterday",
    user: "warehouse@kiagoimports.com",
    ip: "10.12.0.44",
    location: "Internal",
    action: "Approved by manager",
    explainer: "A routine role update was approved by the manager and matched the weekly access change list.",
    story: [
      ["11:02", "Request submitted."],
      ["11:15", "Manager approved."],
      ["11:17", "Role updated."]
    ]
  }
];

const trend = [
  { label: "Mon", critical: 1, high: 2, medium: 3 },
  { label: "Tue", critical: 2, high: 1, medium: 2 },
  { label: "Wed", critical: 0, high: 3, medium: 2 },
  { label: "Thu", critical: 1, high: 2, medium: 4 },
  { label: "Fri", critical: 2, high: 2, medium: 2 },
  { label: "Sat", critical: 1, high: 1, medium: 1 },
  { label: "Sun", critical: 1, high: 2, medium: 3 }
];

const API_BASE =
  location.protocol === "file:" || !location.origin.startsWith("http")
    ? "http://localhost:3000"
    : location.origin;

const state = {
  alerts: [...demoIncidents],
  severity: "all",
  status: "all",
  query: "",
  activeId: demoIncidents[0].id,
  view: "overview",
  token: localStorage.getItem("traceguard_token") || "",
  user: JSON.parse(localStorage.getItem("traceguard_user") || "null"),
  adminTab: "sessions",
  adminOverview: null
};

let backendStatusTimer = null;
let liveRefreshTimer = null;

const viewMap = {
  overview: {
    title: "Security operations dashboard",
    eyebrow: "Live monitoring",
    target: "statsGrid"
  },
  alerts: {
    title: "Recent alerts",
    eyebrow: "Security feed",
    target: "alertsPanel"
  },
  incidents: {
    title: "Incident detail",
    eyebrow: "Triage view",
    target: "incidentsPanel"
  },
  assets: {
    title: "Current incident",
    eyebrow: "Asset focus",
    target: "focusPanel"
  },
  users: {
    title: "Admin console",
    eyebrow: "User and session view",
    target: "adminConsole"
  },
  reports: {
    title: "Recent activity",
    eyebrow: "Audit trail",
    target: "reportsPanel"
  }
};

const els = {
  body: document.body,
  navItems: Array.from(document.querySelectorAll(".nav-item")),
  topbarTitle: document.querySelector(".topbar h2"),
  topbarEyebrow: document.querySelector(".topbar .eyebrow"),
  searchInput: document.getElementById("searchInput"),
  severityFilter: document.getElementById("severityFilter"),
  refreshBtn: document.getElementById("refreshBtn"),
  signinBtn: document.getElementById("signinBtn"),
  backendStatus: document.getElementById("backendStatus"),
  adminConsole: document.getElementById("adminConsole"),
  adminSummary: document.getElementById("adminSummary"),
  adminConsoleList: document.getElementById("adminConsoleList"),
  adminTabs: Array.from(document.querySelectorAll(".admin-tab")),
  loginModal: document.getElementById("loginModal"),
  loginBackdrop: document.getElementById("loginBackdrop"),
  closeLoginBtn: document.getElementById("closeLoginBtn"),
  loginForm: document.getElementById("loginForm"),
  loginEmail: document.getElementById("loginEmail"),
  loginPassword: document.getElementById("loginPassword"),
  loginFeedback: document.getElementById("loginFeedback"),
  pills: Array.from(document.querySelectorAll(".pill")),
  tableBody: document.getElementById("alertsTable"),
  detailTitle: document.getElementById("detailTitle"),
  detailSeverity: document.getElementById("detailSeverity"),
  detailExplainer: document.getElementById("detailExplainer"),
  detailUser: document.getElementById("detailUser"),
  detailIp: document.getElementById("detailIp"),
  detailLocation: document.getElementById("detailLocation"),
  detailAction: document.getElementById("detailAction"),
  focusPanel: document.getElementById("focusPanel"),
  postureLabel: document.getElementById("postureLabel"),
  postureSummary: document.getElementById("postureSummary"),
  riskScore: document.getElementById("riskScore"),
  postureRing: document.getElementById("postureRing"),
  openIncidents: document.getElementById("openIncidents"),
  criticalAlerts: document.getElementById("criticalAlerts"),
  protectedUsers: document.getElementById("protectedUsers"),
  statRisk: document.getElementById("statRisk"),
  statAlerts: document.getElementById("statAlerts"),
  statHigh: document.getElementById("statHigh"),
  statMTTR: document.getElementById("statMTTR"),
  trendChart: document.getElementById("trendChart"),
  blockIpBtn: document.getElementById("blockIpBtn"),
  resetPasswordBtn: document.getElementById("resetPasswordBtn"),
  resolveBtn: document.getElementById("resolveBtn"),
  investigateBtn: document.getElementById("investigateBtn")
};

function severityRank(severity) {
  return { critical: 4, high: 3, medium: 2, low: 1 }[severity] || 0;
}

function riskFromAlerts(alerts) {
  const score = alerts.reduce((total, item) => {
    const base = { critical: 18, high: 12, medium: 7, low: 3 }[item.severity] || 0;
    return total + base;
  }, 24);
  return Math.max(18, Math.min(96, score));
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (!headers["Content-Type"] && options.body) {
    headers["Content-Type"] = "application/json";
  }
  if (state.token) {
    headers.Authorization = `Bearer ${state.token}`;
  }

  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, { ...options, headers });
  } catch (error) {
    throw new Error(`Cannot reach TraceGuard API at ${API_BASE}. Start the server and open the app from http://localhost:3000.`);
  }
  const contentType = response.headers.get("content-type") || "";
  const payload = contentType.includes("application/json") ? await response.json() : await response.text();
  if (!response.ok) {
    const error = new Error(payload?.error || `Request failed (${response.status})`);
    error.status = response.status;
    throw error;
  }
  return payload;
}

async function updateBackendStatus() {
  try {
    await fetch(`${API_BASE}/api/health`, { cache: "no-store" });
    els.backendStatus.textContent = "Backend: online";
    els.backendStatus.classList.remove("offline");
    els.backendStatus.classList.add("online");
  } catch (error) {
    els.backendStatus.textContent = "Backend: offline";
    els.backendStatus.classList.remove("online");
    els.backendStatus.classList.add("offline");
  }
}

function setView(view) {
  const selected = viewMap[view] || viewMap.overview;
  state.view = view;
  els.navItems.forEach((item) => {
    item.classList.toggle("active", item.dataset.view === view);
  });
  if (els.topbarTitle) {
    els.topbarTitle.textContent = selected.title;
  }
  if (els.topbarEyebrow) {
    els.topbarEyebrow.textContent = selected.eyebrow;
  }
  const target = document.getElementById(selected.target);
  if (target) {
    target.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}

function renderAdminItem(item, tab) {
  if (tab === "sessions") {
    return `
      <article class="admin-item">
        <strong>${item.userName}</strong>
        <span>${item.userEmail || item.userId} · ${item.role || "unknown"}</span>
        <small>Token ${item.token} · Expires ${new Date(item.expiresAt).toLocaleString()}</small>
      </article>
    `;
  }

  if (tab === "logs") {
    return `
      <article class="admin-item">
        <strong>${item.method} ${item.path}</strong>
        <span>${item.actor || "anonymous"}</span>
        <small>${new Date(item.timestamp).toLocaleString()}</small>
      </article>
    `;
  }

  if (tab === "incidents") {
    return `
      <article class="admin-item">
        <strong>${item.title}</strong>
        <span>${item.id} · ${item.asset}</span>
        <small><span class="table-badge ${item.severity}">${item.severity}</span> ${item.status} · ${item.user}</small>
      </article>
    `;
  }

  return `
    <article class="admin-item">
      <strong>${item.action}</strong>
      <span>${item.actor} · ${item.target}</span>
      <small>${new Date(item.timestamp).toLocaleString()} · ${item.severity || "info"}</small>
    </article>
  `;
}

function renderAdminConsole() {
  const overview = state.adminOverview;
  if (!els.adminConsole) return;
  const isAdmin = Boolean(state.user && state.user.role === "admin");
  els.adminConsole.hidden = !isAdmin;
  if (!isAdmin) return;

  const tab = state.adminTab;
  const data = overview?.[tab] || [];
  const counts = overview?.counts || { users: 0, incidents: 0, audits: 0, logs: 0, sessions: 0 };

  els.adminSummary.textContent =
    `Users ${counts.users} · Sessions ${counts.sessions} · Incidents ${counts.incidents} · Audits ${counts.audits} · Logs ${counts.logs}`;
  els.adminConsoleList.innerHTML = data.length
    ? data.map((item) => renderAdminItem(item, tab)).join("")
    : `<p class="activity-empty">No ${tab} records available yet.</p>`;

  els.adminTabs.forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.adminTab === tab);
  });
}

function startLiveRefresh() {
  if (liveRefreshTimer) {
    return;
  }
  liveRefreshTimer = setInterval(() => {
    if (state.token) {
      loadBackendData();
    }
  }, 5000);
}

function stopLiveRefresh() {
  if (liveRefreshTimer) {
    clearInterval(liveRefreshTimer);
    liveRefreshTimer = null;
  }
}

function setLoginOpen(open) {
  els.loginModal.classList.toggle("open", open);
  els.loginModal.setAttribute("aria-hidden", String(!open));
  if (open) {
    els.loginEmail.focus();
  }
}

function saveSession(session) {
  state.token = session.token;
  state.user = session.user;
  localStorage.setItem("traceguard_token", session.token);
  localStorage.setItem("traceguard_user", JSON.stringify(session.user));
  els.body.classList.add("signed-in");
  els.signinBtn.textContent = `${session.user.name || session.user.email}`;
}

function clearSession() {
  state.token = "";
  state.user = null;
  state.adminOverview = null;
  stopLiveRefresh();
  localStorage.removeItem("traceguard_token");
  localStorage.removeItem("traceguard_user");
  els.body.classList.remove("signed-in");
  els.signinBtn.textContent = "Sign in";
}

function updateAuthUI() {
  if (state.user) {
    els.body.classList.add("signed-in");
    els.signinBtn.innerHTML = `<span class="user-chip">${state.user.role}</span>`;
  } else {
    els.body.classList.remove("signed-in");
    els.signinBtn.textContent = "Sign in";
  }
  if (els.adminConsole) {
    els.adminConsole.hidden = !(state.user && state.user.role === "admin");
  }
}

function filteredAlerts() {
  return state.alerts.filter((item) => {
    const matchesSeverity = state.severity === "all" || item.severity === state.severity;
    const matchesStatus = state.status === "all" || item.status === state.status;
    const haystack = [item.title, item.asset, item.user, item.ip, item.location, item.action, item.explainer]
      .join(" ")
      .toLowerCase();
    const matchesQuery = !state.query || haystack.includes(state.query.toLowerCase());
    return matchesSeverity && matchesStatus && matchesQuery;
  });
}

function renderTable(rows) {
  els.tableBody.innerHTML = "";
  if (!rows.length) {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td colspan="5" class="empty">No alerts match the current filters.</td>`;
    els.tableBody.appendChild(tr);
    return;
  }

  rows
    .slice()
    .sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.time.localeCompare(b.time))
    .forEach((item) => {
      const tr = document.createElement("tr");
      if (item.id === state.activeId) tr.classList.add("active");
      tr.innerHTML = `
        <td>
          <div class="cell-title">
            <strong>${item.title}</strong>
            <span>${item.user} · ${item.ip}</span>
          </div>
        </td>
        <td>${item.asset}</td>
        <td><span class="table-badge ${item.severity}">${item.severity}</span></td>
        <td>${item.status}</td>
        <td>${item.time}</td>
      `;
      tr.addEventListener("click", () => {
        state.activeId = item.id;
        render();
      });
      els.tableBody.appendChild(tr);
    });
}

function renderDetail(item) {
  els.detailTitle.textContent = item.title;
  els.detailSeverity.textContent = item.severity;
  els.detailSeverity.className = `severity ${item.severity}`;
  els.detailExplainer.textContent = item.explainer;
  els.detailUser.textContent = item.user;
  els.detailIp.textContent = item.ip;
  els.detailLocation.textContent = item.location;
  els.detailAction.textContent = item.action;

  const focusSeverity = els.focusPanel.querySelector(".severity");
  focusSeverity.textContent = item.severity;
  focusSeverity.className = `severity ${item.severity}`;
  els.focusPanel.querySelector("h4").textContent = item.title;
  els.focusPanel.querySelector("p").textContent = item.explainer;

  const timelineItems = document.querySelectorAll(".timeline-item");
  item.story.forEach((step, index) => {
    if (timelineItems[index]) {
      timelineItems[index].querySelector("span").textContent = step[0];
      timelineItems[index].querySelector("p").textContent = step[1];
    }
  });
}

function renderChart() {
  const width = 720;
  const height = 240;
  const padding = 28;
  const innerWidth = width - padding * 2;
  const innerHeight = height - padding * 2;
  const totals = trend.map((d) => d.critical + d.high + d.medium);
  const max = Math.max(...totals, 1);
  const bandWidth = innerWidth / trend.length;
  const barWidth = bandWidth - 14;

  const bars = trend
    .map((d, index) => {
      const x = padding + index * bandWidth + 7;
      const mediumH = (d.medium / max) * innerHeight;
      const highH = (d.high / max) * innerHeight;
      const criticalH = (d.critical / max) * innerHeight;
      const base = height - padding;
      const top = base - (mediumH + highH + criticalH);
      return `
        <g>
          <rect x="${x}" y="${base - mediumH - highH - criticalH}" width="${barWidth}" height="${mediumH}" rx="8" fill="rgba(87,169,255,0.72)"></rect>
          <rect x="${x}" y="${base - highH - criticalH}" width="${barWidth}" height="${highH}" rx="8" fill="rgba(240,180,77,0.82)"></rect>
          <rect x="${x}" y="${top}" width="${barWidth}" height="${criticalH}" rx="8" fill="rgba(255,102,122,0.88)"></rect>
          <text x="${x + barWidth / 2}" y="${height - 8}" text-anchor="middle" fill="rgba(141,153,170,0.95)" font-size="11" font-family="IBM Plex Mono, monospace">${d.label}</text>
        </g>
      `;
    })
    .join("");

  els.trendChart.innerHTML = `
    <rect x="0" y="0" width="${width}" height="${height}" rx="18" fill="transparent"></rect>
    <line x1="${padding}" y1="${height - padding}" x2="${width - padding}" y2="${height - padding}" stroke="rgba(255,255,255,0.08)" />
    ${bars}
  `;
}

function updateStats() {
  const allAlerts = state.alerts;
  const total = filteredAlerts();
  const open = allAlerts.filter((item) => item.status === "open").length;
  const critical = allAlerts.filter((item) => item.severity === "critical").length;
  const risk = riskFromAlerts(allAlerts);

  els.riskScore.textContent = risk;
  els.statRisk.textContent = risk;
  els.statAlerts.textContent = total.length;
  els.statHigh.textContent = allAlerts.filter((item) => severityRank(item.severity) >= severityRank("high")).length;
  els.statMTTR.textContent = `${Math.max(9, Math.round(18 - critical * 2))}m`;
  els.openIncidents.textContent = open;
  els.criticalAlerts.textContent = critical;
  els.protectedUsers.textContent = "18";
  els.postureLabel.textContent = risk > 78 ? "Critical" : risk > 60 ? "Elevated" : "Stable";
  els.postureSummary.textContent =
    risk > 78
      ? "Multiple high-risk events need immediate attention."
      : risk > 60
      ? "Multiple account anomalies and one unresolved high-severity incident."
      : "Only a small number of issues require review.";
}

function render() {
  const rows = filteredAlerts();
  renderTable(rows);
  renderChart();
  updateStats();
  const active = rows.find((item) => item.id === state.activeId) || state.alerts[0];
  if (active) {
    state.activeId = active.id;
    renderDetail(active);
  }
}

async function loadBackendData() {
  try {
    const summary = await api("/api/summary");
    const incidents = await api("/api/incidents");
    state.alerts = incidents.length ? incidents : [...demoIncidents];
    if (state.user && state.user.role === "admin") {
      state.adminOverview = await api("/api/admin/overview");
    }
    if (summary && typeof summary.riskScore === "number") {
      els.riskScore.textContent = summary.riskScore;
    }
    render();
    renderAdminConsole();
  } catch (error) {
    state.alerts = [...demoIncidents];
    render();
    renderAdminConsole();
  }
}

async function submitLogin(event) {
  event.preventDefault();
  els.loginFeedback.textContent = "Authenticating...";
  try {
    const session = await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        email: els.loginEmail.value.trim(),
        password: els.loginPassword.value
      })
    });
    saveSession(session);
    updateAuthUI();
    setLoginOpen(false);
  els.loginFeedback.textContent = "";
  els.loginForm.reset();
  await loadBackendData();
  startLiveRefresh();
} catch (error) {
  els.loginFeedback.textContent = error.message;
}
}

async function changeIncidentStatus(status) {
  if (!state.token) {
    setLoginOpen(true);
    return;
  }
  try {
    await api(`/api/incidents/${state.activeId}`, {
      method: "PATCH",
      body: JSON.stringify({ status })
    });
    await loadBackendData();
  } catch (error) {
    els.loginFeedback.textContent = error.message;
  }
}

function bindEvents() {
  els.navItems.forEach((btn) => {
    btn.addEventListener("click", () => {
      setView(btn.dataset.view);
    });
  });

  els.searchInput.addEventListener("input", (event) => {
    state.query = event.target.value.trim();
    render();
  });

  els.severityFilter.addEventListener("change", (event) => {
    state.severity = event.target.value;
    render();
  });

  els.pills.forEach((pill) => {
    pill.addEventListener("click", () => {
      els.pills.forEach((item) => item.classList.remove("active"));
      pill.classList.add("active");
      state.status = pill.dataset.status;
      render();
    });
  });

  els.refreshBtn.addEventListener("click", loadBackendData);
  els.signinBtn.addEventListener("click", () => setLoginOpen(true));
  els.closeLoginBtn.addEventListener("click", () => setLoginOpen(false));
  els.loginBackdrop.addEventListener("click", () => setLoginOpen(false));
  els.loginForm.addEventListener("submit", submitLogin);
  els.resolveBtn.addEventListener("click", () => changeIncidentStatus("resolved"));
  els.investigateBtn.addEventListener("click", () => changeIncidentStatus("investigating"));
  els.blockIpBtn.addEventListener("click", () => {
    els.loginFeedback.textContent = "IP block playbook queued.";
  });
  els.resetPasswordBtn.addEventListener("click", () => {
    els.loginFeedback.textContent = "Password reset playbook queued.";
  });

  els.adminTabs.forEach((btn) => {
    btn.addEventListener("click", () => {
      state.adminTab = btn.dataset.adminTab;
      renderAdminConsole();
    });
  });
}

function restoreSession() {
  if (state.token && state.user) {
    els.body.classList.add("signed-in");
    startLiveRefresh();
  }
  updateAuthUI();
  renderAdminConsole();
  setView(state.view);
}

bindEvents();
restoreSession();
render();
updateBackendStatus();
loadBackendData();
backendStatusTimer = setInterval(updateBackendStatus, 15000);
