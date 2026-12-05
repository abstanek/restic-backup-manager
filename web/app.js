"use strict";

// --- State ---
const state = {
  user: null,
  currentView: "dashboard",
  sysInfo: null,
  repos: [],
  jobs: [],
  runs: [],
  selectedRepoId: null,
  selectedSnapshot: null,
  snapshotPath: "/",
  pollTimer: null,
};

// --- Utilities ---
function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function formatBytes(bytes) {
  if (bytes === null || bytes === undefined) return "—";
  const n = Number(bytes);
  if (Number.isNaN(n)) return "—";
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB", "PiB"];
  let val = n;
  let idx = -1;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(val >= 100 ? 0 : val >= 10 ? 1 : 2)} ${units[idx]}`;
}

function formatDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

function formatDuration(secs) {
  if (secs === null || secs === undefined) return "—";
  const n = Number(secs);
  if (n < 60) return `${n.toFixed(1)}s`;
  const mins = Math.floor(n / 60);
  const rem = Math.round(n % 60);
  return `${mins}m ${rem}s`;
}

function statusBadge(status) {
  const s = (status || "unknown").toLowerCase();
  const cls =
    s === "succeeded" ? "badge-succeeded" :
    s === "failed" ? "badge-failed" :
    s === "running" ? "badge-running" :
    s === "cancelled" ? "badge-cancelled" : "badge-neutral";
  return `<span class="badge ${cls}">${esc(s)}</span>`;
}

function toast(message, type = "info") {
  const el = document.createElement("div");
  el.className = `toast toast-${type}`;
  el.textContent = message;
  document.getElementById("toast-container").appendChild(el);
  setTimeout(() => el.remove(), 4500);
}

async function api(path, options = {}) {
  const opts = {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  };
  if (opts.body && typeof opts.body !== "string") {
    opts.body = JSON.stringify(opts.body);
  }
  const resp = await fetch(`/api${path}`, opts);
  const contentType = resp.headers.get("content-type") || "";
  const data = contentType.includes("application/json")
    ? await resp.json()
    : await resp.text();

  if (!resp.ok) {
    if (resp.status === 401 && path !== "/auth/login" && path !== "/auth/me" && !path.startsWith("/auth/passkey/login")) {
      showLogin();
    }
    const msg = (data && data.error) ? data.error : (typeof data === "string" ? data : `HTTP ${resp.status}`);
    throw new Error(msg);
  }
  return data;
}

// --- Base64URL helpers for WebAuthn ---
function b64urlToBytes(b64url) {
  const pad = "=".repeat((4 - (b64url.length % 4)) % 4);
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/") + pad;
  const raw = atob(b64);
  const arr = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) arr[i] = raw.charCodeAt(i);
  return arr;
}

function bytesToB64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let bin = "";
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// --- Modal helpers ---
function openModal(title, bodyHtml, footerHtml = "") {
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").innerHTML = bodyHtml;
  document.getElementById("modal-footer").innerHTML = footerHtml;
  document.getElementById("modal-backdrop").classList.remove("hidden");
}

function closeModal() {
  if (state.modalLocked) return;
  document.getElementById("modal-backdrop").classList.add("hidden");
}

function openSubModal(title, bodyHtml, footerHtml = "") {
  document.getElementById("submodal-title").textContent = title;
  document.getElementById("submodal-body").innerHTML = bodyHtml;
  document.getElementById("submodal-footer").innerHTML = footerHtml;
  document.getElementById("submodal-backdrop").classList.remove("hidden");
}

function closeSubModal() {
  document.getElementById("submodal-backdrop").classList.add("hidden");
}

// --- Auth Flow ---
function showLogin() {
  state.user = null;
  state.modalLocked = false;
  closeModal();
  stopPolling();
  document.getElementById("app-shell").classList.add("hidden");
  document.getElementById("login-screen").classList.remove("hidden");
  document.getElementById("login-error").classList.add("hidden");
  document.getElementById("login-password").value = "";
}

function showApp(user) {
  state.user = user;
  document.getElementById("login-screen").classList.add("hidden");
  document.getElementById("app-shell").classList.remove("hidden");
  document.getElementById("user-name").textContent = user.username;
  document.getElementById("user-avatar").textContent = (user.username || "U")[0].toUpperCase();
  document.getElementById("user-role").textContent = user.is_admin ? "Administrator" : "User";
  navigate(state.currentView || "dashboard");
  startPolling();
  if (user.must_change_password) openForcedPasswordChange();
}

// The server generated this account's password and wrote it to its log. Block the UI until
// the user replaces it.
function openForcedPasswordChange() {
  const body = `
    <form id="forced-pw-form" class="stack">
      <div class="alert alert-info">
        This account still uses the generated password from the server log. Set a new password to continue.
      </div>
      <label class="field"><span>Current password</span><input type="password" id="forced-cur-pw" required autocomplete="current-password" /></label>
      <label class="field"><span>New password (min 8 chars)</span><input type="password" id="forced-new-pw" required minlength="8" autocomplete="new-password" /></label>
    </form>`;
  const footer = `
    <button type="button" class="btn btn-ghost" id="forced-pw-logout-btn">Sign Out</button>
    <button type="submit" form="forced-pw-form" class="btn btn-primary">Set New Password</button>`;
  openModal("Change Your Password", body, footer);
  state.modalLocked = true;

  document.getElementById("forced-pw-logout-btn").onclick = () => {
    state.modalLocked = false;
    closeModal();
    handleLogout();
  };
  document.getElementById("forced-pw-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await api("/auth/password", {
        method: "POST",
        body: {
          current_password: document.getElementById("forced-cur-pw").value,
          new_password: document.getElementById("forced-new-pw").value,
        },
      });
      state.user.must_change_password = false;
      state.modalLocked = false;
      closeModal();
      toast("Password updated successfully", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  };
}

async function handlePasswordLogin(e) {
  e.preventDefault();
  const errEl = document.getElementById("login-error");
  errEl.classList.add("hidden");
  const username = document.getElementById("login-username").value.trim();
  const password = document.getElementById("login-password").value;
  try {
    const res = await api("/auth/login", {
      method: "POST",
      body: { username, password },
    });
    toast(`Signed in as ${res.user.username}`, "success");
    showApp(res.user);
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove("hidden");
  }
}

async function handlePasskeyLogin() {
  const errEl = document.getElementById("login-error");
  errEl.classList.add("hidden");
  if (!window.PublicKeyCredential || !navigator.credentials) {
    errEl.textContent = "Passkeys / WebAuthn are not supported in this browser or context (HTTPS or localhost required).";
    errEl.classList.remove("hidden");
    return;
  }

  try {
    const startRes = await api("/auth/passkey/login/start", { method: "POST" });
    const pk = startRes.publicKey;
    const publicKey = {
      ...pk,
      challenge: b64urlToBytes(pk.challenge),
      allowCredentials: (pk.allowCredentials || []).map((c) => ({
        ...c,
        id: b64urlToBytes(c.id),
      })),
    };

    const cred = await navigator.credentials.get({ publicKey });
    if (!cred) throw new Error("No passkey credential returned");

    const res = await api("/auth/passkey/login/finish", {
      method: "POST",
      body: {
        stateId: startRes.stateId,
        credential: {
          id: cred.id,
          rawId: bytesToB64url(cred.rawId),
          type: cred.type,
          response: {
            clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
            authenticatorData: bytesToB64url(cred.response.authenticatorData),
            signature: bytesToB64url(cred.response.signature),
            userHandle: cred.response.userHandle ? bytesToB64url(cred.response.userHandle) : null,
          },
          extensions: typeof cred.getClientExtensionResults === "function" ? cred.getClientExtensionResults() : {},
        },
      },
    });
    toast(`Signed in with Passkey as ${res.user.username}`, "success");
    showApp(res.user);
  } catch (err) {
    if (err.name === "NotAllowedError") {
      errEl.textContent = "Passkey sign-in was cancelled or timed out.";
    } else {
      errEl.textContent = err.message;
    }
    errEl.classList.remove("hidden");
  }
}

async function handleLogout() {
  try {
    await api("/auth/logout", { method: "POST" });
  } catch (_) {}
  showLogin();
}

// --- Polling ---
function startPolling() {
  stopPolling();
  state.pollTimer = setInterval(async () => {
    if (!state.user) return;
    if (state.currentView === "dashboard" || state.currentView === "runs" || state.currentView === "jobs") {
      try {
        const hasRunning = state.runs.some((r) => r.status === "running") || state.jobs.some((j) => j.is_running);
        if (hasRunning) {
          await renderCurrentView(true);
        }
      } catch (_) {}
    }
  }, 4000);
}

function stopPolling() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

// --- Navigation ---
async function navigate(view) {
  state.currentView = view;
  document.querySelectorAll(".nav-item").forEach((el) => {
    el.classList.toggle("active", el.dataset.view === view);
  });
  await renderCurrentView(false);
}

async function renderCurrentView(silent = false) {
  const titleEl = document.getElementById("view-title");
  const actionsEl = document.getElementById("topbar-actions");
  const container = document.getElementById("view-container");
  actionsEl.innerHTML = "";
  if (!silent) {
    container.innerHTML = `<div class="empty-state">Loading…</div>`;
  }

  try {
    switch (state.currentView) {
      case "dashboard":
        titleEl.textContent = "Dashboard";
        await renderDashboard(container, actionsEl);
        break;
      case "repositories":
        titleEl.textContent = "Repositories";
        await renderRepositories(container, actionsEl);
        break;
      case "jobs":
        titleEl.textContent = "Backup Jobs & Schedules";
        await renderJobs(container, actionsEl);
        break;
      case "snapshots":
        titleEl.textContent = "Snapshots & File Browser";
        await renderSnapshots(container, actionsEl);
        break;
      case "runs":
        titleEl.textContent = "Run History & Logs";
        await renderRuns(container, actionsEl);
        break;
      case "settings":
        titleEl.textContent = "Security, Passkeys & Users";
        await renderSettings(container, actionsEl);
        break;
    }
  } catch (err) {
    container.innerHTML = `<div class="alert alert-error">${esc(err.message)}</div>`;
  }
}

// =========================================================================
// DASHBOARD
// =========================================================================
async function renderDashboard(container, actionsEl) {
  actionsEl.innerHTML = `<button class="btn btn-secondary btn-sm" id="dash-refresh-btn">Refresh</button>`;
  document.getElementById("dash-refresh-btn").onclick = () => renderCurrentView(false);

  const [info, jobs, runs] = await Promise.all([
    api("/system/info"),
    api("/jobs"),
    api("/runs?limit=15"),
  ]);
  state.sysInfo = info;
  state.jobs = jobs;
  state.runs = runs;
  document.getElementById("sidebar-version").textContent = `v${info.version}`;

  const resticBanner = info.restic_error
    ? `<div class="alert alert-warn">Restic binary check failed: ${esc(info.restic_error)}</div>`
    : "";

  const upcomingRows = jobs
    .filter((j) => j.enabled)
    .sort((a, b) => (a.next_run_at || "z").localeCompare(b.next_run_at || "z"))
    .map(
      (j) => `
      <tr>
        <td><strong>${esc(j.name)}</strong><div class="muted xs">${esc(j.repository_name)}</div></td>
        <td class="mono">${esc(j.schedule)}</td>
        <td>${formatDate(j.next_run_at)}</td>
        <td>${j.is_running ? statusBadge("running") : (j.last_status ? statusBadge(j.last_status) : `<span class="muted">Never</span>`)}</td>
        <td>
          <button class="btn btn-secondary btn-xs" data-action="triggerJobRun" data-id="${esc(j.id)}" ${j.is_running ? "disabled" : ""}>Run Now</button>
        </td>
      </tr>`
    )
    .join("");

  const recentRunRows = runs
    .map(
      (r) => `
      <tr>
        <td><strong>${esc(r.job_name)}</strong><div class="muted xs">${esc(r.repository_name)} · ${esc(r.operation)}</div></td>
        <td>${statusBadge(r.status)}</td>
        <td>${formatDate(r.started_at)}</td>
        <td>${r.data_added != null ? formatBytes(r.data_added) : "—"}</td>
        <td>${formatDuration(r.total_duration)}</td>
        <td>
          <button class="btn btn-ghost btn-xs" data-action="openRunDetail" data-id="${esc(r.id)}">Logs</button>
          ${r.status === "running" ? `<button class="btn btn-danger btn-xs" data-action="cancelRun" data-id="${esc(r.id)}">Cancel</button>` : ""}
        </td>
      </tr>`
    )
    .join("");

  container.innerHTML = `
    ${resticBanner}
    <div class="grid-4">
      <div class="stat-card">
        <div class="stat-label">Repositories</div>
        <div class="stat-value">${info.repositories_count}</div>
        <div class="stat-sub">Configured restic targets</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Scheduled Jobs</div>
        <div class="stat-value">${info.enabled_jobs_count} <span class="muted" style="font-size:15px">/ ${info.jobs_count}</span></div>
        <div class="stat-sub">Enabled / total jobs</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Active Runs</div>
        <div class="stat-value">${info.running_job_ids.length}</div>
        <div class="stat-sub">Currently executing</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Restic &amp; Sources</div>
        <div class="stat-value" style="font-size:15px;margin-top:8px">${esc(info.restic_version || "Unavailable")}</div>
        <div class="stat-sub mono">Roots: ${esc(info.backup_roots.join(", "))}</div>
      </div>
    </div>

    <div class="card">
      <div class="card-header">
        <h3>Upcoming Scheduled Backups</h3>
        <button class="btn btn-primary btn-sm" data-action="navigate" data-view="jobs">Manage Jobs</button>
      </div>
      ${upcomingRows
        ? `<div class="table-wrap"><table>
            <thead><tr><th>Job</th><th>Cron (UTC)</th><th>Next Run</th><th>Status</th><th>Action</th></tr></thead>
            <tbody>${upcomingRows}</tbody>
          </table></div>`
        : `<div class="empty-state">No enabled backup schedules yet. Add a repository and configure your first backup job.</div>`}
    </div>

    <div class="card">
      <div class="card-header">
        <h3>Recent Activity</h3>
        <button class="btn btn-ghost btn-sm" data-action="navigate" data-view="runs">View All Runs</button>
      </div>
      ${recentRunRows
        ? `<div class="table-wrap"><table>
            <thead><tr><th>Operation</th><th>Status</th><th>Started</th><th>Data Added</th><th>Duration</th><th></th></tr></thead>
            <tbody>${recentRunRows}</tbody>
          </table></div>`
        : `<div class="empty-state">No runs recorded yet.</div>`}
    </div>
  `;
}

// =========================================================================
// REPOSITORIES
// =========================================================================
async function renderRepositories(container, actionsEl) {
  actionsEl.innerHTML = `<button class="btn btn-primary btn-sm" id="add-repo-btn">+ Add Repository</button>`;
  document.getElementById("add-repo-btn").onclick = () => openRepoModal(null);

  const repos = await api("/repositories");
  state.repos = repos;

  if (!repos.length) {
    container.innerHTML = `
      <div class="card empty-state">
        <h3>No repositories configured</h3>
        <p>Add a local path, S3 bucket, Backblaze B2, SFTP, or REST server repository to begin backing up.</p>
        <button class="btn btn-primary" data-action="openRepoModal">+ Add Repository</button>
      </div>`;
    return;
  }

  const cards = repos
    .map(
      (r) => `
      <div class="card stack">
        <div class="row space-between">
          <div>
            <h3 style="margin:0">${esc(r.name)}</h3>
            <div class="mono muted" style="margin-top:3px">${esc(r.uri)}</div>
          </div>
          <div class="row">
            <button class="btn btn-primary btn-xs" data-action="browseRepoSnapshots" data-id="${esc(r.id)}">Snapshots</button>
            <button class="btn btn-secondary btn-xs" data-action="repoAction" data-id="${esc(r.id)}" data-op="test" data-progress="Testing connection…">Test</button>
            <button class="btn btn-secondary btn-xs" data-action="repoAction" data-id="${esc(r.id)}" data-op="stats" data-progress="Fetching stats…">Stats</button>
            <button class="btn btn-secondary btn-xs" data-action="repoAction" data-id="${esc(r.id)}" data-op="init" data-progress="Initializing repository…">Init</button>
            <button class="btn btn-secondary btn-xs" data-action="repoAction" data-id="${esc(r.id)}" data-op="check" data-progress="Checking repository…">Check</button>
            <button class="btn btn-secondary btn-xs" data-action="repoAction" data-id="${esc(r.id)}" data-op="prune" data-progress="Pruning repository…">Prune</button>
            <button class="btn btn-secondary btn-xs" data-action="repoAction" data-id="${esc(r.id)}" data-op="unlock" data-progress="Unlocking…">Unlock</button>
            <button class="btn btn-ghost btn-xs" data-action="editRepo" data-id="${esc(r.id)}">Edit</button>
            <button class="btn btn-danger btn-xs" data-action="deleteRepo" data-id="${esc(r.id)}" data-name="${esc(r.name)}">Delete</button>
          </div>
        </div>
        <div class="row xs muted">
          <span>Compression: <code>${esc(r.compression || "auto")}</code></span>
          ${r.pack_size ? `<span>Pack size: <code>${r.pack_size} MiB</code></span>` : ""}
          ${r.limit_upload ? `<span>Upload limit: <code>${r.limit_upload} KiB/s</code></span>` : ""}
          ${r.limit_download ? `<span>Download limit: <code>${r.limit_download} KiB/s</code></span>` : ""}
          ${r.cache_dir ? `<span>Cache: <code>${esc(r.cache_dir)}</code></span>` : ""}
          ${r.env_keys.length ? `<span>Env vars: ${r.env_keys.map((k) => `<code>${esc(k)}</code>`).join(" ")}</span>` : ""}
        </div>
      </div>`
    )
    .join("");

  container.innerHTML = `<div class="stack">${cards}</div>`;
}

const REPO_PRESETS = {
  local: { uri: "/backups/my-repo", env: [] },
  s3: { uri: "s3:https://s3.amazonaws.com/my-bucket/restic", env: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION"] },
  b2: { uri: "b2:my-bucket:restic", env: ["B2_ACCOUNT_ID", "B2_ACCOUNT_KEY"] },
  sftp: { uri: "sftp:user@backup-host:/srv/restic", env: [] },
  rest: { uri: "rest:https://backup.example.com/my-repo", env: ["RESTIC_REST_USERNAME", "RESTIC_REST_PASSWORD"] },
  rclone: { uri: "rclone:remote:backups/restic", env: [] },
};

function openRepoModal(repo) {
  const isEdit = Boolean(repo);
  const envRowsHtml = (isEdit ? [] : []).join("");

  const body = `
    <form id="repo-form" class="stack">
      ${!isEdit ? `
      <label class="field">
        <span>Backend Preset (optional helper)</span>
        <select id="repo-preset">
          <option value="">Choose a preset…</option>
          <option value="local">Local / Mounted Directory</option>
          <option value="s3">S3 / MinIO / S3-compatible</option>
          <option value="b2">Backblaze B2</option>
          <option value="sftp">SFTP</option>
          <option value="rest">Restic REST Server</option>
          <option value="rclone">Rclone</option>
        </select>
      </label>` : ""}

      <div class="field-row">
        <label class="field">
          <span>Repository Name *</span>
          <input type="text" id="repo-name" required value="${esc(repo?.name || "")}" placeholder="e.g. NAS Local Repo" />
        </label>
        <label class="field">
          <span>Restic Password ${isEdit ? "(leave blank to keep current)" : "*"}</span>
          <input type="password" id="repo-password" ${isEdit ? "" : "required"} placeholder="Repository encryption password" />
        </label>
      </div>

      <label class="field">
        <span>Repository URI *</span>
        <input type="text" id="repo-uri" class="mono" required value="${esc(repo?.uri || "")}" placeholder="/backups/repo or s3:s3.amazonaws.com/bucket/prefix" />
      </label>

      <fieldset class="section-box">
        <legend>Backend Environment Variables (encrypted at rest)</legend>
        ${isEdit && repo.env_keys.length ? `<div class="xs muted">Currently stored keys: ${repo.env_keys.map((k) => `<code>${esc(k)}</code>`).join(" ")}. Leave list empty to keep existing, or add variables below to replace them.</div>` : ""}
        <div id="repo-env-list" class="stack">${envRowsHtml}</div>
        <div><button type="button" class="btn btn-secondary btn-xs" id="add-env-row-btn">+ Add Env Variable</button></div>
      </fieldset>

      <fieldset class="section-box">
        <legend>Restic Repository Settings</legend>
        <div class="field-row">
          <label class="field">
            <span>Compression</span>
            <select id="repo-compression">
              <option value="" ${!repo?.compression ? "selected" : ""}>Default (auto)</option>
              <option value="auto" ${repo?.compression === "auto" ? "selected" : ""}>auto</option>
              <option value="off" ${repo?.compression === "off" ? "selected" : ""}>off</option>
              <option value="max" ${repo?.compression === "max" ? "selected" : ""}>max</option>
            </select>
          </label>
          <label class="field">
            <span>Pack Size (MiB)</span>
            <input type="number" id="repo-pack-size" min="4" max="128" value="${repo?.pack_size ?? ""}" placeholder="16" />
          </label>
          <label class="field">
            <span>Upload Limit (KiB/s)</span>
            <input type="number" id="repo-limit-upload" min="0" value="${repo?.limit_upload ?? ""}" placeholder="Unlimited" />
          </label>
          <label class="field">
            <span>Download Limit (KiB/s)</span>
            <input type="number" id="repo-limit-download" min="0" value="${repo?.limit_download ?? ""}" placeholder="Unlimited" />
          </label>
        </div>
        <div class="field-row">
          <label class="field">
            <span>Custom Cache Dir</span>
            <input type="text" id="repo-cache-dir" class="mono" value="${esc(repo?.cache_dir || "")}" placeholder="Default DATA_DIR/restic-cache" />
          </label>
          <label class="field">
            <span>Extra Global Flags</span>
            <input type="text" id="repo-extra-args" class="mono" value="${esc(repo?.extra_args || "")}" placeholder="e.g. --option s3.connections=8" />
          </label>
        </div>
      </fieldset>

      ${!isEdit ? `
      <label class="checkbox-label">
        <input type="checkbox" id="repo-init" />
        <span>Run <code>restic init</code> immediately after saving</span>
      </label>` : ""}
    </form>
  `;

  const footer = `
    <button type="button" class="btn btn-ghost" data-action="closeModal">Cancel</button>
    <button type="button" class="btn btn-primary" id="save-repo-btn">${isEdit ? "Save Changes" : "Create Repository"}</button>
  `;

  openModal(isEdit ? `Edit Repository: ${repo.name}` : "Add Repository", body, footer);

  function addEnvRow(k = "", v = "") {
    const row = document.createElement("div");
    row.className = "kv-row";
    row.innerHTML = `
      <input type="text" class="env-k mono" placeholder="KEY (e.g. AWS_ACCESS_KEY_ID)" value="${esc(k)}" />
      <input type="password" class="env-v mono" placeholder="Value" value="${esc(v)}" />
      <button type="button" class="btn btn-danger btn-xs">Remove</button>
    `;
    row.querySelector("button").onclick = () => row.remove();
    document.getElementById("repo-env-list").appendChild(row);
  }

  document.getElementById("add-env-row-btn").onclick = () => addEnvRow();

  const presetEl = document.getElementById("repo-preset");
  if (presetEl) {
    presetEl.onchange = () => {
      const p = REPO_PRESETS[presetEl.value];
      if (!p) return;
      document.getElementById("repo-uri").value = p.uri;
      document.getElementById("repo-env-list").innerHTML = "";
      p.env.forEach((k) => addEnvRow(k, ""));
    };
  }

  document.getElementById("save-repo-btn").onclick = async () => {
    const envRows = Array.from(document.querySelectorAll("#repo-env-list .kv-row"));
    const env = {};
    envRows.forEach((row) => {
      const k = row.querySelector(".env-k").value.trim();
      const v = row.querySelector(".env-v").value;
      if (k) env[k] = v;
    });

    const numVal = (id) => {
      const v = document.getElementById(id).value.trim();
      return v === "" ? null : Number(v);
    };

    const payload = {
      name: document.getElementById("repo-name").value.trim(),
      uri: document.getElementById("repo-uri").value.trim(),
      compression: document.getElementById("repo-compression").value || null,
      pack_size: numVal("repo-pack-size"),
      limit_upload: numVal("repo-limit-upload"),
      limit_download: numVal("repo-limit-download"),
      cache_dir: document.getElementById("repo-cache-dir").value.trim() || null,
      extra_args: document.getElementById("repo-extra-args").value.trim() || null,
    };

    const pw = document.getElementById("repo-password").value;
    if (!isEdit) {
      payload.password = pw;
      payload.env = env;
      payload.init = document.getElementById("repo-init").checked;
    } else {
      if (pw) payload.password = pw;
      if (envRows.length > 0) payload.env = env;
    }

    try {
      if (isEdit) {
        await api(`/repositories/${repo.id}`, { method: "PUT", body: payload });
        toast("Repository updated", "success");
      } else {
        const res = await api("/repositories", { method: "POST", body: payload });
        if (res.init_error) {
          toast(`Saved, but restic init failed: ${res.init_error}`, "error");
        } else {
          toast(res.init_output ? "Repository created and initialized" : "Repository created", "success");
        }
      }
      closeModal();
      renderCurrentView(false);
    } catch (err) {
      toast(err.message, "error");
    }
  };
}

const editRepo = (id) => {
  const repo = state.repos.find((r) => r.id === id);
  if (repo) openRepoModal(repo);
};

const deleteRepo = async (id, name) => {
  if (!confirm(`Delete repository "${name}" from manager? (This does NOT erase backup files on disk/cloud, but removes associated job configs.)`)) return;
  try {
    await api(`/repositories/${id}`, { method: "DELETE" });
    toast("Repository deleted", "success");
    renderCurrentView(false);
  } catch (err) {
    toast(err.message, "error");
  }
};

const repoAction = async (id, action, progressMsg) => {
  toast(progressMsg, "info");
  try {
    let res;
    if (action === "stats") {
      res = await api(`/repositories/${id}/stats`);
      openModal(
        "Repository Statistics",
        `<div class="grid-2">
          <div class="stat-card"><div class="stat-label">Total Size</div><div class="stat-value">${formatBytes(res.total_size)}</div></div>
          <div class="stat-card"><div class="stat-label">Total Files</div><div class="stat-value">${Number(res.total_file_count || 0).toLocaleString()}</div></div>
        </div>`,
        `<button class="btn btn-primary" data-action="closeModal">Close</button>`
      );
      return;
    }
    if (action === "check") {
      const readData = confirm("Perform full data verification (--read-data)? Click Cancel for a quick metadata-only check.");
      res = await api(`/repositories/${id}/check`, { method: "POST", body: { read_data: readData } });
    } else {
      res = await api(`/repositories/${id}/${action}`, { method: "POST" });
    }
    const text = res.output ? res.output : JSON.stringify(res, null, 2);
    openModal(
      `Repository ${action.toUpperCase()} Result`,
      `<pre class="log-box">${esc(text)}</pre>`,
      `<button class="btn btn-primary" data-action="closeModal">Close</button>`
    );
    toast(`Repository ${action} completed`, res.ok === false ? "error" : "success");
  } catch (err) {
    toast(err.message, "error");
  }
};

const browseRepoSnapshots = (repoId) => {
  state.selectedRepoId = repoId;
  state.selectedSnapshot = null;
  state.snapshotPath = "/";
  navigate("snapshots");
};

// =========================================================================
// BACKUP JOBS & SCHEDULES
// =========================================================================
async function renderJobs(container, actionsEl) {
  actionsEl.innerHTML = `<button class="btn btn-primary btn-sm" id="add-job-btn">+ New Backup Job</button>`;
  document.getElementById("add-job-btn").onclick = () => openJobModal(null);

  const [jobs, repos] = await Promise.all([api("/jobs"), api("/repositories")]);
  state.jobs = jobs;
  state.repos = repos;

  if (!repos.length) {
    container.innerHTML = `
      <div class="card empty-state">
        <h3>Add a Repository first</h3>
        <p>You need at least one restic repository before creating scheduled backup jobs.</p>
        <button class="btn btn-primary" data-action="navigate" data-view="repositories">Go to Repositories</button>
      </div>`;
    return;
  }

  if (!jobs.length) {
    container.innerHTML = `
      <div class="card empty-state">
        <h3>No backup jobs configured</h3>
        <p>Create a scheduled backup job pointing to the paths mapped into this container.</p>
        <button class="btn btn-primary" data-action="openJobModal">+ New Backup Job</button>
      </div>`;
    return;
  }

  const rows = jobs
    .map(
      (j) => `
      <tr>
        <td>
          <strong>${esc(j.name)}</strong>
          <div class="muted xs">${esc(j.repository_name)}</div>
          <div style="margin-top:4px">${(j.tags || []).map((t) => `<span class="tag-chip">${esc(t)}</span>`).join("")}</div>
        </td>
        <td class="mono xs">${(j.paths || []).map((p) => `<div>${esc(p)}</div>`).join("")}</td>
        <td>
          <div class="mono">${esc(j.schedule)}</div>
          <div class="muted xs">${j.enabled ? `Next: ${formatDate(j.next_run_at)}` : "Schedule paused"}</div>
        </td>
        <td>
          ${j.is_running ? statusBadge("running") : (j.last_status ? statusBadge(j.last_status) : `<span class="muted xs">Never run</span>`)}
          ${j.last_run_at ? `<div class="muted xs">${formatDate(j.last_run_at)}</div>` : ""}
        </td>
        <td>
          <div class="row">
            <button class="btn btn-primary btn-xs" data-action="triggerJobRun" data-id="${esc(j.id)}" ${j.is_running ? "disabled" : ""}>Run Now</button>
            <button class="btn btn-secondary btn-xs" data-action="toggleJob" data-id="${esc(j.id)}">${j.enabled ? "Pause" : "Enable"}</button>
            <button class="btn btn-ghost btn-xs" data-action="editJob" data-id="${esc(j.id)}">Edit</button>
            <button class="btn btn-danger btn-xs" data-action="deleteJob" data-id="${esc(j.id)}" data-name="${esc(j.name)}">Delete</button>
          </div>
        </td>
      </tr>`
    )
    .join("");

  container.innerHTML = `
    <div class="card">
      <div class="table-wrap">
        <table>
          <thead><tr><th>Job &amp; Repo</th><th>Paths</th><th>Schedule (UTC)</th><th>Last Run</th><th>Actions</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>`;
}

function openJobModal(job) {
  if (!state.repos.length) {
    toast("Create a repository first", "error");
    return;
  }
  const isEdit = Boolean(job);
  const paths = [...(job?.paths || [])];

  const repoOptions = state.repos
    .map((r) => `<option value="${esc(r.id)}" ${job?.repository_id === r.id ? "selected" : ""}>${esc(r.name)} (${esc(r.uri)})</option>`)
    .join("");

  const body = `
    <form id="job-form" class="stack">
      <div class="field-row">
        <label class="field">
          <span>Job Name *</span>
          <input type="text" id="job-name" required value="${esc(job?.name || "")}" placeholder="e.g. Daily Photos & Docs" />
        </label>
        <label class="field">
          <span>Target Repository *</span>
          <select id="job-repo">${repoOptions}</select>
        </label>
      </div>

      <fieldset class="section-box">
        <legend>Source Paths to Back Up *</legend>
        <div id="job-paths-list" class="path-chip-list"></div>
        <div class="row">
          <input type="text" id="job-path-input" class="mono" placeholder="/sources/documents" style="flex:1" />
          <button type="button" class="btn btn-secondary btn-sm" id="add-path-manual-btn">Add Path</button>
          <button type="button" class="btn btn-primary btn-sm" id="browse-container-paths-btn">Browse Container Paths…</button>
        </div>
      </fieldset>

      <fieldset class="section-box">
        <legend>Schedule (Cron Expression in UTC)</legend>
        <div class="row">
          <input type="text" id="job-schedule" class="mono" value="${esc(job?.schedule || "0 2 * * *")}" placeholder="0 2 * * *" style="flex:1" />
          <label class="checkbox-label">
            <input type="checkbox" id="job-enabled" ${job ? (job.enabled ? "checked" : "") : "checked"} />
            <span>Enabled</span>
          </label>
        </div>
        <div class="row">
          <button type="button" class="btn btn-ghost btn-xs cron-preset" data-cron="@hourly">Hourly</button>
          <button type="button" class="btn btn-ghost btn-xs cron-preset" data-cron="0 */6 * * *">Every 6h</button>
          <button type="button" class="btn btn-ghost btn-xs cron-preset" data-cron="0 2 * * *">Daily 02:00</button>
          <button type="button" class="btn btn-ghost btn-xs cron-preset" data-cron="0 3 * * 0">Weekly Sun 03:00</button>
          <button type="button" class="btn btn-ghost btn-xs cron-preset" data-cron="0 4 1 * *">Monthly 1st 04:00</button>
        </div>
        <div id="cron-preview-box" class="xs muted"></div>
      </fieldset>

      <fieldset class="section-box">
        <legend>Restic Backup Settings</legend>
        <div class="field-row">
          <label class="field">
            <span>Tags (comma-separated)</span>
            <input type="text" id="job-tags" value="${esc((job?.tags || []).join(", "))}" placeholder="docker, photos, automated" />
          </label>
          <label class="field">
            <span>Hostname Override (--host)</span>
            <input type="text" id="job-hostname" value="${esc(job?.hostname || "")}" placeholder="Optional stable hostname" />
          </label>
        </div>

        <div class="field-row">
          <label class="field">
            <span>Exclude Patterns (--exclude, one per line)</span>
            <textarea id="job-excludes" class="mono" placeholder="*.tmp&#10;node_modules&#10;.DS_Store">${esc((job?.excludes || []).join("\n"))}</textarea>
          </label>
          <label class="field">
            <span>Case-Insensitive Excludes (--iexclude, one per line)</span>
            <textarea id="job-iexcludes" class="mono" placeholder="*.log&#10;thumbs.db">${esc((job?.iexcludes || []).join("\n"))}</textarea>
          </label>
        </div>

        <div class="field-row">
          <label class="field">
            <span>Exclude If Present (--exclude-if-present, comma-separated)</span>
            <input type="text" id="job-exclude-if-present" class="mono" value="${esc((job?.exclude_if_present || []).join(", "))}" placeholder=".nobackup, CACHEDIR.TAG" />
          </label>
          <label class="field">
            <span>Exclude Larger Than (--exclude-larger-than)</span>
            <input type="text" id="job-exclude-larger" class="mono" value="${esc(job?.exclude_larger_than || "")}" placeholder="e.g. 500M or 2G" />
          </label>
        </div>

        <div class="row" style="gap:18px">
          <label class="checkbox-label">
            <input type="checkbox" id="job-exclude-caches" ${job?.exclude_caches ? "checked" : ""} />
            <span>Exclude caches (<code>--exclude-caches</code>)</span>
          </label>
          <label class="checkbox-label">
            <input type="checkbox" id="job-one-fs" ${job?.one_file_system ? "checked" : ""} />
            <span>One file system (<code>--one-file-system</code>)</span>
          </label>
          <label class="checkbox-label">
            <input type="checkbox" id="job-skip-unchanged" ${job?.skip_if_unchanged ? "checked" : ""} />
            <span>Skip if unchanged (<code>--skip-if-unchanged</code>)</span>
          </label>
        </div>

        <div class="field-row">
          <label class="field">
            <span>Compression</span>
            <select id="job-compression">
              <option value="" ${!job?.compression ? "selected" : ""}>Inherit from repo</option>
              <option value="auto" ${job?.compression === "auto" ? "selected" : ""}>auto</option>
              <option value="off" ${job?.compression === "off" ? "selected" : ""}>off</option>
              <option value="max" ${job?.compression === "max" ? "selected" : ""}>max</option>
            </select>
          </label>
          <label class="field">
            <span>Read Concurrency</span>
            <input type="number" id="job-read-conc" min="1" max="64" value="${job?.read_concurrency ?? ""}" placeholder="2" />
          </label>
          <label class="field">
            <span>Upload Limit (KiB/s)</span>
            <input type="number" id="job-limit-up" min="0" value="${job?.limit_upload ?? ""}" placeholder="Inherit" />
          </label>
          <label class="field">
            <span>Pack Size (MiB)</span>
            <input type="number" id="job-pack-size" min="4" max="128" value="${job?.pack_size ?? ""}" placeholder="Inherit" />
          </label>
        </div>

        <label class="field">
          <span>Extra Restic Backup Args</span>
          <input type="text" id="job-extra-args" class="mono" value="${esc(job?.extra_args || "")}" placeholder="Optional extra flags" />
        </label>
      </fieldset>

      <fieldset class="section-box">
        <legend>Retention Policy (restic forget)</legend>
        <div class="row" style="gap:18px">
          <label class="checkbox-label">
            <input type="checkbox" id="job-retention-enabled" ${job?.retention_enabled ? "checked" : ""} />
            <span>Run retention policy after each successful backup</span>
          </label>
          <label class="checkbox-label">
            <input type="checkbox" id="job-auto-prune" ${job?.auto_prune ? "checked" : ""} />
            <span>Auto-prune (<code>--prune</code>)</span>
          </label>
        </div>
        <div class="field-row">
          <label class="field"><span>Keep Last</span><input type="number" id="job-keep-last" min="0" value="${job?.keep_last ?? ""}" placeholder="e.g. 5" /></label>
          <label class="field"><span>Keep Hourly</span><input type="number" id="job-keep-hourly" min="0" value="${job?.keep_hourly ?? ""}" /></label>
          <label class="field"><span>Keep Daily</span><input type="number" id="job-keep-daily" min="0" value="${job?.keep_daily ?? ""}" placeholder="e.g. 7" /></label>
          <label class="field"><span>Keep Weekly</span><input type="number" id="job-keep-weekly" min="0" value="${job?.keep_weekly ?? ""}" placeholder="e.g. 4" /></label>
          <label class="field"><span>Keep Monthly</span><input type="number" id="job-keep-monthly" min="0" value="${job?.keep_monthly ?? ""}" placeholder="e.g. 12" /></label>
          <label class="field"><span>Keep Yearly</span><input type="number" id="job-keep-yearly" min="0" value="${job?.keep_yearly ?? ""}" /></label>
        </div>
        <div class="field-row">
          <label class="field">
            <span>Keep Within (--keep-within)</span>
            <input type="text" id="job-keep-within" class="mono" value="${esc(job?.keep_within || "")}" placeholder="e.g. 1y2m3d" />
          </label>
          <label class="field">
            <span>Group By (--group-by)</span>
            <input type="text" id="job-group-by" class="mono" value="${esc(job?.forget_group_by || "")}" placeholder="host,paths" />
          </label>
        </div>
      </fieldset>
    </form>
  `;

  const footer = `
    <button type="button" class="btn btn-ghost" data-action="closeModal">Cancel</button>
    <button type="button" class="btn btn-primary" id="save-job-btn">${isEdit ? "Save Job" : "Create Job"}</button>
  `;

  openModal(isEdit ? `Edit Job: ${job.name}` : "Create Backup Job", body, footer);

  function renderPathChips() {
    const list = document.getElementById("job-paths-list");
    if (!paths.length) {
      list.innerHTML = `<div class="xs muted">No paths selected yet. Add a mapped path below or use the path browser.</div>`;
      return;
    }
    list.innerHTML = paths
      .map(
        (p, idx) => `
        <div class="path-chip">
          <span>${esc(p)}</span>
          <button type="button" class="btn btn-danger btn-xs" data-idx="${idx}">Remove</button>
        </div>`
      )
      .join("");
    list.querySelectorAll("button").forEach((btn) => {
      btn.onclick = () => {
        paths.splice(Number(btn.dataset.idx), 1);
        renderPathChips();
      };
    });
  }
  renderPathChips();

  document.getElementById("add-path-manual-btn").onclick = () => {
    const inp = document.getElementById("job-path-input");
    const v = inp.value.trim();
    if (v && !paths.includes(v)) {
      paths.push(v);
      renderPathChips();
    }
    inp.value = "";
  };

  document.getElementById("browse-container-paths-btn").onclick = () => {
    openContainerPathPicker((pickedPath) => {
      if (pickedPath && !paths.includes(pickedPath)) {
        paths.push(pickedPath);
        renderPathChips();
      }
    });
  };

  async function refreshCronPreview() {
    const expr = document.getElementById("job-schedule").value.trim();
    const box = document.getElementById("cron-preview-box");
    try {
      const res = await api("/cron/preview", { method: "POST", body: { schedule: expr, count: 4 } });
      if (res.valid) {
        box.innerHTML = `Next runs: ${res.next_runs.map((d) => `<code>${esc(formatDate(d))}</code>`).join(" · ")}`;
      } else {
        box.innerHTML = `<span style="color:#fca5a5">${esc(res.error)}</span>`;
      }
    } catch (e) {
      box.textContent = e.message;
    }
  }

  document.getElementById("job-schedule").addEventListener("input", refreshCronPreview);
  document.querySelectorAll(".cron-preset").forEach((btn) => {
    btn.onclick = () => {
      document.getElementById("job-schedule").value = btn.dataset.cron;
      refreshCronPreview();
    };
  });
  refreshCronPreview();

  document.getElementById("save-job-btn").onclick = async () => {
    const splitLines = (id) =>
      document.getElementById(id).value.split("\n").map((s) => s.trim()).filter(Boolean);
    const splitCommas = (id) =>
      document.getElementById(id).value.split(",").map((s) => s.trim()).filter(Boolean);
    const numOrNull = (id) => {
      const v = document.getElementById(id).value.trim();
      return v === "" ? null : Number(v);
    };

    const payload = {
      name: document.getElementById("job-name").value.trim(),
      repository_id: document.getElementById("job-repo").value,
      paths,
      schedule: document.getElementById("job-schedule").value.trim(),
      enabled: document.getElementById("job-enabled").checked,
      tags: splitCommas("job-tags"),
      hostname: document.getElementById("job-hostname").value.trim() || null,
      excludes: splitLines("job-excludes"),
      iexcludes: splitLines("job-iexcludes"),
      exclude_caches: document.getElementById("job-exclude-caches").checked,
      exclude_if_present: splitCommas("job-exclude-if-present"),
      exclude_larger_than: document.getElementById("job-exclude-larger").value.trim() || null,
      one_file_system: document.getElementById("job-one-fs").checked,
      compression: document.getElementById("job-compression").value || null,
      read_concurrency: numOrNull("job-read-conc"),
      limit_upload: numOrNull("job-limit-up"),
      limit_download: null,
      pack_size: numOrNull("job-pack-size"),
      skip_if_unchanged: document.getElementById("job-skip-unchanged").checked,
      extra_args: document.getElementById("job-extra-args").value.trim() || null,
      retention_enabled: document.getElementById("job-retention-enabled").checked,
      keep_last: numOrNull("job-keep-last"),
      keep_hourly: numOrNull("job-keep-hourly"),
      keep_daily: numOrNull("job-keep-daily"),
      keep_weekly: numOrNull("job-keep-weekly"),
      keep_monthly: numOrNull("job-keep-monthly"),
      keep_yearly: numOrNull("job-keep-yearly"),
      keep_within: document.getElementById("job-keep-within").value.trim() || null,
      forget_group_by: document.getElementById("job-group-by").value.trim() || null,
      auto_prune: document.getElementById("job-auto-prune").checked,
    };

    try {
      if (isEdit) {
        await api(`/jobs/${job.id}`, { method: "PUT", body: payload });
        toast("Backup job updated", "success");
      } else {
        await api("/jobs", { method: "POST", body: payload });
        toast("Backup job created", "success");
      }
      closeModal();
      renderCurrentView(false);
    } catch (err) {
      toast(err.message, "error");
    }
  };
}

async function openContainerPathPicker(onPick) {
  let currentPath = null;

  async function loadDir(path) {
    const q = path ? `?path=${encodeURIComponent(path)}` : "";
    const data = await api(`/fs/browse${q}`);
    currentPath = data.current_path;

    const rows = data.entries
      .map(
        (entry) => `
        <tr>
          <td>
            ${entry.is_dir
              ? `<button type="button" class="fs-entry-btn" data-dir="${esc(entry.path)}">📁 ${esc(entry.name)}</button>`
              : `<span>📄 ${esc(entry.name)}</span>`}
          </td>
          <td class="mono xs muted">${entry.is_dir ? "dir" : formatBytes(entry.size)}</td>
          <td style="text-align:right">
            <button type="button" class="btn btn-primary btn-xs" data-pick="${esc(entry.path)}">Select</button>
          </td>
        </tr>`
      )
      .join("");

    const body = `
      <div class="stack">
        <div class="row space-between">
          <div class="mono xs">Current: <code>${esc(data.current_path || "Configured Roots")}</code></div>
          <div class="row">
            ${data.parent_path ? `<button type="button" class="btn btn-secondary btn-xs" id="picker-up-btn">↑ Up</button>` : ""}
            ${data.current_path ? `<button type="button" class="btn btn-primary btn-xs" id="picker-select-curr">Select Current Dir</button>` : ""}
          </div>
        </div>
        <div class="table-wrap" style="max-height:360px;overflow-y:auto">
          <table>
            <thead><tr><th>Name</th><th>Size</th><th></th></tr></thead>
            <tbody>${rows || `<tr><td colspan="3" class="muted">Directory is empty</td></tr>`}</tbody>
          </table>
        </div>
      </div>`;

    openSubModal(
      "Browse Mapped Container Paths",
      body,
      `<button type="button" class="btn btn-ghost" data-action="closeSubModal">Close</button>`
    );

    const upBtn = document.getElementById("picker-up-btn");
    if (upBtn) upBtn.onclick = () => loadDir(data.parent_path);

    const currBtn = document.getElementById("picker-select-curr");
    if (currBtn) {
      currBtn.onclick = () => {
        onPick(currentPath);
        closeSubModal();
      };
    }

    document.querySelectorAll("#submodal-body [data-dir]").forEach((btn) => {
      btn.onclick = () => loadDir(btn.dataset.dir);
    });
    document.querySelectorAll("#submodal-body [data-pick]").forEach((btn) => {
      btn.onclick = () => {
        onPick(btn.dataset.pick);
        closeSubModal();
      };
    });
  }

  try {
    await loadDir(null);
  } catch (err) {
    toast(err.message, "error");
  }
}

const editJob = (id) => {
  const job = state.jobs.find((j) => j.id === id);
  if (job) openJobModal(job);
};

const toggleJob = async (id) => {
  try {
    await api(`/jobs/${id}/toggle`, { method: "POST" });
    toast("Job schedule updated", "success");
    renderCurrentView(false);
  } catch (err) {
    toast(err.message, "error");
  }
};

const deleteJob = async (id, name) => {
  if (!confirm(`Delete backup job "${name}"?`)) return;
  try {
    await api(`/jobs/${id}`, { method: "DELETE" });
    toast("Backup job deleted", "success");
    renderCurrentView(false);
  } catch (err) {
    toast(err.message, "error");
  }
};

const triggerJobRun = async (id) => {
  try {
    const run = await api(`/jobs/${id}/run`, { method: "POST" });
    toast(`Backup started (run ${run.id.slice(0, 8)})`, "success");
    renderCurrentView(false);
  } catch (err) {
    toast(err.message, "error");
  }
};

// =========================================================================
// SNAPSHOTS & CONTENT BROWSER
// =========================================================================
async function renderSnapshots(container, actionsEl) {
  const repos = await api("/repositories");
  state.repos = repos;

  if (!repos.length) {
    container.innerHTML = `<div class="card empty-state">No repositories configured yet.</div>`;
    return;
  }

  if (!state.selectedRepoId || !repos.some((r) => r.id === state.selectedRepoId)) {
    state.selectedRepoId = repos[0].id;
    state.selectedSnapshot = null;
    state.snapshotPath = "/";
  }

  const repoOpts = repos
    .map((r) => `<option value="${esc(r.id)}" ${r.id === state.selectedRepoId ? "selected" : ""}>${esc(r.name)}</option>`)
    .join("");

  container.innerHTML = `
    <div class="card">
      <div class="row" style="gap:12px">
        <label class="field" style="min-width:220px">
          <span>Repository</span>
          <select id="snap-repo-select">${repoOpts}</select>
        </label>
        <label class="field" style="width:160px">
          <span>Filter Tag</span>
          <input type="text" id="snap-filter-tag" placeholder="optional" />
        </label>
        <label class="field" style="width:160px">
          <span>Filter Host</span>
          <input type="text" id="snap-filter-host" placeholder="optional" />
        </label>
        <div style="align-self:flex-end">
          <button class="btn btn-primary" id="snap-load-btn">Load Snapshots</button>
        </div>
      </div>
    </div>

    <div id="snap-content-area"></div>
  `;

  document.getElementById("snap-repo-select").onchange = (e) => {
    state.selectedRepoId = e.target.value;
    state.selectedSnapshot = null;
    state.snapshotPath = "/";
    loadSnapshotsList();
  };
  document.getElementById("snap-load-btn").onclick = () => {
    state.selectedSnapshot = null;
    loadSnapshotsList();
  };

  if (state.selectedSnapshot) {
    await renderSnapshotExplorer(state.selectedSnapshot, state.snapshotPath);
  } else {
    await loadSnapshotsList();
  }
}

async function loadSnapshotsList() {
  const area = document.getElementById("snap-content-area");
  area.innerHTML = `<div class="card empty-state">Fetching snapshots from restic…</div>`;

  const params = new URLSearchParams();
  const tag = document.getElementById("snap-filter-tag")?.value.trim();
  const host = document.getElementById("snap-filter-host")?.value.trim();
  if (tag) params.set("tag", tag);
  if (host) params.set("host", host);
  const qs = params.toString() ? `?${params}` : "";

  try {
    const snaps = await api(`/repositories/${state.selectedRepoId}/snapshots${qs}`);
    if (!snaps.length) {
      area.innerHTML = `<div class="card empty-state">No snapshots found in this repository.</div>`;
      return;
    }

    const rows = snaps
      .map(
        (s) => `
        <tr>
          <td class="mono"><strong>${esc(s.short_id || s.id.slice(0, 8))}</strong></td>
          <td>${formatDate(s.time)}</td>
          <td>${esc(s.hostname || "—")}</td>
          <td class="mono xs">${(s.paths || []).map((p) => `<div>${esc(p)}</div>`).join("")}</td>
          <td>${(s.tags || []).map((t) => `<span class="tag-chip">${esc(t)}</span>`).join("") || "—"}</td>
          <td>
            <div class="row">
              <button class="btn btn-primary btn-xs" data-action="openSnapshotBrowser" data-id="${esc(s.id)}">Browse Files</button>
              <button class="btn btn-secondary btn-xs" data-action="openRestoreModal" data-id="${esc(s.id)}">Restore</button>
              <button class="btn btn-danger btn-xs" data-action="forgetSnapshot" data-id="${esc(s.id)}">Forget</button>
            </div>
          </td>
        </tr>`
      )
      .join("");

    area.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h3>Snapshots (${snaps.length})</h3>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>ID</th><th>Time</th><th>Host</th><th>Paths</th><th>Tags</th><th>Actions</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>
      </div>`;
  } catch (err) {
    area.innerHTML = `<div class="alert alert-error">${esc(err.message)}</div>`;
  }
}

const openSnapshotBrowser = (snapId) => {
  state.selectedSnapshot = snapId;
  state.snapshotPath = "/";
  renderSnapshotExplorer(snapId, "/");
};

async function renderSnapshotExplorer(snapId, dirPath) {
  state.selectedSnapshot = snapId;
  state.snapshotPath = dirPath || "/";
  const area = document.getElementById("snap-content-area");
  area.innerHTML = `<div class="card empty-state">Loading snapshot contents at <code>${esc(state.snapshotPath)}</code>…</div>`;

  try {
    const data = await api(
      `/repositories/${state.selectedRepoId}/snapshots/${snapId}/ls?path=${encodeURIComponent(state.snapshotPath)}`
    );

    const parts = state.snapshotPath.split("/").filter(Boolean);
    let accum = "";
    const crumbs = [`<button class="crumb-btn" data-action="openSnapshotDir" data-path="/">/</button>`];
    parts.forEach((part) => {
      accum += `/${part}`;
      const p = accum;
      crumbs.push(`<span class="muted">/</span><button class="crumb-btn" data-action="openSnapshotDir" data-path="${esc(p)}">${esc(part)}</button>`);
    });

    const renderEntryRows = (filterText = "") => {
      const f = filterText.trim().toLowerCase();
      const filtered = data.entries.filter((e) => !f || e.name.toLowerCase().includes(f));
      if (!filtered.length) {
        return `<tr><td colspan="5" class="muted">No matching entries in this directory.</td></tr>`;
      }
      return filtered
        .map((e) => {
          const isDir = e.node_type === "dir" || e.type === "dir";
          const icon = isDir ? "📁" : (e.type === "symlink" ? "🔗" : "📄");
          const nameCell = isDir
            ? `<button class="fs-entry-btn" data-action="openSnapshotDir" data-path="${esc(e.path)}">${icon} <strong>${esc(e.name)}</strong></button>`
            : `<span>${icon} ${esc(e.name)}${e.linktarget ? ` <span class="muted xs">→ ${esc(e.linktarget)}</span>` : ""}</span>`;
          const dumpUrl = `/api/repositories/${encodeURIComponent(state.selectedRepoId)}/snapshots/${encodeURIComponent(snapId)}/dump?path=${encodeURIComponent(e.path)}`;
          return `
            <tr>
              <td>${nameCell}</td>
              <td class="mono xs">${isDir ? "—" : formatBytes(e.size)}</td>
              <td class="mono xs muted">${esc(e.permissions || "—")}</td>
              <td class="xs muted">${formatDate(e.mtime)}</td>
              <td>
                <div class="row">
                  ${!isDir ? `<a class="btn btn-secondary btn-xs" href="${dumpUrl}" download>Download</a>` : ""}
                  <button class="btn btn-ghost btn-xs" data-action="openRestoreModal" data-id="${esc(snapId)}" data-path="${esc(e.path)}">Restore</button>
                </div>
              </td>
            </tr>`;
        })
        .join("");
    };

    area.innerHTML = `
      <div class="card stack">
        <div class="row space-between">
          <div class="row">
            <button class="btn btn-secondary btn-sm" id="snap-back-btn">← All Snapshots</button>
            <h3 style="margin:0">Snapshot <code class="mono">${esc(snapId.slice(0, 8))}</code></h3>
          </div>
          <div class="row">
            <input type="text" id="snap-file-search" placeholder="Filter entries…" style="width:200px" />
            <button class="btn btn-primary btn-sm" data-action="openRestoreModal" data-id="${esc(snapId)}" data-path="${esc(state.snapshotPath)}">Restore Current Folder</button>
          </div>
        </div>

        <div class="breadcrumbs">${crumbs.join("")}</div>

        <div class="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Size</th><th>Mode</th><th>Modified</th><th>Actions</th></tr></thead>
            <tbody id="snap-ls-tbody">${renderEntryRows("")}</tbody>
          </table>
        </div>
      </div>`;

    document.getElementById("snap-back-btn").onclick = () => {
      state.selectedSnapshot = null;
      loadSnapshotsList();
    };
    document.getElementById("snap-file-search").addEventListener("input", (e) => {
      document.getElementById("snap-ls-tbody").innerHTML = renderEntryRows(e.target.value);
    });
  } catch (err) {
    area.innerHTML = `<div class="alert alert-error">${esc(err.message)}</div>`;
  }
}

const openSnapshotDir = (dirPath) => {
  renderSnapshotExplorer(state.selectedSnapshot, dirPath);
};

const openRestoreModal = (snapId, includes) => {
  const incList = (includes || []).filter((p) => p && p !== "/");
  const body = `
    <div class="stack">
      <div class="alert alert-info">
        Restoring snapshot <code>${esc(snapId.slice(0, 8))}</code>
        ${incList.length ? ` (including: ${incList.map((i) => `<code>${esc(i)}</code>`).join(", ")})` : " (full snapshot)"}.
      </div>
      <label class="field">
        <span>Destination Target Path inside Container *</span>
        <input type="text" id="restore-target" class="mono" placeholder="/restore/output" />
      </label>
    </div>`;
  const footer = `
    <button class="btn btn-ghost" data-action="closeModal">Cancel</button>
    <button class="btn btn-primary" id="confirm-restore-btn">Start Restore</button>`;
  openModal("Restore Snapshot", body, footer);

  document.getElementById("confirm-restore-btn").onclick = async () => {
    const target = document.getElementById("restore-target").value.trim();
    if (!target) {
      toast("Target path is required", "error");
      return;
    }
    try {
      toast("Running restic restore…", "info");
      const res = await api(`/repositories/${state.selectedRepoId}/snapshots/${snapId}/restore`, {
        method: "POST",
        body: { target, includes: incList },
      });
      openModal(
        "Restore Complete",
        `<pre class="log-box">${esc(res.output || "Restore succeeded.")}</pre>`,
        `<button class="btn btn-primary" data-action="closeModal">Close</button>`
      );
      toast(res.ok ? "Restore succeeded" : "Restore failed", res.ok ? "success" : "error");
    } catch (err) {
      toast(err.message, "error");
    }
  };
};

const forgetSnapshot = async (snapId) => {
  if (!confirm(`Forget snapshot ${snapId.slice(0, 8)}?`)) return;
  const prune = confirm("Also run --prune immediately to reclaim disk space? (Cancel to only forget)");
  try {
    await api(`/repositories/${state.selectedRepoId}/snapshots/${snapId}?prune=${prune}`, {
      method: "DELETE",
    });
    toast("Snapshot forgotten", "success");
    loadSnapshotsList();
  } catch (err) {
    toast(err.message, "error");
  }
};

// =========================================================================
// RUN HISTORY & LOGS
// =========================================================================
async function renderRuns(container, actionsEl) {
  actionsEl.innerHTML = `<button class="btn btn-secondary btn-sm" id="runs-refresh-btn">Refresh</button>`;
  document.getElementById("runs-refresh-btn").onclick = () => renderCurrentView(false);

  const runs = await api("/runs?limit=100");
  state.runs = runs;

  if (!runs.length) {
    container.innerHTML = `<div class="card empty-state">No job runs recorded yet.</div>`;
    return;
  }

  const rows = runs
    .map(
      (r) => `
      <tr>
        <td>
          <strong>${esc(r.job_name)}</strong>
          <div class="muted xs">${esc(r.repository_name)}</div>
        </td>
        <td><span class="badge badge-neutral">${esc(r.operation)}</span> <span class="muted xs">${esc(r.trigger_type)}</span></td>
        <td>${statusBadge(r.status)}</td>
        <td class="mono xs">${r.snapshot_id ? esc(r.snapshot_id.slice(0, 8)) : "—"}</td>
        <td class="xs">${formatDate(r.started_at)}</td>
        <td class="xs">${r.data_added != null ? formatBytes(r.data_added) : "—"}</td>
        <td class="xs">${formatDuration(r.total_duration)}</td>
        <td>
          <div class="row">
            <button class="btn btn-secondary btn-xs" data-action="openRunDetail" data-id="${esc(r.id)}">View Logs</button>
            ${r.status === "running" ? `<button class="btn btn-danger btn-xs" data-action="cancelRun" data-id="${esc(r.id)}">Cancel</button>` : ""}
          </div>
        </td>
      </tr>`
    )
    .join("");

  container.innerHTML = `
    <div class="card">
      <div class="table-wrap">
        <table>
          <thead><tr><th>Job / Repo</th><th>Type</th><th>Status</th><th>Snapshot</th><th>Started</th><th>Added</th><th>Duration</th><th></th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>`;
}

const openRunDetail = async (id) => {
  try {
    const r = await api(`/runs/${id}`);
    const body = `
      <div class="stack">
        <div class="row space-between">
          <div>${statusBadge(r.status)} <strong>${esc(r.job_name)}</strong> <span class="muted">(${esc(r.repository_name)})</span></div>
          <div class="mono xs muted">Exit: ${r.exit_code ?? "—"}</div>
        </div>
        ${r.error_message ? `<div class="alert alert-error">${esc(r.error_message)}</div>` : ""}
        <div class="grid-4">
          <div class="stat-card"><div class="stat-label">Snapshot</div><div class="mono" style="margin-top:6px">${esc(r.snapshot_id ? r.snapshot_id.slice(0, 12) : "—")}</div></div>
          <div class="stat-card"><div class="stat-label">Data Added</div><div style="font-weight:700;margin-top:6px">${formatBytes(r.data_added)}</div></div>
          <div class="stat-card"><div class="stat-label">Files Processed</div><div style="font-weight:700;margin-top:6px">${r.total_files_processed ?? "—"}</div><div class="xs muted">+${r.files_new ?? 0} new · ~${r.files_changed ?? 0} chg</div></div>
          <div class="stat-card"><div class="stat-label">Duration</div><div style="font-weight:700;margin-top:6px">${formatDuration(r.total_duration)}</div></div>
        </div>
        <div>
          <div class="muted xs" style="margin-bottom:6px">Output Log</div>
          <pre class="log-box">${esc(r.log_output || "(no output)")}</pre>
        </div>
      </div>`;
    openModal(
      `Run Details (${r.id.slice(0, 8)})`,
      body,
      `<button class="btn btn-primary" data-action="closeModal">Close</button>`
    );
  } catch (err) {
    toast(err.message, "error");
  }
};

const cancelRun = async (id) => {
  try {
    await api(`/runs/${id}/cancel`, { method: "POST" });
    toast("Cancellation signal sent", "info");
    renderCurrentView(false);
  } catch (err) {
    toast(err.message, "error");
  }
};

// =========================================================================
// SECURITY, PASSKEYS & USERS
// =========================================================================
async function renderSettings(container) {
  const calls = [api("/auth/passkeys")];
  if (state.user.is_admin) calls.push(api("/users"));
  const [passkeys, users] = await Promise.all(calls);

  const pkRows = passkeys
    .map(
      (pk) => `
      <tr>
        <td><strong>${esc(pk.name)}</strong></td>
        <td class="mono xs">${esc(pk.algorithm || "—")}</td>
        <td class="xs">${formatDate(pk.created_at)}</td>
        <td class="xs">${formatDate(pk.last_used_at)}</td>
        <td style="text-align:right">
          <button class="btn btn-danger btn-xs" data-action="deletePasskey" data-id="${esc(pk.id)}">Remove</button>
        </td>
      </tr>`
    )
    .join("");

  let usersCard = "";
  if (state.user.is_admin && users) {
    const userRows = users
      .map(
        (u) => `
        <tr>
          <td><strong>${esc(u.username)}</strong></td>
          <td>${u.is_admin ? `<span class="badge badge-running">Admin</span>` : `<span class="badge badge-neutral">User</span>`}</td>
          <td class="xs">${formatDate(u.created_at)}</td>
          <td style="text-align:right">
            <div class="row" style="justify-content:flex-end">
              <button class="btn btn-secondary btn-xs" data-action="adminResetPassword" data-id="${esc(u.id)}" data-name="${esc(u.username)}">Reset Password</button>
              ${u.id !== state.user.id ? `<button class="btn btn-danger btn-xs" data-action="adminDeleteUser" data-id="${esc(u.id)}" data-name="${esc(u.username)}">Delete</button>` : ""}
            </div>
          </td>
        </tr>`
      )
      .join("");

    usersCard = `
      <div class="card stack">
        <div class="card-header">
          <h3>User Accounts (Admin)</h3>
          <button class="btn btn-primary btn-sm" id="add-user-btn">+ Add User</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Username</th><th>Role</th><th>Created</th><th></th></tr></thead>
            <tbody>${userRows}</tbody>
          </table>
        </div>
      </div>`;
  }

  container.innerHTML = `
    <div class="card stack">
      <div class="card-header">
        <div>
          <h3>Passkeys (WebAuthn / FIDO2)</h3>
          <div class="muted xs">Use Touch ID, Face ID, Windows Hello, password managers, or hardware security keys for passwordless sign-in.</div>
        </div>
      </div>
      <div class="row">
        <input type="text" id="new-passkey-name" placeholder="Passkey label (e.g. MacBook Touch ID, YubiKey)" style="max-width:340px" />
        <button class="btn btn-primary btn-sm" id="register-passkey-btn">+ Register Passkey</button>
      </div>
      ${pkRows
        ? `<div class="table-wrap"><table>
            <thead><tr><th>Name</th><th>Algorithm</th><th>Registered</th><th>Last Used</th><th></th></tr></thead>
            <tbody>${pkRows}</tbody>
          </table></div>`
        : `<div class="muted xs">No passkeys registered for your account yet.</div>`}
    </div>

    <div class="card stack">
      <div class="card-header"><h3>Change Password</h3></div>
      <form id="change-pw-form" class="stack" style="max-width:440px">
        <label class="field">
          <span>Current Password</span>
          <input type="password" id="cur-pw" required autocomplete="current-password" />
        </label>
        <label class="field">
          <span>New Password (min 8 chars)</span>
          <input type="password" id="new-pw" required minlength="8" autocomplete="new-password" />
        </label>
        <div><button type="submit" class="btn btn-primary btn-sm">Update Password</button></div>
      </form>
    </div>

    ${usersCard}
  `;

  document.getElementById("register-passkey-btn").onclick = registerPasskey;
  document.getElementById("change-pw-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await api("/auth/password", {
        method: "POST",
        body: {
          current_password: document.getElementById("cur-pw").value,
          new_password: document.getElementById("new-pw").value,
        },
      });
      toast("Password updated successfully", "success");
      e.target.reset();
    } catch (err) {
      toast(err.message, "error");
    }
  };

  const addUserBtn = document.getElementById("add-user-btn");
  if (addUserBtn) addUserBtn.onclick = openCreateUserModal;
}

async function registerPasskey() {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    toast("WebAuthn / Passkeys require a modern browser over HTTPS or localhost", "error");
    return;
  }
  const name = document.getElementById("new-passkey-name").value.trim() || "Passkey";
  try {
    const startRes = await api("/auth/passkey/register/start", { method: "POST" });
    const pk = startRes.publicKey;
    const publicKey = {
      ...pk,
      challenge: b64urlToBytes(pk.challenge),
      user: {
        ...pk.user,
        id: b64urlToBytes(pk.user.id),
      },
      excludeCredentials: (pk.excludeCredentials || []).map((c) => ({
        ...c,
        id: b64urlToBytes(c.id),
      })),
    };

    const cred = await navigator.credentials.create({ publicKey });
    if (!cred) throw new Error("No credential created");

    const transports = typeof cred.response.getTransports === "function"
      ? cred.response.getTransports()
      : undefined;

    await api("/auth/passkey/register/finish", {
      method: "POST",
      body: {
        stateId: startRes.stateId,
        name,
        credential: {
          id: cred.id,
          rawId: bytesToB64url(cred.rawId),
          type: cred.type,
          response: {
            clientDataJSON: bytesToB64url(cred.response.clientDataJSON),
            attestationObject: bytesToB64url(cred.response.attestationObject),
            ...(transports ? { transports } : {}),
          },
          extensions: typeof cred.getClientExtensionResults === "function" ? cred.getClientExtensionResults() : {},
        },
      },
    });
    toast(`Passkey "${name}" registered`, "success");
    renderCurrentView(false);
  } catch (err) {
    toast(err.name === "NotAllowedError" ? "Passkey registration cancelled" : err.message, "error");
  }
}

const deletePasskey = async (id) => {
  if (!confirm("Remove this passkey from your account?")) return;
  try {
    await api(`/auth/passkeys/${id}`, { method: "DELETE" });
    toast("Passkey removed", "success");
    renderCurrentView(false);
  } catch (err) {
    toast(err.message, "error");
  }
};

function openCreateUserModal() {
  const body = `
    <div class="stack">
      <label class="field"><span>Username *</span><input type="text" id="new-user-name" required /></label>
      <label class="field"><span>Password (min 8 chars) *</span><input type="password" id="new-user-pw" required minlength="8" /></label>
      <label class="checkbox-label"><input type="checkbox" id="new-user-admin" /><span>Administrator privileges</span></label>
      <label class="field"><span>Your current password (required to create an administrator)</span><input type="password" id="new-user-current-pw" autocomplete="current-password" /></label>
    </div>`;
  const footer = `
    <button class="btn btn-ghost" data-action="closeModal">Cancel</button>
    <button class="btn btn-primary" id="save-new-user-btn">Create User</button>`;
  openModal("Create User", body, footer);

  document.getElementById("save-new-user-btn").onclick = async () => {
    try {
      await api("/users", {
        method: "POST",
        body: {
          username: document.getElementById("new-user-name").value.trim(),
          password: document.getElementById("new-user-pw").value,
          is_admin: document.getElementById("new-user-admin").checked,
          current_password: document.getElementById("new-user-current-pw").value || null,
        },
      });
      toast("User created", "success");
      closeModal();
      renderCurrentView(false);
    } catch (err) {
      toast(err.message, "error");
    }
  };
}

const adminResetPassword = async (id, username) => {
  const pw = prompt(`Enter new password for "${username}" (min 8 characters):`);
  if (!pw) return;
  const currentPw = prompt("Enter your own current password to confirm:");
  if (!currentPw) return;
  try {
    await api(`/users/${id}/password`, {
      method: "POST",
      body: { new_password: pw, current_password: currentPw },
    });
    toast(`Password reset for ${username}. Their sessions and passkeys were revoked.`, "success");
  } catch (err) {
    toast(err.message, "error");
  }
};

const adminDeleteUser = async (id, username) => {
  if (!confirm(`Delete user "${username}"?`)) return;
  try {
    await api(`/users/${id}`, { method: "DELETE" });
    toast(`User "${username}" deleted`, "success");
    renderCurrentView(false);
  } catch (err) {
    toast(err.message, "error");
  }
};

// Click handlers for elements rendered with a data-action attribute. Each handler reads its
// arguments from the element's data-* attributes, so server-supplied values such as file
// names never pass through a JavaScript parser.
const actions = {
  navigate: (d) => navigate(d.view),
  closeModal: () => closeModal(),
  closeSubModal: () => closeSubModal(),
  openRepoModal: () => openRepoModal(null),
  openJobModal: () => openJobModal(null),
  editRepo: (d) => editRepo(d.id),
  deleteRepo: (d) => deleteRepo(d.id, d.name),
  repoAction: (d) => repoAction(d.id, d.op, d.progress),
  browseRepoSnapshots: (d) => browseRepoSnapshots(d.id),
  editJob: (d) => editJob(d.id),
  toggleJob: (d) => toggleJob(d.id),
  deleteJob: (d) => deleteJob(d.id, d.name),
  triggerJobRun: (d) => triggerJobRun(d.id),
  openSnapshotBrowser: (d) => openSnapshotBrowser(d.id),
  openSnapshotDir: (d) => openSnapshotDir(d.path),
  openRestoreModal: (d) => openRestoreModal(d.id, d.path === undefined ? [] : [d.path]),
  forgetSnapshot: (d) => forgetSnapshot(d.id),
  openRunDetail: (d) => openRunDetail(d.id),
  cancelRun: (d) => cancelRun(d.id),
  deletePasskey: (d) => deletePasskey(d.id),
  adminResetPassword: (d) => adminResetPassword(d.id, d.name),
  adminDeleteUser: (d) => adminDeleteUser(d.id, d.name),
};

document.addEventListener("click", (e) => {
  const el = e.target.closest("[data-action]");
  if (!el || !Object.hasOwn(actions, el.dataset.action)) return;
  actions[el.dataset.action](el.dataset);
});

// --- Boot ---
document.addEventListener("DOMContentLoaded", async () => {
  document.getElementById("login-form").addEventListener("submit", handlePasswordLogin);
  document.getElementById("passkey-login-btn").addEventListener("click", handlePasskeyLogin);
  document.getElementById("logout-btn").addEventListener("click", handleLogout);
  document.getElementById("modal-close-btn").addEventListener("click", closeModal);
  document.getElementById("submodal-close-btn").addEventListener("click", closeSubModal);
  document.getElementById("modal-backdrop").addEventListener("click", (e) => {
    if (e.target.id === "modal-backdrop") closeModal();
  });
  document.getElementById("submodal-backdrop").addEventListener("click", (e) => {
    if (e.target.id === "submodal-backdrop") closeSubModal();
  });

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => navigate(btn.dataset.view));
  });

  try {
    const res = await api("/auth/me");
    showApp(res.user);
  } catch (_) {
    showLogin();
  }
});
