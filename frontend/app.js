const API_BASE = "";

const state = {
  token: localStorage.getItem("medvault_token") || "",
  user: JSON.parse(localStorage.getItem("medvault_user") || "null"),
  records: [],
  auditLogs: [],
  activeDashTab: "records",
  activeBlobUrl: null,
  activeViewRecordId: null,
  activeSummaryRecordId: null,
  googleOAuthEnabled: false,
  googleClientId: null,
  googleInitialized: false,
};

// DOM References
const authView = document.getElementById("auth-view");
const dashboardView = document.getElementById("dashboard-view");
const userNav = document.getElementById("user-nav");
const roleBadge = document.getElementById("role-badge");
const userNameLabel = document.getElementById("user-name-label");
const storagePillText = document.getElementById("storage-pill-text");

const tabLogin = document.getElementById("tab-login");
const tabRegister = document.getElementById("tab-register");
const loginForm = document.getElementById("login-form");
const registerForm = document.getElementById("register-form");

const dashboardLayout = document.querySelector(".dashboard-layout");
const uploadPanel = document.getElementById("upload-panel");
const uploadForm = document.getElementById("upload-form");
const recordFileInput = document.getElementById("record-file");
const dropZone = document.getElementById("drop-zone");
const fileLabel = document.getElementById("file-label");
const doctorsDatalist = document.getElementById("doctors-datalist");

const recordsHeading = document.getElementById("records-heading");
const recordsSubheading = document.getElementById("records-subheading");
const partyColHeader = document.getElementById("party-col-header");
const recordsTbody = document.getElementById("records-tbody");
const emptyState = document.getElementById("empty-state");
const emptyStateMsg = document.getElementById("empty-state-msg");
const searchInput = document.getElementById("search-input");

const statTotal = document.getElementById("stat-total");
const statEncrypted = document.getElementById("stat-encrypted");
const statDiagnosed = document.getElementById("stat-diagnosed");

const diagnosisModal = document.getElementById("diagnosis-modal");
const diagnosisForm = document.getElementById("diagnosis-form");
const diagnosisRecordId = document.getElementById("diagnosis-record-id");
const diagnosisText = document.getElementById("diagnosis-text");
const diagnosisModalSubtitle = document.getElementById("diagnosis-modal-subtitle");

const viewerModal = document.getElementById("viewer-modal");
const viewerTitle = document.getElementById("viewer-title");
const viewerMeta = document.getElementById("viewer-meta");
const viewerBody = document.getElementById("viewer-body");
const viewerDownloadBtn = document.getElementById("viewer-download-btn");

const navTabRecords = document.getElementById("nav-tab-records");
const navTabAudit = document.getElementById("nav-tab-audit");
const recordsSection = document.getElementById("records-section");
const auditSection = document.getElementById("audit-section");
const auditHeading = document.getElementById("audit-heading");
const auditSubheading = document.getElementById("audit-subheading");
const auditTbody = document.getElementById("audit-tbody");
const auditEmptyState = document.getElementById("audit-empty-state");
const auditSearchInput = document.getElementById("audit-search-input");
const auditCountBadge = document.getElementById("audit-count-badge");

const summaryModal = document.getElementById("summary-modal");
const summaryTitle = document.getElementById("summary-title");
const summaryMeta = document.getElementById("summary-meta");
const summaryModeBadge = document.getElementById("summary-mode-badge");
const summaryRegenerateBtn = document.getElementById("summary-regenerate-btn");
const summaryBody = document.getElementById("summary-body");

const googleDemoModal = document.getElementById("google-demo-modal");
const googleDemoForm = document.getElementById("google-demo-form");

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------
function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function showToast(message, type = "info") {
  const container = document.getElementById("toast-container");
  const toast = document.createElement("div");
  toast.className = `toast toast-${type}`;
  toast.textContent = message;
  container.appendChild(toast);
  setTimeout(() => {
    toast.remove();
  }, 4200);
}

function formatDate(isoString) {
  if (!isoString) return "—";
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  return date.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

async function apiFetch(path, options = {}) {
  const headers = new Headers(options.headers || {});
  if (state.token) {
    headers.set("Authorization", `Bearer ${state.token}`);
  }
  const response = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (response.status === 401 && state.token && !path.startsWith("/api/login")) {
    logout();
    throw new Error("Session expired. Please sign in again.");
  }
  return response;
}

function saveSession(token, user) {
  state.token = token;
  state.user = user;
  localStorage.setItem("medvault_token", token);
  localStorage.setItem("medvault_user", JSON.stringify(user));
}

function logout() {
  state.token = "";
  state.user = null;
  state.records = [];
  localStorage.removeItem("medvault_token");
  localStorage.removeItem("medvault_user");
  renderApp();
}

// ---------------------------------------------------------------------------
// Health, Config & Google Identity Services OAuth 2.0
// ---------------------------------------------------------------------------
async function loadHealthAndConfig() {
  try {
    const [healthRes, configRes] = await Promise.all([
      fetch(`${API_BASE}/api/health`),
      fetch(`${API_BASE}/api/config`),
    ]);

    const healthData = await healthRes.json();
    if (healthData.storage_mode === "aws_s3") {
      storagePillText.textContent = "AWS S3 (SSE-AES256)";
    } else {
      storagePillText.textContent = "Local Fernet AES Vault";
    }

    const configData = await configRes.json();
    state.googleOAuthEnabled = Boolean(
      configData.google_oauth_enabled && configData.google_client_id
    );
    state.googleClientId = configData.google_client_id || null;
  } catch {
    storagePillText.textContent = "Vault Offline";
    state.googleOAuthEnabled = false;
    state.googleClientId = null;
  }

  initGoogleSignIn();
}

async function handleGoogleCredentialResponse(response) {
  if (!response || !response.credential) {
    showToast("Google Sign-In did not return a credential.", "error");
    return;
  }

  const selectedRoleInput = loginForm.querySelector('input[name="google_role"]:checked');
  const role = selectedRoleInput ? selectedRoleInput.value : "patient";

  try {
    const res = await fetch(`${API_BASE}/api/auth/google`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        credential: response.credential,
        role,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || "Google Sign-In failed.");
    }

    saveSession(data.token, data.user);
    showToast(
      data.is_new_user
        ? `Welcome, ${data.name}! Registered as ${data.role.toUpperCase()}.`
        : `Welcome back, ${data.name}!`,
      "success"
    );
    await renderApp();
  } catch (err) {
    showToast(err.message, "error");
  }
}

function renderGoogleDemoButton(container, hint) {
  container.innerHTML = `
    <button id="google-demo-trigger-btn" class="btn-google-signin" type="button">
      <svg class="google-g-icon" viewBox="0 0 24 24" aria-hidden="true">
        <path fill="#4285F4" d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17z" />
        <path fill="#34A853" d="M12 24c3.3 0 6.08-1.09 8.11-2.96l-3.88-3.05c-1.1.74-2.51 1.18-4.23 1.18-3.25 0-6.01-2.2-6.99-5.15H1.01v3.14C3.05 21.21 7.24 24 12 24z" />
        <path fill="#FBBC05" d="M5.01 14.02c-.25-.74-.39-1.53-.39-2.34s.14-1.6.39-2.34V6.2H1.01C.37 7.47 0 8.9 0 11.68s.37 4.21 1.01 5.48l4-3.14z" />
        <path fill="#EA4335" d="M12 4.75c1.8 0 3.41.62 4.68 1.84l3.51-3.51C18.07 1.19 15.3 0 12 0 7.24 0 3.05 2.79 1.01 6.2l4 3.14c.98-2.95 3.74-5.15 6.99-5.15z" />
      </svg>
      <span>Sign in with Google</span>
    </button>
  `;

  document
    .getElementById("google-demo-trigger-btn")
    .addEventListener("click", openGoogleDemoModal);

  if (hint) {
    hint.textContent =
      "Instant Google Account Quick-Login active (set a valid .apps.googleusercontent.com GOOGLE_CLIENT_ID in .env for live Google OAuth).";
  }
}

function openGoogleDemoModal() {
  const selectedRoleInput = loginForm.querySelector('input[name="google_role"]:checked');
  const preferredRole = selectedRoleInput ? selectedRoleInput.value : "patient";
  const modalRoleRadio = googleDemoForm.querySelector(
    `input[name="google_demo_role"][value="${preferredRole}"]`
  );
  if (modalRoleRadio) {
    modalRoleRadio.checked = true;
  }
  googleDemoModal.classList.remove("hidden");
}

async function submitGoogleDemoLogin({ email, name, role }) {
  const res = await fetch(`${API_BASE}/api/auth/google-demo`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, name, role }),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || "Google Quick-Login failed.");
  }

  saveSession(data.token, data.user);
  closeModal("google-demo-modal");
  googleDemoForm.reset();
  showToast(
    data.is_new_user
      ? `Signed in with Google as ${data.name} (${data.role.toUpperCase()}).`
      : `Welcome back, ${data.name}!`,
    "success"
  );
  await renderApp();
}

document.querySelectorAll(".js-quick-google").forEach((btn) => {
  btn.addEventListener("click", async () => {
    btn.disabled = true;
    try {
      await submitGoogleDemoLogin({
        email: btn.dataset.email,
        name: btn.dataset.name,
        role: btn.dataset.role,
      });
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });
});

googleDemoForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const submitBtn = document.getElementById("google-demo-submit");
  submitBtn.disabled = true;

  try {
    const email = document.getElementById("google-demo-email").value.trim();
    const name = document.getElementById("google-demo-name").value.trim();
    const role = googleDemoForm.querySelector('input[name="google_demo_role"]:checked').value;
    await submitGoogleDemoLogin({ email, name, role });
  } catch (err) {
    showToast(err.message, "error");
  } finally {
    submitBtn.disabled = false;
  }
});

function initGoogleSignIn(attempt = 0) {
  const container = document.getElementById("google-signin-button");
  const hint = document.getElementById("google-client-hint");
  if (!container) return;

  // If no valid Google Client ID is configured in .env, use Quick-Login modal
  // instead of initializing Google Identity Services with a placeholder ID.
  if (!state.googleOAuthEnabled || !state.googleClientId) {
    renderGoogleDemoButton(container, hint);
    return;
  }

  if (!window.google || !window.google.accounts || !window.google.accounts.id) {
    if (attempt < 20) {
      setTimeout(() => initGoogleSignIn(attempt + 1), 250);
    } else {
      renderGoogleDemoButton(container, hint);
    }
    return;
  }

  if (state.googleInitialized) return;
  state.googleInitialized = true;

  window.google.accounts.id.initialize({
    client_id: state.googleClientId,
    callback: handleGoogleCredentialResponse,
  });

  container.innerHTML = "";
  window.google.accounts.id.renderButton(container, {
    theme: "outline",
    size: "large",
    type: "standard",
    text: "signin_with",
    shape: "rectangular",
    width: 320,
  });

  if (hint) {
    hint.textContent =
      "New Google users are auto-registered with the selected role. Existing users keep their saved role.";
  }
}

// ---------------------------------------------------------------------------
// Auth Tabs & Submissions
// ---------------------------------------------------------------------------
function switchAuthTab(mode) {
  const isLogin = mode === "login";
  tabLogin.classList.toggle("active", isLogin);
  tabRegister.classList.toggle("active", !isLogin);
  tabLogin.setAttribute("aria-selected", String(isLogin));
  tabRegister.setAttribute("aria-selected", String(!isLogin));
  loginForm.classList.toggle("hidden", !isLogin);
  registerForm.classList.toggle("hidden", isLogin);
}

tabLogin.addEventListener("click", () => switchAuthTab("login"));
tabRegister.addEventListener("click", () => switchAuthTab("register"));

loginForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const submitBtn = document.getElementById("login-submit");
  submitBtn.disabled = true;

  try {
    const email = document.getElementById("login-email").value.trim();
    const password = document.getElementById("login-password").value;

    const res = await fetch(`${API_BASE}/api/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || "Sign in failed.");
    }

    saveSession(data.token, data.user);
    showToast(`Welcome back, ${data.name}!`, "success");
    loginForm.reset();
    await renderApp();
  } catch (err) {
    showToast(err.message, "error");
  } finally {
    submitBtn.disabled = false;
  }
});

registerForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const submitBtn = document.getElementById("register-submit");
  submitBtn.disabled = true;

  try {
    const name = document.getElementById("reg-name").value.trim();
    const email = document.getElementById("reg-email").value.trim();
    const password = document.getElementById("reg-password").value;
    const role = registerForm.querySelector('input[name="role"]:checked').value;

    const res = await fetch(`${API_BASE}/api/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, email, password, role }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || "Registration failed.");
    }

    saveSession(data.token, data.user);
    showToast(`Account created as ${data.role.toUpperCase()}.`, "success");
    registerForm.reset();
    await renderApp();
  } catch (err) {
    showToast(err.message, "error");
  } finally {
    submitBtn.disabled = false;
  }
});

document.getElementById("logout-btn").addEventListener("click", () => {
  logout();
  showToast("Signed out securely.", "info");
});

// ---------------------------------------------------------------------------
// Dashboard Data & Rendering
// ---------------------------------------------------------------------------
async function loadDoctors() {
  if (!state.user || state.user.role !== "patient") return;
  try {
    const res = await apiFetch("/api/doctors");
    if (!res.ok) return;
    const data = await res.json();
    doctorsDatalist.innerHTML = data.doctors
      .map(
        (doc) =>
          `<option value="${escapeHtml(doc.email)}">${escapeHtml(doc.name)} (${escapeHtml(doc.email)})</option>`
      )
      .join("");
  } catch {
    // Non-blocking helper
  }
}

async function loadRecords() {
  if (!state.token) return;
  try {
    const res = await apiFetch("/api/records");
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || "Failed to load records.");
    }
    state.records = data.records || [];
    renderRecords();
  } catch (err) {
    showToast(err.message, "error");
  }
}

function renderRecords() {
  const query = searchInput.value.trim().toLowerCase();
  const isDoctor = state.user?.role === "doctor";

  const filtered = state.records.filter((rec) => {
    if (!query) return true;
    return [rec.title, rec.patient_name, rec.doctor_email, rec.diagnosis, rec.filename]
      .join(" ")
      .toLowerCase()
      .includes(query);
  });

  statTotal.textContent = String(state.records.length);
  statEncrypted.textContent = String(state.records.length);
  statDiagnosed.textContent = String(
    state.records.filter((r) => Boolean(r.diagnosis && r.diagnosis.trim())).length
  );

  if (filtered.length === 0) {
    recordsTbody.innerHTML = "";
    emptyState.classList.remove("hidden");
    emptyStateMsg.textContent = isDoctor
      ? "No patient medical reports are currently assigned to your email."
      : "Upload your first medical PDF, PNG, or JPG report using the panel on the left.";
    return;
  }

  emptyState.classList.add("hidden");
  recordsTbody.innerHTML = filtered
    .map((rec) => {
      const partyValue = isDoctor
        ? escapeHtml(rec.patient_name)
        : escapeHtml(rec.doctor_email);
      const storageLabel =
        rec.encryption_type === "AWS-S3-AES256"
          ? "AWS S3 SSE-AES256"
          : "Local Fernet AES Vault";
      const diagnosisCell = rec.diagnosis
        ? `<div class="diagnosis-text">${escapeHtml(rec.diagnosis)}</div>`
        : `<span class="badge badge-pending">Pending Physician Review</span>`;

      const doctorAction = isDoctor
        ? `<button class="btn btn-primary btn-sm js-diagnose" data-id="${rec.id}" type="button">
             ${rec.diagnosis ? "Edit Diagnosis" : "Add Diagnosis"}
           </button>`
        : "";

      return `
        <tr>
          <td>
            <div class="record-title">${escapeHtml(rec.title)}</div>
            <span class="record-filename">${escapeHtml(rec.filename)}</span>
          </td>
          <td>${partyValue}</td>
          <td>
            <span class="badge badge-security">&#128274; AES-256 Encrypted</span>
            <span class="storage-sub">${escapeHtml(storageLabel)}</span>
          </td>
          <td>${diagnosisCell}</td>
          <td>${escapeHtml(formatDate(rec.created_at))}</td>
          <td>
            <div class="actions-cell">
              <button class="btn btn-outline btn-sm js-view" data-id="${rec.id}" type="button">
                View Report
              </button>
              <button class="btn btn-ai btn-sm js-summarize" data-id="${rec.id}" type="button">
                ${rec.ai_summary ? "View AI Summary" : "AI Summary"}
              </button>
              ${doctorAction}
            </div>
          </td>
        </tr>
      `;
    })
    .join("");
}

searchInput.addEventListener("input", renderRecords);
document.getElementById("refresh-btn").addEventListener("click", loadRecords);

// ---------------------------------------------------------------------------
// Dashboard Tabs & Audit Logs / Access History
// ---------------------------------------------------------------------------
function switchDashboardTab(tab) {
  state.activeDashTab = tab;
  const showRecords = tab === "records";
  navTabRecords.classList.toggle("active", showRecords);
  navTabAudit.classList.toggle("active", !showRecords);
  navTabRecords.setAttribute("aria-selected", String(showRecords));
  navTabAudit.setAttribute("aria-selected", String(!showRecords));
  recordsSection.classList.toggle("hidden", !showRecords);
  auditSection.classList.toggle("hidden", showRecords);

  if (!showRecords) {
    loadAuditLogs();
  }
}

navTabRecords.addEventListener("click", () => switchDashboardTab("records"));
navTabAudit.addEventListener("click", () => switchDashboardTab("audit"));

async function loadAuditLogs() {
  if (!state.token) return;
  try {
    const res = await apiFetch("/api/audit-logs");
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || "Failed to load audit logs.");
    }
    state.auditLogs = data.logs || [];
    auditCountBadge.textContent = String(state.auditLogs.length);
    renderAuditLogs();
  } catch (err) {
    showToast(err.message, "error");
  }
}

function getActionBadgeClass(action) {
  if (action === "DOWNLOAD_REPORT") return "action-badge action-download";
  if (action === "ADD_DIAGNOSIS") return "action-badge action-diagnosis";
  if (action === "AI_SUMMARY") return "action-badge action-summary";
  return "action-badge";
}

function renderAuditLogs() {
  const query = auditSearchInput.value.trim().toLowerCase();
  const filtered = state.auditLogs.filter((log) => {
    if (!query) return true;
    return [
      log.record_title,
      log.viewer_name,
      log.viewer_email,
      log.viewer_role,
      log.action,
      log.ip_address,
    ]
      .join(" ")
      .toLowerCase()
      .includes(query);
  });

  if (filtered.length === 0) {
    auditTbody.innerHTML = "";
    auditEmptyState.classList.remove("hidden");
    return;
  }

  auditEmptyState.classList.add("hidden");
  auditTbody.innerHTML = filtered
    .map(
      (log) => `
      <tr>
        <td>${escapeHtml(formatDate(log.timestamp))}</td>
        <td><strong>${escapeHtml(log.record_title)}</strong></td>
        <td>
          <div>${escapeHtml(log.viewer_name)}</div>
          <span class="record-filename">${escapeHtml(log.viewer_email)}</span>
        </td>
        <td>
          <span class="role-badge ${escapeHtml(log.viewer_role)}">
            ${escapeHtml(log.viewer_role)}
          </span>
        </td>
        <td>
          <span class="${getActionBadgeClass(log.action)}">
            ${escapeHtml(log.action)}
          </span>
        </td>
        <td><span class="ip-chip">${escapeHtml(log.ip_address)}</span></td>
      </tr>
    `
    )
    .join("");
}

auditSearchInput.addEventListener("input", renderAuditLogs);
document.getElementById("refresh-audit-btn").addEventListener("click", loadAuditLogs);

// ---------------------------------------------------------------------------
// File Upload (Patients Only)
// ---------------------------------------------------------------------------
function updateSelectedFileLabel() {
  const file = recordFileInput.files[0];
  fileLabel.textContent = file
    ? `Selected: ${file.name} (${(file.size / 1024).toFixed(1)} KB)`
    : "Click to choose a report or drag & drop here";
}

recordFileInput.addEventListener("change", updateSelectedFileLabel);
dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropZone.classList.add("dragover");
});
dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropZone.classList.remove("dragover");
  if (e.dataTransfer.files.length > 0) {
    recordFileInput.files = e.dataTransfer.files;
    updateSelectedFileLabel();
  }
});

uploadForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const submitBtn = document.getElementById("upload-submit");
  submitBtn.disabled = true;

  try {
    const title = document.getElementById("record-title").value.trim();
    const doctorEmail = document.getElementById("doctor-email").value.trim();
    const file = recordFileInput.files[0];
    if (!file) {
      throw new Error("Please select a medical report file.");
    }

    const formData = new FormData();
    formData.append("title", title);
    formData.append("doctor_email", doctorEmail);
    formData.append("file", file);

    const res = await apiFetch("/api/records/upload", {
      method: "POST",
      body: formData,
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || "Upload failed.");
    }

    showToast("Record encrypted and uploaded successfully!", "success");
    uploadForm.reset();
    updateSelectedFileLabel();
    await loadRecords();
  } catch (err) {
    showToast(err.message, "error");
  } finally {
    submitBtn.disabled = false;
  }
});

// ---------------------------------------------------------------------------
// Record Table Actions: View Report & Add Diagnosis
// ---------------------------------------------------------------------------
recordsTbody.addEventListener("click", (e) => {
  const viewBtn = e.target.closest(".js-view");
  if (viewBtn) {
    openReportViewer(Number(viewBtn.dataset.id));
    return;
  }

  const sumBtn = e.target.closest(".js-summarize");
  if (sumBtn) {
    openAiSummaryModal(Number(sumBtn.dataset.id), false);
    return;
  }

  const diagBtn = e.target.closest(".js-diagnose");
  if (diagBtn) {
    openDiagnosisModal(Number(diagBtn.dataset.id));
  }
});

function openDiagnosisModal(recordId) {
  const rec = state.records.find((r) => r.id === recordId);
  if (!rec) return;
  diagnosisRecordId.value = String(rec.id);
  diagnosisText.value = rec.diagnosis || "";
  diagnosisModalSubtitle.textContent = `${rec.title} — Patient: ${rec.patient_name}`;
  diagnosisModal.classList.remove("hidden");
  diagnosisText.focus();
}

diagnosisForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const submitBtn = document.getElementById("diagnosis-submit");
  submitBtn.disabled = true;

  try {
    const id = Number(diagnosisRecordId.value);
    const diagnosis = diagnosisText.value.trim();
    const res = await apiFetch(`/api/records/${id}/diagnosis`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ diagnosis }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || "Failed to save diagnosis.");
    }

    showToast("Diagnosis and prescription saved.", "success");
    closeModal("diagnosis-modal");
    await Promise.all([loadRecords(), loadAuditLogs()]);
  } catch (err) {
    showToast(err.message, "error");
  } finally {
    submitBtn.disabled = false;
  }
});

async function openReportViewer(recordId, downloadOnly = false) {
  const rec = state.records.find((r) => r.id === recordId);
  if (!rec) return;

  try {
    const suffix = downloadOnly ? "?download=1" : "";
    const res = await apiFetch(`/api/records/${recordId}/view${suffix}`);
    const contentType = res.headers.get("Content-Type") || "";

    if (!res.ok) {
      const errData = contentType.includes("application/json")
        ? await res.json()
        : {};
      throw new Error(errData.error || "Unable to open medical report.");
    }

    // S3 5-minute Presigned URL mode
    if (contentType.includes("application/json")) {
      const payload = await res.json();
      if (downloadOnly) {
        window.open(payload.url, "_blank", "noopener");
        return;
      }
      state.activeViewRecordId = recordId;
      viewerTitle.textContent = rec.title;
      viewerMeta.textContent = `5-minute S3 Presigned URL (${payload.encryption_type})`;
      renderPreviewElement(payload.url, payload.content_type || "");
      viewerModal.classList.remove("hidden");
      loadAuditLogs();
      return;
    }

    // Local Fernet Vault decrypted binary stream mode
    const blob = await res.blob();
    if (downloadOnly) {
      const dlUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = dlUrl;
      a.download = rec.filename || "medical_report";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(dlUrl), 1000);
      loadAuditLogs();
      return;
    }

    if (state.activeBlobUrl) {
      URL.revokeObjectURL(state.activeBlobUrl);
    }
    state.activeBlobUrl = URL.createObjectURL(blob);
    state.activeViewRecordId = recordId;

    viewerTitle.textContent = rec.title;
    viewerMeta.textContent = `Decrypted in memory (${rec.filename}) • ${rec.encryption_type}`;
    renderPreviewElement(state.activeBlobUrl, contentType);
    viewerModal.classList.remove("hidden");
    loadAuditLogs();
  } catch (err) {
    showToast(err.message, "error");
  }
}

// ---------------------------------------------------------------------------
// AI Medical Report Summarizer Modal
// ---------------------------------------------------------------------------
function formatInlineMarkdown(escapedText) {
  return escapedText
    .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
    .replace(/\*(.+?)\*/g, "<em>$1</em>")
    .replace(/`(.+?)`/g, "<code>$1</code>");
}

function renderSummaryMarkdown(rawMarkdown) {
  const lines = String(rawMarkdown || "").split(/\r?\n/);
  const htmlParts = [];
  let inList = false;

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) {
      if (inList) {
        htmlParts.push("</ul>");
        inList = false;
      }
      continue;
    }

    if (trimmed.startsWith("### ") || trimmed.startsWith("## ")) {
      if (inList) {
        htmlParts.push("</ul>");
        inList = false;
      }
      const headingText = trimmed.replace(/^#{2,3}\s+/, "");
      htmlParts.push(`<h3>${formatInlineMarkdown(escapeHtml(headingText))}</h3>`);
    } else if (trimmed.startsWith("- ") || trimmed.startsWith("* ")) {
      if (!inList) {
        htmlParts.push("<ul>");
        inList = true;
      }
      const itemText = trimmed.slice(2);
      htmlParts.push(`<li>${formatInlineMarkdown(escapeHtml(itemText))}</li>`);
    } else {
      if (inList) {
        htmlParts.push("</ul>");
        inList = false;
      }
      htmlParts.push(`<p>${formatInlineMarkdown(escapeHtml(trimmed))}</p>`);
    }
  }

  if (inList) {
    htmlParts.push("</ul>");
  }
  return htmlParts.join("");
}

async function openAiSummaryModal(recordId, force = false) {
  const rec = state.records.find((r) => r.id === recordId);
  if (!rec) return;

  state.activeSummaryRecordId = recordId;
  summaryTitle.textContent = `AI Summary — ${rec.title}`;
  summaryMeta.textContent = `Decrypting & analyzing ${rec.filename}...`;
  summaryModeBadge.textContent = "Analyzing...";
  summaryRegenerateBtn.disabled = true;
  summaryBody.innerHTML =
    `<div class="summary-loading">Decrypting report in memory and generating structured clinical summary...</div>`;
  summaryModal.classList.remove("hidden");

  try {
    const res = await apiFetch(`/api/records/${recordId}/summarize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ force }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || "Failed to generate AI summary.");
    }

    summaryModeBadge.textContent =
      data.mode === "gemini" ? "Gemini AI" : "Smart Fallback";
    summaryMeta.textContent = `${rec.filename} • ${data.cached ? "Cached summary" : "Freshly generated"}`;
    summaryBody.innerHTML = renderSummaryMarkdown(data.summary);

    await Promise.all([loadRecords(), loadAuditLogs()]);
  } catch (err) {
    summaryBody.innerHTML = `<p>${escapeHtml(err.message)}</p>`;
    showToast(err.message, "error");
  } finally {
    summaryRegenerateBtn.disabled = false;
  }
}

summaryRegenerateBtn.addEventListener("click", () => {
  if (state.activeSummaryRecordId) {
    openAiSummaryModal(state.activeSummaryRecordId, true);
  }
});

function renderPreviewElement(url, mimeType) {
  viewerBody.innerHTML = "";
  if (mimeType.includes("pdf")) {
    const iframe = document.createElement("iframe");
    iframe.src = url;
    iframe.title = "Encrypted Medical Report PDF";
    viewerBody.appendChild(iframe);
  } else {
    const img = document.createElement("img");
    img.src = url;
    img.alt = "Encrypted Medical Report Image";
    viewerBody.appendChild(img);
  }
}

viewerDownloadBtn.addEventListener("click", () => {
  if (state.activeViewRecordId) {
    openReportViewer(state.activeViewRecordId, true);
  }
});

function closeModal(modalId) {
  document.getElementById(modalId).classList.add("hidden");
  if (modalId === "viewer-modal") {
    viewerBody.innerHTML = "";
    if (state.activeBlobUrl) {
      URL.revokeObjectURL(state.activeBlobUrl);
      state.activeBlobUrl = null;
    }
    state.activeViewRecordId = null;
  }
}

document.querySelectorAll("[data-close-modal]").forEach((btn) => {
  btn.addEventListener("click", () => closeModal(btn.dataset.closeModal));
});

document.querySelectorAll(".modal-backdrop").forEach((backdrop) => {
  backdrop.addEventListener("click", (e) => {
    if (e.target === backdrop) {
      closeModal(backdrop.id);
    }
  });
});

// ---------------------------------------------------------------------------
// App Initialization
// ---------------------------------------------------------------------------
async function renderApp() {
  const isLoggedIn = Boolean(state.token && state.user);
  authView.classList.toggle("hidden", isLoggedIn);
  dashboardView.classList.toggle("hidden", !isLoggedIn);
  userNav.classList.toggle("hidden", !isLoggedIn);

  if (!isLoggedIn) {
    return;
  }

  const isPatient = state.user.role === "patient";
  roleBadge.textContent = state.user.role;
  roleBadge.className = `role-badge ${state.user.role}`;
  userNameLabel.textContent = state.user.name;

  uploadPanel.classList.toggle("hidden", !isPatient);
  dashboardLayout.classList.toggle("with-upload", isPatient);

  recordsHeading.textContent = isPatient
    ? "My Encrypted Medical Records"
    : "Patient Records Assigned to You";
  recordsSubheading.textContent = isPatient
    ? "Only you and the assigned physician can access these documents."
    : `Showing records assigned to ${state.user.email}`;
  partyColHeader.textContent = isPatient ? "Assigned Doctor" : "Patient";

  auditSubheading.textContent = isPatient
    ? "All access events across your uploaded medical records."
    : `Your report views, downloads, diagnoses, and AI summaries (${state.user.email}).`;

  switchDashboardTab(state.activeDashTab || "records");
  await Promise.all([loadRecords(), loadDoctors(), loadAuditLogs()]);
}

loadHealthAndConfig();
renderApp();
