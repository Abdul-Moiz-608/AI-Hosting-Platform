/* ═══════════════════════════════════════════════════════════════
   LAUNCHFORGE · app.js
   SPA router + all original backend logic (untouched)
   UI enhancements: micro-interactions, transitions, animations
═══════════════════════════════════════════════════════════════ */


/* ── Admin token ────────────────────────────────────────────────
   LaunchForge has no user accounts: a single ADMIN_TOKEN (when set on
   the server) protects the API. The login screen collects it, validates
   it against GET /api/servers, and keeps it in this browser only under
   'launchforge-admin-token'. A 401 anywhere returns to that screen. */
(function () {
  const nativeFetch = window.fetch.bind(window);
  window.fetch = async (input, init = {}) => {
    const url = typeof input === 'string' ? input : input.url;
    const isApi = url.startsWith('/api/') || url.includes('/api/');
    const token = localStorage.getItem('launchforge-admin-token');
    const headers = new Headers(init.headers || (typeof input !== 'string' ? input.headers : undefined));
    if (isApi && token && !headers.has('Authorization')) headers.set('Authorization', `Bearer ${token}`);
    const response = await nativeFetch(input, { ...init, headers });
    if (isApi && response.status === 401 && !init.__lfAuthProbe) {
      window.__lfRequireLogin?.();
    }
    return response;
  };
})();

/* ── Helpers ─────────────────────────────────────────────────── */
const escapeHtml = value => {
  const div = document.createElement('div');
  div.textContent = value ?? '';
  return div.innerHTML;
};

function refreshIcons() {
  if (window.lucide) window.lucide.createIcons();
}

function relativeTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return 'Unknown time';
  const seconds = Math.max(1, Math.floor((Date.now() - date.getTime()) / 1000));
  if (seconds < 60)    return 'Just now';
  if (seconds < 3600)  return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

function showToast(message, icon = 'check-circle-2', durationMs) {
  // Error detail from the backend is useless if it vanishes in 3 seconds.
  if (durationMs === undefined) {
    durationMs = ['circle-alert', 'octagon-alert', 'x-circle', 'triangle-alert'].includes(icon) ? 10000 : 3000;
  }
  const region = document.querySelector('#toast-region');
  const toast  = document.createElement('div');
  toast.className = 'toast';
  toast.innerHTML = `<i data-lucide="${icon}"></i><span>${escapeHtml(message)}</span>`;
  region.appendChild(toast);
  refreshIcons();
  setTimeout(() => {
    toast.style.transition = 'opacity .25s, transform .25s';
    toast.style.opacity    = '0';
    toast.style.transform  = 'translateY(8px)';
    setTimeout(() => toast.remove(), 280);
  }, durationMs);
}

function setButtonLoading(button, loadingText, loading) {
  if (!button) return;
  const label = button.querySelector('span');
  if (label && !button.dataset.defaultText) button.dataset.defaultText = label.textContent;
  if (label) label.textContent = loading ? loadingText : (button.dataset.defaultText || label.textContent);
  button.disabled = loading;
  button.classList.toggle('is-loading', loading);
}

/* Fetch with a hard timeout so no UI action can hang forever (the old
   connect flow waited indefinitely when the tunnel provider was blocked). */
async function fetchWithTimeout(url, init = {}, timeoutMs = 30000, timeoutHint = '') {
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  let timedOut = false;
  const timer = controller ? setTimeout(() => { timedOut = true; controller.abort(); }, timeoutMs) : null;
  // A caller-supplied signal (e.g. provider detection) must still cancel us.
  const onCallerAbort = () => { if (controller) controller.abort(); };
  if (controller && init.signal) {
    if (init.signal.aborted) controller.abort();
    else init.signal.addEventListener('abort', onCallerAbort, { once: true });
  }
  try {
    return await fetch(url, { ...init, signal: controller ? controller.signal : init.signal });
  } catch (error) {
    if (timedOut) {
      throw new Error(`Request timed out after ${Math.round(timeoutMs / 1000)}s — LaunchForge did not answer. ` +
        (timeoutHint || 'Check it is still running in its terminal, then retry.'));
    }
    throw error;
  } finally {
    if (timer) clearTimeout(timer);
    if (init.signal) init.signal.removeEventListener?.('abort', onCallerAbort);
  }
}

/* Backend errors arrive as detail: string | {message} | [{msg}] (422) or
   error/message. Never surface "[object Object]" to the user. */
/* GitHub rate-limit countdown: when the API is truly needed and quota is
   exhausted, show the exact reset countdown and retry automatically.
   Public repos normally never reach this (git-first validation). */
async function fetchWithRateLimitRetry(url, options, timeoutMs, onWait) {
  for (let attempt = 0; attempt < 4; attempt++) {
    const response = await fetchWithTimeout(url, options, timeoutMs);
    if (response.status !== 429) return response;
    const retryAfter = Math.min(3600, Math.max(1,
      parseInt(response.headers.get('Retry-After') || '60', 10) || 60));
    for (let left = retryAfter; left > 0; left--) {
      if (onWait) onWait(left);
      await new Promise(resolve => setTimeout(resolve, 1000));
    }
  }
  return fetchWithTimeout(url, options, timeoutMs);
}

function apiErrorMessage(data, fallback) {
  const pick = value => {
    if (typeof value === 'string' && value.trim()) return value;
    if (Array.isArray(value)) {
      const parts = value.map(item => pick(item?.msg || item?.message || item)).filter(Boolean);
      if (parts.length) return parts.join('; ');
    }
    if (value && typeof value === 'object') {
      return pick(value.message) || pick(value.detail) || pick(value.reason) || pick(value.error);
    }
    return '';
  };
  return pick(data?.detail) || pick(data?.error) || pick(data?.message) || fallback;
}

function errorDetailText(error, fallback) {
  return apiErrorMessage(error, fallback);
}

/* ═══════════════════════════════════════════════════════════════
   FAILURE DIAGNOSTICS (defensive rendering)
   The backend attaches diagnostics to step results, events, the run
   and the Doctor report: root_cause, classification, journal_excerpt,
   tried_fixes, next_action, doctor mode/provider (snake_case or
   camelCase, flat or nested under diagnostics/diagnosis/report).
   Every field is optional; existing fields (note,
   actionable_failure_reason, output/stderr, detail, report.nextAction)
   are the fallback. A bare exit code is never the headline when a
   root cause is known.
═══════════════════════════════════════════════════════════════ */
function humanizeDiagString(text) {
  const t = String(text || '').trim();
  if (!t.startsWith('[{') && !t.startsWith('{')) return t;
  try {
    const parsed = JSON.parse(t);
    const items = Array.isArray(parsed) ? parsed : [parsed];
    const lines = items.map(item => {
      if (item && typeof item === 'object' && item.type) {
        const ev = (Array.isArray(item.evidence) ? item.evidence : [])
          .filter(e => e && e !== 'unknown').join('; ');
        const name = String(item.type).replaceAll('_', ' ').toLowerCase();
        return ev ? `${name}: ${ev}` : `${name} detected; AI Doctor will fix it automatically.`;
      }
      return diagText(item?.message, item?.detail, item?.reason, item?.summary);
    }).filter(Boolean);
    return lines.join('; ') || 'AI Doctor detected an issue and will fix it automatically.';
  } catch (_) { return t; }
}
function diagText(...values) {
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) return humanizeDiagString(value.trim());
    if (typeof value === 'number' && Number.isFinite(value)) return String(value);
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      const nested = diagText(value.message, value.detail, value.reason, value.summary, value.description);
      if (nested) return nested;
    }
  }
  return '';
}

function diagList(value) {
  if (!value) return [];
  const items = Array.isArray(value) ? value : [value];
  return items.map(item => {
    if (typeof item === 'string') return item.trim();
    if (item && typeof item === 'object') {
      const main = diagText(item.description, item.action, item.message, item.name, item.fix, item.remediation_id, item.remediationId, item.id);
      const result = diagText(item.result, item.outcome, item.status);
      return main && result && !main.includes(result) ? `${main} — ${result}` : main;
    }
    return '';
  }).filter(Boolean);
}

function extractDiagnostics(...sources) {
  const merged = {};
  for (const source of sources) {
    if (!source || typeof source !== 'object') continue;
    for (const nested of [source.diagnostics, source.diagnosis, source.failure, source.report]) {
      if (nested && typeof nested === 'object') Object.assign(merged, nested);
    }
    Object.assign(merged, source);
  }
  const diag = {
    rootCause: diagText(merged.root_cause, merged.rootCause, merged.cause,
      merged.actionable_failure_reason, merged.failure_reason, merged.reason),
    classification: diagText(merged.classification, merged.failure_classification,
      merged.category, merged.failure_category),
    journal: diagText(merged.journal_excerpt, merged.journalExcerpt, merged.journal,
      merged.log_excerpt, merged.logExcerpt, merged.evidence_excerpt,
      merged.stderr, merged.output),
    triedFixes: [
      ...diagList(merged.tried_fixes), ...diagList(merged.triedFixes),
      ...diagList(merged.attempted_fixes), ...diagList(merged.fixes_tried),
      ...diagList(merged.remediation_attempts), ...diagList(merged.doctor_actions),
      ...diagList(merged.actions_taken),
    ],
    nextAction: diagText(merged.next_action, merged.nextAction, merged.recommended_action,
      merged.action_required, merged.remedy),
    summary: diagText(merged.summary, merged.report_summary, merged.reportSummary),
    escalationReason: diagText(merged.escalation_reason, merged.escalationReason),
    mode: diagText(merged.doctor_mode, merged.doctorMode, merged.diagnosis_mode, merged.mode),
    provider: diagText(merged.llm_provider, merged.provider_name, merged.provider, merged.model),
    exitCode: merged.exit_code ?? merged.exitCode ?? merged.returncode ?? null,
    confidence: (typeof merged.confidence === 'number') ? merged.confidence : null,
    evidenceLines: [
      ...diagList(merged.evidence_lines), ...diagList(merged.evidenceLines),
      ...diagList(merged.root_cause_lines), ...diagList(merged.rootCauseLines),
    ].slice(0, 3),
  };
  diag.hasAny = Boolean(diag.rootCause || diag.classification || diag.journal ||
    diag.triedFixes.length || diag.nextAction || diag.summary || diag.escalationReason);
  return diag;
}

/* Doctor in-run repair: while the Doctor repairs, deployment has NOT
   failed. doctor.fixing/verifying/fixed (SSE or transparency-log replay)
   and doctor state on polling payloads drive one banner; a failure panel
   is deferred until a final escalation confirms it. State lives here so
   renderDoctorStatus can sync it before Part E below has executed. */
const doctorRepair = {
  active: false, phase: '', rootCause: '', fix: '', stepId: '', stepTitle: '',
  stage: '', attempt: '', dismissTimer: null, pendingTimer: null,
  pendingFailure: null, lastFailedStep: null,
};
/* Grace for a doctor.fixing to follow a step/error failure before the
   failure panel is shown; terminal run status confirms sooner. */
const DOCTOR_REPAIR_GRACE_MS = 5000;
/* While a repair is confirmed active, a stray error is held this long
   awaiting doctor.fixed / escalation (backend remediation budget). */
const DOCTOR_REPAIR_HOLD_MS = 15 * 60 * 1000;

const BARE_EXIT_CODE = /^(?:[^:]{0,40}?:\s*)?(?:(?:failed|exited|exit|returned?|terminated)(?:\s+with)?\s+)?(?:exit(?:\s+(?:code|status))?|return\s*code|code|rc|status)\s*[:=]?\s*-?\d+\.?$/i;

/* Honest Doctor mode. Deterministic diagnosis needs no AI key; an LLM
   provider is named only when the backend says one was used. */
function doctorModeLabel(doctor) {
  const diag = extractDiagnostics(doctor, doctor?.report);
  const mode = diag.mode.toLowerCase();
  if (/deterministic|rule|local|offline|known/.test(mode)) {
    return 'Mode: Deterministic — known-failure fixes, no AI key needed';
  }
  if (/llm|ai|kimi|groq|model/.test(mode) || diag.provider) {
    const pool = doctor?.doctor_mode?.providers || doctor?.mode?.providers
      || doctor?.report?.mode?.providers || [];
    if (Array.isArray(pool) && pool.length) {
      const names = pool.map((p) => `${p.name} (${p.model})${p.healthy === false ? ' · cooling down' : ''}`).join(', ');
      return `Mode: LLM pool · ${names} — load distributed, deterministic checks first`;
    }
    const name = diag.provider || diag.mode;
    return `Mode: LLM${name ? ` · ${name}` : ''} (deterministic checks ran first)`;
  }
  if (doctor?.status === 'UNAVAILABLE') return 'Mode: Doctor unavailable — deterministic deployment checks still run';
  return 'Mode: deterministic checks first · AI diagnosis only if a key is configured (optional, never required)';
}

/* Sections shared by the failure panel, failed steps and Doctor card. */
function diagnosticsHtml(diag, { journalOpen = false } = {}) {
  if (!diag?.hasAny) return '';
  const parts = [];
  if (diag.classification) {
    parts.push(`<div class="diag-row"><span class="diag-label">Classification</span>` +
      `<span class="diag-chip">${escapeHtml(diag.classification.replaceAll('_', ' '))}</span></div>`);
  }
  if (diag.confidence !== null && diag.confidence !== undefined) {
    parts.push(`<div class="diag-row"><span class="diag-label">Doctor confidence</span>` +
      `<span class="diag-chip">${Math.round(diag.confidence * 100)}%</span></div>`);
  }
  if (diag.evidenceLines?.length) {
    parts.push(`<div class="diag-block"><span class="diag-label">Evidence</span><ul class="diag-list">` +
      diag.evidenceLines.map(line => `<li>${escapeHtml(line)}</li>`).join('') + '</ul></div>');
  }
  if (diag.summary && diag.summary !== diag.rootCause) {
    parts.push(`<p class="diag-summary">${escapeHtml(diag.summary)}</p>`);
  }
  if (diag.triedFixes.length) {
    parts.push(`<div class="diag-block"><span class="diag-label">What the Doctor tried</span><ul class="diag-list">` +
      diag.triedFixes.map(fix => `<li>${escapeHtml(fix)}</li>`).join('') + '</ul></div>');
  }
  if (diag.nextAction) {
    parts.push(`<div class="diag-next"><i data-lucide="arrow-right"></i><div>` +
      `<span class="diag-label">Exact next action</span><p>${escapeHtml(diag.nextAction)}</p></div></div>`);
  }
  if (diag.journal) {
    parts.push(`<details class="diag-journal"${journalOpen ? ' open' : ''}>` +
      `<summary><i data-lucide="scroll-text"></i> Journal / log excerpt (as reported by the server)</summary>` +
      `<pre>${escapeHtml(diag.journal)}</pre></details>`);
  }
  return parts.join('');
}

/* ── Theme ───────────────────────────────────────────────────── */
const themeToggle = document.querySelector('#theme-toggle');
const savedTheme  = localStorage.getItem('launchforge-theme') ||
  (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
document.documentElement.dataset.theme = savedTheme;
themeToggle.innerHTML = `<i data-lucide="${savedTheme === 'dark' ? 'sun' : 'moon'}"></i>`;

themeToggle.addEventListener('click', () => {
  const theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = theme;
  localStorage.setItem('launchforge-theme', theme);
  themeToggle.innerHTML = `<i data-lucide="${theme === 'dark' ? 'sun' : 'moon'}"></i>`;
  refreshIcons();
});

/* ── Sticky topbar shadow ────────────────────────────────────── */
const topbar = document.querySelector('#topbar');
window.addEventListener('scroll', () => {
  topbar.classList.toggle('scrolled', window.scrollY > 10);
}, { passive: true });

/* ── Mobile menu ─────────────────────────────────────────────── */
const mobileMenuBtn = document.querySelector('#mobile-menu-btn');
const mobileNav     = document.querySelector('#mobile-nav');
mobileMenuBtn.addEventListener('click', () => {
  mobileNav.classList.toggle('open');
  mobileMenuBtn.innerHTML = mobileNav.classList.contains('open')
    ? '<i data-lucide="x"></i>'
    : '<i data-lucide="menu"></i>';
  refreshIcons();
});

/* ═══════════════════════════════════════════════════════════════
   SPA ROUTER
═══════════════════════════════════════════════════════════════ */
const PAGES = {
  dashboard: document.querySelector('#page-home'),
  servers:   document.querySelector('#page-servers'),
  history:   document.querySelector('#page-history'),
  deploy:    document.querySelector('#page-deploy'),
  docs:      document.querySelector('#page-docs'),
  login:     document.querySelector('#page-login'),
};
PAGES.home = PAGES.dashboard; /* legacy #home hash */

let serverReady = false;
let lfAuthed = false;
let lfPendingRoute = null;

function navigate(route) {
  if (route === 'home') route = 'dashboard';
  if (!PAGES[route]) route = 'dashboard';
  if (!lfAuthed && route !== 'login') { lfPendingRoute = route; route = 'login'; }
  if (lfAuthed && route === 'login') route = 'dashboard';
  if (route === 'deploy' && !serverReady && !sessionStorage.getItem('launchforge-deployment-job-id')) route = 'servers';
  document.body.classList.toggle('is-locked', route === 'login');

  // Hide all pages
  Object.values(PAGES).forEach(p => p.classList.add('d-none'));

  // Show target with animation
  const target = PAGES[route];
  target.classList.remove('d-none');
  target.classList.remove('entering');
  void target.offsetWidth; // reflow to retrigger animation
  target.classList.add('entering');

  // Update nav links
  document.querySelectorAll('.nav-link, .mobile-nav-link').forEach(link => {
    link.classList.toggle('active', link.dataset.route === route);
  });

  // Update hash without triggering hashchange loop
  if (location.hash !== `#${route}`) {
    history.replaceState(null, '', `#${route}`);
  }

  window.scrollTo({ top: 0, behavior: 'smooth' });

  // Close mobile nav if open
  mobileNav.classList.remove('open');
  mobileMenuBtn.innerHTML = '<i data-lucide="menu"></i>';

  // Page-specific init
  if (route === 'servers') loadServers();
  if (route === 'history') loadProjects();
  if (route === 'dashboard') { loadTunnelStatusHome(); loadDashboard(); }

  refreshIcons();
}

// Handle all [data-route] clicks globally
document.addEventListener('click', e => {
  const el = e.target.closest('[data-route]');
  if (!el || el.disabled) return;
  e.preventDefault();
  navigate(el.dataset.route);
});

// Hash-based routing on load
window.addEventListener('hashchange', () => {
  navigate(location.hash.replace('#', '') || 'dashboard');
});

/* ── Login / logout (admin-token mechanism, no user accounts) ──── */
function lfDisplayName() { return (localStorage.getItem('launchforge-display-name') || '').trim(); }
function lfApplyIdentity() {
  const name = lfDisplayName() || 'Admin';
  const nameEl = document.querySelector('#user-name');
  const avatarEl = document.querySelector('#user-avatar');
  if (nameEl) nameEl.textContent = name;
  if (avatarEl) avatarEl.textContent = name.charAt(0).toUpperCase();
  const greet = document.querySelector('#dash-greeting');
  if (greet) greet.textContent = lfDisplayName() ? `Welcome back, ${lfDisplayName()}.` : 'Welcome back.';
}
function lfShowLogin(message) {
  lfAuthed = false;
  localStorage.removeItem('launchforge-session');
  navigate('login');
  const err = document.querySelector('#login-error');
  const errText = document.querySelector('#login-error-text');
  if (message && err && errText) { errText.textContent = message; err.classList.remove('d-none'); }
  document.querySelector('#login-name').value = lfDisplayName();
  setTimeout(() => document.querySelector('#login-token')?.focus(), 60);
  refreshIcons();
}
window.__lfRequireLogin = () => { if (lfAuthed || localStorage.getItem('launchforge-session')) lfShowLogin('Your session token was rejected. Sign in again with the current ADMIN_TOKEN.'); };
async function lfValidateToken(token) {
  const headers = token ? { Authorization: `Bearer ${token}` } : {};
  const response = await fetchWithTimeout('/api/servers', { headers, __lfAuthProbe: true }, 15000);
  return response;
}
function lfEnterApp() {
  lfAuthed = true;
  localStorage.setItem('launchforge-session', '1');
  lfApplyIdentity();
  const target = lfPendingRoute && lfPendingRoute !== 'login' ? lfPendingRoute
    : (location.hash.replace('#', '') || 'dashboard');
  lfPendingRoute = null;
  navigate(target === 'login' ? 'dashboard' : target);
}
document.querySelector('#login-form')?.addEventListener('submit', async event => {
  event.preventDefault();
  const button = document.querySelector('#login-submit');
  const token = document.querySelector('#login-token').value.trim();
  const name = document.querySelector('#login-name').value.trim();
  const err = document.querySelector('#login-error');
  err.classList.add('d-none');
  setButtonLoading(button, 'Validating token…', true);
  try {
    const response = await lfValidateToken(token);
    if (response.status === 401) {
      throw new Error(token
        ? 'That admin token was rejected. Check ADMIN_TOKEN in the server .env file and try again.'
        : 'This LaunchForge requires an admin token. Enter the ADMIN_TOKEN from the server .env file.');
    }
    if (!response.ok) throw new Error('LaunchForge did not answer the sign-in check. Is it still running?');
    if (token) localStorage.setItem('launchforge-admin-token', token);
    else localStorage.removeItem('launchforge-admin-token');
    if (name) localStorage.setItem('launchforge-display-name', name);
    else localStorage.removeItem('launchforge-display-name');
    document.querySelector('#login-token').value = '';
    showToast(name ? `Welcome, ${name}` : 'Signed in to LaunchForge', 'shield-check');
    lfEnterApp();
  } catch (error) {
    document.querySelector('#login-error-text').textContent = error.message;
    err.classList.remove('d-none');
  } finally {
    setButtonLoading(button, 'Sign in to LaunchForge', false);
  }
});
document.querySelector('#login-token-toggle')?.addEventListener('click', () => {
  const input = document.querySelector('#login-token');
  input.type = input.type === 'password' ? 'text' : 'password';
  input.focus();
});
function lfLogout() {
  localStorage.removeItem('launchforge-admin-token');
  localStorage.removeItem('launchforge-session');
  sessionStorage.removeItem('launchforge-deployment-job-id');
  sessionStorage.removeItem('launchforge-run-id');
  sessionStorage.removeItem('launchforge-connected-server-id');
  showToast('Logged out — admin token cleared from this browser', 'log-out');
  lfShowLogin();
}
document.querySelector('#logout-btn')?.addEventListener('click', lfLogout);
document.querySelector('#logout-btn-mobile')?.addEventListener('click', lfLogout);
document.querySelectorAll('[data-doc-target]').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('[data-doc-target]').forEach(b => b.classList.toggle('active', b === btn));
    document.getElementById(btn.dataset.docTarget)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
});

/* ── Deploy wizard state ───────────────────────────────────────── */
let wizardStep = 1;
let wizardMaxStep = 1;
function goWizardStep(step, { unlock = false } = {}) {
  step = Math.max(1, Math.min(5, step));
  if (unlock) wizardMaxStep = Math.max(wizardMaxStep, step);
  if (step > wizardMaxStep) return;
  wizardStep = step;
  document.querySelectorAll('[data-wizard-panel]').forEach(panel => {
    const active = Number(panel.dataset.wizardPanel) === step;
    panel.hidden = !active;
    panel.classList.toggle('is-active', active);
    if (active) { panel.classList.remove('panel-enter'); void panel.offsetWidth; panel.classList.add('panel-enter'); }
  });
  document.querySelectorAll('[data-wizard-step]').forEach(btn => {
    const n = Number(btn.dataset.wizardStep);
    btn.classList.toggle('is-active', n === step);
    btn.classList.toggle('is-complete', n < step);
    btn.classList.toggle('is-locked', n > wizardMaxStep);
    btn.setAttribute('aria-current', n === step ? 'step' : 'false');
    btn.querySelector('.wizard-step-num').textContent = n < step ? '✓' : n;
  });
  if (step > 1) document.querySelector('#deployment-result')?.classList.remove('d-none');
  refreshIcons();
}
function unlockWizardStep(step) { wizardMaxStep = Math.max(wizardMaxStep, step); goWizardStep(wizardStep); }
document.querySelectorAll('[data-wizard-step]').forEach(btn =>
  btn.addEventListener('click', () => goWizardStep(Number(btn.dataset.wizardStep))));
document.querySelectorAll('[data-wizard-go]').forEach(btn =>
  btn.addEventListener('click', () => goWizardStep(Number(btn.dataset.wizardGo), { unlock: true })));

/* Initial route: restore a validated session, otherwise login. */
(async function lfBoot() {
  lfApplyIdentity();
  navigate(location.hash.replace('#', '') || 'dashboard'); /* locked -> login */
  if (!localStorage.getItem('launchforge-session')) { lfShowLogin(); return; }
  try {
    const response = await lfValidateToken(localStorage.getItem('launchforge-admin-token') || '');
    if (response.ok) lfEnterApp();
    else lfShowLogin('Your saved token is no longer valid. Sign in again.');
  } catch (_) {
    lfShowLogin('Could not reach LaunchForge to validate your session. Check it is running, then sign in.');
  }
})();

/* ═══════════════════════════════════════════════════════════════
   STAR CANVAS (Home hero background)
═══════════════════════════════════════════════════════════════ */
(function initStarCanvas() {
  const canvas = document.querySelector('#star-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  let stars = [];
  let W, H, raf;

  function resize() {
    W = canvas.width  = canvas.offsetWidth;
    H = canvas.height = canvas.offsetHeight;
    buildStars();
  }

  function buildStars() {
    const count = Math.floor((W * H) / 6000);
    stars = Array.from({ length: count }, () => ({
      x:     Math.random() * W,
      y:     Math.random() * H,
      r:     Math.random() * 1.2 + 0.2,
      speed: Math.random() * 0.18 + 0.04,
      alpha: Math.random() * 0.5 + 0.15,
      drift: (Math.random() - 0.5) * 0.08,
    }));
  }

  function draw() {
    ctx.clearRect(0, 0, W, H);
    const isDark = document.documentElement.dataset.theme !== 'light';
    stars.forEach(s => {
      s.y -= s.speed;
      s.x += s.drift;
      if (s.y < -2) { s.y = H + 2; s.x = Math.random() * W; }
      if (s.x < -2 || s.x > W + 2) { s.x = Math.random() * W; }
      ctx.beginPath();
      ctx.arc(s.x, s.y, s.r, 0, Math.PI * 2);
      ctx.fillStyle = isDark
        ? `rgba(182,240,156,${s.alpha})`
        : `rgba(13,84,74,${s.alpha * 0.55})`;
      ctx.fill();
    });
    raf = requestAnimationFrame(draw);
  }

  const ro = new ResizeObserver(resize);
  ro.observe(canvas);
  resize();
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) { draw(); cancelAnimationFrame(raf); }
  else draw();

  // Pause when tab hidden
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) cancelAnimationFrame(raf);
    else draw();
  });
})();

/* ═══════════════════════════════════════════════════════════════
   TUNNEL STATUS + BOOTSTRAP RESILIENCE
   A tunnel URL existing is not proof it answers (the 502 case: SSH
   fine, bootstrap URL dead). While a bootstrap command is awaiting
   use, poll GET /api/tunnel, show live/checking/offline, count the
   token down, and never leave a stale/expired command looking
   valid — banner + one-click regenerate instead.
   Field names are read defensively: the backend may report
   public_url/url, provider/tunnel_provider, status/state,
   healthy/alive/reachable, checked_at/last_checked_at and
   expires_at/bootstrap_expires_at/token_expires_at, flat or
   nested under tunnel/tunnel_status/health.
═══════════════════════════════════════════════════════════════ */
const BOOTSTRAP_TTL_MS = 10 * 60 * 1000;
const BOOTSTRAP_POLL_MS = 5000;

function firstDefined(...values) {
  return values.find(value => value !== undefined && value !== null && value !== '');
}

/* Backend timestamps may be naive UTC (no Z) — Date() would read
   those as local time and the countdown would be hours off. */
function parseApiDate(value) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value < 1e12 ? value * 1000 : value; /* epoch seconds or ms */
  }
  let text = String(value).trim().replace(' ', 'T');
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/.test(text)) text += 'Z';
  const parsed = Date.parse(text);
  return Number.isNaN(parsed) ? null : parsed;
}

function normalizeTunnelUrl(url) {
  return String(url || '').trim().replace(/\/+$/, '').toLowerCase();
}

function tunnelInfoFrom(data) {
  const sources = [data, data?.tunnel, data?.tunnel_status, data?.health]
    .filter(source => source && typeof source === 'object' && !Array.isArray(source));
  const pick = keys => {
    for (const source of sources) {
      const value = firstDefined(...keys.map(key => source[key]));
      if (value !== undefined) return value;
    }
    return undefined;
  };
  const url = String(pick(['public_url', 'publicUrl', 'tunnel_url', 'tunnelUrl',
    'public_api_url', 'base_url', 'url']) || '');
  const provider = String(pick(['tunnel_provider', 'tunnelProvider', 'provider']) || '');
  const healthy = pick(['healthy', 'is_healthy', 'alive', 'is_alive', 'reachable',
    'is_reachable', 'online', 'is_online', 'live', 'is_live', 'ok']);
  const statusRaw = pick(['status', 'state', 'health', 'liveness', 'tunnel_state']);
  const status = typeof statusRaw === 'string' ? statusRaw.trim().toLowerCase() : '';
  const httpStatus = Number(pick(['status_code', 'http_status', 'health_status_code', 'probe_status']));
  const checkedAt = parseApiDate(pick(['checked_at', 'checkedAt', 'last_checked_at',
    'lastCheckedAt', 'health_checked_at', 'probed_at', 'last_probe_at']));
  const detail = String(pick(['detail', 'message', 'reason', 'last_error', 'error']) || '');
  const requiresRegenerate = pick(['requires_regenerate', 'requiresRegenerate',
    'needs_regenerate', 'command_stale', 'stale']) === true;
  const previousUrl = String(pick(['previous_public_url', 'previousPublicUrl', 'previous_url']) || '');
  const hasSignal = healthy !== undefined || status !== '' || Number.isFinite(httpStatus);

  /* Explicit status wins over the healthy boolean: the backend
     reports healthy=false while status is still 'unknown', which
     means "not verified yet", not "dead". */
  let state;
  if (['offline', 'dead', 'down', 'unhealthy', 'unreachable', 'failed', 'error', 'stopped', '502', '503'].includes(status)) {
    state = 'offline';
  } else if (['checking', 'probing', 'starting', 'connecting', 'pending', 'unknown', 'restarting'].includes(status)) {
    state = 'checking';
  } else if (['live', 'online', 'healthy', 'up', 'ok', 'active', 'ready', 'connected'].includes(status)) {
    state = url ? 'live' : 'offline';
  } else if (healthy === false || httpStatus >= 500) {
    state = 'offline';
  } else if (healthy === true || (httpStatus >= 200 && httpStatus < 400)) {
    state = url ? 'live' : 'offline';
  } else {
    /* Legacy payload (URL only, no liveness fields): presume live,
       exactly as the old UI did, until the backend reports health. */
    state = url ? 'live' : 'offline';
  }
  return { url, provider, state, checkedAt, detail, hasSignal, requiresRegenerate, previousUrl };
}

/* Bootstrap payloads also carry the *server's* status/provider, so
   only tunnel-prefixed or nested tunnel fields may describe the
   tunnel here — never server.status / provider_label. */
function tunnelInfoFromBootstrap(server) {
  if (!server || typeof server !== 'object') return tunnelInfoFrom({});
  const nested = [server.tunnel, server.tunnel_status, server.health]
    .find(source => source && typeof source === 'object' && !Array.isArray(source)) || {};
  return tunnelInfoFrom({
    ...nested,
    public_url: firstDefined(server.tunnel_public_url, server.tunnel_url, nested.public_url, server.public_url),
    provider: firstDefined(server.tunnel_provider, nested.provider),
    status: firstDefined(
      typeof server.tunnel_status === 'string' ? server.tunnel_status : undefined,
      server.tunnel_state, nested.status),
    healthy: firstDefined(server.tunnel_healthy, server.tunnel_alive, server.tunnel_reachable, nested.healthy),
    checked_at: firstDefined(server.tunnel_checked_at, nested.checked_at),
    requires_regenerate: firstDefined(server.requires_regenerate, nested.requires_regenerate),
    previous_public_url: firstDefined(server.previous_public_url, nested.previous_public_url),
  });
}

function bootstrapExpiryFrom(server, issuedAt) {
  const nested = [server?.bootstrap, server?.token]
    .find(source => source && typeof source === 'object') || {};
  const absolute = parseApiDate(firstDefined(
    server?.bootstrap_expires_at, server?.token_expires_at, server?.expires_at,
    server?.bootstrap_token_expires_at, server?.expiry_at,
    nested.expires_at, nested.bootstrap_expires_at));
  if (absolute && absolute - issuedAt < 24 * 60 * 60 * 1000) return absolute;
  const ttlSeconds = Number(firstDefined(server?.expires_in, server?.expires_in_seconds,
    server?.bootstrap_expires_in_seconds, server?.ttl_seconds,
    server?.bootstrap_ttl_seconds, nested.expires_in, nested.expires_in_seconds, nested.ttl_seconds));
  if (Number.isFinite(ttlSeconds) && ttlSeconds > 0) return issuedAt + ttlSeconds * 1000;
  return issuedAt + BOOTSTRAP_TTL_MS;
}

const bootstrapState = {
  serverId: null, awaiting: false, commandUrl: '', expiresAt: 0,
  expired: false, stale: null, statusUnavailable: false,
  pollFailures: 0, pollInFlight: false, regenerating: false,
  pollTimer: null, countdownTimer: null, generation: 0,
};

function bootstrapPanelVisible() {
  const panel = document.querySelector('#onboarding');
  const page = document.querySelector('#page-servers');
  return Boolean(panel && page && !panel.classList.contains('d-none') &&
    !page.classList.contains('d-none') && !document.hidden);
}

function renderBootstrapTunnel(info, detailOverride) {
  const pill = document.querySelector('#bootstrap-tunnel-status');
  const detailEl = document.querySelector('#bootstrap-tunnel-detail');
  if (!pill || !detailEl) return;
  const labels = { live: 'Live', checking: 'Checking…', offline: 'Offline' };
  pill.className = `tunnel-pill is-${info.state}`;
  pill.innerHTML = `<span class="tunnel-pill-dot" aria-hidden="true"></span><span>${labels[info.state]}</span>`;
  const parts = [];
  if (info.provider) parts.push(info.provider);
  if (info.url) parts.push(info.url);
  if (info.checkedAt) parts.push(`checked ${relativeTime(info.checkedAt)}`);
  detailEl.textContent = detailOverride || parts.join(' · ') ||
    (info.state === 'offline' ? 'No public tunnel URL reported.' : 'Verifying the tunnel this command points at…');
}

function renderBootstrapAlert() {
  const alert = document.querySelector('#bootstrap-tunnel-alert');
  if (!alert) return;
  const title = document.querySelector('#bootstrap-alert-title');
  const detail = document.querySelector('#bootstrap-alert-detail');
  let content = null;
  if (bootstrapState.expired) {
    content = {
      title: 'Bootstrap command expired — regenerate it',
      detail: 'The 10-minute token in the command below has expired, so it will be rejected. Generate a fresh command and run that one instead.',
    };
  } else if (bootstrapState.stale) {
    content = bootstrapState.stale;
  } else if (bootstrapState.statusUnavailable) {
    content = {
      title: 'Tunnel status unavailable — regenerate to be safe',
      detail: 'LaunchForge could not confirm the tunnel behind this command is still answering. If the command fails (for example a 502), regenerate it and run the new one.',
    };
  }
  alert.classList.toggle('d-none', !content);
  if (content) { title.textContent = content.title; detail.textContent = content.detail; }

  const invalid = bootstrapState.expired || Boolean(bootstrapState.stale);
  document.querySelector('#bootstrap-command')?.classList.toggle('is-stale', invalid);
  document.querySelector('#public-url')?.classList.toggle('is-stale', invalid);
  const copy = document.querySelector('#bootstrap-copy');
  if (copy) {
    copy.disabled = invalid || !bootstrapState.awaiting;
    copy.title = invalid ? 'This command is no longer valid — regenerate it first' : '';
  }
  refreshIcons();
}

function applyBootstrapTunnelInfo(info) {
  if (!bootstrapState.awaiting) return;
  bootstrapState.pollFailures = 0;
  bootstrapState.statusUnavailable = false;
  const urlChanged = Boolean(info.url && bootstrapState.commandUrl &&
    normalizeTunnelUrl(info.url) !== normalizeTunnelUrl(bootstrapState.commandUrl));
  if (info.requiresRegenerate && !urlChanged && info.state !== 'offline') {
    /* Backend explicitly says the shown command points at a dead or
       changed URL — trust it even if the URL string looks the same. */
    bootstrapState.stale = {
      title: 'Tunnel reconnected — use a new command',
      detail: `LaunchForge reports this command no longer points at the live tunnel${info.previousUrl ? ` (it was issued for ${info.previousUrl})` : ''}. Regenerate the command and run the new one instead of the stale command below.`,
    };
  } else if (urlChanged) {
    bootstrapState.stale = {
      title: 'Tunnel reconnected — use a new command',
      detail: `The tunnel is now at ${info.url}, but the command below still points at ${bootstrapState.commandUrl} and will fail. Regenerate the command and run the new one.`,
    };
  } else if (info.state === 'offline') {
    bootstrapState.stale = {
      title: 'Tunnel offline — regenerate the command',
      detail: 'The tunnel behind this command is not answering (a 502 here does not mean your VPS or SSH is broken). Regenerate the command — that restarts the tunnel — and run the new one instead of the stale command below.',
    };
  } else if (info.state === 'live') {
    bootstrapState.stale = null; /* same URL answering again: command is valid */
  }
  renderBootstrapTunnel(info, info.state === 'offline' && info.detail ? info.detail : undefined);
  renderBootstrapAlert();
}

function renderBootstrapExpiry() {
  const el = document.querySelector('#bootstrap-expiry');
  if (!el || !bootstrapState.awaiting) return;
  const remaining = bootstrapState.expiresAt - Date.now();
  if (remaining <= 0) {
    if (!bootstrapState.expired) {
      bootstrapState.expired = true;
      const feedback = document.querySelector('#bootstrap-copy-feedback');
      if (feedback) feedback.textContent = 'Expired — regenerate the command.';
      renderBootstrapAlert();
    }
    el.textContent = 'Expired';
    el.className = 'bootstrap-expiry is-expired';
    return;
  }
  const totalSeconds = Math.ceil(remaining / 1000);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  const clock = hours
    ? `${hours}:${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`
    : `${minutes}:${String(seconds).padStart(2, '0')}`;
  el.textContent = `Expires in ${clock}`;
  el.className = `bootstrap-expiry${remaining < 60000 ? ' is-urgent' : ''}`;
}

function scheduleBootstrapPoll(generation) {
  clearTimeout(bootstrapState.pollTimer);
  bootstrapState.pollTimer = setTimeout(() => pollBootstrapTunnel(generation), BOOTSTRAP_POLL_MS);
}

async function pollBootstrapTunnel(generation = bootstrapState.generation) {
  if (!bootstrapState.awaiting || generation !== bootstrapState.generation) return;
  if (!bootstrapPanelVisible() || bootstrapState.pollInFlight) {
    scheduleBootstrapPoll(generation);
    return;
  }
  bootstrapState.pollInFlight = true;
  try {
    const response = await fetchWithTimeout('/api/tunnel', {}, 8000);
    if (generation !== bootstrapState.generation || !bootstrapState.awaiting) return;
    if (!response.ok) throw new Error(`Tunnel status returned ${response.status}`);
    applyBootstrapTunnelInfo(tunnelInfoFrom(await response.json()));
  } catch (error) {
    if (generation !== bootstrapState.generation || !bootstrapState.awaiting) return;
    /* Failing to reach LaunchForge itself is not proof the tunnel
       died, so the command stays copyable — but say so, and after
       repeated failures prompt a regenerate rather than silence. */
    bootstrapState.pollFailures += 1;
    if (bootstrapState.pollFailures >= 2) bootstrapState.statusUnavailable = true;
    renderBootstrapTunnel({ state: 'checking', url: bootstrapState.commandUrl, provider: '', checkedAt: null },
      `Could not check tunnel status (attempt ${bootstrapState.pollFailures}) — retrying…`);
    renderBootstrapAlert();
  } finally {
    bootstrapState.pollInFlight = false;
    if (bootstrapState.awaiting && generation === bootstrapState.generation) {
      scheduleBootstrapPoll(generation);
    }
  }
}

function stopBootstrapWatch() {
  clearTimeout(bootstrapState.pollTimer);
  clearInterval(bootstrapState.countdownTimer);
  bootstrapState.pollTimer = null;
  bootstrapState.countdownTimer = null;
}

/* Called from loadServers: once the server reports READY (or is
   removed) the command is spent — stop polling/counting and don't
   leave copy/regenerate armed against a connected server. */
function syncBootstrapWithServers(servers) {
  if (!bootstrapState.awaiting || !bootstrapState.serverId || !Array.isArray(servers)) return;
  const server = servers.find(entry => String(entry.id) === String(bootstrapState.serverId));
  const ready = server && (server.connection_status || server.status) === 'READY';
  if (server && !ready) return;
  bootstrapState.awaiting = false;
  bootstrapState.generation += 1;
  stopBootstrapWatch();
  bootstrapState.stale = null;
  bootstrapState.statusUnavailable = false;
  document.querySelector('#bootstrap-tunnel-alert')?.classList.add('d-none');
  document.querySelector('#bootstrap-command')?.classList.remove('is-stale');
  document.querySelector('#public-url')?.classList.remove('is-stale');
  const expiry = document.querySelector('#bootstrap-expiry');
  if (expiry) {
    expiry.textContent = ready ? 'Bootstrap complete' : 'Server removed';
    expiry.className = 'bootstrap-expiry';
  }
  renderBootstrapTunnel(
    { state: ready ? 'live' : 'offline', url: bootstrapState.commandUrl, provider: '', checkedAt: null },
    ready ? 'Server reported READY — bootstrap complete, this command is no longer needed.'
          : 'This server registration was removed — this command is no longer needed.');
  const copy = document.querySelector('#bootstrap-copy');
  if (copy) copy.disabled = true;
  document.querySelectorAll('.bootstrap-regenerate').forEach(button => { button.disabled = true; });
}

document.addEventListener('visibilitychange', () => {
  if (!document.hidden && bootstrapState.awaiting && bootstrapPanelVisible()) {
    pollBootstrapTunnel();
  }
});

function renderTunnelHeader(info, link, offline) {
  if (!link || !offline) return;
  if (info.state === 'live' && info.url) {
    link.href = info.url;
    link.textContent = info.provider ? `${info.url} · ${info.provider}` : info.url;
    link.classList.remove('d-none');
    offline.classList.add('d-none');
  } else {
    link.classList.add('d-none');
    offline.classList.remove('d-none');
    offline.textContent = info.state === 'checking'
      ? 'checking…'
      : `offline${info.provider ? ` · ${info.provider}` : ''}${info.url ? ` · ${info.url} not answering` : ''}`;
  }
}

async function loadTunnelStatusHome() {
  try {
    const statusRes = await fetchWithTimeout('/api/tunnel', {}, 10000);
    if (!statusRes.ok) throw new Error(`Tunnel status returned ${statusRes.status}`);
    const info = tunnelInfoFrom(await statusRes.json());
    renderTunnelHeader(info,
      document.querySelector('#tunnel-status-home'),
      document.querySelector('#tunnel-offline-home'));
    const dashTunnel = document.querySelector('#dash-tunnel-status');
    if (dashTunnel) {
      dashTunnel.textContent = info.state === 'live' ? 'Online'
        : info.state === 'checking' ? 'Checking…' : 'Offline';
    }
    const navText = document.querySelector('#nav-status-text');
    if (navText) {
      navText.textContent = info.state === 'live' ? 'Tunnel online'
        : info.state === 'checking' ? 'Tunnel checking…' : 'Tunnel offline';
    }
  } catch (err) {
    console.error('Tunnel status error:', err);
    const offline = document.querySelector('#tunnel-offline-home');
    if (offline) { offline.classList.remove('d-none'); offline.textContent = 'status unavailable — is LaunchForge still running?'; }
    document.querySelector('#tunnel-status-home')?.classList.add('d-none');
  }
}

/* ── Dashboard values from the DB-backed APIs ──────────────────── */
async function loadDashboard() {
  lfApplyIdentity();
  try {
    const response = await fetchWithTimeout('/api/servers', {}, 15000);
    const servers = await response.json().catch(() => null);
    if (!response.ok || !Array.isArray(servers)) throw new Error(apiErrorMessage(servers, 'Could not load servers.'));
    const ready = servers.filter(s => (s.connection_status || s.status) === 'READY').length;
    serverReady = ready > 0;
    document.querySelector('#dash-server-total').textContent = servers.length;
    document.querySelector('#dash-server-ready').textContent =
      servers.length ? `${ready} ready to deploy` : 'Connect your first VPS';
    const list = document.querySelector('#dash-server-list');
    list.innerHTML = servers.length ? servers.slice(0, 4).map(s => {
      const status = s.connection_status || s.status || 'UNKNOWN';
      return `<div class="dash-server-row">
        <span class="dash-server-dot ${status === 'READY' ? 'is-ready' : ''}"></span>
        <div><strong>${escapeHtml(s.label || s.host)}</strong><small>${escapeHtml(s.host)}:${escapeHtml(s.ssh_port)}</small></div>
        <span class="badge-modern">${escapeHtml(status)}</span>
      </div>`;
    }).join('') : '<p class="dash-empty">No servers yet — connect a VPS to start deploying.</p>';
  } catch (error) {
    const list = document.querySelector('#dash-server-list');
    if (list) list.innerHTML = `<p class="dash-empty">${escapeHtml(error.message)}</p>`;
  }
  const jobId = sessionStorage.getItem('launchforge-deployment-job-id');
  if (!jobId) return;
  try {
    const response = await fetchWithTimeout(`/api/deployment-jobs/${encodeURIComponent(jobId)}`, {}, 20000);
    const job = await response.json().catch(() => ({}));
    if (!response.ok) return;
    document.querySelector('#dash-deployment-status').textContent = job.status || '—';
    document.querySelector('#dash-deployment-detail').textContent = `Job ${String(job.jobId || jobId).slice(0, 8)}…`;
    document.querySelector('#dash-plan-status').textContent =
      job.plan ? (job.plan.valid ? 'Valid plan' : 'Plan needs attention') : 'No plan yet';
    document.querySelector('#dash-plan-detail').textContent = job.plan
      ? `${job.plan.steps?.length || 0} operations · ${job.status === 'APPROVED' ? 'approved' : 'awaiting approval'}`
      : 'Compiled after analysis';
  } catch (_) { /* dashboard stays honest with placeholders */ }
  refreshIcons();
}

/* ── loadServers (original logic — preserved exactly, UI enhanced) ── */
let loadServersInFlight = false;
let loadServersLastErrorAt = 0;
let knownServerHosts = []; // from GET /api/servers, for the IP-history dropdown

/* ── Multi-project dashboard: verified-live deployed vs history ──
   Deployed = latest run succeeded on a connected server AND its URL
   just answered the health probe; only those cards get a green live
   link. Failed/stale attempts are history: status + reason, no link. */
async function loadProjects() {
  const list = document.querySelector('#project-list');
  const historyList = document.querySelector('#history-list');
  if (!list && !historyList) return;
  try {
    const res = await fetchWithTimeout('/api/projects?verify=true', {}, 30000);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(apiErrorMessage(data, 'Could not load projects.'));
    const deployed = Array.isArray(data.deployed) ? data.deployed : [];
    const history = Array.isArray(data.history) ? data.history : [];
    if (list) list.innerHTML = deployed.length ? deployed.map(pr => `
      <article class="server-card">
        <div class="server-name">${escapeHtml(pr.name)}</div>
        <div class="server-host">${escapeHtml(pr.repository_url || '')}</div>
        <div class="server-facts">
          <span class="fact-chip">Server · ${escapeHtml(pr.server_host || '—')}</span>
          <span class="fact-chip">Port · ${pr.port || '—'}</span>
          <span class="fact-chip">Health · ${pr.is_live ? 'Live ✓' : 'Not responding'}</span>
        </div>
        ${pr.is_live && pr.live_url ? `<div class="server-live-link"><span class="live-dot"></span><a href="${escapeHtml(pr.live_url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(pr.live_url)}</a></div>`
          : `<p class="dash-empty">${escapeHtml(pr.history_reason || 'Not verified live right now — no live link shown.')}</p>`}
        <div class="server-card-actions">
          ${['start','stop','restart','logs','health'].map(a =>
            `<button class="button button-ghost button-sm" type="button" data-project-action="${a}" data-project-id="${escapeHtml(pr.id)}"><span>${a[0].toUpperCase()+a.slice(1)}</span></button>`).join('')}
          <button class="button button-ghost button-sm server-action-danger" type="button" data-project-action="delete" data-project-id="${escapeHtml(pr.id)}"><span>Delete</span></button>
        </div>
      </article>`).join('')
      : '<p class="dash-empty">No verified live projects yet. Only a project you explicitly select and deploy appears here, after its live URL is verified.</p>';
    if (historyList) {
      historyList.innerHTML = history.length ? history.map(pr => `
        <article class="server-card is-history">
          <div class="server-name">${escapeHtml(pr.name)}</div>
          <div class="server-host">${escapeHtml(pr.repository_url || '')}</div>
          <div class="server-facts">
            <span class="fact-chip">Server · ${escapeHtml(pr.server_host || '—')}</span>
            <span class="fact-chip">Port · ${pr.port || '—'}</span>
            <span class="fact-chip">Status · ${escapeHtml(pr.status || '—')} — not live</span>
          </div>
          <p class="dash-empty">${escapeHtml(pr.history_reason || pr.reason || 'Not deployed.')}</p>
          <div class="server-card-actions">
            <button class="button button-ghost button-sm server-action-danger" type="button" data-history-delete="${escapeHtml(pr.run_id)}"><span>Delete entry</span></button>
          </div>
        </article>`).join('')
        : '<p class="dash-empty">No failed or stale deployment attempts.</p>';
    }
  } catch (e) {
    if (list) list.innerHTML = `<p class="dash-empty">Could not load projects: ${escapeHtml(e.message)}</p>`;
    if (historyList) historyList.innerHTML = `<p class="dash-empty">Could not load history: ${escapeHtml(e.message)}</p>`;
  }
}
document.querySelector('#projects-refresh')?.addEventListener('click', loadProjects);
document.querySelector('#history-clear-failed')?.addEventListener('click', async (event) => {
  if (!confirm('Delete all failed/blocked/cancelled history entries? Live projects are not touched.')) return;
  const btn = event.currentTarget; btn.disabled = true;
  try {
    const res = await fetchWithTimeout('/api/projects/history/clear-failed',
      { method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify({confirm: true}) }, 30000);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(apiErrorMessage(data, 'Could not clear history.'));
    showToast(`Cleared ${data.deleted || 0} failed history entr${data.deleted === 1 ? 'y' : 'ies'}`, 'trash-2');
    loadProjects();
  } catch (e) { alert(e.message); } finally { btn.disabled = false; }
});
document.addEventListener('click', async (event) => {
  const historyBtn = event.target.closest('[data-history-delete]');
  if (historyBtn) {
    if (!confirm('Delete this history entry? Nothing on any server is touched.')) return;
    historyBtn.disabled = true;
    try {
      const res = await fetchWithTimeout(
        `/api/projects/history/${encodeURIComponent(historyBtn.dataset.historyDelete)}/delete`,
        { method: 'POST', headers: {'Content-Type':'application/json'},
          body: JSON.stringify({confirm: true}) }, 30000);
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(apiErrorMessage(data, 'Could not delete history entry.'));
      loadProjects();
    } catch (e) { alert(e.message); } finally { historyBtn.disabled = false; }
    return;
  }
  const btn = event.target.closest('[data-project-action]');
  if (!btn) return;
  const action = btn.dataset.projectAction, id = btn.dataset.projectId;
  if (action === 'delete' && !confirm('Delete ONLY this project? Other projects on the server are not touched.')) return;
  btn.disabled = true;
  try {
    const res = await fetchWithTimeout(`/api/projects/${encodeURIComponent(id)}/${action}`,
      { method: 'POST', headers: {'Content-Type':'application/json'},
        body: JSON.stringify(action === 'delete' ? {confirm: true} : {}) }, 120000);
    const data = await res.json().catch(() => ({}));
    const out = document.querySelector('#project-output');
    if (out) { out.classList.remove('d-none');
      out.textContent = data.output || data.detail || (data.healthy !== undefined ? `Health: ${data.healthy ? 'OK' : 'not responding'} ${data.url || ''}` : JSON.stringify(data)); }
    loadProjects();
  } catch (e) { alert(e.message); } finally { btn.disabled = false; }
});

async function loadServers() {
  if (loadServersInFlight) return; // 10s interval must not stack requests
  loadServersInFlight = true;
  try {
  // Update tunnel link in servers page header
  try {
    const statusRes = await fetchWithTimeout('/api/tunnel', {}, 10000);
    if (statusRes.ok) {
      const info = tunnelInfoFrom(await statusRes.json());
      renderTunnelHeader(info,
        document.querySelector('#tunnel-status'),
        document.querySelector('#tunnel-offline'));
      applyBootstrapTunnelInfo(info);
    }
  } catch (err) {
    console.error('Error fetching tunnel status:', err);
  }

  const response = await fetchWithTimeout('/api/servers', {}, 15000);
  const servers  = await response.json().catch(() => null);
  if (!response.ok || !Array.isArray(servers)) {
    throw new Error(apiErrorMessage(servers, 'Could not load your servers.'));
  }
  serverReady = servers.some(s => (s.connection_status || s.status) === 'READY');
  document.querySelector('#continue-to-repository').disabled = !serverReady;
  syncBootstrapWithServers(servers);
  // Registered hosts feed the IP-history dropdown (host strings only).
  knownServerHosts = servers.map(s => String(s.host || '').trim()).filter(Boolean);
  populateDeployServers(servers);
  // Same host:port registered more than once — flag it so the user can
  // remove the extra card themselves; nothing is deleted automatically.
  const hostCounts = {};
  servers.forEach(s => {
    const key = `${String(s.host || '').trim().toLowerCase()}:${s.ssh_port}`;
    hostCounts[key] = (hostCounts[key] || 0) + 1;
  });

  const countBadge = document.querySelector('#server-count');
  if (countBadge) countBadge.textContent = servers.length || '0';
  const readyCount = servers.filter(s => (s.connection_status || s.status) === 'READY').length;
  const fleetTotal = document.querySelector('#fleet-total');
  const fleetReady = document.querySelector('#fleet-ready');
  if (fleetTotal) fleetTotal.textContent = servers.length;
  if (fleetReady) fleetReady.textContent = readyCount;

  document.querySelector('#server-list').innerHTML = servers.length
    ? servers.map(s => {
        // The backend reports DISCONNECTED for servers that stopped communicating.
        const status  = s.connection_status || s.status;
        const ready   = status === 'READY';
        const offline = status === 'DISCONNECTED';
        const facts   = s.facts || {};
        const lastSeen = s.last_seen_at || s.created_at;
        return `
          <article class="server-card">
            <div class="server-card-top">
              <div>
                <div class="server-name">${escapeHtml(s.label)}</div>
                <div class="server-host">${escapeHtml(s.host)}:${s.ssh_port}</div>
              </div>
              ${ready ? `<button class="status-chip ready server-ready-action" type="button" data-route="deploy" aria-label="Continue to repository with ${escapeHtml(s.label)}">` : `<span class="status-chip ${offline ? 'offline' : 'waiting'}">`}
                ${ready ? '<span class="live-dot"></span>' : ''}
                ${escapeHtml(status)}
              ${ready ? '<i data-lucide="arrow-right"></i></button>' : '</span>'}
            </div>
            <div class="server-facts">
              <span class="fact-chip">Provider · ${escapeHtml(s.provider_label || 'Other / BYO VPS')}</span>
              <span class="fact-chip">SSH port · ${s.ssh_port}</span>
              ${(facts.city || facts.country) ? `<span class="fact-chip">Location · ${escapeHtml([facts.city, facts.country].filter(Boolean).join(', '))}</span>` : ''}
              ${facts.asn ? `<span class="fact-chip">ASN · AS${escapeHtml(facts.asn)}</span>` : ''}
              <span class="fact-chip">OS · ${escapeHtml(facts.os || '—')}</span>
              <span class="fact-chip">RAM · ${facts.ram_mb ? `${facts.ram_mb} MB` : '—'}</span>
              <span class="fact-chip">CPU · —</span>
              <span class="fact-chip">Disk · ${facts.disk_gb ? `${facts.disk_gb} GB` : '—'}</span>
              <span class="fact-chip">Latency · —</span>
            </div>
            <div class="server-host" style="margin-top:12px;">
              Last heartbeat · ${lastSeen ? relativeTime(lastSeen) : 'Not yet reported'}${s.created_at ? ` · Registered ${relativeTime(s.created_at)}` : ''}
            </div>
            ${hostCounts[`${String(s.host || '').trim().toLowerCase()}:${s.ssh_port}`] > 1
              ? `<div class="server-duplicate-note"><i data-lucide="copy"></i><span>Duplicate registration — this host is registered more than once. Reconnect the one you want to keep, then Remove the extra.</span></div>` : ''}
            ${s.live_url ? `<div class="server-live-link"><span class="live-dot"></span><a href="${escapeHtml(s.live_url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(s.live_url)}</a></div>` : ''}
            <div class="server-card-actions">
              ${ready ? `<button class="button button-ghost button-sm" type="button" data-server-action="disconnect" data-server-id="${s.id}"><i data-lucide="unplug"></i><span>Disconnect</span></button>` : ''}
              <button class="button button-ghost button-sm" type="button" data-server-action="reconnect" data-server-id="${s.id}" data-server-status="${escapeHtml(status)}" title="Issue a fresh bootstrap command for this server"><i data-lucide="plug-zap"></i><span>Reconnect</span></button>
              <button class="button button-ghost button-sm server-action-danger" type="button" data-server-action="remove" data-server-id="${s.id}"><i data-lucide="trash-2"></i><span>Remove</span></button>
            </div>
          </article>`;
      }).join('')
    : `<div class="empty-state" style="grid-column:1/-1">
         <i data-lucide="server-off"></i>
         <strong>No servers connected yet</strong>
         <p>Register a VPS on the left to see its health and resources here.</p>
       </div>`;

  refreshIcons();
  loadProjects();
  } catch (error) {
    console.error('Could not load servers:', error);
    const list = document.querySelector('#server-list');
    if (list && !list.querySelector('.server-card')) {
      list.innerHTML = `<div class="empty-state" style="grid-column:1/-1">
         <i data-lucide="server-off"></i>
         <strong>Could not load servers</strong>
         <p>${escapeHtml(error.message)} Retrying automatically every 10 seconds.</p>
       </div>`;
      refreshIcons();
    }
    if (Date.now() - loadServersLastErrorAt > 60000) {
      loadServersLastErrorAt = Date.now();
      showToast(error.message, 'circle-alert');
    }
  } finally {
    loadServersInFlight = false;
  }
}

/* ── Server card actions (remove / disconnect / reconnect) ───── */
const SERVER_ACTIONS = {
  remove: {
    method:  'DELETE',
    path:    id => `/api/servers/${encodeURIComponent(id)}`,
    toast:   'Server removed',
    icon:    'trash-2',
    confirm: label => `Remove ${label}? This deletes only this server registration.`,
  },
  disconnect: {
    method: 'POST',
    path:   id => `/api/servers/${encodeURIComponent(id)}/disconnect`,
    toast:  'Server disconnected',
    icon:   'unplug',
  },
  reconnect: {
    method: 'POST',
    path:   id => `/api/servers/${encodeURIComponent(id)}/reconnect`,
    toast:  'New bootstrap command generated',
    icon:   'plug-zap',
  },
};

document.querySelector('#server-list').addEventListener('click', async event => {
  const button = event.target.closest('[data-server-action]');
  if (!button) return;
  const action = SERVER_ACTIONS[button.dataset.serverAction];
  if (!action) return;

  const label = button.closest('.server-card')?.querySelector('.server-name')?.textContent.trim() || 'this server';
  if (action.confirm && !window.confirm(action.confirm(label))) return;
  // Reconnecting a READY server re-bootstraps it: it leaves READY until
  // the new command runs, so confirm first. AWAITING_BOOTSTRAP /
  // DISCONNECTED reconnects (the common recovery path) go straight through.
  if (button.dataset.serverAction === 'reconnect' && button.dataset.serverStatus === 'READY' &&
      !window.confirm(`Reconnect ${label}? It is currently READY; reconnecting issues a new bootstrap command and it will need that command run on the VPS before it is READY again.`)) return;

  const loadingText = { reconnect: 'Reconnecting…', disconnect: 'Disconnecting…', remove: 'Removing…' }[button.dataset.serverAction];
  setButtonLoading(button, loadingText || 'Working…', true);
  try {
    const response = await fetchWithTimeout(action.path(button.dataset.serverId), { method: action.method }, 75000,
      button.dataset.serverAction === 'reconnect'
        ? 'Reconnecting restarts the tunnel, which can take a while. Check LaunchForge is still running, then retry.' : '');
    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(apiErrorMessage(error, 'That server action could not be completed.'));
    }
    // Reconnecting reissues a bootstrap token, so show the onboarding
    // panel with the NEW command, copy button and expiry countdown.
    if (button.dataset.serverAction === 'reconnect') {
      const server = await response.json().catch(() => ({}));
      if (!server.bootstrap_command) {
        throw new Error('LaunchForge did not return a new bootstrap command. Try Reconnect again.');
      }
      showOnboarding(server);
    }
    showToast(action.toast, action.icon);
    await loadServers();
  } catch (error) {
    showToast(error.message, 'circle-alert', 9000);
    setButtonLoading(button, loadingText || 'Working…', false);
  }
});

/* ── ensurePublicUrl (original — untouched) ─────────────────── */
async function ensurePublicUrl() {
  // Backend tries Pinggy, then localhost.run, then Cloudflare/localtunnel,
  // each time-bounded; allow enough time for the whole fallback chain.
  const response = await fetchWithTimeout('/api/tunnel', { method: 'POST' }, 75000,
    'Check your internet connection and that your firewall/antivirus allows ssh.exe (Windows OpenSSH Client), then retry.');
  if (!response.ok) {
    const error = await response.json().catch(() => ({}));
    throw new Error(errorDetailText(error,
      'Could not establish a public tunnel. Check your internet connection and that your firewall/antivirus allows ssh.exe (Windows OpenSSH Client), then retry.'));
  }
  return response.json();
}

/* ── Tunnel start/stop controls (POST/DELETE /api/tunnel) ─────
   The endpoints existed with no UI. Restart verifies/restarts the
   tunnel; Stop takes it down (any shown bootstrap command then
   points at a dead URL, which the bootstrap polling already flags
   with the regenerate alert). */
async function refreshTunnelHeader() {
  const response = await fetchWithTimeout('/api/tunnel', {}, 10000);
  if (!response.ok) return;
  const info = tunnelInfoFrom(await response.json());
  renderTunnelHeader(info,
    document.querySelector('#tunnel-status'),
    document.querySelector('#tunnel-offline'));
  applyBootstrapTunnelInfo(info);
}
document.querySelector('#tunnel-restart')?.addEventListener('click', async event => {
  const button = event.currentTarget;
  setButtonLoading(button, 'Restarting…', true);
  try {
    await ensurePublicUrl();
    await refreshTunnelHeader();
    showToast('Public tunnel is live', 'radio');
  } catch (error) {
    showToast(error.message, 'circle-alert', 10000);
  } finally {
    setButtonLoading(button, 'Restart', false);
  }
});
document.querySelector('#tunnel-stop')?.addEventListener('click', async event => {
  if (!window.confirm('Stop the public tunnel? Your VPS will not be able to reach LaunchForge (bootstrap commands will stop working) until you restart it.')) return;
  const button = event.currentTarget;
  setButtonLoading(button, 'Stopping…', true);
  try {
    const response = await fetchWithTimeout('/api/tunnel', { method: 'DELETE' }, 30000);
    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(apiErrorMessage(error, 'Could not stop the tunnel.'));
    }
    await refreshTunnelHeader().catch(() => {});
    showToast('Public tunnel stopped', 'power');
  } catch (error) {
    showToast(error.message, 'circle-alert', 9000);
  } finally {
    setButtonLoading(button, 'Stop', false);
  }
});

/* ── Server form (original logic — preserved exactly) ─────── */
const form      = document.querySelector('#server-form');
const onboarding = document.querySelector('#onboarding');
/* ── Provider auto-detection ───────────────────────────────────
   The host address is fingerprinted as the user types; the result is
   advisory only — submit never waits on it and sends no provider field
   (the backend auto-detects). The wrapped fetch above adds the admin
   Authorization header exactly as for every other /api/ call. */
const PROVIDER_LABELS = {
  aws: 'AWS', amazon: 'AWS', digitalocean: 'DigitalOcean',
  oracle_cloud: 'Oracle Cloud', oracle: 'Oracle Cloud',
  hostinger: 'Hostinger', byo_vps: 'Generic VPS', generic: 'Generic VPS',
};
function providerLabelFrom(data) {
  if (!data || typeof data !== 'object') return '';
  const label = data.provider_label || data.label || data.detected_provider_label ||
    data.resolved_provider_label || data.provider_name;
  if (label) return String(label);
  const key = String(data.resolved_provider || data.detected_provider || data.provider || '').toLowerCase();
  return PROVIDER_LABELS[key] || (key && key !== 'unknown' ? key : '');
}
const hostInput = document.querySelector('#srv-host');
const detectionCard = document.querySelector('#provider-detection');
let detectionTimer = null;
let detectionSeq = 0;
let detectionAbort = null;

function renderDetection(state, status, label, detail) {
  if (!detectionCard) return;
  detectionCard.className = `provider-detection is-${state}`;
  document.querySelector('#provider-detection-status').textContent = status;
  document.querySelector('#provider-detection-label').textContent = label;
  document.querySelector('#provider-detection-detail').textContent = detail;
}
function renderGenericDetection(detail) {
  renderDetection('generic', 'Auto-detected',
    'Generic VPS — connects via bootstrap command',
    detail || 'No known cloud fingerprint for this host. That is fine: the one-time bootstrap command connects any VPS.');
}
function resetDetection() {
  detectionSeq += 1;
  clearTimeout(detectionTimer);
  if (detectionAbort) detectionAbort.abort();
  renderDetection('idle', 'Provider auto-detection ready',
    'Enter a host to identify its cloud',
    'AWS, DigitalOcean, Oracle, Hostinger and generic VPS hosts are recognised from the address alone.');
}
async function detectProvider(host, seq) {
  renderDetection('scanning', 'Scanning host fingerprint…',
    'Identifying provider', `Resolving ${host} and matching its network against known clouds.`);
  if (detectionAbort) detectionAbort.abort();
  detectionAbort = typeof AbortController !== 'undefined' ? new AbortController() : null;
  try {
    const response = await fetchWithTimeout('/api/servers/detect-provider', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ host }),
      signal: detectionAbort ? detectionAbort.signal : undefined,
    }, 12000);
    if (seq !== detectionSeq) return;
    if (!response.ok) { renderGenericDetection(); return; }
    const data = await response.json().catch(() => ({}));
    if (seq !== detectionSeq) return;
    const key = String(data.resolved_provider || data.detected_provider || data.provider || '').toLowerCase();
    const isPrivate = data.is_private || data.private || data.scope === 'private';
    if (isPrivate || !key || ['unknown', 'generic', 'byo_vps'].includes(key)) {
      const place = [data.city, data.country].filter(Boolean).join(', ');
      renderGenericDetection(place ? `${place} · connects via the one-time bootstrap command.` : '');
      return;
    }
    const place = [data.city, data.country].filter(Boolean).join(', ');
    const network = [data.asn ? `ASN ${data.asn}` : '', data.isp || data.org || data.organization || '']
      .filter(Boolean).join(' · ');
    renderDetection('detected', 'Provider auto-detected',
      providerLabelFrom(data) || 'Cloud provider',
      [place, network, 'Connects via bootstrap command — no provider selection needed.']
        .filter(Boolean).join(' · '));
  } catch (error) {
    if (seq !== detectionSeq) return;
    if (error.name === 'AbortError' && seq !== detectionSeq) return;
    renderGenericDetection(); /* detection failure/timeout must never block submit or spin forever */
  }
}
if (hostInput) {
  const scheduleDetection = () => {
    const host = hostInput.value.trim();
    clearTimeout(detectionTimer);
    if (!host) { resetDetection(); return; }
    if (host.length < 3) return;
    const seq = ++detectionSeq;
    detectionTimer = setTimeout(() => detectProvider(host, seq), 600);
  };
  hostInput.addEventListener('input', scheduleDetection);
  hostInput.addEventListener('paste', () => setTimeout(scheduleDetection, 0));
}

/* ── Host/IP history dropdown ──────────────────────────────────
   Clicking/focusing the host field lists previously entered hosts:
   localStorage history (saved on successful connect, most recent
   first, host strings only — never tokens) merged with hosts from
   GET /api/servers, deduped. Selecting fills the field and fires
   'input' so provider detection runs. Arrow keys + Enter/Escape. */
const HOST_HISTORY_KEY = 'launchforge-host-history';
const hostHistoryBox = document.querySelector('#host-history');
let hostHistoryActive = -1;
let hostHistoryItems = [];

function savedHostHistory() {
  try {
    const parsed = JSON.parse(localStorage.getItem(HOST_HISTORY_KEY) || '[]');
    return Array.isArray(parsed) ? parsed.filter(h => typeof h === 'string' && h.trim()) : [];
  } catch (_) { return []; }
}
function rememberHost(host) {
  const value = String(host || '').trim();
  if (!value) return;
  const next = [value, ...savedHostHistory().filter(h => h.toLowerCase() !== value.toLowerCase())].slice(0, 10);
  try { localStorage.setItem(HOST_HISTORY_KEY, JSON.stringify(next)); } catch (_) { /* storage unavailable */ }
}
function hostHistoryEntries() {
  const seen = new Set();
  const entries = [];
  [...savedHostHistory(), ...knownServerHosts].forEach(host => {
    const key = host.trim().toLowerCase();
    if (!key || seen.has(key)) return;
    seen.add(key);
    entries.push(host.trim());
  });
  return entries.slice(0, 10);
}
function closeHostHistory() {
  if (!hostHistoryBox) return;
  hostHistoryBox.classList.add('d-none');
  hostHistoryActive = -1;
  hostHistoryItems = [];
  hostInput?.setAttribute('aria-expanded', 'false');
  hostInput?.removeAttribute('aria-activedescendant');
}
function renderHostHistory() {
  if (!hostInput || !hostHistoryBox) return;
  const typed = hostInput.value.trim().toLowerCase();
  const all = hostHistoryEntries();
  hostHistoryItems = typed
    ? all.filter(h => h.toLowerCase().includes(typed) && h.toLowerCase() !== typed)
    : all;
  if (!hostHistoryItems.length) { closeHostHistory(); return; }
  hostHistoryActive = Math.min(hostHistoryActive, hostHistoryItems.length - 1);
  hostHistoryBox.innerHTML =
    hostHistoryItems.map((host, index) => `
      <button class="host-history-item${index === hostHistoryActive ? ' is-active' : ''}" type="button"
              role="option" id="host-history-item-${index}" aria-selected="${index === hostHistoryActive}"
              data-host-history="${escapeHtml(host)}">
        <i data-lucide="history"></i><span>${escapeHtml(host)}</span>
      </button>`).join('') +
    (savedHostHistory().length
      ? `<button class="host-history-clear" type="button" data-host-history-clear
                 title="Forget hosts saved in this browser (registered servers still appear)">
           <i data-lucide="trash-2"></i><span>Clear saved history</span>
         </button>` : '');
  hostHistoryBox.classList.remove('d-none');
  hostInput.setAttribute('aria-expanded', 'true');
  if (hostHistoryActive >= 0) hostInput.setAttribute('aria-activedescendant', `host-history-item-${hostHistoryActive}`);
  else hostInput.removeAttribute('aria-activedescendant');
  refreshIcons();
}
let hostHistoryPicking = false;
function pickHostHistory(host) {
  if (!hostInput) return;
  hostInput.value = host;
  closeHostHistory();
  hostInput.focus();
  // Reuse the typing path so provider detection runs for the picked
  // host, without the history dropdown immediately reopening.
  hostHistoryPicking = true;
  hostInput.dispatchEvent(new Event('input', { bubbles: true }));
  hostHistoryPicking = false;
  closeHostHistory();
}
if (hostInput && hostHistoryBox) {
  hostInput.addEventListener('focus', renderHostHistory);
  hostInput.addEventListener('click', renderHostHistory);
  hostInput.addEventListener('input', () => {
    if (!hostHistoryPicking && document.activeElement === hostInput) renderHostHistory();
  });
  hostInput.addEventListener('keydown', event => {
    const open = !hostHistoryBox.classList.contains('d-none');
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      if (!open) { renderHostHistory(); return; }
      const delta = event.key === 'ArrowDown' ? 1 : -1;
      hostHistoryActive = hostHistoryItems.length
        ? (hostHistoryActive + delta + hostHistoryItems.length) % hostHistoryItems.length : -1;
      renderHostHistory();
    } else if (event.key === 'Enter' && open && hostHistoryActive >= 0) {
      event.preventDefault();
      pickHostHistory(hostHistoryItems[hostHistoryActive]);
    } else if (event.key === 'Escape' && open) {
      event.preventDefault();
      closeHostHistory();
    }
  });
  // mousedown (not click) so picking wins over the input losing focus.
  hostHistoryBox.addEventListener('mousedown', event => {
    const clear = event.target.closest('[data-host-history-clear]');
    if (clear) {
      event.preventDefault();
      try { localStorage.removeItem(HOST_HISTORY_KEY); } catch (_) { /* ignore */ }
      hostHistoryActive = -1;
      renderHostHistory();
      hostInput.focus();
      return;
    }
    const item = event.target.closest('[data-host-history]');
    if (!item) return;
    event.preventDefault();
    pickHostHistory(item.dataset.hostHistory);
  });
  document.addEventListener('mousedown', event => {
    if (!event.target.closest('.input-with-icon')?.contains(hostInput)) closeHostHistory();
  });
  hostInput.addEventListener('blur', () => setTimeout(closeHostHistory, 120));
}

/* Shared by registration, reconnect and regenerate so all three
   render the same panel and restart tunnel polling + countdown. */
function showOnboarding(server) {
  serverReady = false;
  document.querySelector('#continue-to-repository').disabled = true;
  document.querySelector('#bootstrap-command').textContent = server.bootstrap_command || '';

  const issuedAt = Date.now();
  const info = tunnelInfoFromBootstrap(server);
  bootstrapState.generation += 1;
  bootstrapState.serverId = server.id || sessionStorage.getItem('launchforge-connected-server-id');
  bootstrapState.awaiting = true;
  bootstrapState.commandUrl = info.url || server.public_url || '';
  bootstrapState.expiresAt = bootstrapExpiryFrom(server, issuedAt);
  bootstrapState.expired = false;
  bootstrapState.stale = null;
  bootstrapState.statusUnavailable = false;
  bootstrapState.pollFailures = 0;
  bootstrapState.regenerating = false;

  const publicUrl = document.querySelector('#public-url');
  if (bootstrapState.commandUrl) {
    publicUrl.href = bootstrapState.commandUrl;
    publicUrl.textContent = bootstrapState.commandUrl;
  } else {
    publicUrl.removeAttribute('href');
    publicUrl.textContent = '—';
  }
  const feedback = document.querySelector('#bootstrap-copy-feedback');
  if (feedback) feedback.textContent = '';
  document.querySelectorAll('.bootstrap-regenerate').forEach(button => {
    button.disabled = false;
    const label = button.querySelector('span');
    if (label) label.textContent = button.dataset.defaultText || 'Regenerate command';
    button.classList.remove('is-loading');
  });

  onboarding.classList.remove('d-none');
  if (server.id) sessionStorage.setItem('launchforge-connected-server-id', server.id);
  document.querySelector('#empty-state').classList.add('d-none');

  /* A URL in the payload is not proof it answers: only claim live
     when the payload carries a liveness signal, else check now. */
  if (info.hasSignal) applyBootstrapTunnelInfo(info);
  else {
    renderBootstrapTunnel({ ...info, state: 'checking' },
      [info.provider, info.url, 'verifying this tunnel answers…'].filter(Boolean).join(' · '));
    renderBootstrapAlert();
  }
  renderBootstrapExpiry();
  stopBootstrapWatch();
  bootstrapState.countdownTimer = setInterval(renderBootstrapExpiry, 1000);
  pollBootstrapTunnel(bootstrapState.generation);
  refreshIcons();
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  onboarding.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'start' });
}

/* Regenerate is always available while awaiting bootstrap: it hits
   the existing reconnect endpoint, which restarts/repairs the
   tunnel if needed and reissues the token + command. */
async function regenerateBootstrapCommand(clickedButton) {
  const serverId = bootstrapState.serverId ||
    sessionStorage.getItem('launchforge-connected-server-id');
  if (!serverId || bootstrapState.regenerating) return;
  bootstrapState.regenerating = true;
  document.querySelectorAll('.bootstrap-regenerate').forEach(button => {
    button.disabled = true;
    if (button === clickedButton) setButtonLoading(button, 'Regenerating…', true);
  });
  try {
    const response = await fetchWithTimeout(
      `/api/servers/${encodeURIComponent(serverId)}/reconnect`, { method: 'POST' }, 75000,
      'Regenerating restarts the tunnel, which can take a while. Check LaunchForge is still running, then retry.');
    const server = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(apiErrorMessage(server, 'Could not regenerate the bootstrap command.'));
    }
    if (!server.bootstrap_command) {
      throw new Error('LaunchForge did not return a new bootstrap command. Try regenerating again.');
    }
    showOnboarding(server);
    showToast('New bootstrap command generated — run this one on your VPS', 'refresh-cw');
    await loadServers();
  } catch (error) {
    bootstrapState.regenerating = false;
    document.querySelectorAll('.bootstrap-regenerate').forEach(button => {
      button.disabled = !bootstrapState.awaiting;
      if (button === clickedButton) setButtonLoading(button, 'Regenerate command', false);
    });
    showToast(error.message, 'circle-alert', 10000);
  }
}

document.querySelectorAll('.bootstrap-regenerate').forEach(button => {
  button.dataset.defaultText = 'Regenerate command';
  button.addEventListener('click', () => regenerateBootstrapCommand(button));
});

form.addEventListener('submit', async event => {
  event.preventDefault();
  const button = form.querySelector('button');
  button.dataset.defaultText = 'Connect server';
  setButtonLoading(button, 'Starting secure tunnel…', true);

  try {
    await ensurePublicUrl();
    setButtonLoading(button, 'Connecting…', true);
    const data = Object.fromEntries(new FormData(form));
    delete data.provider; /* backend auto-detects the provider from the host */
    data.ssh_port = Number(data.ssh_port);

    const response = await fetchWithTimeout('/api/servers', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify(data),
    }, 45000);
    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(apiErrorMessage(error, 'Could not register server'));
    }
    const server = await response.json();

    rememberHost(data.host); // host string only, for the history dropdown
    closeHostHistory();
    showOnboarding(server);
    form.reset();
    resetDetection();
    const detectedLabel = providerLabelFrom(server);
    // If the backend deduped this host onto an existing registration,
    // say so plainly instead of implying a second server was created.
    const reused = server.reused || server.deduped || server.already_registered || server.existing_server;
    showToast(reused
      ? 'That host was already registered — reusing the existing server with a fresh bootstrap command'
      : server.provider_status === 'VERIFIED' && detectedLabel
        ? `✓ ${detectedLabel} verified`
        : detectedLabel ? `Server connected · ${detectedLabel}` : 'Server connected', 'shield-check', reused ? 9000 : undefined);
    await loadServers();
  } catch (error) {
    showToast(error.message, 'circle-alert', 10000);
  } finally {
    setButtonLoading(button, 'Connect server', false);
  }
});

/* ── Copy buttons ──────────────────────────────────────────────
   Clipboard API first, textarea fallback (it is unavailable in
   some non-secure contexts), and a stale/expired bootstrap
   command is never copied as if it were still valid. */
function setButtonIcon(button, name) {
  const old = button.querySelector('svg, i');
  const icon = document.createElement('i');
  icon.setAttribute('data-lucide', name);
  if (old) old.replaceWith(icon); else button.prepend(icon);
  refreshIcons();
}

async function copyTextToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (_) { /* fall through to the legacy path */ }
  const area = document.createElement('textarea');
  area.value = text;
  area.setAttribute('readonly', '');
  area.style.position = 'fixed';
  area.style.opacity = '0';
  document.body.appendChild(area);
  area.select();
  let copied = false;
  try { copied = document.execCommand('copy'); } catch (_) { copied = false; }
  area.remove();
  return copied;
}

document.querySelectorAll('.copy').forEach(button => {
  button.addEventListener('click', async () => {
    const target = document.querySelector(`#${button.dataset.copy}`);
    if (!target) return;
    const feedback = button.id === 'bootstrap-copy'
      ? document.querySelector('#bootstrap-copy-feedback') : null;
    if (button.id === 'bootstrap-copy' && (bootstrapState.expired || bootstrapState.stale)) {
      const message = bootstrapState.expired
        ? 'That command has expired — regenerate it first.'
        : 'That command points at a dead tunnel — regenerate it first.';
      if (feedback) feedback.textContent = message;
      showToast(message, 'triangle-alert');
      return;
    }
    if (!await copyTextToClipboard(target.textContent)) {
      if (feedback) feedback.textContent = 'Copy failed — select the command and copy it manually (Ctrl+C).';
      showToast('Copy failed — select the text and copy it manually (Ctrl+C).', 'circle-alert');
      return;
    }
    showToast('Copied to clipboard', 'copy-check');
    if (feedback) feedback.textContent = 'Copied — paste it on your VPS and run it before the timer ends.';
    button.classList.add('copy-success');
    const label = button.querySelector('span');
    if (label && !button.dataset.defaultText) button.dataset.defaultText = label.textContent;
    if (label) label.textContent = 'Copied!';
    setButtonIcon(button, 'check');
    clearTimeout(button._copyFeedbackTimer);
    button._copyFeedbackTimer = setTimeout(() => {
      button.classList.remove('copy-success');
      if (label) label.textContent = button.dataset.defaultText || 'Copy command';
      setButtonIcon(button, 'copy');
    }, 1800);
  });
});

/* ═══════════════════════════════════════════════════════════════
   DEPLOY PAGE — Repository validation & deployment
   (Original logic — preserved exactly)
═══════════════════════════════════════════════════════════════ */
/* ── Deployment selection: repo + branch + auto-selected READY server ── */
let deployServers = [];
let repositoryMetadata = null;
function populateDeployServers(servers) {
  deployServers = Array.isArray(servers) ? servers : [];
  const select = document.querySelector('#deploy-server');
  if (!select) return;
  const current = select.value;
  select.innerHTML = '<option value="">Select a connected server…</option>' +
    deployServers.map(s => {
      const status = s.connection_status || s.status;
      const ready = status === 'READY';
      return `<option value="${escapeHtml(s.id)}" ${ready ? '' : 'disabled'}>${escapeHtml(s.label || s.host)} · ${escapeHtml(s.host)} · ${escapeHtml(status)}${ready ? '' : ' (not connected)'}</option>`;
    }).join('');
  if (current && deployServers.some(s => s.id === current)) select.value = current;
  if (!select.value) {
    const ready = deployServers.find(s => (s.connection_status || s.status) === 'READY');
    if (ready) select.value = ready.id;
  }
  updateSelectionSummary();
}
function selectedDeployment() {
  const serverId = document.querySelector('#deploy-server')?.value || '';
  const server = deployServers.find(s => s.id === serverId) || null;
  return {
    repository: repositoryMetadata,
    branch: (document.querySelector('#deploy-branch')?.value || '').trim(),
    server,
    confirmed: true, /* Deploy click is the explicit confirmation */
  };
}
function updateSelectionSummary() {
  const box = document.querySelector('#selection-summary');
  if (!box) return;
  const sel = selectedDeployment();
  if (!sel.repository?.url) { box.textContent = ''; return; }
  box.textContent = sel.server
    ? `Deploying ${sel.repository.owner}/${sel.repository.repo} (${sel.branch || sel.repository.default_branch || 'default branch'}) to ${sel.server.label || sel.server.host} (${sel.server.host}). Only this repository will be deployed.`
    : 'Connect a server first — it will be selected automatically when READY.';
}
['#deploy-branch', '#deploy-server'].forEach(sel =>
  document.querySelector(sel)?.addEventListener('change', updateSelectionSummary));
document.querySelector('#deploy-branch')?.addEventListener('input', updateSelectionSummary);

const repositoryForm  = document.querySelector('#repository-form');
const repositoryCard  = document.querySelector('#repository-card');
const repositoryError = document.querySelector('#repository-error');

function repositoryUrlLooksValid(value) {
  return (
    /^https:\/\/github\.com\/[A-Za-z0-9][A-Za-z0-9_.-]{0,38}\/[A-Za-z0-9_.-]{1,100}(?:\.git)?\/?$/.test(value.trim()) ||
    /^git@github\.com:[A-Za-z0-9][A-Za-z0-9_.-]{0,38}\/[A-Za-z0-9_.-]{1,100}(?:\.git)?$/.test(value.trim()) ||
    /^ssh:\/\/git@github\.com\/[A-Za-z0-9][A-Za-z0-9_.-]{0,38}\/[A-Za-z0-9_.-]{1,100}(?:\.git)?\/?$/.test(value.trim())
  );
}

repositoryForm.addEventListener('submit', async event => {
  event.preventDefault();
  const button = repositoryForm.querySelector('button');
  const value  = repositoryForm.repository_url.value.trim();

  button.dataset.defaultText = 'Validate repository';
  repositoryError.classList.add('d-none');
  repositoryError.querySelector('.alert-retry').classList.add('d-none');
  repositoryCard.classList.add('d-none');
  wizardMaxStep = 1; goWizardStep(1);
  document.querySelector('#deployment-selection').classList.add('d-none');
  document.querySelector('#deployment-result').classList.add('d-none');
  document.querySelector('#repository-loading').classList.add('d-none');
  repositoryMetadata = null;
  setButtonLoading(button, 'Checking…', true);

  try {
    if (!repositoryUrlLooksValid(value)) {
      throw new Error('Enter a valid GitHub HTTPS or SSH repository URL.');
    }

    document.querySelector('#repository-loading').classList.remove('d-none');

    const response = await fetchWithRateLimitRetry('/api/repositories/metadata', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ repository_url: value }),
    }, 120000, left => {
      repositoryError.querySelector('.alert-message').textContent =
        `GitHub API rate limit reached. Doctor is waiting for the quota reset and will retry automatically in ${left}s — no action needed.`;
      repositoryError.classList.remove('d-none');
    });
    repositoryError.classList.add('d-none');
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(apiErrorMessage(data, 'Could not fetch repository metadata.'));

    repositoryMetadata = data;
    document.querySelector('#continue-to-repository')?.classList.remove('d-none');

    // Populate repository card (original logic)
    const avatarEl = document.querySelector('#repo-avatar');
    /* Initials tile instead of a remote avatar: fully offline-capable. */
    avatarEl.style.backgroundImage = '';
    avatarEl.textContent = String(data.owner || '?').charAt(0).toUpperCase();
    avatarEl.classList.add('repo-avatar-initial');

    document.querySelector('#repository-owner').textContent      = data.owner || 'Unknown owner';
    document.querySelector('#repository-name').textContent       = `${data.owner}/${data.repo}`;
    document.querySelector('#repository-visibility').textContent = data.visibility;
    document.querySelector('#repository-description').textContent =
      data.description || 'No repository description provided.';

    const forks  = data.forks ?? '—';
    const size   = data.size ? `${data.size} KB` : '—';
    const branch = data.default_branch || '—';

    document.querySelector('#repository-details').innerHTML = `
      <span><i data-lucide="code-2"></i>${escapeHtml(data.language || 'Unknown')}</span>
      <span><i data-lucide="star"></i>${Number(data.stars || 0).toLocaleString()} stars</span>
      <span><i data-lucide="git-fork"></i>${escapeHtml(forks)} forks</span>
      <span><i data-lucide="git-branch"></i>${escapeHtml(branch)}</span>
      <span><i data-lucide="database"></i>${escapeHtml(size)}</span>
      <span><i data-lucide="clock-3"></i>${data.last_commit ? relativeTime(data.last_commit) : 'Last commit unknown'}</span>`;

    document.querySelector('#repository-flags').textContent =
      `${data.archived ? 'Archived' : 'Active'} · ${data.empty_repo ? 'Empty repository' : 'Files detected'} · ${data.visibility || 'Public'}` +
      (data.api_rate_limited
        ? ` · GitHub API limit reached — validated via git, deployment proceeds (quota resets in ~${data.api_retry_after_seconds || 60}s)`
        : data.metadata_degraded ? ' · Details via git (GitHub API unavailable)' : '');

    repositoryCard.classList.remove('d-none');
    const branchInput = document.querySelector('#deploy-branch');
    if (branchInput) branchInput.value = data.default_branch || '';
    if (!deployServers.length) loadServers().catch(() => {});
    updateSelectionSummary();
    document.querySelector('#deployment-selection').classList.remove('d-none');
    refreshIcons();
    showToast('Repository connected', 'check-circle-2');

  } catch (error) {
    repositoryError.querySelector('.alert-message').textContent = error.message;
    repositoryError.querySelector('.alert-retry').classList.remove('d-none');
    repositoryError.classList.remove('d-none');
  } finally {
    document.querySelector('#repository-loading').classList.add('d-none');
    setButtonLoading(button, 'Validate repository', false);
  }
});

document.querySelector('#repository-error .alert-retry').addEventListener('click', () => {
  repositoryForm.requestSubmit();
});

/* ── Deployment progress (original logic — preserved exactly) ── */
function renderDeploymentProgress(status) {
  const order  = ['QUEUED', 'CLONING', 'ANALYZING', 'TEMPLATE_SELECTED', 'PLANNING', 'READY', 'APPROVED'];
  const active = status === 'RUNNING' ? 'CLONING' : status;

  document.querySelectorAll('.status-step').forEach(step => {
    const index       = order.indexOf(step.dataset.step);
    const activeIndex = order.indexOf(active);

    const isComplete = activeIndex >= 0 &&
      (index < activeIndex || (['READY', 'APPROVED'].includes(active) && index === activeIndex));
    const isActive   = step.dataset.step === active && !['READY', 'APPROVED'].includes(active);

    step.classList.toggle('step-complete', isComplete);
    step.classList.toggle('step-active',   isActive);

    const icon = step.querySelector('.step-icon');
    if (icon) icon.textContent = isComplete ? '✓' : index + 1;
  });
}

const DOCTOR_STATUS_LABELS = {
  STARTED: 'AI Doctor started', CONTEXT_BUILT: 'Building bounded context', AUDITING: 'Auditing',
  CLEAN: 'Audit clean', KNOWN_ISSUE: 'Known issue detected', DIAGNOSING: 'Diagnosing',
  PRE_VALIDATING: 'Pre-validating server', REMEDIATING: 'Applying safe fix', POST_VALIDATING: 'Post-validating',
  DEPLOYMENT_RESUMED: 'Deploying', CANARY_CHECK: 'Canary check', PROMOTING: 'Promoting',
  RECOVERING: 'Recovering', COLLECTING_EVIDENCE: 'Collecting evidence', USER_ACTION_REQUIRED: 'Waiting for your action',
  ESCALATED: 'Escalated', VERIFIED: 'Deployment verified', ROLLED_BACK: 'Rolled back', COMPLETED: 'Deployment verified',
  POLICY_DECISION: 'Policy decision', WAITING_FOR_NEXT_STEP: 'Waiting for next step',
  UNAVAILABLE: 'Doctor unavailable', FAILED: 'Doctor stopped',
};

function renderDoctorStatus(doctor, { log = true } = {}) {
  if (!doctor || !doctor.status) return;
  if (typeof latestRunStatus !== 'undefined' && latestRunStatus === 'SUCCEEDED' &&
      ['ESCALATED', 'FAILED', 'USER_ACTION_REQUIRED'].includes(doctor.status)) {
    doctor = { ...doctor, status: 'COMPLETED', detail: 'Deployment verified live; earlier Doctor escalation was resolved in the same run.' };
  }
  /* No connected-status box: only a diagnostics panel, and only when
     there is a root-cause report / escalation worth showing. */
  const title = document.querySelector('#doctor-diagnostics-title');
  const modeLine = document.querySelector('#doctor-mode');
  const diag = extractDiagnostics(doctor, doctor.report);
  const titles = {
    ESCALATED: 'Doctor escalated — your action is needed',
    USER_ACTION_REQUIRED: 'Doctor is waiting for your action',
    FAILED: 'Doctor stopped',
    UNAVAILABLE: 'Doctor unavailable',
  };
  if (title) title.textContent = titles[doctor.status] || DOCTOR_STATUS_LABELS[doctor.status] || doctor.status;
  if (modeLine) modeLine.textContent = doctorModeLabel(doctor);
  // Full backend reason, never truncated or replaced by a bare status.
  const fallbackDetail = doctor.status === 'UNAVAILABLE'
    ? 'AI Doctor is not running. Start LaunchForge with start.ps1 (Windows) or ./start.sh (Linux/macOS) so the Doctor starts with the API, then retry. Deployment continues without the Doctor, and no AI key is required.'
    : doctor.status === 'ESCALATED'
      ? 'The Doctor could not safely fix this automatically and escalated it. The full reason and the exact next action are below.'
      : 'The doctor is processing this deployment job.';
  let detailText = diagText(doctor.detail, diag.escalationReason, diag.rootCause) || fallbackDetail;
  // Older builds escalated over a missing Kimi key. That key is optional:
  // keep the reported reason visible, but never imply it is required.
  if (/kimi/i.test(detailText) && /(required|missing|not configured|no\b[^.]*\bkey|api[_ ]?key)/i.test(detailText)) {
    detailText += ' Note: no Kimi/AI key is required — deterministic diagnosis and known fixes run without one; a key only adds AI diagnosis for unknown failures.';
  }
  const report = document.querySelector('#doctor-report');
  const panel = document.querySelector('#doctor-diagnostics');
  if (report) {
    const outcome = diagText(doctor.outcome, doctor.report?.outcome);
    const showDiag = diag.hasAny && (diag.rootCause || diag.triedFixes.length ||
      diag.nextAction || diag.journal || diag.summary || diag.classification);
    if (doctor.report || showDiag || ['ESCALATED', 'USER_ACTION_REQUIRED'].includes(doctor.status)) {
      const rootCause = diag.rootCause && diag.rootCause !== detailText
        ? `<p class="diag-root-cause"><span class="diag-label">Root cause</span>${escapeHtml(diag.rootCause)}</p>` : '';
      const escalation = diag.escalationReason && diag.escalationReason !== detailText
        ? `<p class="diag-summary"><span class="diag-label">Why it escalated</span>${escapeHtml(diag.escalationReason)}</p>` : '';
      report.classList.remove('d-none');
      report.innerHTML =
        `<p class="diag-summary">${escapeHtml(detailText)}</p>` +
        (outcome ? `<strong>${escapeHtml(outcome.replaceAll('_', ' '))}</strong>` : '') +
        rootCause + escalation + diagnosticsHtml(diag);
      if (panel) panel.classList.toggle('d-none', !report.innerHTML.trim());
      if (!report.innerHTML.trim()) report.classList.add('d-none');
    } else {
      // No report for this status/job: clear any previous job's report.
      report.innerHTML = '';
      report.classList.add('d-none');
      if (panel) panel.classList.add('d-none');
    }
  }
  if (log && !document.querySelector('#execution')?.classList.contains('d-none')) appendDoctorLog(doctor);
  if (!document.querySelector('#execution')?.classList.contains('d-none')) {
    setCurrentActivity(`AI Doctor · ${DOCTOR_STATUS_LABELS[doctor.status] || doctor.status}${doctor.detail ? ` · ${doctor.detail}` : ''}`, 'doctor');
  }
  /* Polling fallback: REMEDIATING/POST_VALIDATING/ESCALATED etc. on the
     job payload reflect in the repair banner even if SSE was missed. */
  syncDoctorRepairFromDoctor(doctor);
  refreshIcons();
}

/* ── Analysis render (original logic — preserved exactly) ────── */
function renderAnalysis(data) {
  const analysis = data.analysis;
  if (!analysis) return;

  const value = key =>
    analysis[key] === null || analysis[key] === undefined || analysis[key] === ''
      ? 'Not specified'
      : analysis[key];

  document.querySelector('#analysis-fields').innerHTML = `
    <div><strong>Framework</strong>${escapeHtml(value('framework'))}</div>
    <div><strong>Language</strong>${escapeHtml(value('language'))}</div>
    <div><strong>Runtime</strong>${escapeHtml(value('runtime'))}</div>
    <div><strong>Package Manager</strong>${escapeHtml(value('package_manager'))}</div>
    <div><strong>Build Command</strong><code>${escapeHtml(value('build_cmd'))}</code></div>
    <div><strong>Start Command</strong><code>${escapeHtml(value('start_cmd'))}</code></div>
    <div><strong>Port</strong>${escapeHtml(value('port'))}</div>
    <div><strong>Confidence</strong>${Math.round(Number(value('confidence')) * 100)}%</div>`;

  document.querySelector('#analysis-source').textContent =
    data.analysis_source === 'groq' ? 'AI Assisted Analysis' : 'Rule Engine Detection';

  document.querySelector('#analysis-result').classList.remove('d-none');

  const framework = value('framework');
  document.querySelector('#repository-flags').textContent =
    `Detected Template: ${framework} · Confidence ${Math.round(Number(value('confidence')) * 100)}%`;

  if (Number(value('confidence')) < 0.78) {
    document.querySelector('#analysis-fields').insertAdjacentHTML(
      'beforeend',
      '<div class="alert alert-warning mt-3 mb-0" style="grid-column:1/-1">⚠ Could not confidently detect the project.<br>Possible: FastAPI, Flask, React, Custom</div>'
    );
  }
}

/* ── Poll job (original logic — preserved exactly) ───────────── */
async function pollJob(jobId) {
  const response = await fetchWithTimeout(`/api/deployment-jobs/${encodeURIComponent(jobId)}`, {}, 20000);
  const data     = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(apiErrorMessage(data, 'Could not read deployment status.'));

  renderDeploymentProgress(data.status);
  renderDoctorStatus(data.doctor);
  if (data.analysis) renderAnalysis(data);
  if (data.run) await syncRunFromJob(data.run).catch(err => console.error('Run sync failed:', err));
  // Part D: the worker plans automatically once analysis completes.
  if (data.status === 'PLANNING' && !currentPlan) showPlanPending();
  if (data.plan) renderDeploymentPlan(data.plan);

  const result = document.querySelector('#job-result');
  result.innerHTML =
    `Job ID: <code>${escapeHtml(data.jobId)}</code> ` +
    `<span class="badge-modern" style="${
      ['READY', 'APPROVED'].includes(data.status) ? 'color:var(--success);background:color-mix(in srgb,var(--success) 12%,transparent)' :
      data.status === 'FAILED'  ? 'color:var(--danger);background:color-mix(in srgb,var(--danger) 12%,transparent)'   :
                                  'color:var(--warning);background:color-mix(in srgb,var(--warning) 12%,transparent)'
    }">${escapeHtml(data.status)}</span>`;

  if (data.status === 'FAILED') throw new Error(data.error || 'Repository analysis failed.');
  const doctorFinished = [
    'WAITING_FOR_NEXT_STEP', 'UNAVAILABLE', 'FAILED', 'USER_ACTION_REQUIRED',
    'ESCALATED', 'VERIFIED', 'ROLLED_BACK', 'COMPLETED',
  ];
  return (data.status === 'READY' || data.status === 'APPROVED') &&
    (!data.doctor?.status || doctorFinished.includes(data.doctor.status));
}

/* ── Deployment method selection (Native / Docker) ──────────── */
let selectedStrategy = null;
let activeDeploymentJobId = sessionStorage.getItem('launchforge-deployment-job-id');
let strategyChangeMode = false;
let planReviewBusy = false;

function rememberDeploymentJob(jobId) {
  activeDeploymentJobId = jobId;
  sessionStorage.setItem('launchforge-deployment-job-id', jobId);
}

function renderJobStatus(jobId, status) {
  const result = document.querySelector('#job-result');
  result.classList.remove('d-none');
  result.innerHTML =
    `Job ID: <code>${escapeHtml(jobId)}</code> ` +
    `<span class="badge-modern" style="${
      ['READY', 'APPROVED'].includes(status) ? 'color:var(--success);background:color-mix(in srgb,var(--success) 12%,transparent)' :
      'color:var(--warning);background:color-mix(in srgb,var(--warning) 12%,transparent)'
    }">${escapeHtml(status)}</span>`;
}

async function startDeployment(strategy, optionButton) {
  if (strategy === 'docker') { showToast('Docker deployment is coming soon. Native deployment is available now.', 'container'); return; }
  if (strategyChangeMode) {
    await changeDeploymentStrategy(strategy, optionButton);
    return;
  }
  if (!repositoryMetadata?.url) {
    showToast('Reconnect the repository before starting a new deployment.', 'circle-alert');
    return;
  }
  const selection = selectedDeployment();
  if (!selection.branch) {
    showToast('Enter the branch to deploy.', 'circle-alert');
    document.querySelector('#deploy-branch')?.focus();
    return;
  }
  if (!selection.server) {
    showToast('Select the target server for this deployment.', 'circle-alert');
    document.querySelector('#deploy-server')?.focus();
    return;
  }
  const result   = document.querySelector('#job-result');
  goWizardStep(2, { unlock: true });
  const progress = document.querySelector('#deployment-progress');
  const options  = document.querySelectorAll('.deployment-option');

  selectedStrategy = strategy;
  options.forEach(option => {
    option.classList.toggle('is-selected', option === optionButton);
    if (!option.disabled) option.disabled = true;
  });

  document.querySelector('#deployment-result').classList.remove('d-none');
  document.querySelector('#doctor-diagnostics')?.classList.add('d-none');
  result.classList.remove('d-none');
  progress.classList.remove('d-none');
  renderDeploymentProgress('QUEUED');

  try {
    const createJob = (redeployExisting) => fetchWithRateLimitRetry('/api/deployment-jobs', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({
        repository_url:      repositoryMetadata.url,
        repository_metadata: repositoryMetadata,
        strategy:            strategy,
        branch:              selection.branch,
        server_id:           selection.server.id,
        confirmed:           true,
        redeploy_existing:   Boolean(redeployExisting),
      }),
    }, 30000, left => {
      result.textContent = `GitHub API rate limit reached. Doctor is waiting for the quota reset and will retry automatically in ${left}s — deployment is not stuck.`;
    });
    let response = await createJob(false);
    let data = await response.json().catch(() => ({}));
    if (!response.ok && data.detail?.code === 'DUPLICATE_PROJECT') {
      const ok = confirm(`${data.detail.message}\n\nRedeploy the existing project? Cancel stops here — nothing will be deployed.`);
      if (!ok) throw new Error('Deployment cancelled. Nothing was deployed.');
      response = await createJob(true);
      data = await response.json().catch(() => ({}));
    }
    if (!response.ok) throw new Error(apiErrorMessage(data, 'Could not queue deployment.'));
    rememberDeploymentJob(data.jobId);
    sessionStorage.setItem('launchforge-target-server-id', selection.server.id);

    let finished = false;
    const pollDeadline = Date.now() + 15 * 60 * 1000;
    while (!finished) {
      if (Date.now() > pollDeadline) {
        throw new Error('Repository analysis is taking unusually long. It may still finish in the background — refresh the page to check its status.');
      }
      await new Promise(resolve => setTimeout(resolve, 2500));
      finished = await pollJob(data.jobId);
    }

    showToast('Deployment analysis complete', 'rocket');
  } catch (error) {
    result.textContent  = error.message;
    result.className    = 'small mt-3 text-danger';
    result.style.color  = 'var(--danger)';
  } finally {
    options.forEach(option => {
      if (option.dataset.strategy && option.dataset.strategy !== 'docker') option.disabled = false;
    });
  }
}

async function changeDeploymentStrategy(strategy, optionButton) {
  if (!activeDeploymentJobId) return;
  const options = document.querySelectorAll('.deployment-option[data-strategy]');
  options.forEach(option => {
    option.classList.toggle('is-selected', option === optionButton);
    option.disabled = true;
  });
  try {
    const response = await fetchWithTimeout(`/api/deployment-jobs/${encodeURIComponent(activeDeploymentJobId)}/strategy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ strategy }),
    }, 60000);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(apiErrorMessage(data, 'Could not update the deployment strategy.'));
    selectedStrategy = strategy;
    strategyChangeMode = false;
    renderDeploymentProgress(data.status);
    renderJobStatus(data.jobId, data.status);
    renderDoctorStatus(data.doctor);
    renderDeploymentPlan(data.plan);
    showToast('Strategy updated and deployment plan rebuilt', 'route');
    planCard.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (error) {
    showToast(error.message, 'circle-alert');
  } finally {
    options.forEach(option => { if (option.dataset.strategy !== 'docker') option.disabled = false; });
  }
}

document.querySelectorAll('.deployment-option[data-strategy]').forEach(option => {
  option.addEventListener('click', () => startDeployment(option.dataset.strategy, option));
});

/* ── URL input live validation (enhanced UX) ─────────────────── */
const urlInput     = document.querySelector('#repository-url');
const urlValidIcon = document.querySelector('#url-valid-icon');

if (urlInput && urlValidIcon) {
  urlInput.addEventListener('input', () => {
    const valid = repositoryUrlLooksValid(urlInput.value);
    urlValidIcon.innerHTML = urlInput.value
      ? valid
        ? '<i data-lucide="check-circle-2" style="color:var(--success);width:17px"></i>'
        : '<i data-lucide="x-circle" style="color:var(--danger);width:17px"></i>'
      : '';
    refreshIcons();
  });
}

/* ── Periodic server refresh (original interval — preserved) ─── */
// Only refresh server list when the servers page is visible
setInterval(() => {
  if (!document.querySelector('#page-servers').classList.contains('d-none')) {
    loadServers();
  }
}, 10000);

/* ═══════════════════════════════════════════════════════════════
   PART D · DEPLOYMENT PLANNING
   Renders the DeploymentPlan produced by the planning engine.
   Existing UI logic above is untouched.
═══════════════════════════════════════════════════════════════ */
const planCard = document.querySelector('#plan-result');

const STRATEGY_META = {
  DOCKER:         { icon: 'container',   label: 'Docker' },
  DOCKER_COMPOSE: { icon: 'layers',      label: 'Docker Compose' },
  NATIVE:         { icon: 'server-cog',  label: 'Native deployment' },
};

const ARTIFACT_LABELS = {
  DOCKERFILE:      'Dockerfile',
  DOCKER_COMPOSE:  'Docker Compose file',
  CADDYFILE:       'Caddyfile',
  NGINX_CONF:      'nginx configuration',
  SYSTEMD_SERVICE: 'systemd service unit',
  PROCFILE:        'Procfile',
};

const STATUS_BADGE = {
  REUSED:    { cls: 'badge-modern',  icon: 'recycle',      text: 'Reused' },
  GENERATED: { cls: 'ready-badge',   icon: 'sparkles',     text: 'Generated' },
  FAILED:    { cls: 'fail-badge',    icon: 'circle-alert', text: 'Failed' },
};

const SOURCE_TEXT = {
  EXISTING:    'From repository',
  TEMPLATE:    'Internal template',
  LLM:         'LLM fallback',
  UNAVAILABLE: 'Unavailable',
};

let currentPlan = null;

function planLabel(kind) {
  return ARTIFACT_LABELS[kind] || kind;
}

function humanDuration(seconds) {
  const total = Number(seconds) || 0;
  if (total < 60) return `${total}s`;
  const minutes = Math.floor(total / 60);
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ${minutes % 60}m`;
}

/* ── Animated progress ─────────────────────────────────────── */
function setPlanProgress(percent, label, indeterminate = false) {
  const bar     = document.querySelector('#plan-progress-bar');
  const caption = document.querySelector('#plan-progress-label');
  if (!bar || !caption) return;
  bar.classList.toggle('indeterminate', indeterminate);
  if (!indeterminate) bar.style.width = `${Math.max(0, Math.min(100, percent))}%`;
  caption.textContent = label;
}

function showPlanPending() {
  if (!planCard) return;
  planCard.classList.remove('d-none');
  setPlanProgress(0, 'Compiling deployment plan from the repository analysis…', true);
  document.querySelector('#plan-validity').className = 'badge-modern';
  document.querySelector('#plan-validity').textContent = 'Planning…';
}

/* ── Strategy ──────────────────────────────────────────────── */
function renderPlanStrategy(strategy) {
  const meta = STRATEGY_META[strategy.strategy] || { icon: 'route', label: strategy.strategy };
  const chip = (list, cls, prefix) => list.map(kind =>
    `<span class="${cls}">${escapeHtml(prefix)}${escapeHtml(planLabel(kind))}</span>`).join('');

  document.querySelector('#plan-strategy').innerHTML = `
    <div class="plan-strategy-top">
      <div class="plan-strategy-name">
        <i data-lucide="${meta.icon}"></i>${escapeHtml(meta.label)}
      </div>
      <span class="badge-modern">${escapeHtml(strategy.rule_id || '')}</span>
    </div>
    <p class="plan-strategy-reason">${escapeHtml(strategy.reason || '')}</p>
    <div class="plan-strategy-chips">
      ${chip(strategy.existing_artifacts || [], 'ready-badge', '✓ ')}
      ${chip(strategy.missing_artifacts  || [], 'warn-badge',  '+ ')}
    </div>`;
}

/* ── Summary tiles ─────────────────────────────────────────── */
function renderPlanSummary(plan) {
  const s = plan.summary || {};
  const riskClass = { LOW: 'is-good', MEDIUM: 'is-warn', HIGH: 'is-bad' }[s.highest_risk] || '';
  const tiles = [
    { label: 'Steps',      value: s.total_steps ?? 0 },
    { label: 'Artifacts',  value: s.total_artifacts ?? 0 },
    { label: 'Generated',  value: s.generated_artifacts ?? 0, cls: 'is-good' },
    { label: 'Reused',     value: s.reused_artifacts ?? 0 },
    { label: 'Warnings',   value: s.total_warnings ?? 0, cls: (s.total_warnings ? 'is-warn' : '') },
    { label: 'Errors',     value: s.total_errors ?? 0,   cls: (s.total_errors ? 'is-bad' : 'is-good') },
    { label: 'Est. time',  value: humanDuration(s.estimated_duration_seconds) },
    { label: 'Peak risk',  value: s.highest_risk || 'LOW', cls: riskClass },
  ];
  document.querySelector('#plan-summary').innerHTML = tiles.map(t => `
    <div class="plan-tile">
      <span class="plan-tile-label">${escapeHtml(t.label)}</span>
      <span class="plan-tile-value ${t.cls || ''}">${escapeHtml(t.value)}</span>
    </div>`).join('');
}

/* ── Artifacts + validation ────────────────────────────────── */
function renderPlanArtifacts(plan) {
  const artifacts = plan.artifacts || [];
  document.querySelector('#plan-artifact-count').textContent =
    `${artifacts.length} total · ${plan.summary?.generated_artifacts ?? 0} generated`;

  const host = document.querySelector('#plan-artifacts');
  if (!artifacts.length) {
    host.innerHTML = '<div class="plan-empty">This strategy does not require any deployment artifacts.</div>';
    return;
  }

  host.innerHTML = artifacts.map(a => {
    const badge = STATUS_BADGE[a.status] || STATUS_BADGE.GENERATED;
    const v = a.validation;
    const invalid = v && v.valid === false;
    const findings = v ? [
      ...(v.errors   || []).map(m => ({ cls: 'is-error',   icon: 'circle-x',            text: m })),
      ...(v.warnings || []).map(m => ({ cls: 'is-warning', icon: 'triangle-alert',      text: m })),
    ] : [];

    const validationBadge = !v
      ? ''
      : invalid
        ? '<span class="fail-badge"><i data-lucide="shield-x"></i>Invalid</span>'
        : (v.warnings || []).length
          ? `<span class="warn-badge"><i data-lucide="shield-alert"></i>${v.warnings.length} warning${v.warnings.length > 1 ? 's' : ''}</span>`
          : '<span class="ready-badge"><i data-lucide="shield-check"></i>Validated</span>';

    return `
      <div class="plan-artifact ${invalid ? 'is-invalid' : ''}">
        <div class="plan-artifact-top">
          <div class="plan-artifact-name">
            <i data-lucide="file-code-2"></i>${escapeHtml(planLabel(a.kind))}
          </div>
          <div class="plan-artifact-badges">
            <span class="${badge.cls}"><i data-lucide="${badge.icon}"></i>${escapeHtml(badge.text)}</span>
            ${validationBadge}
          </div>
        </div>
        <div class="plan-artifact-path">${escapeHtml(a.path)}</div>
        <div class="plan-artifact-note">
          ${escapeHtml(a.note || '')}
          ${a.size_bytes ? ` · ${escapeHtml(a.size_bytes)} bytes · ${escapeHtml(SOURCE_TEXT[a.source] || a.source)}` : ''}
        </div>
        ${findings.length ? `<div class="plan-findings">${findings.map(f => `
          <div class="plan-finding ${f.cls}"><i data-lucide="${f.icon}"></i><span>${escapeHtml(f.text)}</span></div>`).join('')}</div>` : ''}
      </div>`;
  }).join('');
}

/* ── Resource assignment ───────────────────────────────────── */
function renderPlanResources(plan) {
  const r = plan.resources || {};
  document.querySelector('#plan-resource-badge').textContent =
    r.reused_allocation ? 'Reused allocation' : 'New allocation';

  const volumes  = (r.volumes || []).map(v => `${v.name} → ${v.target}`).join(', ') || 'None';
  const networks = (r.networks || []).join(', ') || 'Default';

  const rows = [
    ['Service name',      r.service_name],
    ['Container name',    r.container_name],
    ['Image name',        r.image_name],
    ['Application port',  r.app_port],
    ['Published host port', r.host_port],
    ['Reverse proxy host', r.reverse_proxy_host],
    ['Deployment path',   r.deployment_path],
    ['Release directory', r.release_directory],
    ['Current symlink',   r.current_symlink],
    ['Environment file',  r.env_file_path],
    ['Health check path', r.health_check_path],
    ['Networks',          networks],
    ['Volumes',           volumes],
  ];

  document.querySelector('#plan-resources').innerHTML = rows.map(([label, value]) => `
    <div>
      <strong>${escapeHtml(label)}</strong>
      <code>${escapeHtml(value ?? 'Not assigned')}</code>
    </div>`).join('');
}

/* ── Deployment timeline ───────────────────────────────────── */
function renderPlanTimeline(plan) {
  const steps = plan.steps || [];
  document.querySelector('#plan-step-count').textContent =
    `${steps.length} operations · ${humanDuration(plan.summary?.estimated_duration_seconds)}`;

  document.querySelector('#plan-timeline').innerHTML = steps.map((step, index) => `
    <li class="plan-step risk-${escapeHtml((step.risk || 'LOW').toLowerCase())}"
        style="animation-delay:${Math.min(index * 45, 500)}ms">
      <div class="plan-step-top">
        <span class="plan-step-title">${index + 1}. ${escapeHtml(step.title)}</span>
        <span class="plan-step-id">${escapeHtml(step.id)}</span>
      </div>
      <p class="plan-step-desc">${escapeHtml(step.description)}</p>
      <div class="plan-step-meta">
        <span><i></i>Timeout ${escapeHtml(humanDuration(step.timeout_seconds))}</span>
        <span class="risk-pill risk-${escapeHtml((step.risk || 'LOW').toLowerCase())}">Risk ${escapeHtml(step.risk || 'LOW')}</span>
        <span>Depends on ${escapeHtml((step.dependencies || []).join(', ') || 'nothing')}</span>
      </div>
      <div class="plan-step-rollback"><strong>Rollback</strong> ${escapeHtml(step.rollback)}</div>
    </li>`).join('');
}

/* ── Warnings & errors ─────────────────────────────────────── */
function renderPlanWarnings(plan) {
  const host = document.querySelector('#plan-warnings');
  const errors   = plan.errors   || [];
  const warnings = plan.warnings || [];
  if (!errors.length && !warnings.length) {
    host.classList.add('d-none');
    host.innerHTML = '';
    return;
  }
  host.classList.remove('d-none');
  host.innerHTML = [
    ...errors.map(m => `<div class="plan-alert is-error"><i data-lucide="circle-x"></i><span>${escapeHtml(m)}</span></div>`),
    ...warnings.map(m => `<div class="plan-alert is-warning"><i data-lucide="triangle-alert"></i><span>${escapeHtml(m)}</span></div>`),
  ].join('');
}

document.addEventListener('click', event => {
  const toggle = event.target.closest('.plan-block-toggle');
  if (!toggle) return;
  const content = document.querySelector(`#${toggle.getAttribute('aria-controls')}`);
  if (!content) return;
  const expanded = toggle.getAttribute('aria-expanded') === 'true';
  toggle.setAttribute('aria-expanded', String(!expanded));
  toggle.querySelector('.plan-toggle-label').textContent = expanded ? 'Show more' : 'Show less';
  content.hidden = expanded;
});

/* ── Main render ───────────────────────────────────────────── */
/* Environment schema: the response is names/metadata only; values never return. */
let environmentReport = null;

function environmentBadge(report) {
  if (!report) return { cls: 'badge-modern', text: 'Loading' };
  if (report.missing?.length) return { cls: 'warn-badge', text: `${report.missing.length} value(s) needed` };
  return { cls: 'ready-badge', text: 'Ready' };
}

function environmentField(variable) {
  const valueType = variable.is_secret ? 'password' : 'text';
  const label = variable.label || variable.name;
  const placeholder = `Enter ${label.toLowerCase()}`;
  return `
    <div class="environment-field">
      <div class="environment-field-head"><label for="env-${escapeHtml(variable.name)}">${escapeHtml(variable.label || variable.name)} is missing</label></div>
      <input id="env-${escapeHtml(variable.name)}" data-env-name="${escapeHtml(variable.name)}" type="${valueType}" autocomplete="off" placeholder="${escapeHtml(placeholder)}">
      <div class="environment-meta">${escapeHtml(variable.is_secret ? 'Secure value — stored encrypted, never displayed again.' : 'Value is stored encrypted.')}</div>
    </div>`;
}

function addManualEnvironmentField() {
  const fields = document.querySelector('#environment-fields');
  if (!fields) return;
  const key = `manual-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  fields.insertAdjacentHTML('beforeend', `
    <div class="environment-field environment-manual" data-manual-env="${key}">
      <label>Name<input data-env-manual-name type="text" autocomplete="off" placeholder="VARIABLE_NAME"></label>
      <label>Value<input data-env-manual-value type="password" autocomplete="off" placeholder="Enter securely"></label>
      <button class="button button-ghost button-sm" data-remove-manual-env="${key}" type="button"><i data-lucide="x"></i><span>Remove</span></button>
    </div>`);
  refreshIcons();
}

function renderEnvironment(report) {
  const block = document.querySelector('#environment-setup');
  const fields = document.querySelector('#environment-fields');
  const state = document.querySelector('#environment-state');
  const intro = document.querySelector('#environment-intro');
  if (!block || !fields || !state || !intro) return;
  environmentReport = report;

  const missing = report?.missing || [];
  const missingVariables = (report?.variables || []).filter(v => missing.includes(v.name));

  const emptyNote = document.querySelector('#wizard-env-empty');
  const toApprove = document.querySelector('#wizard-to-approve');
  if (toApprove) toApprove.disabled = missingVariables.length > 0;
  if (!missingVariables.length) {
    block.classList.add('d-none');
    if (emptyNote) emptyNote.classList.remove('d-none');
    return;
  }
  if (emptyNote) emptyNote.classList.add('d-none');
  block.classList.remove('d-none');
  const badge = environmentBadge(report);
  state.className = badge.cls;
  state.textContent = badge.text;
  fields.innerHTML = missingVariables.map(environmentField).join('');
  intro.textContent = missing.length === 1
    ? `A required value is missing. Enter it below to continue deployment.`
    : `${missing.length} required values are missing. Enter them below to continue deployment.`;
  document.querySelector('#environment-note').textContent =
    'Values are encrypted at rest and are never shown in the plan, event stream, or logs.';
  refreshIcons();
}

let environmentLoadInFlight = false;
let environmentLastLoadAt = 0;
async function loadEnvironmentSchema() {
  if (!activeDeploymentJobId || environmentLoadInFlight) return;
  // renderDeploymentPlan runs on every poll; do not refetch (or re-toast) each time.
  if (Date.now() - environmentLastLoadAt < 8000) return;
  environmentLastLoadAt = Date.now();
  environmentLoadInFlight = true;
  const expectedJob = activeDeploymentJobId;
  try {
    const response = await fetchWithTimeout(`/api/deployment-jobs/${encodeURIComponent(expectedJob)}/environment`, {}, 20000);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(apiErrorMessage(data, 'Could not load environment setup.'));
    if (expectedJob === activeDeploymentJobId) renderEnvironment(data.environment);
  } catch (error) {
    // Keep any already-shown form; tell the user instead of silently hiding it.
    console.error('Could not load environment schema:', error);
    showToast(`${error.message} Refresh the page to retry loading the environment form.`, 'circle-alert');
  } finally {
    environmentLoadInFlight = false;
  }
}

document.querySelector('#environment-add')?.addEventListener('click', addManualEnvironmentField);

document.addEventListener('click', event => {
  const button = event.target.closest('[data-remove-manual-env]');
  if (button) button.closest('[data-manual-env]')?.remove();
});

document.querySelector('#environment-form')?.addEventListener('submit', async event => {
  event.preventDefault();
  if (!activeDeploymentJobId) return;
  const button = document.querySelector('#environment-save');
  const values = {};
  document.querySelectorAll('[data-env-name]').forEach(input => {
    if (input.value) values[input.dataset.envName] = input.value;
  });
  document.querySelectorAll('[data-manual-env]').forEach(row => {
    const name = row.querySelector('[data-env-manual-name]')?.value.trim();
    const value = row.querySelector('[data-env-manual-value]')?.value;
    if (name && value) values[name] = value;
  });
  setButtonLoading(button, 'Saving\u2026', true);
  try {
    const response = await fetchWithTimeout(`/api/deployment-jobs/${encodeURIComponent(activeDeploymentJobId)}/environment`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values }),
    }, 30000);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(apiErrorMessage(data, 'Could not save environment values.'));
    renderEnvironment(data.environment);
    showToast(data.environment.missing?.length ? 'Saved securely; required values are still missing' : 'Environment values saved securely', 'lock-keyhole');
    if (!data.environment.missing?.length) goWizardStep(4, { unlock: true });
  } catch (error) {
    showToast(error.message, 'circle-alert');
  } finally {
    setButtonLoading(button, button.dataset.defaultText || 'Save securely', false);
  }
});

function renderDeploymentPlan(plan) {
  if (!plan || !planCard) return;
  currentPlan = plan;
  planCard.classList.remove('d-none');

  const validity = document.querySelector('#plan-validity');
  if (plan.valid) {
    validity.className = 'ready-badge';
    validity.innerHTML = '<i data-lucide="check"></i> Valid plan';
  } else {
    validity.className = 'fail-badge';
    validity.innerHTML = '<i data-lucide="circle-alert"></i> Needs attention';
  }

  renderPlanStrategy(plan.strategy || {});
  renderPlanSummary(plan);
  renderPlanArtifacts(plan);
  renderPlanResources(plan);
  renderPlanTimeline(plan);
  renderPlanWarnings(plan);
  unlockWizardStep(4);
  const toEnv = document.querySelector('#wizard-to-environment');
  if (toEnv) toEnv.disabled = false;
  renderPlanReview(plan);
  loadEnvironmentSchema();
  document.querySelector('#plan-json-body').textContent = JSON.stringify(plan, null, 2);

  setPlanProgress(100, `Plan ${plan.plan_id} compiled · ${plan.steps?.length || 0} operations ready`, false);
  refreshIcons();
}

function renderPlanReview(plan) {
  const review = document.querySelector('#plan-review');
  const approve = document.querySelector('#plan-approve');
  const change = document.querySelector('#plan-change-strategy');
  const status = document.querySelector('#plan-review-status');
  if (!review || !approve || !change || !status) return;

  const approved = document.querySelector('#job-result')?.textContent.includes('APPROVED');
  review.classList.toggle('d-none', !activeDeploymentJobId);
  approve.disabled = !plan.valid || approved || planReviewBusy;
  change.disabled = approved || planReviewBusy;
  status.textContent = approved
    ? 'Plan approved. It is ready for the next deployment phase; no deployment has started.'
    : plan.valid
      ? 'Confirm this plan before the next deployment phase.'
      : 'Resolve the plan issues before it can be approved.';
  approve.querySelector('span').textContent = approved ? 'Approved' : 'Approve';
  refreshIcons();
}

document.querySelector('#plan-change-strategy')?.addEventListener('click', () => {
  if (!activeDeploymentJobId || planReviewBusy) return;
  strategyChangeMode = true;
  currentPlan = null;
  planCard.classList.add('d-none');
  document.querySelector('#deployment-selection').classList.remove('d-none');
  document.querySelectorAll('.deployment-option[data-strategy]').forEach(option => {
    option.classList.remove('is-selected');
    if (option.dataset.strategy !== 'docker') option.disabled = false;
  });
  wizardMaxStep = 2; goWizardStep(1);
  document.querySelector('#deployment-selection').scrollIntoView({ behavior: 'smooth', block: 'start' });
  showToast('Select a strategy to rebuild the plan', 'undo-2');
});

async function showProviderAdapter() {
  const serverId = sessionStorage.getItem('launchforge-connected-server-id');
  if (!serverId) return;
  const response = await fetchWithTimeout(`/api/servers/${encodeURIComponent(serverId)}/provider-adapter`, {}, 20000);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(apiErrorMessage(data, 'Could not open the Provider Adapter.'));
  const status = String(data.provider_status || 'UNKNOWN').replace('_', ' ');
  document.querySelector('#provider-adapter-summary').innerHTML = [
    `<span><strong>Provider:</strong> ${escapeHtml(data.provider)}</span>`,
    `<span><strong>Status:</strong> ${escapeHtml(status)}</span>`,
    `<span><strong>Server:</strong> ${escapeHtml(data.connection_status === 'READY' ? 'Connected' : data.connection_status)}</span>`,
  ].join('');
  document.querySelector('#provider-adapter-steps').innerHTML = (data.steps || []).map((step, index) => `
    <li class="plan-step"><div class="plan-step-top"><span class="plan-step-title">${index + 21}. ${escapeHtml(step.title)}</span><span class="ready-badge">${escapeHtml(step.status)}</span></div></li>`).join('');
  const adapter = document.querySelector('#provider-adapter');
  adapter.classList.remove('d-none');
  adapter.scrollIntoView({ behavior: 'smooth', block: 'start' });
  refreshIcons();
}

document.querySelector('#plan-approve')?.addEventListener('click', async event => {
  if (!activeDeploymentJobId || !currentPlan?.valid || planReviewBusy) return;
  const button = event.currentTarget;
  planReviewBusy = true;
  setButtonLoading(button, 'Approving…', true);
  document.querySelector('#plan-change-strategy').disabled = true;
  try {
    const response = await fetchWithTimeout(`/api/deployment-jobs/${encodeURIComponent(activeDeploymentJobId)}/approve`, {
      method: 'POST',
    }, 60000);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(apiErrorMessage(data, 'Could not approve the deployment plan.'));
    renderDeploymentProgress(data.status);
    renderJobStatus(data.jobId, data.status);
    renderDoctorStatus(data.doctor);
    await showProviderAdapter();
    // Gate 1 has closed, so the execution phase becomes available.
    showExecution();
    goWizardStep(5, { unlock: true });
    resetExecutionView();
    setRunStatus('NONE');
    void watchApprovedJob(activeDeploymentJobId);
    showToast('Plan approved. Provider Adapter is ready.', 'shield-check');
  } catch (error) {
    showToast(error.message, 'circle-alert');
  } finally {
    planReviewBusy = false;
    setButtonLoading(button, 'Approving…', false);
    renderPlanReview(currentPlan);
  }
});

/* ── Copy & download ───────────────────────────────────────── */
document.querySelector('#plan-copy')?.addEventListener('click', async () => {
  if (!currentPlan) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(currentPlan, null, 2));
    showToast('Deployment plan JSON copied', 'copy-check');
  } catch (_) {
    showToast('Copy failed — use Download instead, or copy manually.', 'circle-alert');
  }
});

document.querySelector('#plan-download')?.addEventListener('click', () => {
  if (!currentPlan) return;
  const blob = new Blob([JSON.stringify(currentPlan, null, 2)], { type: 'application/json' });
  const url  = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `deployment-plan-${currentPlan.plan_id}.json`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
  showToast('Deployment plan downloaded', 'download');
});

async function restoreDeploymentReview() {
  if (!activeDeploymentJobId) return;
  try {
    const response = await fetchWithTimeout(`/api/deployment-jobs/${encodeURIComponent(activeDeploymentJobId)}`, {}, 20000);
    const data = await response.json().catch(() => ({}));
    if (!response.ok || !['READY', 'APPROVED'].includes(data.status) || !data.plan) {
      sessionStorage.removeItem('launchforge-deployment-job-id');
      activeDeploymentJobId = null;
      return;
    }
    document.querySelector('#deployment-result').classList.remove('d-none');
    document.querySelector('#deployment-progress').classList.remove('d-none');
    renderJobStatus(data.jobId, data.status);
    renderDeploymentProgress(data.status);
    renderDoctorStatus(data.doctor);
    if (data.analysis) renderAnalysis(data);
    renderDeploymentPlan(data.plan);
    if (data.status === 'APPROVED') { goWizardStep(5, { unlock: true }); showProviderAdapter().catch(() => {}); }
    else goWizardStep(4, { unlock: true });
  } catch (_) {
    // Keep the existing first-run UI available if restoring an older job fails.
  }
}

restoreDeploymentReview();

/* ═══════════════════════════════════════════════════════════════
   PART E · DEPLOYMENT EXECUTION
   Capability scan -> project transfer -> project validation -> steps.
   Reads the run API and the redacted SSE event stream. Existing UI
   logic above is untouched.
═══════════════════════════════════════════════════════════════ */
const execSection  = document.querySelector('#execution');
const execStatus   = document.querySelector('#exec-status');
const execStartBtn = document.querySelector('#exec-start');
const execRetryBtn = document.querySelector('#exec-retry');
const execPreflightBtn = document.querySelector('#exec-preflight');
const execCancelBtn = document.querySelector('#exec-cancel');
const execLog      = document.querySelector('#exec-log');

let activeRunId  = sessionStorage.getItem('launchforge-run-id');
let execStream   = null;
let execLastSeq  = 0;
let execLogLines = 0;
let execHydratedRunId = null;
let doctorLogMarker = '';

const STAGE_ORDER = ['SSH', 'CAPABILITY', 'TRANSFER', 'VALIDATION', 'EXECUTION'];

// The only steps that build the application. Preflight validation never builds.
const BUILD_STEP_IDS = ['BUILD_IMAGE', 'BUILD_APPLICATION'];

const RUN_STATUS_STYLE = {
  NONE:      { cls: 'badge-modern', text: 'Not started' },
  SUCCEEDED: { cls: 'ready-badge',  text: 'Deployed' },
  FAILED:    { cls: 'fail-badge',   text: 'Failed' },
  BLOCKED:   { cls: 'warn-badge',   text: 'Stopped at a gate' },
  NEEDS_ENVIRONMENT: { cls: 'warn-badge', text: 'Environment values needed' },
  RUNNING:   { cls: 'badge-modern', text: 'Running' },
  PENDING:   { cls: 'badge-modern', text: 'Starting' },
};

function showExecution() {
  if (execSection) execSection.classList.remove('d-none');
}

function setStage(stage, state, note) {
  const row = document.querySelector(`.exec-stage[data-stage="${stage}"]`);
  if (!row) return;
  row.classList.remove('is-active', 'is-done', 'is-failed', 'is-warn');
  if (state) row.classList.add(state);
  const icon = { 'is-done': 'check', 'is-active': 'loader', 'is-failed': 'x', 'is-warn': 'triangle-alert' }[state] || 'minus';
  row.querySelector('.exec-stage-mark').innerHTML = `<i data-lucide="${icon}"></i>`;
  if (note !== undefined) row.querySelector('.exec-stage-note').textContent = note;
  if (state === 'is-active') {
    const title = row.querySelector('strong')?.textContent || stage;
    setCurrentActivity(`${title} · ${note || 'In progress'}`, 'deployment');
  }
  refreshIcons();
}

function setCurrentActivity(message, source = 'deployment') {
  const host = document.querySelector('#exec-current-stage');
  const label = document.querySelector('#exec-current-stage-label');
  if (!host || !label) return;
  label.textContent = message || 'Waiting for deployment to start';
  host.dataset.source = source;
  host.classList.toggle('is-doctor', source === 'doctor');
  host.querySelector('svg')?.classList.toggle('is-static', source !== 'deployment');
}

/* ── Doctor in-run repair banner ───────────────────────────────
   Fixing -> Verifying -> Fixed (auto-dismiss, deployment continues).
   Progress stages/steps stay in their running state throughout; the
   failure panel only appears on final escalation (doctor.escalated,
   an explicitly final error, grace expiry with no repair, or a
   terminal run status with no active repair on the payload). */
const DOCTOR_PHASE_TITLES = {
  fixing: 'Doctor is fixing…',
  verifying: 'Doctor is verifying…',
  fixed: 'Fixed — continuing deployment',
};
const DOCTOR_PHASE_DETAILS = {
  fixing: 'An error was detected. Deployment is paused at this step while the Doctor applies an approved fix — it has not failed.',
  verifying: 'The fix is applied. The Doctor is re-checking this step before deployment continues.',
  fixed: 'The Doctor verified the fix. Deployment is continuing from where it stopped.',
};
const DOCTOR_PHASE_STAGE_NOTES = {
  fixing: 'Doctor is fixing…',
  verifying: 'Doctor is verifying the fix…',
  fixed: 'Fixed — continuing deployment',
};

function normalizeDoctorPhase(value) {
  const v = String(value || '').trim().toUpperCase().replace(/[\s.-]+/g, '_');
  if (!v) return '';
  if (['FIXING', 'REPAIRING', 'REMEDIATING', 'RECOVERING', 'REPAIR', 'REPAIR_START',
       'DIAGNOSING', 'KNOWN_ISSUE', 'APPLYING_FIX'].includes(v)) return 'fixing';
  if (['VERIFYING', 'VERIFICATION', 'POST_VALIDATING', 'VALIDATING', 'CANARY_CHECK',
       'RETRYING', 'RE_CHECKING', 'RECHECKING'].includes(v)) return 'verifying';
  if (['FIXED', 'RECOVERED', 'RESOLVED', 'DEPLOYMENT_RESUMED', 'RESUMED',
       'VERIFIED', 'REPAIR_END'].includes(v)) return 'fixed';
  if (['ESCALATED', 'ESCALATION', 'USER_ACTION_REQUIRED', 'FAILED', 'FAILURE'].includes(v)) return 'escalated';
  return '';
}

function normalizeRepairStage(value) {
  const v = String(value || '').trim().toUpperCase().replace(/[\s-]+/g, '_');
  if (['SSH'].includes(v)) return 'SSH';
  if (['CAPABILITY', 'CAPABILITY_SCAN', 'SERVER', 'ENVIRONMENT'].includes(v)) return 'CAPABILITY';
  if (['TRANSFER', 'PROJECT_TRANSFER'].includes(v)) return 'TRANSFER';
  if (['VALIDATION', 'PREFLIGHT', 'PRE_VALIDATION', 'POST_VALIDATION'].includes(v)) return 'VALIDATION';
  if (['EXECUTION', 'BUILD', 'STEP', 'STEPS', 'DEPLOY', 'DEPLOYMENT'].includes(v)) return 'EXECUTION';
  return '';
}

/* Root cause + remediation name from any doctor event / payload shape
   (flat, nested under data/doctor/repair/diagnostics, snake or camel). */
function doctorRepairInfoFrom(source, fallbackMessage = '') {
  const roots = [source, source?.data, source?.doctor, source?.repair,
    source?.doctor_repair, source?.doctorRepair].filter(o => o && typeof o === 'object');
  const merged = {};
  for (const root of roots) {
    for (const nested of [root.diagnostics, root.diagnosis, root.failure, root.report]) {
      if (nested && typeof nested === 'object') Object.assign(merged, nested);
    }
    Object.assign(merged, root);
  }
  const diag = extractDiagnostics(merged);
  const remediation = (merged.remediation && typeof merged.remediation === 'object')
    ? merged.remediation : {};
  const fix = diagText(
    merged.remediation_name, merged.remediationName, remediation.name,
    merged.fix_name, merged.fixName, merged.fix_applied, merged.fixApplied,
    merged.applied_fix, merged.approved_fix, merged.approvedFix,
    merged.remediation_id, merged.remediationId, remediation.id,
    merged.action_id, merged.actionId,
    typeof merged.remediation === 'string' ? merged.remediation : '',
    typeof merged.fix === 'string' ? merged.fix : '',
  );
  const attemptNo = merged.attempt ?? merged.attempt_number ?? merged.attemptNumber ?? merged.round ?? merged.rounds;
  const attemptMax = merged.max_attempts ?? merged.maxAttempts ?? merged.max_rounds;
  return {
    rootCause: diag.rootCause || '',
    /* A tried-fix is only "the fix" once verifying/fixed; explicit
       remediation fields above are the fixing-phase source. */
    fix: fix || '',
    triedFix: diag.triedFixes[diag.triedFixes.length - 1] || '',
    detail: diagText(merged.detail, merged.summary, fallbackMessage),
    stepId: diagText(merged.step_id, merged.stepId, source?.step_id),
    stepTitle: diagText(merged.step_title, merged.stepTitle, merged.title),
    stage: normalizeRepairStage(diagText(merged.stage, merged.phase_stage, merged.gate)),
    attempt: attemptNo ? `Attempt ${attemptNo}${attemptMax ? ` of ${attemptMax}` : ''}` : '',
    diag,
  };
}

/* Doctor state carried on a polling payload (run / job / doctor object):
   doctor_repair{phase|state}, doctor{status|repair_state}, repair{...},
   or repair-specific fields on the root. Run status itself is never read
   as a doctor phase. Returns {phase, info} or null. */
function parseDoctorRepairPayload(source) {
  if (!source || typeof source !== 'object') return null;
  const candidates = [
    source.doctor_repair, source.doctorRepair, source.repair,
    source.execution?.doctor_repair, source.execution?.doctorRepair,
    source.execution?.repair, source.doctor, source.execution?.doctor,
  ].filter(o => o && typeof o === 'object');
  for (const candidate of candidates) {
    const phase = normalizeDoctorPhase(
      candidate.phase ?? candidate.repair_phase ?? candidate.repairPhase ??
      candidate.state ?? candidate.repair_state ?? candidate.repairState ??
      candidate.status);
    if (phase) return { phase, info: doctorRepairInfoFrom(candidate), explicit: true };
    if (candidate.active === true || candidate.repairing === true || candidate.fixing === true) {
      return { phase: 'fixing', info: doctorRepairInfoFrom(candidate), explicit: true };
    }
  }
  const rootPhase = normalizeDoctorPhase(
    source.repair_state ?? source.repairState ?? source.doctor_state ??
    source.doctorState ?? source.doctor_phase ?? source.doctorPhase ?? source.repair_phase);
  if (rootPhase) return { phase: rootPhase, info: doctorRepairInfoFrom(source), explicit: true };
  if (source.doctor_repairing === true || source.repair_in_progress === true ||
      source.repairing === true) {
    return { phase: 'fixing', info: doctorRepairInfoFrom(source), explicit: true };
  }
  return null;
}

function cancelPendingFailure() {
  if (doctorRepair.pendingTimer) { clearTimeout(doctorRepair.pendingTimer); doctorRepair.pendingTimer = null; }
  doctorRepair.pendingFailure = null;
}

function hideDoctorRepair() {
  if (doctorRepair.dismissTimer) { clearTimeout(doctorRepair.dismissTimer); doctorRepair.dismissTimer = null; }
  doctorRepair.active = false;
  doctorRepair.phase = '';
  document.querySelector('#doctor-repair')?.classList.add('d-none');
}

function clearDoctorRepairState() {
  cancelPendingFailure();
  hideDoctorRepair();
  doctorRepair.rootCause = ''; doctorRepair.fix = '';
  doctorRepair.stepId = ''; doctorRepair.stepTitle = '';
  doctorRepair.stage = ''; doctorRepair.attempt = '';
  doctorRepair.lastFailedStep = null;
}

function inferRepairStage() {
  if (doctorRepair.stage) return doctorRepair.stage;
  const active = document.querySelector('.exec-stage.is-active');
  if (active) return active.dataset.stage;
  const failed = document.querySelector('.exec-stage.is-failed');
  if (failed) return failed.dataset.stage;
  return doctorRepair.stepId ? 'EXECUTION' : '';
}

function showDoctorRepair(phase, info = {}) {
  if (!DOCTOR_PHASE_TITLES[phase]) return;
  const wasActive = doctorRepair.active;
  /* A confirmed repair cancels any deferred failure panel. */
  cancelPendingFailure();
  if (doctorRepair.dismissTimer) { clearTimeout(doctorRepair.dismissTimer); doctorRepair.dismissTimer = null; }
  doctorRepair.active = true;
  doctorRepair.phase = phase;
  if (info.rootCause) doctorRepair.rootCause = info.rootCause;
  const fix = info.fix || (phase !== 'fixing' ? info.triedFix : '');
  if (fix) doctorRepair.fix = fix;
  if (info.stepId) doctorRepair.stepId = info.stepId;
  if (info.stepTitle) doctorRepair.stepTitle = info.stepTitle;
  if (info.stage) doctorRepair.stage = info.stage;
  if (info.attempt) doctorRepair.attempt = info.attempt;
  if (!doctorRepair.stepId && doctorRepair.lastFailedStep) {
    doctorRepair.stepId = doctorRepair.lastFailedStep.stepId;
    doctorRepair.stepTitle = doctorRepair.stepTitle || doctorRepair.lastFailedStep.title;
    if (!doctorRepair.rootCause) {
      doctorRepair.rootCause = doctorRepair.lastFailedStep.diag?.rootCause || '';
    }
  }

  const banner = document.querySelector('#doctor-repair');
  if (banner) {
    banner.dataset.phase = phase;
    banner.classList.remove('d-none');
    document.querySelector('#doctor-repair-title').textContent = DOCTOR_PHASE_TITLES[phase];
    const detail = info.detail && info.detail !== DOCTOR_PHASE_TITLES[phase]
      ? info.detail : DOCTOR_PHASE_DETAILS[phase];
    document.querySelector('#doctor-repair-detail').textContent = detail;
    const rootWrap = document.querySelector('#doctor-repair-root-wrap');
    rootWrap.classList.toggle('d-none', !doctorRepair.rootCause);
    if (doctorRepair.rootCause) {
      const conf = info.diag?.confidence;
      const ev = info.diag?.evidenceLines?.[0];
      document.querySelector('#doctor-repair-root-cause').textContent =
        doctorRepair.rootCause +
        (conf !== null && conf !== undefined ? ` (confidence ${Math.round(conf * 100)}%)` : '') +
        (ev ? ` Evidence: ${ev}` : '');
    }
    const fixWrap = document.querySelector('#doctor-repair-fix-wrap');
    fixWrap.classList.toggle('d-none', !doctorRepair.fix);
    if (doctorRepair.fix) {
      document.querySelector('#doctor-repair-fix-label').textContent =
        phase === 'fixed' ? 'Fix applied' : 'Approved fix';
      document.querySelector('#doctor-repair-fix').textContent = doctorRepair.fix;
    }
    const attempt = document.querySelector('#doctor-repair-attempt');
    attempt.classList.toggle('d-none', !doctorRepair.attempt);
    attempt.textContent = doctorRepair.attempt;
    const order = ['fixing', 'verifying', 'fixed'];
    banner.querySelectorAll('[data-repair-phase]').forEach(item => {
      const idx = order.indexOf(item.dataset.repairPhase);
      item.classList.toggle('is-current', item.dataset.repairPhase === phase);
      item.classList.toggle('is-done', idx < order.indexOf(phase));
      if (item.dataset.repairPhase === phase) item.setAttribute('aria-current', 'step');
      else item.removeAttribute('aria-current');
    });
  }
  /* The failure panel must not sit under a live repair. */
  document.querySelector('#exec-blocked')?.classList.add('d-none');

  /* Stages/steps stay running, never failed, while the Doctor works. */
  const stage = inferRepairStage();
  if (stage) {
    doctorRepair.stage = stage;
    /* A stage that already completed (capability/validation re-scan
       passed, deployment done) stays done under the Fixed banner. */
    const row = document.querySelector(`.exec-stage[data-stage="${stage}"]`);
    if (!(phase === 'fixed' && row?.classList.contains('is-done'))) {
      setStage(stage, 'is-active', DOCTOR_PHASE_STAGE_NOTES[phase]);
    }
  }
  if (doctorRepair.stepId) {
    if (phase === 'fixed') {
      upsertStep(doctorRepair.stepId, doctorRepair.stepTitle, 'SUCCEEDED',
        'Fixed by Doctor — continuing deployment', 'repaired', null, { fromDoctor: true });
    } else {
      upsertStep(doctorRepair.stepId, doctorRepair.stepTitle, 'RUNNING',
        doctorRepair.rootCause
          ? `${DOCTOR_PHASE_TITLES[phase]} Root cause: ${doctorRepair.rootCause}`
          : DOCTOR_PHASE_TITLES[phase],
        'Doctor repairing', null, { fromDoctor: true });
    }
  }
  const status = document.querySelector('#exec-status');
  if (status) {
    status.className = 'badge-modern';
    status.textContent = phase === 'fixed' ? 'Running' : 'Doctor repairing…';
  }
  document.querySelector('#exec-retry')?.classList.add('d-none');
  document.querySelector('#exec-start')?.classList.add('d-none');
  document.querySelector('#exec-preflight')?.classList.add('d-none');
  document.querySelector('#exec-cancel')?.classList.remove('d-none');
  setCurrentActivity(
    `${DOCTOR_PHASE_TITLES[phase]}${doctorRepair.rootCause ? ` · ${doctorRepair.rootCause}` : ''}`,
    'doctor');
  refreshIcons();
  if (!wasActive && banner && !document.querySelector('#execution')?.classList.contains('d-none')) {
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    banner.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'nearest' });
  }
  if (phase === 'fixed') {
    /* Success state, then auto-dismiss as deployment continues. */
    doctorRepair.dismissTimer = setTimeout(() => {
      hideDoctorRepair();
      doctorRepair.stepId = ''; doctorRepair.stepTitle = '';
      doctorRepair.rootCause = ''; doctorRepair.fix = ''; doctorRepair.attempt = '';
    }, 4500);
  }
}

/* Confirm a deferred failure: only now does the failure panel show. */
function confirmPendingFailure() {
  const pending = doctorRepair.pendingFailure;
  if (!pending) return false;
  cancelPendingFailure();
  hideDoctorRepair();
  const failed = doctorRepair.lastFailedStep;
  if (failed) {
    upsertStep(failed.stepId, failed.title, 'FAILED',
      failed.diag?.rootCause || failed.note, failed.extra, failed.diag, { final: true });
  }
  if (pending.stage) {
    setStage(pending.stage, 'is-failed',
      pending.diag?.rootCause || 'Failed — see the failure panel');
  }
  renderBlocked(pending.title, pending.message || '', pending.items || [], pending.diag);
  setCurrentActivity(
    `Deployment failed · ${pending.diag?.rootCause || pending.message || 'See the failure panel below.'}`,
    'deployment');
  if (pending.onConfirm) pending.onConfirm();
  return true;
}

/* Hold a failure back while a Doctor repair may still save the run.
   Final escalations confirm immediately; a confirmed repair holds it
   until fixed/escalated; otherwise a short grace lets doctor.fixing
   (or a terminal run status) arrive first. */
function deferFailure(failure) {
  if (failure.final) {
    doctorRepair.pendingFailure = failure;
    confirmPendingFailure();
    return true;
  }
  const existing = doctorRepair.pendingFailure;
  doctorRepair.pendingFailure = { ...existing, ...failure,
    onConfirm: failure.onConfirm || existing?.onConfirm };
  if (!doctorRepair.pendingTimer) {
    const hold = doctorRepair.active ? DOCTOR_REPAIR_HOLD_MS : DOCTOR_REPAIR_GRACE_MS;
    doctorRepair.pendingTimer = setTimeout(() => {
      doctorRepair.pendingTimer = null;
      confirmPendingFailure();
    }, hold);
  }
  if (!doctorRepair.active) {
    setCurrentActivity('Error detected — checking whether the Doctor can fix this…', 'doctor');
  }
  return true;
}

/* Final escalation: banner goes, existing root-cause panel shows. */
function escalateDoctorRepair(info = {}, fallbackFailure = null) {
  const diag = info.diag?.hasAny !== undefined ? info.diag : extractDiagnostics(info);
  if (doctorRepair.pendingFailure) {
    if (diag.hasAny && !doctorRepair.pendingFailure.diag?.hasAny) {
      doctorRepair.pendingFailure.diag = diag;
    }
    confirmPendingFailure();
  } else if (fallbackFailure) {
    doctorRepair.pendingFailure = { ...fallbackFailure, diag: fallbackFailure.diag || diag, final: true };
    confirmPendingFailure();
  } else {
    hideDoctorRepair();
  }
  const status = document.querySelector('#exec-status');
  if (status && !doctorRepair.active) {
    status.className = 'fail-badge';
    status.textContent = 'Failed';
  }
  document.querySelector('#exec-retry')?.classList.remove('d-none');
  document.querySelector('#exec-cancel')?.classList.add('d-none');
}

/* Polling doctor object -> banner. Diagnosing alone does not claim a
   fix is underway; remediating/recovering does. Fixed/resumed only
   completes a banner already showing (normal verification is not a
   repair). Escalation only takes over a live repair/deferred failure;
   pre-deploy escalations keep their existing diagnostics panel. */
function syncDoctorRepairFromDoctor(doctor) {
  if (!doctor || document.querySelector('#execution')?.classList.contains('d-none')) return;
  const parsed = parseDoctorRepairPayload({ doctor });
  if (!parsed) return;
  const status = String(doctor.status || '').toUpperCase();
  if (parsed.phase === 'fixing') {
    if (['DIAGNOSING', 'KNOWN_ISSUE'].includes(status) &&
        !doctorRepair.active && !doctorRepair.pendingFailure) return;
    showDoctorRepair('fixing', parsed.info);
  } else if (parsed.phase === 'verifying') {
    if (doctorRepair.active || doctorRepair.pendingFailure ||
        ['POST_VALIDATING', 'CANARY_CHECK'].includes(status)) {
      showDoctorRepair('verifying', parsed.info);
    }
  } else if (parsed.phase === 'fixed') {
    if (doctorRepair.active || doctorRepair.pendingFailure) showDoctorRepair('fixed', parsed.info);
  } else if (parsed.phase === 'escalated') {
    if (doctorRepair.active || doctorRepair.pendingFailure) {
      escalateDoctorRepair(parsed.info, {
        title: 'Deployment failed — Doctor escalated',
        message: diagText(doctor.detail, parsed.info.rootCause),
        items: [], diag: parsed.info.diag, stage: doctorRepair.stage || 'EXECUTION',
      });
    }
  }
}

/* Run payload -> banner; returns true only for an explicitly active
   repair, which is what may suppress a terminal-looking run status. */
function syncDoctorRepairFromRun(run) {
  const parsed = parseDoctorRepairPayload(run);
  if (!parsed) return false;
  if (parsed.phase === 'fixing' || parsed.phase === 'verifying') {
    showDoctorRepair(parsed.phase, parsed.info);
    return true;
  }
  if (parsed.phase === 'fixed' && (doctorRepair.active || doctorRepair.pendingFailure)) {
    showDoctorRepair('fixed', parsed.info);
    return true;
  }
  return false;
}

function resetExecutionView({ preserveLog = false } = {}) {
  clearDoctorRepairState();
  latestRunStatus = null;
  document.querySelector('#live-card')?.classList.add('d-none');
  document.querySelector('#doctor-diagnostics')?.classList.add('d-none');
  const doctorReport = document.querySelector('#doctor-report');
  if (doctorReport) doctorReport.innerHTML = '';
  const blockedTitle = document.querySelector('#exec-blocked-title');
  if (blockedTitle) blockedTitle.textContent = '';
  const blockedMsg = document.querySelector('#exec-blocked-message');
  if (blockedMsg) blockedMsg.textContent = '';
  STAGE_ORDER.forEach(stage => setStage(stage, null, 'Waiting'));
  document.querySelector('#exec-blocked').classList.add('d-none');
  document.querySelector('#exec-blocked-list').innerHTML = '';
  const diagHost = document.querySelector('#exec-failure-diagnostics');
  if (diagHost) diagHost.innerHTML = '';
  document.querySelector('#exec-steps').innerHTML = '';
  document.querySelector('#exec-steps-block').classList.add('d-none');
  document.querySelector('#exec-transfer-block').classList.add('d-none');
  if (!preserveLog) {
    execLog.innerHTML = '';
    execLastSeq = 0;
    execLogLines = 0;
    doctorLogMarker = '';
  } else {
    execLastSeq = 0;
  }
  execHydratedRunId = null;
  setCurrentActivity('Waiting for deployment to start');
  execRetryBtn.classList.add('d-none');
  execCancelBtn?.classList.add('d-none');
}

function setRunStatus(status) {
  /* Mid-repair the run is still running, whatever a stale status says;
     final paths clear the repair before calling this. */
  if (doctorRepair.active && doctorRepair.phase !== 'fixed' &&
      ['FAILED', 'BLOCKED'].includes(status)) {
    status = 'RUNNING';
    const style = { cls: 'badge-modern', text: 'Doctor repairing…' };
    execStatus.className = style.cls;
    execStatus.textContent = style.text;
    execStartBtn.classList.add('d-none');
    execRetryBtn.classList.add('d-none');
    execCancelBtn?.classList.remove('d-none');
    execPreflightBtn?.classList.add('d-none');
    return false;
  }
  const style = RUN_STATUS_STYLE[status] || { cls: 'badge-modern', text: status || 'Not started' };
  execStatus.className = style.cls;
  execStatus.textContent = style.text;
  const finished = ['SUCCEEDED', 'FAILED', 'BLOCKED', 'NEEDS_ENVIRONMENT'].includes(status);
  execStartBtn.classList.toggle('d-none', Boolean(status) && !['NONE', 'NEEDS_ENVIRONMENT'].includes(status));
  execRetryBtn.classList.toggle('d-none', !['FAILED', 'BLOCKED'].includes(status));
  execCancelBtn?.classList.toggle('d-none', !['PENDING', 'RUNNING'].includes(status));
  // Preflight is read-only, so it stays available except while a run holds the
  // session open.
  execPreflightBtn?.classList.toggle('d-none', ['PENDING', 'RUNNING'].includes(status));
  return finished;
}

/* ── Blocked gate: the actionable reason, never just "failed" ── */
function renderBlocked(title, message, items, diagnostics) {
  if (latestRunStatus === 'SUCCEEDED') return;
  document.querySelector('#live-card')?.classList.add('d-none');
  const host = document.querySelector('#exec-blocked');
  const diag = diagnostics?.hasAny !== undefined ? diagnostics : extractDiagnostics(diagnostics);
  document.querySelector('#exec-blocked-title').textContent = title;
  // Root cause first. A bare "exit code 1" / "=== ExecStart ===" style
  // message is demoted below the diagnostics, never the headline.
  message = humanizeDiagString(message || '');
  const headline = diag.rootCause || (message && !BARE_EXIT_CODE.test(message.trim()) ? message : '');
  const messageEl = document.querySelector('#exec-blocked-message');
  messageEl.textContent = headline ||
    'The deployment stopped. The server-reported reason is in the journal excerpt and transparency log below.';
  const meta = [];
  if (message && headline && message !== headline) meta.push(message);
  if (diag.exitCode !== null && diag.exitCode !== undefined && diag.exitCode !== '') {
    meta.push(`Exit code: ${diag.exitCode}`);
  }
  document.querySelector('#exec-blocked-list').innerHTML =
    [...(items || []), ...meta].map(item => `<li>${escapeHtml(item)}</li>`).join('');
  const diagHost = document.querySelector('#exec-failure-diagnostics');
  if (diagHost) diagHost.innerHTML = diagnosticsHtml(diag);
  host.classList.remove('d-none');
  refreshIcons();
}

/* ── Transferred release summary ── */
function renderTransfer(transfer) {
  if (!transfer) return;
  const block = document.querySelector('#exec-transfer-block');
  block.classList.remove('d-none');
  document.querySelector('#exec-transfer-badge').textContent =
    `${transfer.total_files || 0} files · ${Math.round((transfer.total_bytes || 0) / 1024)} KB` +
    (transfer.reused ? ' · reused, transfer skipped' : '');

  const categories = Object.entries(transfer.categories || {});
  const tiles = [
    ['Commit', (transfer.commit_sha || '').slice(0, 12) || '—'],
    ['Project files', transfer.repository_files || 0],
    ['Generated artifacts', transfer.artifact_files || 0],
    ['Withheld paths', transfer.excluded_count || 0],
  ];
  document.querySelector('#exec-transfer').innerHTML = `
    <div class="exec-transfer-tiles">
      ${tiles.map(([label, value]) => `
        <div class="plan-tile">
          <span class="plan-tile-label">${escapeHtml(label)}</span>
          <span class="plan-tile-value">${escapeHtml(value)}</span>
        </div>`).join('')}
    </div>
    ${categories.length ? `<div class="exec-transfer-cats">
      ${categories.map(([name, count]) => `<span class="fact-chip">${escapeHtml(name)} · ${count}</span>`).join('')}
    </div>` : ''}
    <div class="exec-transfer-path"><strong>Release directory</strong> <code>${escapeHtml(transfer.release_directory || '—')}</code></div>
    ${(transfer.warnings || []).map(w => `<div class="plan-finding is-warning"><i data-lucide="triangle-alert"></i><span>${escapeHtml(w)}</span></div>`).join('')}`;
  refreshIcons();
}

/* ── Per-step results ── */
const STEP_STYLE = {
  SUCCEEDED: { cls: 'is-done',    icon: 'check' },
  FAILED:    { cls: 'is-failed',  icon: 'x' },
  SKIPPED:   { cls: 'is-skipped', icon: 'minus' },
  RUNNING:   { cls: 'is-active',  icon: 'loader' },
  CHECKING:  { cls: 'is-warn',    icon: 'stethoscope' },
};

function upsertStep(stepId, title, outcome, note, extra, diagnostics, opts = {}) {
  const diag = diagnostics?.hasAny !== undefined ? diagnostics : extractDiagnostics(diagnostics);
  const host = document.querySelector('#exec-steps');
  document.querySelector('#exec-steps-block').classList.remove('d-none');
  /* A failed step is not a failed deployment until escalation: while
     the Doctor repairs (or may still repair) it stays running/checking
     with its root cause, never red. opts.final marks the real end. */
  let effectiveOutcome = outcome;
  let effectiveNote = note;
  let effectiveExtra = extra;
  if (outcome === 'FAILED' && !opts.final) {
    doctorRepair.lastFailedStep = { stepId, title, note, extra, diag };
    if (!doctorRepair.stepId) doctorRepair.stepId = stepId;
    if (title && doctorRepair.stepId === stepId) doctorRepair.stepTitle = title;
    if (doctorRepair.active && doctorRepair.phase !== 'fixed') {
      effectiveOutcome = 'RUNNING';
      effectiveNote = `${DOCTOR_PHASE_TITLES[doctorRepair.phase] || 'Doctor is fixing…'}` +
        `${diag.rootCause || note ? ` Root cause: ${diag.rootCause || note}` : ''}`;
      effectiveExtra = 'Doctor repairing';
    } else {
      effectiveOutcome = 'CHECKING';
      effectiveNote = diag.rootCause || note;
      effectiveExtra = 'Checking for a Doctor fix';
    }
  }
  const style = STEP_STYLE[effectiveOutcome] || STEP_STYLE.RUNNING;
  const existing = host.querySelector(`[data-step-id="${stepId}"]`);
  const html = `
    <li class="exec-step ${style.cls}" data-step-id="${escapeHtml(stepId)}">
      <span class="exec-step-mark"><i data-lucide="${style.icon}"></i></span>
      <div class="exec-step-body">
        <div class="exec-step-top">
          <span class="exec-step-title">${escapeHtml(title || stepId)}</span>
          ${effectiveExtra ? `<span class="exec-step-meta">${escapeHtml(effectiveExtra)}</span>` : ''}
        </div>
        ${(() => {
          const text = (effectiveOutcome === 'FAILED' && (diag.rootCause || effectiveNote)) || effectiveNote;
          return text ? `<p class="exec-step-note${['FAILED', 'CHECKING'].includes(effectiveOutcome) ? ' is-root-cause' : ''}">${escapeHtml(text)}</p>` : '';
        })()}
        ${effectiveOutcome === 'FAILED' ? diagnosticsHtml({ ...diag, rootCause: '' }) : ''}
      </div>
    </li>`;
  if (existing) existing.outerHTML = html;
  else host.insertAdjacentHTML('beforeend', html);
  document.querySelector('#exec-steps-badge').textContent =
    `${host.querySelectorAll('.exec-step.is-done, .exec-step.is-skipped').length}/${host.children.length}`;
  refreshIcons();
  /* The repaired step succeeding is proof of the fix even if the
     doctor.fixed event was missed. */
  if (outcome === 'SUCCEEDED' && !opts.fromDoctor && doctorRepair.active &&
      doctorRepair.phase !== 'fixed' && doctorRepair.stepId === stepId) {
    showDoctorRepair('fixed', { stepId, stepTitle: title });
  }
}

/* ── Transparency log ── */
const LOG_LEVEL_CLASS = { ERROR: 'is-error', WARN: 'is-warning', INFO: '' };

function appendLog(event) {
  if (!event) return;
  const time = event.created_at ? new Date(event.created_at).toLocaleTimeString() : '';
  const diag = extractDiagnostics(event.data, event);
  let message = event.message || '';
  if (diag.rootCause && !message.includes(diag.rootCause)) {
    message = message ? `${message} — Root cause: ${diag.rootCause}` : `Root cause: ${diag.rootCause}`;
  }
  if (diag.nextAction && event.level === 'ERROR' && !message.includes(diag.nextAction)) {
    message += ` Next: ${diag.nextAction}`;
  }
  execLog.insertAdjacentHTML('beforeend', `
    <div class="exec-log-line ${LOG_LEVEL_CLASS[event.level] || ''}">
      <span class="exec-log-time">${escapeHtml(time)}</span>
      <span class="exec-log-type">${escapeHtml(event.type || '')}</span>
      <span class="exec-log-msg">${escapeHtml(message)}</span>
    </div>`);
  // Cap DOM growth on long deployments; the badge keeps the true total.
  while (execLog.children.length > 600) execLog.firstElementChild.remove();
  execLogLines += 1;
  document.querySelector('#exec-log-badge').textContent = `${execLogLines} events`;
  if (!execLog.hidden) execLog.scrollTop = execLog.scrollHeight;
}

function appendDoctorLog(doctor) {
  if (!doctor?.status || !execLog) return;
  const marker = `${doctor.updated_at || ''}|${doctor.status}|${doctor.detail || ''}`;
  if (marker === doctorLogMarker) return;
  doctorLogMarker = marker;
  const terminal = ['FAILED', 'ESCALATED', 'USER_ACTION_REQUIRED', 'UNAVAILABLE'].includes(doctor.status);
  appendLog({
    created_at: doctor.updated_at,
    type: `doctor.${doctor.status.toLowerCase()}`,
    level: terminal ? 'ERROR' : 'INFO',
    message: `${DOCTOR_STATUS_LABELS[doctor.status] || doctor.status}${doctor.detail ? `: ${doctor.detail}` : ''}`,
  });
}

/* ── Event -> UI mapping ── */
function applyEvent(event) {
  if (!event || event.seq <= execLastSeq) return;
  execLastSeq = event.seq;
  appendLog(event);

  switch (event.type) {
    case 'job.start':
      setStage('SSH', 'is-active', 'Connecting');
      break;
    case 'ssh.connected':
      setStage('SSH', 'is-done', event.data?.user ? `Connected as ${event.data.user}` : 'Connected');
      break;
    case 'ssh.host_key_changed':
      setStage('SSH', 'is-warn', 'Host key changed');
      break;
    case 'ssh.host_key_rejected':
      setStage('SSH', 'is-failed', 'Host key does not match — deployment stopped');
      break;
    case 'ssh.host_key_trusted':
      setStage('SSH', 'is-done', 'Connected · host key now trusted');
      break;
    case 'capability.start':
      setStage('CAPABILITY', 'is-active', 'Scanning');
      break;
    case 'capability.remediation.start':
      setStage('CAPABILITY', 'is-active', 'AI Doctor fixing server…');
      showDoctorRepair('fixing', { ...doctorRepairInfoFrom(event, event.message), stage: 'CAPABILITY' });
      break;
    case 'capability.remediation.end':
      if (event.level === 'ERROR') {
        /* Not a final failure yet: the Doctor may try the next fix;
           capability.end / blocked / escalation decides. */
        setStage('CAPABILITY', 'is-active', 'Auto-fix did not take — Doctor checking…');
        if (doctorRepair.active) {
          showDoctorRepair('fixing', { ...doctorRepairInfoFrom(event, event.message), stage: 'CAPABILITY' });
        }
      } else {
        setStage('CAPABILITY', 'is-active', 'Fixed — re-scanning');
        showDoctorRepair('verifying', { ...doctorRepairInfoFrom(event, event.message), stage: 'CAPABILITY' });
      }
      break;
    case 'capability.end':
      if (event.level === 'ERROR') {
        const diag = extractDiagnostics(event.data, event);
        setStage('CAPABILITY', 'is-active', 'Checking for a Doctor fix…');
        deferFailure({
          title: 'Server environment needs attention',
          message: event.message || '', items: [], diag, stage: 'CAPABILITY',
        });
      } else {
        setStage('CAPABILITY', 'is-done', event.message);
        if (doctorRepair.active && doctorRepair.stage === 'CAPABILITY') {
          showDoctorRepair('fixed', { ...doctorRepairInfoFrom(event), stage: 'CAPABILITY' });
        }
      }
      break;
    case 'transfer.start':
      setStage('TRANSFER', 'is-active', 'Transferring');
      break;
    case 'transfer.pack':
      setStage('TRANSFER', 'is-active', `Packing ${event.data?.files || 0} files`);
      break;
    case 'transfer.done':
      setStage('TRANSFER', 'is-done', `${event.data?.files || 0} files delivered`);
      break;
    case 'transfer.reused':
      setStage('TRANSFER', 'is-done',
        `Already on server — reusing ${event.data?.files || 0} files, transfer skipped`);
      setCurrentActivity(event.message || 'Reusing the release already on the server', 'transfer');
      break;
    case 'validation.start':
      setStage('VALIDATION', 'is-active', 'Running preflight checks');
      break;
    case 'validation.remediation.start':
      setStage('VALIDATION', 'is-active', 'AI Doctor fixing server environment…');
      showDoctorRepair('fixing', { ...doctorRepairInfoFrom(event, event.message), stage: 'VALIDATION' });
      break;
    case 'validation.remediation.end':
      setStage('VALIDATION', 'is-active', 'Fixed — retrying preflight');
      showDoctorRepair('verifying', { ...doctorRepairInfoFrom(event, event.message), stage: 'VALIDATION' });
      break;
    case 'validation.end':
      if (event.level === 'ERROR') {
        const diag = extractDiagnostics(event.data, event);
        setStage('VALIDATION', 'is-active', 'Checking for a Doctor fix…');
        deferFailure({
          title: 'Preflight validation failed',
          message: event.message || '', items: [], diag, stage: 'VALIDATION',
        });
      } else {
        setStage('VALIDATION', 'is-done', 'Preflight validation passed');
        if (doctorRepair.active && doctorRepair.stage === 'VALIDATION') {
          showDoctorRepair('fixed', { ...doctorRepairInfoFrom(event), stage: 'VALIDATION' });
        }
      }
      break;
    case 'execution.start':
      setStage('EXECUTION', 'is-active', 'Running steps');
      break;
    case 'step.start':
    case 'step.retry': {
      cancelPendingFailure();
      const retryingRepair = doctorRepair.active && doctorRepair.phase === 'fixing' &&
        doctorRepair.stepId && doctorRepair.stepId === event.step_id;
      upsertStep(event.step_id, event.data?.title, 'RUNNING', '',
        event.data?.detached ? 'detached' : '');
      if (retryingRepair) {
        /* The step re-running after a fix is the verification. */
        showDoctorRepair('verifying', {
          ...doctorRepairInfoFrom(event, event.message),
          stepId: event.step_id, stepTitle: event.data?.title, stage: 'EXECUTION',
        });
      } else if (event.type === 'step.retry') {
        setCurrentActivity(event.message || `Retrying step: ${event.data?.title || event.step_id}`, 'doctor');
      }
      break;
    }
    case 'step.end': {
      const diag = extractDiagnostics(event.data, event);
      upsertStep(
        event.step_id, event.data?.title, event.data?.outcome,
        diag.rootCause || event.data?.note,
        event.data?.duration_seconds ? `${event.data.duration_seconds}s` : '',
        diag,
      );
      if (event.data?.outcome === 'FAILED') {
        /* Not failed yet: the Doctor gets its chance in-run. The panel
           shows only on escalation / grace expiry / terminal status. */
        setStage('EXECUTION', 'is-active',
          doctorRepair.active ? DOCTOR_PHASE_STAGE_NOTES[doctorRepair.phase]
            : 'Error detected — checking for a Doctor fix…');
        deferFailure({
          title: `Step failed: ${event.data?.title || event.step_id}`,
          message: event.data?.note || event.message || '', items: [], diag,
          stage: 'EXECUTION',
        });
      }
      // The build happens once, here — never during preflight validation.
      if (BUILD_STEP_IDS.includes(event.step_id) && event.data?.outcome === 'SUCCEEDED') {
        setStage('EXECUTION', 'is-active', 'Build completed successfully');
      }
      break;
    }
    case 'done':
      cancelPendingFailure();
      setStage('EXECUTION', 'is-done', 'All steps complete');
      if (doctorRepair.active && doctorRepair.phase !== 'fixed') {
        showDoctorRepair('fixed', doctorRepairInfoFrom(event));
      }
      setCurrentActivity('Deployment complete', 'deployment');
      break;
    case 'doctor.status': {
      // Pass every field through (mode, provider, report, diagnostics…),
      // not just status/detail, so the Doctor card stays honest live.
      const doctor = {
        ...(event.data || {}),
        status: event.data?.status,
        detail: event.data?.detail || event.message,
        updated_at: event.created_at,
      };
      doctorLogMarker = `${doctor.updated_at || ''}|${doctor.status}|${doctor.detail || ''}`;
      renderDoctorStatus(doctor, { log: false });
      setCurrentActivity(`AI Doctor · ${DOCTOR_STATUS_LABELS[doctor.status] || doctor.status}${doctor.detail ? ` · ${doctor.detail}` : ''}`, 'doctor');
      break;
    }
    case 'doctor.result': {
      setCurrentActivity(`AI Doctor · ${event.message || 'Final report ready'}`, 'doctor');
      const parsed = parseDoctorRepairPayload(event.data || {});
      if (parsed?.phase === 'escalated' && (doctorRepair.active || doctorRepair.pendingFailure)) {
        escalateDoctorRepair(parsed.info, {
          title: 'Deployment failed — Doctor escalated',
          message: event.message || '', items: [], diag: parsed.info.diag,
          stage: doctorRepair.stage || 'EXECUTION',
        });
      } else if (parsed && parsed.phase !== 'escalated' &&
                 (doctorRepair.active || doctorRepair.pendingFailure)) {
        showDoctorRepair(parsed.phase, parsed.info);
      }
      break;
    }
    case 'doctor.diagnosing':
    case 'doctor.audit':
    case 'step.diagnostics': {
      const info = doctorRepairInfoFrom(event, event.message);
      if (event.type === 'doctor.diagnosing' || doctorRepair.active) {
        showDoctorRepair('fixing', { ...info, stepId: event.step_id || info.stepId });
      }
      break;
    }
    case 'doctor.fixing':
    case 'doctor.repairing':
    case 'doctor.repair.start':
      showDoctorRepair('fixing', {
        ...doctorRepairInfoFrom(event, event.message),
        stepId: event.step_id || doctorRepairInfoFrom(event).stepId,
      });
      break;
    case 'doctor.verifying':
    case 'doctor.retrying':
      showDoctorRepair('verifying', {
        ...doctorRepairInfoFrom(event, event.message),
        stepId: event.step_id || doctorRepairInfoFrom(event).stepId,
      });
      break;
    case 'doctor.fixed':
    case 'doctor.recovered':
    case 'doctor.repair.end':
      if (event.level === 'ERROR' || event.data?.succeeded === false) {
        deferFailure({
          title: 'Deployment failed', message: event.message || '', items: [],
          diag: extractDiagnostics(event.data, event),
          stage: doctorRepair.stage || 'EXECUTION',
        });
      } else {
        showDoctorRepair('fixed', {
          ...doctorRepairInfoFrom(event, event.message),
          stepId: event.step_id || doctorRepairInfoFrom(event).stepId,
        });
      }
      break;
    case 'doctor.escalated':
    case 'doctor.failed': {
      const info = doctorRepairInfoFrom(event, event.message);
      escalateDoctorRepair(info, {
        title: 'Deployment failed — Doctor escalated',
        message: event.message || '', items: [], diag: info.diag,
        stage: info.stage || doctorRepair.stage || 'EXECUTION',
      });
      break;
    }
    case 'error':
    case 'blocked': {
      const diag = extractDiagnostics(event.data, event);
      const data = event.data || {};
      const repairHint = data.will_retry === true || data.retrying === true ||
        data.doctor_repairing === true || data.repair_in_progress === true ||
        data.final === false;
      const final = !repairHint && (data.final === true || data.escalated === true ||
        data.terminal === true || /escalat/i.test(String(data.status || '')));
      if (repairHint && !doctorRepair.active) {
        showDoctorRepair('fixing', doctorRepairInfoFrom(event, event.message));
      }
      if (event.type === 'blocked' && !diag.hasAny && !doctorRepair.active && !final) {
        setCurrentActivity(`Deployment blocked · ${event.message || 'A deployment gate is closed.'}`, 'deployment');
        break;
      }
      /* Held while the Doctor repairs; only a final escalation (or
         grace expiry / terminal run status) shows the failure panel. */
      deferFailure({
        title: event.type === 'blocked' ? 'Deployment blocked' : 'Deployment failed',
        message: event.message || '', items: [], diag,
        stage: doctorRepair.stage || 'EXECUTION', final,
        onConfirm: () => {
          if (execStream) { execStream.close(); execStream = null; }
          if (activeRunId) refreshRun(activeRunId);
        },
      });
      break;
    }
    default: {
      /* Any other doctor.* transparency entry (replayed via polling
         too): map by its phase word, ignore the rest. */
      if (String(event.type || '').startsWith('doctor.')) {
        const phase = normalizeDoctorPhase(String(event.type).slice('doctor.'.length));
        const info = doctorRepairInfoFrom(event, event.message);
        if (phase === 'fixing' || phase === 'verifying') {
          showDoctorRepair(phase, { ...info, stepId: event.step_id || info.stepId });
        } else if (phase === 'fixed' && (doctorRepair.active || doctorRepair.pendingFailure)) {
          showDoctorRepair('fixed', { ...info, stepId: event.step_id || info.stepId });
        } else if (phase === 'escalated' && (doctorRepair.active || doctorRepair.pendingFailure)) {
          escalateDoctorRepair(info, {
            title: 'Deployment failed — Doctor escalated',
            message: event.message || '', items: [], diag: info.diag,
            stage: info.stage || doctorRepair.stage || 'EXECUTION',
          });
        }
      }
      break;
    }
  }
}


/* ── Live link card (deployment success) ─────────────────────── */
function renderLiveCard(run) {
  const card = document.querySelector('#live-card');
  if (!card) return;
  const liveUrl = run && run.status === 'SUCCEEDED' ? (run.live_url || run.direct_url) : null;
  if (!liveUrl) { card.classList.add('d-none'); return; }
  const urlEl = document.querySelector('#live-card-url');
  const openEl = document.querySelector('#live-card-open');
  const secondary = document.querySelector('#live-card-secondary');
  if (urlEl) { urlEl.href = liveUrl; urlEl.textContent = liveUrl; }
  if (openEl) openEl.href = liveUrl;
  const extras = [];
  if (run.direct_url && run.direct_url !== liveUrl) extras.push(`Direct: ${run.direct_url}`);
  if (run.health_url) extras.push(`Health: ${run.health_url}`);
  if (secondary) {
    secondary.textContent = extras.join('  ·  ');
    secondary.classList.toggle('d-none', !extras.length);
  }
  card.dataset.liveUrl = liveUrl;
  card.classList.remove('d-none');
  refreshIcons();
}
document.addEventListener('click', async (event) => {
  const copyBtn = event.target.closest('#live-card-copy');
  if (!copyBtn) return;
  const url = document.querySelector('#live-card')?.dataset.liveUrl;
  if (!url) return;
  try { await navigator.clipboard.writeText(url); showToast('Live link copied', 'copy'); }
  catch { showToast(url, 'link'); }
});

/* ── Run state rendering (used for both restore and completion) ── */
let latestRunStatus = '';
function renderRun(run) {
  if (!run) return false;
  latestRunStatus = run.status || '';
  activeRunId = run.run_id;
  showExecution();
  renderLiveCard(run);
  /* Polling fallback for doctor state: an explicitly active repair on
     the payload (or one already showing from events) keeps the run
     "running" and suppresses the failure panel, even if the run
     status momentarily reads FAILED/BLOCKED. A terminal status with
     no active repair is the final escalation and shows the panel. */
  const explicitRepair = syncDoctorRepairFromRun(run);
  const terminal = ['FAILED', 'BLOCKED'].includes(run.status);
  const repairing = explicitRepair ||
    (doctorRepair.active && doctorRepair.phase !== 'fixed' &&
     ['PENDING', 'RUNNING'].includes(run.status));
  if (run.status === 'SUCCEEDED') {
    cancelPendingFailure();
    document.querySelector('#exec-blocked')?.classList.add('d-none');
    const diagHost = document.querySelector('#exec-failure-diagnostics');
    if (diagHost) diagHost.innerHTML = '';
    const doctorPanel = document.querySelector('#doctor-diagnostics');
    if (doctorPanel) doctorPanel.classList.add('d-none');
    setCurrentActivity(run.live_url ? `Deployment complete · live at ${run.live_url}` : 'Deployment complete', 'deployment');
    if (doctorRepair.active && doctorRepair.phase !== 'fixed') {
      showDoctorRepair('fixed', doctorRepairInfoFrom(run));
    }
  } else if (terminal && !explicitRepair) {
    /* Final: clear the banner/deferral before rendering failure. */
    cancelPendingFailure();
    hideDoctorRepair();
  } else if (run.status === 'NEEDS_ENVIRONMENT') {
    cancelPendingFailure();
    hideDoctorRepair();
  }
  const finished = repairing && terminal
    ? (setRunStatus('RUNNING'), false)
    : setRunStatus(run.status);
  if (repairing && doctorRepair.phase !== 'fixed') {
    const status = document.querySelector('#exec-status');
    if (status) { status.className = 'badge-modern'; status.textContent = 'Doctor repairing…'; }
  }

  if (run.transfer) renderTransfer(run.transfer);
  (run.execution?.steps || []).forEach(step => upsertStep(
    step.step_id, step.title, step.outcome, step.note,
    step.duration_seconds ? `${step.duration_seconds}s` : '',
    extractDiagnostics(step),
    { final: terminal && !explicitRepair },
  ));
  if (repairing && terminal) return false;

  if (run.status === 'BLOCKED') {
    const capability = run.capability;
    const validation = run.validation;
    const blockedOnCapability = capability && capability.outcome === 'FAIL';
    const infraBlocked = !blockedOnCapability && (validation?.checks || [])
      .some(c => c.outcome === 'FAIL' && c.category === 'infrastructure')
      && !(validation?.checks || []).some(c => c.outcome === 'FAIL' && c.category !== 'infrastructure');
    renderBlocked(
      blockedOnCapability || infraBlocked ? 'Server environment needs attention'
        : 'The transferred project has errors',
      run.error || '',
      blockedOnCapability ? (capability.required_upgrades || []) : (validation?.failures || []),
      extractDiagnostics(run, capability, validation),
    );
    setStage(blockedOnCapability ? 'CAPABILITY' : 'VALIDATION', 'is-failed', 'Blocked');
  } else if (run.status === 'NEEDS_ENVIRONMENT') {
    setStage('TRANSFER', 'is-failed', 'Environment values needed');
    setCurrentActivity('Waiting for required environment values', 'deployment');
    loadEnvironmentSchema();
  } else if (run.status === 'FAILED') {
    const failedStep = (run.execution?.steps || []).find(step =>
      step.step_id === run.execution?.failed_step_id || step.outcome === 'FAILED');
    const diag = extractDiagnostics(run, run.execution, failedStep);
    renderBlocked(
      failedStep ? `Deployment failed at: ${failedStep.title || failedStep.step_id}` : 'Deployment failed',
      run.error || failedStep?.note || '',
      failedStep ? [`Failed step: ${failedStep.title || failedStep.step_id} (${failedStep.step_id})`] : [],
      diag,
    );
    setStage('EXECUTION', 'is-failed', diag.rootCause || 'Failed — see the failure panel');
    setCurrentActivity(`Deployment failed · ${diag.rootCause || run.error || 'See the failure panel below.'}`, 'deployment');
  }
  return finished;
}

/* ── SSE subscription ── */
let execFallbackTimer = null;
function stopExecFallback() {
  if (execFallbackTimer) { clearInterval(execFallbackTimer); execFallbackTimer = null; }
}
function startExecFallback(runId) {
  if (execFallbackTimer) return;
  // The stream dropped: reconcile by polling, bounded (~30 min), instead
  // of leaving spinners running forever. Stops on terminal status or
  // when SSE delivers again.
  let attempts = 0;
  execFallbackTimer = setInterval(async () => {
    attempts += 1;
    const status = await refreshRun(runId);
    if (attempts >= 360 || (['SUCCEEDED', 'FAILED', 'BLOCKED', 'NEEDS_ENVIRONMENT'].includes(status) &&
        !doctorRepair.active)) {
      stopExecFallback();
      if (attempts >= 360 && !status) {
        setCurrentActivity('Lost contact with LaunchForge — check it is still running in its terminal, then refresh this page.', 'deployment');
        showToast('Lost contact with the deployment. Refresh the page to reconnect.', 'circle-alert');
      }
    }
  }, 5000);
}
function subscribeRun(runId) {
  stopExecFallback();
  if (execStream) { execStream.close(); execStream = null; }
  execStream = new EventSource(`/api/deployment-runs/${encodeURIComponent(runId)}/events?after=${execLastSeq}`);

  const handle = message => {
    stopExecFallback(); // SSE is alive again
    let event = null;
    try { event = JSON.parse(message.data); } catch (_) { return; }
    applyEvent(event);
    if (event.type === 'done') {
      execStream.close();
      execStream = null;
      refreshRun(runId);
    } else if (['error', 'blocked'].includes(event.type)) {
      if (doctorRepair.active || doctorRepair.pendingFailure) {
        /* Possibly mid-repair: keep the stream open for doctor.fixed
           and reconcile by polling; a terminal run status with no
           active repair closes it in refreshRun. */
        refreshRun(runId);
      } else {
        execStream.close();
        execStream = null;
        refreshRun(runId);
      }
    }
  };

  // Named SSE events need explicit listeners; onmessage only sees unnamed ones.
  ['job.start', 'ssh.connected', 'ssh.host_key_changed', 'ssh.host_key_rejected', 'ssh.host_key_trusted',
   'capability.start', 'capability.check', 'capability.remediation.start', 'capability.remediation.end',
   'capability.end', 'transfer.start', 'transfer.fetch', 'transfer.pack', 'file.write',
   'transfer.done', 'transfer.reused', 'transfer.warning', 'validation.start', 'build/test', 'validation.end',
   'validation.remediation.start', 'validation.remediation.end',
   'execution.start', 'step.start', 'step.retry', 'step.end',
   'doctor.status', 'doctor.result', 'doctor.fixing', 'doctor.verifying', 'doctor.fixed',
   'doctor.escalated', 'doctor.failed', 'doctor.diagnosing', 'doctor.audit', 'step.diagnostics', 'doctor.repairing',
   'doctor.recovered', 'doctor.retrying', 'doctor.repair.start', 'doctor.repair.end',
   'done', 'error', 'blocked',
  ].forEach(name => execStream.addEventListener(name, handle));
  execStream.onmessage = handle;
  execStream.onerror = () => {
    // Browser auto-retries SSE, but if the API is gone that retries
    // forever behind a spinner. Poll for the real state meanwhile.
    if (execStream && execStream.readyState === EventSource.CLOSED) {
      execStream = null;
      refreshRun(runId);
    } else {
      startExecFallback(runId);
    }
  };
}

let lastTerminalToast = '';
async function refreshRun(runId) {
  try {
    const response = await fetchWithTimeout(`/api/deployment-runs/${encodeURIComponent(runId)}?after=${execLastSeq}`, {}, 20000);
    if (!response.ok) return null;
    const run = await response.json();
    /* Transparency-log entries (incl. doctor.*) replay through the
       same applyEvent path as SSE, then the payload's doctor state
       reconciles anything the stream missed. */
    (run.events || []).forEach(applyEvent);
    renderRun(run);
    if (['SUCCEEDED', 'FAILED', 'BLOCKED', 'NEEDS_ENVIRONMENT'].includes(run.status) &&
        !doctorRepair.active && execStream) {
      execStream.close();
      execStream = null;
    }
    const toastKey = `${runId}:${run.status}`;
    if (toastKey !== lastTerminalToast) {
      if (run.status === 'SUCCEEDED') showToast('Deployment complete', 'rocket');
      if (run.status === 'FAILED' && !doctorRepair.active) showToast('Deployment failed — root cause and next action are in the panel below', 'circle-alert');
      if (run.status === 'BLOCKED' && !doctorRepair.active) showToast('Deployment stopped before any change — see the reason below', 'octagon-alert');
      if (run.status === 'NEEDS_ENVIRONMENT') showToast('Required environment values are missing — enter them below to resume', 'key-round');
      if (['SUCCEEDED', 'FAILED', 'BLOCKED', 'NEEDS_ENVIRONMENT'].includes(run.status)) lastTerminalToast = toastKey;
    }
    return run.status;
  } catch (error) {
    console.error('Could not refresh deployment run:', error);
    return null;
  }
}

async function attachRun(runId) {
  if (!runId) return;
  if (execHydratedRunId === runId) {
    await refreshRun(runId);
    return;
  }
  let run;
  try {
    const response = await fetchWithTimeout(`/api/deployment-runs/${encodeURIComponent(runId)}?after=0`, {}, 20000);
    if (!response.ok) return;
    run = await response.json();
  } catch (error) {
    console.error('Could not attach to deployment run:', error);
    return;
  }
  resetExecutionView({ preserveLog: execLogLines > 0 });
  execHydratedRunId = runId;
  activeRunId = runId;
  sessionStorage.setItem('launchforge-run-id', runId);
  (run.events || []).forEach(applyEvent);
  renderRun(run);
  if (['PENDING', 'RUNNING'].includes(run.status)) subscribeRun(runId);
}

async function syncRunFromJob(run) {
  if (!run?.run_id) return;
  showExecution();
  await attachRun(run.run_id);
}

async function watchApprovedJob(jobId) {
  if (!jobId) return;
  const token = `${jobId}:${Date.now()}`;
  watchApprovedJob.token = token;
  const deadline = Date.now() + 30 * 60 * 1000;
  let consecutiveErrors = 0;
  for (let attempt = 0; attempt < 1800 && watchApprovedJob.token === token; attempt += 1) {
    if (Date.now() > deadline) {
      setCurrentActivity('Still following the deployment in the background — refresh this page for the latest state.', 'doctor');
      break;
    }
    try {
      const response = await fetchWithTimeout(`/api/deployment-jobs/${encodeURIComponent(jobId)}`, {}, 20000);
      if (!response.ok) break;
      consecutiveErrors = 0;
      const data = await response.json();
      renderDoctorStatus(data.doctor);
      if (data.run) await syncRunFromJob(data.run).catch(err => console.error('Run sync failed:', err));
      const doctorDone = ['WAITING_FOR_NEXT_STEP', 'UNAVAILABLE', 'FAILED', 'USER_ACTION_REQUIRED', 'ESCALATED', 'VERIFIED', 'ROLLED_BACK', 'COMPLETED'].includes(data.doctor?.status);
      const runDone = !data.run || ['SUCCEEDED', 'FAILED', 'BLOCKED', 'NEEDS_ENVIRONMENT'].includes(data.run.status);
      if (doctorDone && runDone) break;
    } catch (error) {
      consecutiveErrors += 1;
      console.error('Could not follow AI Doctor progress:', error);
      if (consecutiveErrors >= 8) {
        setCurrentActivity('Lost contact with LaunchForge while following the Doctor — check it is still running, then refresh this page.', 'doctor');
        showToast('Lost contact with LaunchForge. Refresh the page to reconnect.', 'circle-alert');
        break;
      }
    }
    await new Promise(resolve => setTimeout(resolve, 1000));
  }
}
watchApprovedJob.token = '';

async function startExecution(url, button, loadingText) {
  button.dataset.defaultText = button.dataset.defaultText || button.querySelector('span').textContent;
  setButtonLoading(button, loadingText, true);
  try {
    const response = await fetchWithTimeout(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ server_id: sessionStorage.getItem('launchforge-target-server-id') || sessionStorage.getItem('launchforge-connected-server-id') || null }),
    }, 60000);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = data.detail;
      if (detail && typeof detail === 'object' && detail.run_id) {
        // A run is already going: attach to it instead of starting a second one.
        sessionStorage.setItem('launchforge-run-id', detail.run_id);
        execLastSeq = 0;
        await refreshRun(detail.run_id);
        subscribeRun(detail.run_id);
        return;
      }
      throw new Error(apiErrorMessage(data, 'The deployment could not be started.'));
    }
    resetExecutionView();
    sessionStorage.setItem('launchforge-run-id', data.run_id);
    activeRunId = data.run_id;
    setRunStatus(data.status || 'PENDING');
    subscribeRun(data.run_id);
    showToast('Deployment started', 'rocket');
  } catch (error) {
    showToast(error.message, 'circle-alert');
  } finally {
    setButtonLoading(button, button.dataset.defaultText, false);
  }
}

execStartBtn?.addEventListener('click', () => {
  if (!activeDeploymentJobId) return;
  startExecution(
    `/api/deployment-jobs/${encodeURIComponent(activeDeploymentJobId)}/execute`,
    execStartBtn, 'Starting…',
  );
});

/* ── Read-only preflight: verifies the server, changes nothing ── */
const CHECK_OUTCOME_CLASS = { PASS: 'is-done', WARN: 'is-warn', FAIL: 'is-failed', SKIPPED: 'is-skipped' };

function renderPreflight(result) {
  const capability = result.capability || {};
  const checks = capability.checks || [];
  const blocking = checks.filter(c => c.outcome === 'FAIL');
  document.querySelector('#exec-steps-block').classList.remove('d-none');
  document.querySelector('#exec-steps').innerHTML = checks.map(check => `
    <li class="exec-step ${CHECK_OUTCOME_CLASS[check.outcome] || ''}">
      <span class="exec-step-mark"><i data-lucide="${
        { PASS: 'check', WARN: 'triangle-alert', FAIL: 'x' }[check.outcome] || 'minus'
      }"></i></span>
      <div class="exec-step-body">
        <div class="exec-step-top">
          <span class="exec-step-title">${escapeHtml(check.label)}</span>
          <span class="exec-step-meta">${escapeHtml(check.detected || '')}</span>
        </div>
        <p class="exec-step-note">Needs ${escapeHtml(check.required || '')}${
          check.remedy ? ` · ${escapeHtml(check.remedy)}` : ''}</p>
      </div>
    </li>`).join('');
  document.querySelector('#exec-steps-badge').textContent =
    `${checks.length - blocking.length}/${checks.length} ready`;

  setStage('SSH', 'is-done', `Preflight connected as ${result.ssh_user || 'unknown'}${
    result.host_key_trusted ? ' · host key verified' : ' · host key now trusted'}`);
  setStage('CAPABILITY', blocking.length ? 'is-failed' : 'is-done',
    blocking.length ? `${blocking.length} requirement(s) not met` : 'All requirements met (read-only check)');

  if (blocking.length) {
    renderBlocked(
      'Preflight found unmet server requirements',
      'Nothing was installed, started, or changed on the server.',
      capability.required_upgrades || [],
    );
  } else {
    document.querySelector('#exec-blocked').classList.add('d-none');
    showToast('Preflight passed — the server can run this plan', 'check-circle-2');
  }
  refreshIcons();
}

execPreflightBtn?.addEventListener('click', async () => {
  if (!activeDeploymentJobId) return;
  setButtonLoading(execPreflightBtn, 'Checking…', true);
  try {
    // SSH connect + capability scan can legitimately take minutes.
    const response = await fetchWithTimeout(
      `/api/deployment-jobs/${encodeURIComponent(activeDeploymentJobId)}/preflight`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ server_id: sessionStorage.getItem('launchforge-target-server-id') || sessionStorage.getItem('launchforge-connected-server-id') || null }),
      },
      240000,
    );
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = data.detail;
      if (detail && typeof detail === 'object' && detail.code === 'HOST_KEY_MISMATCH') {
        setStage('SSH', 'is-failed', 'Host key does not match');
        renderBlocked('SSH host key does not match', detail.message, [
          `Trusted fingerprint: ${detail.expected}`,
          `Presented fingerprint: ${detail.presented}`,
          'If the server was rebuilt intentionally, reconnect it to trust the new key.',
        ]);
        return;
      }
      throw new Error(apiErrorMessage(data, 'The preflight check could not be completed.'));
    }
    resetExecutionView();
    renderPreflight(data);
  } catch (error) {
    showToast(error.message, 'circle-alert');
  } finally {
    setButtonLoading(execPreflightBtn, execPreflightBtn.dataset.defaultText, false);
  }
});

execRetryBtn?.addEventListener('click', () => {
  if (!activeRunId) return;
  startExecution(`/api/deployment-runs/${encodeURIComponent(activeRunId)}/retry`, execRetryBtn, 'Retrying…');
});

execCancelBtn?.addEventListener('click', async () => {
  if (!activeRunId) return;
  setButtonLoading(execCancelBtn, 'Cancelling…', true);
  try {
    const response = await fetchWithTimeout(`/api/deployment-runs/${encodeURIComponent(activeRunId)}/cancel`, { method: 'POST' }, 30000);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(apiErrorMessage(data, 'Could not cancel the deployment.'));
    clearDoctorRepairState();
    setCurrentActivity('Cancellation requested — stopping the deployment safely…', 'deployment');
    showToast('Cancellation requested; the active server process will be stopped safely.', 'ban');
  } catch (error) {
    showToast(error.message, 'circle-alert');
  } finally {
    setButtonLoading(execCancelBtn, execCancelBtn.dataset.defaultText || 'Cancel deployment', false);
  }
});

/* ── Restore an in-flight or finished run on page load ── */
async function restoreExecution() {
  if (!activeDeploymentJobId) return;
  try {
    // Gate 2 only opens once Gate 1 has closed, so check the job first.
    const jobResponse = await fetchWithTimeout(`/api/deployment-jobs/${encodeURIComponent(activeDeploymentJobId)}`, {}, 20000);
    if (!jobResponse.ok) return;
    const job = await jobResponse.json();
    if (job.status !== 'APPROVED') return;
    showExecution();
    unlockWizardStep(5);
    setRunStatus('NONE');

    const response = await fetchWithTimeout(`/api/deployment-jobs/${encodeURIComponent(activeDeploymentJobId)}/run`, {}, 20000);
    if (!response.ok) return;  // Approved, but never executed yet.
    const run = await response.json();
    resetExecutionView();
    execHydratedRunId = run.run_id;
    (run.events || []).forEach(applyEvent);
    renderRun(run);
    sessionStorage.setItem('launchforge-run-id', run.run_id);
    if (['PENDING', 'RUNNING'].includes(run.status)) subscribeRun(run.run_id);
    void watchApprovedJob(activeDeploymentJobId);
  } catch (error) {
    console.error('Could not restore the deployment run:', error);
  }
}

restoreExecution();

/* ── Initial icon render ─────────────────────────────────────── */
refreshIcons();
