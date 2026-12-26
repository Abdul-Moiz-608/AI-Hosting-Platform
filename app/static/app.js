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
function diagText(...values) {
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) return value.trim();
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
      const main = diagText(item.description, item.action, item.message, item.name, item.fix, item.id);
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
  };
  diag.hasAny = Boolean(diag.rootCause || diag.classification || diag.journal ||
    diag.triedFixes.length || diag.nextAction || diag.summary || diag.escalationReason);
  return diag;
}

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
   TUNNEL STATUS (original logic — preserved exactly)
═══════════════════════════════════════════════════════════════ */
async function loadTunnelStatusHome() {
  try {
    const statusRes = await fetchWithTimeout('/api/tunnel', {}, 10000);
    if (!statusRes.ok) return;
    const data = await statusRes.json();
    const link    = document.querySelector('#tunnel-status-home');
    const offline = document.querySelector('#tunnel-offline-home');
    if (data.public_url) {
      link.href = data.public_url;
      link.textContent = data.public_url;
      link.classList.remove('d-none');
      if (offline) offline.classList.add('d-none');
    } else {
      link.classList.add('d-none');
      if (offline) { offline.classList.remove('d-none'); offline.textContent = 'offline'; }
    }
    const dashTunnel = document.querySelector('#dash-tunnel-status');
    if (dashTunnel) dashTunnel.textContent = data.public_url ? 'Online' : 'Offline';
    const navText = document.querySelector('#nav-status-text');
    if (navText) navText.textContent = data.public_url ? 'Tunnel online' : 'Platform online';
  } catch (err) {
    console.error('Tunnel status error:', err);
    const offline = document.querySelector('#tunnel-offline-home');
    if (offline) { offline.classList.remove('d-none'); offline.textContent = 'status unavailable — is LaunchForge still running?'; }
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
async function loadServers() {
  if (loadServersInFlight) return; // 10s interval must not stack requests
  loadServersInFlight = true;
  try {
  // Update tunnel link in servers page header
  try {
    const statusRes = await fetchWithTimeout('/api/tunnel', {}, 10000);
    if (statusRes.ok) {
      const statusData = await statusRes.json();
      const statusLink  = document.querySelector('#tunnel-status');
      const offlineSpan = document.querySelector('#tunnel-offline');
      if (statusData.public_url) {
        statusLink.href = statusData.public_url;
        statusLink.textContent = statusData.public_url;
        statusLink.classList.remove('d-none');
        if (offlineSpan) offlineSpan.classList.add('d-none');
      } else {
        statusLink.classList.add('d-none');
        if (offlineSpan) {
          offlineSpan.classList.remove('d-none');
          offlineSpan.textContent = 'offline';
        }
      }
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
              <span class="fact-chip">OS · ${escapeHtml(facts.os || '—')}</span>
              <span class="fact-chip">RAM · ${facts.ram_mb ? `${facts.ram_mb} MB` : '—'}</span>
              <span class="fact-chip">CPU · —</span>
              <span class="fact-chip">Disk · ${facts.disk_gb ? `${facts.disk_gb} GB` : '—'}</span>
              <span class="fact-chip">Latency · —</span>
            </div>
            <div class="server-host" style="margin-top:12px;">
              Last heartbeat · ${lastSeen ? relativeTime(lastSeen) : 'Not yet reported'}
            </div>
            <div class="server-card-actions">
              ${ready ? `<button class="button button-ghost button-sm" type="button" data-server-action="disconnect" data-server-id="${s.id}"><i data-lucide="unplug"></i><span>Disconnect</span></button>` : ''}
              ${offline ? `<button class="button button-ghost button-sm" type="button" data-server-action="reconnect" data-server-id="${s.id}"><i data-lucide="plug-zap"></i><span>Reconnect</span></button>` : ''}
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

  button.disabled = true;
  try {
    const response = await fetchWithTimeout(action.path(button.dataset.serverId), { method: action.method }, 75000);
    if (!response.ok) {
      const error = await response.json().catch(() => ({}));
      throw new Error(apiErrorMessage(error, 'That server action could not be completed.'));
    }
    // Reconnecting reissues a bootstrap token, so show the onboarding panel again.
    if (button.dataset.serverAction === 'reconnect') showOnboarding(await response.json());
    showToast(action.toast, action.icon);
    await loadServers();
  } catch (error) {
    showToast(error.message, 'circle-alert', 9000);
    button.disabled = false;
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

/* Shared by registration and reconnect so both render the same panel. */
function showOnboarding(server) {
  serverReady = false;
  document.querySelector('#continue-to-repository').disabled = true;
  document.querySelector('#bootstrap-command').textContent = server.bootstrap_command;
  const publicUrl = document.querySelector('#public-url');
  publicUrl.href        = server.public_url;
  publicUrl.textContent = server.public_url;

  onboarding.classList.remove('d-none');
  sessionStorage.setItem('launchforge-connected-server-id', server.id);
  document.querySelector('#empty-state').classList.add('d-none');
  onboarding.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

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

    showOnboarding(server);
    form.reset();
    resetDetection();
    const detectedLabel = providerLabelFrom(server);
    showToast(server.provider_status === 'VERIFIED' && detectedLabel
      ? `✓ ${detectedLabel} verified`
      : detectedLabel ? `Server connected · ${detectedLabel}` : 'Server connected', 'shield-check');
    await loadServers();
  } catch (error) {
    showToast(error.message, 'circle-alert', 10000);
  } finally {
    setButtonLoading(button, 'Connect server', false);
  }
});

/* ── Copy buttons (original logic — preserved, animation added) */
document.querySelectorAll('.copy').forEach(button => {
  button.addEventListener('click', async () => {
    const target = document.querySelector(`#${button.dataset.copy}`);
    try {
      await navigator.clipboard.writeText(target.textContent);
    } catch (_) {
      showToast('Copy failed — select the text and copy it manually (Ctrl+C).', 'circle-alert');
      return;
    }
    showToast('Copied to clipboard', 'copy-check');
    button.classList.add('copy-success');
    // Swap icon
    const icon = button.querySelector('i');
    if (icon) { icon.setAttribute('data-lucide', 'check'); refreshIcons(); }
    setTimeout(() => {
      button.classList.remove('copy-success');
      if (icon) { icon.setAttribute('data-lucide', 'copy'); refreshIcons(); }
    }, 1400);
  });
});

/* ═══════════════════════════════════════════════════════════════
   DEPLOY PAGE — Repository validation & deployment
   (Original logic — preserved exactly)
═══════════════════════════════════════════════════════════════ */
const repositoryForm  = document.querySelector('#repository-form');
const repositoryCard  = document.querySelector('#repository-card');
const repositoryError = document.querySelector('#repository-error');
let repositoryMetadata = null;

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

    const response = await fetchWithTimeout('/api/repositories/metadata', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ repository_url: value }),
    }, 120000);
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
      `${data.archived ? 'Archived' : 'Active'} · ${data.empty_repo ? 'Empty repository' : 'Files detected'} · ${data.visibility || 'Public'}`;

    repositoryCard.classList.remove('d-none');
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
    const response = await fetchWithTimeout('/api/deployment-jobs', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({
        repository_url:      repositoryMetadata.url,
        repository_metadata: repositoryMetadata,
        strategy:            strategy,
      }),
    }, 30000);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(apiErrorMessage(data, 'Could not queue deployment.'));
    rememberDeploymentJob(data.jobId);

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

function resetExecutionView({ preserveLog = false } = {}) {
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
  const host = document.querySelector('#exec-blocked');
  const diag = diagnostics?.hasAny !== undefined ? diagnostics : extractDiagnostics(diagnostics);
  document.querySelector('#exec-blocked-title').textContent = title;
  // Root cause first. A bare "exit code 1" / "=== ExecStart ===" style
  // message is demoted below the diagnostics, never the headline.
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
};

function upsertStep(stepId, title, outcome, note, extra, diagnostics) {
  const diag = diagnostics?.hasAny !== undefined ? diagnostics : extractDiagnostics(diagnostics);
  const host = document.querySelector('#exec-steps');
  document.querySelector('#exec-steps-block').classList.remove('d-none');
  const style = STEP_STYLE[outcome] || STEP_STYLE.RUNNING;
  const existing = host.querySelector(`[data-step-id="${stepId}"]`);
  const html = `
    <li class="exec-step ${style.cls}" data-step-id="${escapeHtml(stepId)}">
      <span class="exec-step-mark"><i data-lucide="${style.icon}"></i></span>
      <div class="exec-step-body">
        <div class="exec-step-top">
          <span class="exec-step-title">${escapeHtml(title || stepId)}</span>
          ${extra ? `<span class="exec-step-meta">${escapeHtml(extra)}</span>` : ''}
        </div>
        ${(() => {
          const text = (outcome === 'FAILED' && (diag.rootCause || note)) || note;
          return text ? `<p class="exec-step-note${outcome === 'FAILED' ? ' is-root-cause' : ''}">${escapeHtml(text)}</p>` : '';
        })()}
        ${outcome === 'FAILED' ? diagnosticsHtml({ ...diag, rootCause: '' }) : ''}
      </div>
    </li>`;
  if (existing) existing.outerHTML = html;
  else host.insertAdjacentHTML('beforeend', html);
  document.querySelector('#exec-steps-badge').textContent =
    `${host.querySelectorAll('.exec-step.is-done, .exec-step.is-skipped').length}/${host.children.length}`;
  refreshIcons();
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
      setCurrentActivity(event.message || 'AI Doctor is fixing a server requirement', 'doctor');
      break;
    case 'capability.remediation.end':
      setStage('CAPABILITY', event.level === 'ERROR' ? 'is-warn' : 'is-active',
        event.level === 'ERROR' ? 'Auto-fix failed — see log' : 'Fixed — re-scanning');
      break;
    case 'capability.end':
      setStage('CAPABILITY', event.level === 'ERROR' ? 'is-failed' : 'is-done', event.message);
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
      setCurrentActivity(event.message || 'AI Doctor is repairing the server environment', 'doctor');
      break;
    case 'validation.remediation.end':
      setStage('VALIDATION', 'is-active', 'Fixed — retrying preflight');
      break;
    case 'validation.end':
      setStage('VALIDATION', event.level === 'ERROR' ? 'is-failed' : 'is-done',
        event.level === 'ERROR' ? 'Preflight validation failed' : 'Preflight validation passed');
      break;
    case 'execution.start':
      setStage('EXECUTION', 'is-active', 'Running steps');
      break;
    case 'step.start':
      upsertStep(event.step_id, event.data?.title, 'RUNNING', '',
        event.data?.detached ? 'detached' : '');
      break;
    case 'step.end': {
      const diag = extractDiagnostics(event.data, event);
      upsertStep(
        event.step_id, event.data?.title, event.data?.outcome,
        diag.rootCause || event.data?.note,
        event.data?.duration_seconds ? `${event.data.duration_seconds}s` : '',
        diag,
      );
      if (event.data?.outcome === 'FAILED') {
        renderBlocked(`Step failed: ${event.data?.title || event.step_id}`,
          event.data?.note || event.message || '', [], diag);
      }
      // The build happens once, here — never during preflight validation.
      if (BUILD_STEP_IDS.includes(event.step_id) && event.data?.outcome === 'SUCCEEDED') {
        setStage('EXECUTION', 'is-active', 'Build completed successfully');
      }
      break;
    }
    case 'done':
      setStage('EXECUTION', 'is-done', 'All steps complete');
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
    case 'doctor.result':
      setCurrentActivity(`AI Doctor · ${event.message || 'Final report ready'}`, 'doctor');
      break;
    case 'error': {
      const diag = extractDiagnostics(event.data, event);
      setCurrentActivity(`Deployment stopped · ${diag.rootCause || event.message || 'See the failure panel below.'}`, 'deployment');
      renderBlocked('Deployment failed', event.message || '', [], diag);
      break;
    }
    case 'blocked': {
      const diag = extractDiagnostics(event.data, event);
      setCurrentActivity(`Deployment blocked · ${diag.rootCause || event.message || 'A deployment gate is closed.'}`, 'deployment');
      if (diag.hasAny) renderBlocked('Deployment blocked', event.message || '', [], diag);
      break;
    }
    default:
      break;
  }
}

/* ── Run state rendering (used for both restore and completion) ── */
function renderRun(run) {
  if (!run) return false;
  activeRunId = run.run_id;
  showExecution();
  const finished = setRunStatus(run.status);

  if (run.transfer) renderTransfer(run.transfer);
  (run.execution?.steps || []).forEach(step => upsertStep(
    step.step_id, step.title, step.outcome, step.note,
    step.duration_seconds ? `${step.duration_seconds}s` : '',
    extractDiagnostics(step),
  ));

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
    if (attempts >= 360 || ['SUCCEEDED', 'FAILED', 'BLOCKED', 'NEEDS_ENVIRONMENT'].includes(status)) {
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
    if (['done', 'error', 'blocked'].includes(event.type)) {
      execStream.close();
      execStream = null;
      refreshRun(runId);
    }
  };

  // Named SSE events need explicit listeners; onmessage only sees unnamed ones.
  ['job.start', 'ssh.connected', 'ssh.host_key_changed', 'ssh.host_key_rejected', 'ssh.host_key_trusted',
   'capability.start', 'capability.check', 'capability.remediation.start', 'capability.remediation.end',
   'capability.end', 'transfer.start', 'transfer.fetch', 'transfer.pack', 'file.write',
   'transfer.done', 'transfer.reused', 'transfer.warning', 'validation.start', 'build/test', 'validation.end',
   'validation.remediation.start', 'validation.remediation.end',
   'execution.start', 'step.start', 'step.retry', 'step.end', 'doctor.status', 'doctor.result', 'done', 'error', 'blocked',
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
    (run.events || []).forEach(applyEvent);
    renderRun(run);
    const toastKey = `${runId}:${run.status}`;
    if (toastKey !== lastTerminalToast) {
      if (run.status === 'SUCCEEDED') showToast('Deployment complete', 'rocket');
      if (run.status === 'FAILED')    showToast('Deployment failed — root cause and next action are in the panel below', 'circle-alert');
      if (run.status === 'BLOCKED')   showToast('Deployment stopped before any change — see the reason below', 'octagon-alert');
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
      body: JSON.stringify({ server_id: sessionStorage.getItem('launchforge-connected-server-id') || null }),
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
        body: JSON.stringify({ server_id: sessionStorage.getItem('launchforge-connected-server-id') || null }),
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
