/* LaunchForge fx.js — original, dependency-free cinematic layer.
   1) Inline icon set (replaces the old icon CDN so the UI works offline)
   2) Layered canvas: particle network + orbital rings, pointer-reactive
   3) Layered glass sweep on cards (pointer-tracked light, no tilt)
   4) Scroll-reveal transitions
   Everything honours prefers-reduced-motion. */
(function () {
  'use strict';
  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const finePointer = window.matchMedia('(pointer: fine)').matches;

  /* ── 1 · Icons ───────────────────────────────────────────────
     Simple geometric glyphs drawn for this UI. app.js calls
     window.lucide.createIcons() after rendering dynamic HTML, so we
     expose that exact hook. */
  const P = {
    'arrow-left': '<line x1="20" y1="12" x2="4" y2="12"/><polyline points="10 6 4 12 10 18"/>',
    'book-open': '<path d="M12 6c-2-1.6-4.8-2-8-2v14c3.2 0 6 .4 8 2 2-1.6 4.8-2 8-2V4c-3.2 0-6 .4-8 2z"/><path d="M12 6v14"/>',
    eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
    'layout-dashboard': '<rect x="3.5" y="3.5" width="7" height="9" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="5.5" rx="1.5"/><rect x="13.5" y="12" width="7" height="8.5" rx="1.5"/><rect x="3.5" y="15.5" width="7" height="5" rx="1.5"/>',
    'log-out': '<path d="M9 21H6a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/>',
    user: '<circle cx="12" cy="8" r="4"/><path d="M4.5 20.5a7.5 7.5 0 0 1 15 0"/>',
    activity: '<polyline points="3 12 8 12 11 5 14 19 17 12 21 12"/>',
    'arrow-right': '<line x1="4" y1="12" x2="20" y2="12"/><polyline points="14 6 20 12 14 18"/>',
    ban: '<circle cx="12" cy="12" r="9"/><line x1="6" y1="6" x2="18" y2="18"/>',
    braces: '<path d="M8 4c-2 0-3 1-3 3v3c0 1-1 2-2 2 1 0 2 1 2 2v3c0 2 1 3 3 3"/><path d="M16 4c2 0 3 1 3 3v3c0 1 1 2 2 2-1 0-2 1-2 2v3c0 2-1 3-3 3"/>',
    check: '<polyline points="4 12.5 9.5 18 20 6.5"/>',
    'check-circle-2': '<circle cx="12" cy="12" r="9"/><polyline points="8 12.5 11 15.5 16 9"/>',
    'chevron-down': '<polyline points="5 9 12 16 19 9"/>',
    'circle-alert': '<circle cx="12" cy="12" r="9"/><line x1="12" y1="8" x2="12" y2="13"/><circle cx="12" cy="16.6" r="0.6" fill="currentColor"/>',
    'circle-check': '<circle cx="12" cy="12" r="9"/><polyline points="8 12.5 11 15.5 16 9"/>',
    'circle-x': '<circle cx="12" cy="12" r="9"/><line x1="9" y1="9" x2="15" y2="15"/><line x1="15" y1="9" x2="9" y2="15"/>',
    'clock-3': '<circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.5 14"/>',
    cloud: '<path d="M7 18h10a4 4 0 0 0 .6-7.95A6 6 0 0 0 6.2 8.6 4.5 4.5 0 0 0 7 18z"/>',
    'cloud-cog': '<path d="M7 18h10a4 4 0 0 0 .6-7.95A6 6 0 0 0 6.2 8.6 4.5 4.5 0 0 0 7 18z"/><circle cx="12" cy="13.5" r="1.6"/>',
    'code-2': '<polyline points="8 7 3.5 12 8 17"/><polyline points="16 7 20.5 12 16 17"/>',
    container: '<rect x="3" y="6" width="18" height="12" rx="1.5"/><line x1="8" y1="6" x2="8" y2="18"/><line x1="13" y1="6" x2="13" y2="18"/><line x1="18" y1="6" x2="18" y2="18"/>',
    copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/>',
    'copy-check': '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/><polyline points="12.5 14.5 14.5 16.5 18 13"/>',
    cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="10" y="10" width="4" height="4"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
    database: '<ellipse cx="12" cy="5.5" rx="7.5" ry="2.8"/><path d="M4.5 5.5v13c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8v-13"/><path d="M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8"/>',
    download: '<path d="M12 4v11"/><polyline points="6.5 10.5 12 16 17.5 10.5"/><path d="M4 20h16"/>',
    eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
    'file-code-2': '<path d="M6 3h8l4 4v14H6z"/><polyline points="14 3 14 7 18 7"/><polyline points="10 12 8 14.5 10 17"/><polyline points="14 12 16 14.5 14 17"/>',
    'git-branch': '<circle cx="6" cy="5" r="2.4"/><circle cx="6" cy="19" r="2.4"/><circle cx="18" cy="7" r="2.4"/><path d="M6 7.4v9.2M18 9.4c0 4-5 3.4-8.6 5"/>',
    'git-fork': '<circle cx="6" cy="4.5" r="2.2"/><circle cx="18" cy="4.5" r="2.2"/><circle cx="12" cy="19.5" r="2.2"/><path d="M6 6.7v3.8a2 2 0 0 0 2 2h8a2 2 0 0 0 2-2V6.7M12 12.5v4.8"/>',
    github: '<circle cx="12" cy="12" r="9"/><polyline points="9 9 6.5 12 9 15"/><polyline points="15 9 17.5 12 15 15"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.7 2.6 4 5.7 4 9s-1.3 6.4-4 9c-2.7-2.6-4-5.7-4-9s1.3-6.4 4-9z"/>',
    info: '<circle cx="12" cy="12" r="9"/><line x1="12" y1="11" x2="12" y2="16.5"/><circle cx="12" cy="7.8" r="0.6" fill="currentColor"/>',
    'key-round': '<circle cx="8" cy="15" r="4.5"/><path d="M11.2 11.8 20 3M16.5 6.5l3 3M13.8 9.2l2.4 2.4"/>',
    layers: '<polygon points="12 3 21 8 12 13 3 8"/><polyline points="3.5 12.5 12 17.5 20.5 12.5"/><polyline points="3.5 16.5 12 21.5 20.5 16.5"/>',
    'link-2': '<path d="M10 14a4.5 4.5 0 0 0 6.4 0l3-3a4.5 4.5 0 1 0-6.4-6.4l-1.5 1.5"/><path d="M14 10a4.5 4.5 0 0 0-6.4 0l-3 3a4.5 4.5 0 1 0 6.4 6.4l1.5-1.5"/>',
    'list-checks': '<polyline points="3.5 6.5 5.5 8.5 9 5"/><line x1="12" y1="6.5" x2="21" y2="6.5"/><polyline points="3.5 12.5 5.5 14.5 9 11"/><line x1="12" y1="12.5" x2="21" y2="12.5"/><polyline points="3.5 18.5 5.5 20.5 9 17"/><line x1="12" y1="18.5" x2="21" y2="18.5"/>',
    info: '<circle cx="12" cy="12" r="9"/><line x1="12" y1="11" x2="12" y2="16.5"/><circle cx="12" cy="7.8" r="0.6" fill="currentColor"/>',
    'list-ordered': '<path d="M10 6h11M10 12h11M10 18h11"/><path d="M4 5.5 5.5 4.5v4M4 15.5h2.2L4 19h2.5"/>',
    loader: '<path d="M12 3a9 9 0 1 0 9 9"/>',
    wrench: '<path d="M14.7 6.3a4.5 4.5 0 0 0-6 6L3 18l3 3 5.7-5.7a4.5 4.5 0 0 0 6-6L14 13l-3-3 3.7-3.7z"/>',
    'loader-circle': '<path d="M12 3a9 9 0 1 0 9 9"/>',
    'lock-keyhole': '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15" r="1.4"/>',
    menu: '<line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="17" x2="20" y2="17"/>',
    minus: '<line x1="5" y1="12" x2="19" y2="12"/>',
    moon: '<path d="M20 14.5A8.5 8.5 0 1 1 9.5 4a7 7 0 0 0 10.5 10.5z"/>',
    'octagon-alert': '<polygon points="8 3 16 3 21 8 21 16 16 21 8 21 3 16 3 8"/><line x1="12" y1="8" x2="12" y2="13"/><circle cx="12" cy="16.6" r="0.6" fill="currentColor"/>',
    package: '<path d="M12 3 20 7.5v9L12 21l-8-4.5v-9z"/><polyline points="4 7.5 12 12 20 7.5"/><line x1="12" y1="12" x2="12" y2="21"/>',
    'plug-zap': '<path d="M9 3v5M15 3v5M6.5 8h11v3.5a5.5 5.5 0 0 1-11 0z"/><path d="M12 17v4"/><polygon points="12.8 9.5 10.8 12.4 12.3 12.4 11.4 14.8 13.6 11.8 12.1 11.8" fill="currentColor" stroke="none"/>',
    plus: '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
    radio: '<circle cx="12" cy="12" r="1.8" fill="currentColor"/><path d="M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M6 6a9 9 0 0 0 0 12M18 6a9 9 0 0 1 0 12"/>',
    recycle: '<path d="M7 19a5 5 0 0 1-3.4-7.6M17 5a5 5 0 0 1 3.4 7.6"/><polyline points="3.5 7.5 3.6 11.4 7.4 10.6"/><polyline points="20.5 16.5 20.4 12.6 16.6 13.4"/>',
    rocket: '<path d="M12 15.5c5-2.5 7.5-7.5 7.5-12.5-5 0-10 2.5-12.5 7.5L4 13.5l4.5.5.5 4.5z"/><circle cx="14.5" cy="8.5" r="1.8"/><path d="M5.5 15.5c-1.2 1.2-2 3-2 5 2 0 3.8-.8 5-2"/>',
    'rotate-ccw': '<polyline points="4 5 4 10 9 10"/><path d="M4.5 10a8 8 0 1 1-.5 5"/>',
    route: '<circle cx="6" cy="19" r="2.6"/><circle cx="18" cy="5" r="2.6"/><path d="M8.6 19H15a3.5 3.5 0 0 0 0-7H9a3.5 3.5 0 0 1 0-7h.4"/>',
    'scan-search': '<path d="M4 8V5.5A1.5 1.5 0 0 1 5.5 4H8M16 4h2.5A1.5 1.5 0 0 1 20 5.5V8M20 16v2.5a1.5 1.5 0 0 1-1.5 1.5H16M8 20H5.5A1.5 1.5 0 0 1 4 18.5V16"/><circle cx="11" cy="11" r="3.4"/><line x1="13.6" y1="13.6" x2="16.5" y2="16.5"/>',
    'scroll-text': '<path d="M7 4h11a2 2 0 0 1 2 2v13a1.5 1.5 0 0 1-3 0V6"/><path d="M7 4a2.5 2.5 0 0 0-2.5 2.5V18A2.5 2.5 0 0 0 7 20.5h10"/><line x1="9" y1="9.5" x2="14" y2="9.5"/><line x1="9" y1="13" x2="14" y2="13"/>',
    'search-check': '<circle cx="10.5" cy="10.5" r="6.5"/><line x1="15.5" y1="15.5" x2="21" y2="21"/><polyline points="7.8 10.6 9.8 12.6 13.4 8.6"/>',
    server: '<rect x="3.5" y="4.5" width="17" height="6.5" rx="2"/><rect x="3.5" y="13" width="17" height="6.5" rx="2"/><circle cx="7" cy="7.7" r="0.7" fill="currentColor"/><circle cx="7" cy="16.2" r="0.7" fill="currentColor"/>',
    'server-cog': '<rect x="3.5" y="4.5" width="17" height="6.5" rx="2"/><rect x="3.5" y="13" width="17" height="6.5" rx="2"/><circle cx="7" cy="7.7" r="0.7" fill="currentColor"/><circle cx="16.5" cy="16.2" r="1.7"/>',
    'server-off': '<rect x="3.5" y="4.5" width="17" height="6.5" rx="2"/><rect x="3.5" y="13" width="17" height="6.5" rx="2"/><line x1="4" y1="4" x2="20" y2="20"/>',
    'shield-alert': '<path d="M12 3l7.5 2.8v6c0 4.6-3.2 7.6-7.5 9.2C7.7 19.4 4.5 16.4 4.5 11.8v-6z"/><line x1="12" y1="8" x2="12" y2="13"/><circle cx="12" cy="16.4" r="0.6" fill="currentColor"/>',
    'shield-check': '<path d="M12 3l7.5 2.8v6c0 4.6-3.2 7.6-7.5 9.2C7.7 19.4 4.5 16.4 4.5 11.8v-6z"/><polyline points="9 11.8 11.2 14 15.2 9.8"/>',
    'shield-x': '<path d="M12 3l7.5 2.8v6c0 4.6-3.2 7.6-7.5 9.2C7.7 19.4 4.5 16.4 4.5 11.8v-6z"/><line x1="9.5" y1="9.5" x2="14.5" y2="14.5"/><line x1="14.5" y1="9.5" x2="9.5" y2="14.5"/>',
    sparkles: '<path d="M11 4l1.7 4.8L17.5 10.5l-4.8 1.7L11 17l-1.7-4.8L4.5 10.5l4.8-1.7z"/><path d="M18.5 15.5l.8 2.2 2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8z"/>',
    star: '<polygon points="12 3.5 14.7 9.2 21 10 16.4 14.3 17.6 20.5 12 17.5 6.4 20.5 7.6 14.3 3 10 9.3 9.2"/>',
    stethoscope: '<path d="M6 3.5v5.5a4.5 4.5 0 0 0 9 0V3.5"/><path d="M10.5 13.5v2a4.5 4.5 0 0 0 9 0v-1"/><circle cx="19.5" cy="11" r="2.2"/><circle cx="6" cy="3.5" r="1" fill="currentColor"/><circle cx="15" cy="3.5" r="1" fill="currentColor"/>',
    sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2.5M12 19v2.5M2.5 12H5M19 12h2.5M5 5l1.8 1.8M17.2 17.2 19 19M19 5l-1.8 1.8M6.8 17.2 5 19"/>',
    'trash-2': '<path d="M4 7h16M9.5 7V4.5h5V7M6.5 7l1 13h9l1-13M10 11v5.5M14 11v5.5"/>',
    'triangle-alert': '<path d="M12 4 21.5 20h-19z"/><line x1="12" y1="10" x2="12" y2="15"/><circle cx="12" cy="17.6" r="0.6" fill="currentColor"/>',
    'undo-2': '<polyline points="8.5 6 4.5 10 8.5 14"/><path d="M4.5 10H15a5 5 0 0 1 0 10h-3"/>',
    unplug: '<path d="M9 3v4M15 3v4M6.5 7h11v3a5.5 5.5 0 0 1-11 0z"/><path d="M12 15.5V18a3.5 3.5 0 0 1-3.5 3.5H5"/><line x1="4" y1="4" x2="20" y2="20"/>',
    x: '<line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/>',
    'x-circle': '<circle cx="12" cy="12" r="9"/><line x1="9" y1="9" x2="15" y2="15"/><line x1="15" y1="9" x2="9" y2="15"/>',
    zap: '<polygon points="13 2.5 4.5 13.5 11 13.5 10 21.5 19.5 10 13 10"/>',
  };
  const FALLBACK = '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="1.4" fill="currentColor"/>';

  function createIcons() {
    document.querySelectorAll('[data-lucide]').forEach(el => {
      const name = el.getAttribute('data-lucide');
      if (el.dataset.lfRendered === name) return;
      const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      svg.setAttribute('viewBox', '0 0 24 24');
      svg.setAttribute('fill', 'none');
      svg.setAttribute('stroke', 'currentColor');
      svg.setAttribute('stroke-width', '1.9');
      svg.setAttribute('stroke-linecap', 'round');
      svg.setAttribute('stroke-linejoin', 'round');
      svg.setAttribute('aria-hidden', 'true');
      svg.setAttribute('data-lucide', name);
      svg.dataset.lfRendered = name;
      if (el.className && typeof el.className === 'string') svg.setAttribute('class', el.className);
      if (el.getAttribute('style')) svg.setAttribute('style', el.getAttribute('style'));
      svg.innerHTML = P[name] || FALLBACK;
      el.replaceWith(svg);
    });
  }
  window.lucide = { createIcons };
  createIcons();
  /* Catch nodes injected without an explicit refreshIcons() call. */
  let queued = false;
  new MutationObserver(() => {
    if (queued) return;
    queued = true;
    requestAnimationFrame(() => { queued = false; createIcons(); });
  }).observe(document.body, { childList: true, subtree: true });

  /* ── 2 · Layered canvas scene ──────────────────────────────── */
  const canvas = document.querySelector('#fx-canvas');
  const pointerGlow = document.querySelector('#fx-pointer');
  let mx = innerWidth / 2, my = innerHeight / 3, tx = mx, ty = my;
  if (finePointer && !reduced) {
    addEventListener('pointermove', e => {
      tx = e.clientX; ty = e.clientY;
      document.documentElement.style.setProperty('--mx', `${(e.clientX / innerWidth) * 100}%`);
      document.documentElement.style.setProperty('--my', `${(e.clientY / innerHeight) * 100}%`);
    }, { passive: true });
  }
  if (canvas) {
    const ctx = canvas.getContext('2d');
    const DPR = Math.min(devicePixelRatio || 1, 1.5);
    let W = 0, H = 0, nodes = [], raf = 0, t = 0;
    const LINK = 130;
    function resize() {
      W = innerWidth; H = innerHeight;
      canvas.width = W * DPR; canvas.height = H * DPR;
      ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
      const count = Math.min(90, Math.floor((W * H) / 19000));
      nodes = Array.from({ length: count }, () => ({
        x: Math.random() * W, y: Math.random() * H,
        vx: (Math.random() - 0.5) * 0.32, vy: (Math.random() - 0.5) * 0.32,
        r: Math.random() * 1.7 + 0.6, tone: Math.random(),
      }));
    }
    function frame() {
      t += 0.004;
      mx += (tx - mx) * 0.06; my += (ty - my) * 0.06;
      if (pointerGlow) pointerGlow.style.transform = `translate(${mx - 320}px, ${my - 320}px)`;
      ctx.clearRect(0, 0, W, H);
      const light = document.documentElement.dataset.theme === 'light';
      /* orbital rings, upper-right depth layer */
      const ox = W * 0.82, oy = H * 0.18;
      for (let i = 0; i < 3; i++) {
        const rad = 90 + i * 74 + Math.sin(t * 2 + i) * 5;
        ctx.beginPath();
        ctx.ellipse(ox, oy, rad * 1.35, rad * 0.52, -0.42, 0, Math.PI * 2);
        ctx.strokeStyle = light ? `rgba(64,110,40,${0.13 - i * 0.03})` : `rgba(163,230,53,${0.13 - i * 0.03})`;
        ctx.lineWidth = 1;
        ctx.stroke();
        const a = t * (0.7 - i * 0.16) + i * 2.1;
        const px = ox + Math.cos(a) * rad * 1.35, py = oy + Math.sin(a) * rad * 0.52;
        ctx.beginPath(); ctx.arc(px, py, 2.4, 0, Math.PI * 2);
        ctx.fillStyle = i === 1 ? 'rgba(167,139,250,0.95)' : 'rgba(45,212,191,0.9)';
        ctx.fill();
      }
      /* particle network, pointer-reactive */
      for (const n of nodes) {
        n.x += n.vx; n.y += n.vy;
        if (n.x < 0 || n.x > W) n.vx *= -1;
        if (n.y < 0 || n.y > H) n.vy *= -1;
        const dx = n.x - mx, dy = n.y - my, d2 = dx * dx + dy * dy;
        if (d2 < 26000) { n.x += dx * 0.004; n.y += dy * 0.004; }
      }
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const a = nodes[i], b = nodes[j];
          const dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy;
          if (d2 < LINK * LINK) {
            ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y);
            ctx.strokeStyle = light
              ? `rgba(20,90,80,${0.14 * (1 - d2 / (LINK * LINK))})`
              : `rgba(45,212,191,${0.17 * (1 - d2 / (LINK * LINK))})`;
            ctx.lineWidth = 1; ctx.stroke();
          }
        }
      }
      for (const n of nodes) {
        ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = n.tone < 0.4 ? 'rgba(182,240,156,0.75)' : n.tone < 0.78 ? 'rgba(45,212,191,0.7)' : 'rgba(167,139,250,0.8)';
        ctx.fill();
      }
      if (!reduced && !document.hidden) raf = requestAnimationFrame(frame);
    }
    resize();
    frame(); /* reduced-motion: one static frame, no loop */
    addEventListener('resize', () => { resize(); if (reduced) frame(); }, { passive: true });
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && !reduced) { cancelAnimationFrame(raf); frame(); }
    });
  }

  /* ── 3 · Layered glass sweep + reveal ──────────────────────────
     Pointer-tracked light travels across the glass; the card itself
     stays put (the old 3D tilt is gone). Deploy card adds its own
     orbital border in CSS. */
  if (finePointer && !reduced) {
    const SEL = '.glass-card, .feature-card, .server-card, .deployment-option:not(:disabled), .dash-stat';
    document.addEventListener('pointermove', e => {
      const card = e.target.closest(SEL);
      document.querySelectorAll('.lf-sweep').forEach(c => { if (c !== card) c.classList.remove('lf-sweep'); });
      if (!card) return;
      const r = card.getBoundingClientRect();
      card.style.setProperty('--spot-x', `${(((e.clientX - r.left) / r.width) * 100).toFixed(1)}%`);
      card.style.setProperty('--spot-y', `${(((e.clientY - r.top) / r.height) * 100).toFixed(1)}%`);
      card.classList.add('lf-sweep');
    }, { passive: true });
    document.addEventListener('pointerleave', () =>
      document.querySelectorAll('.lf-sweep').forEach(c => c.classList.remove('lf-sweep')));
  }
  const revealTargets = document.querySelectorAll(
    '.feature-card, .tunnel-status-card, .cta-card, .server-form-card, .deploy-card, .page-header, .dash-stat, .dash-recent, .docs-section, .login-card');
  if ('IntersectionObserver' in window && !reduced) {
    revealTargets.forEach(el => el.classList.add('reveal'));
    const io = new IntersectionObserver(entries => {
      entries.forEach(en => {
        if (en.isIntersecting) { en.target.classList.add('in'); io.unobserve(en.target); }
      });
    }, { threshold: 0.12 });
    revealTargets.forEach(el => io.observe(el));
  }
})();
