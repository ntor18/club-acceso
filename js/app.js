'use strict';

(function () {
  /* ================= ANTI-CLICKJACKING ================= */
  try {
    if (window.top !== window.self) {
      document.documentElement.innerHTML = '';
      try { window.top.location = window.self.location.href; } catch (_e) {}
      return;
    }
  } catch (_e) {
    document.documentElement.innerHTML = '';
    return;
  }

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

  /* ================= SESSION & CRYPTO STATE (RAM ONLY) ================= */
  let SESSION_MASTER_BYTES = null;
  let ACTIVE_CLIENT_ID = '';
  let ACTIVE_ID_SALT = '';
  let LOG_ENDPOINT = '';
  let LOG_ENDPOINTS = [];
  let CLIENT_IP = '';
  let VAULT_DATA = null;
  let MEDIA_URLS = {};
  let BlobRegistry = [];
  let heartbeatTimer = null;
  let revCheckTimer = null;
  let searchTrackTimer = null;
  let pendingWaAction = null;

  const SESSION_ID = (function () {
    try {
      const ex = sessionStorage.getItem('pv_sid');
      if (ex) return ex;
      const b = crypto.getRandomValues(new Uint8Array(6));
      let s = 's_';
      for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
      sessionStorage.setItem('pv_sid', s);
      return s;
    } catch (_e) {
      return 's_' + Math.random().toString(36).slice(2, 10);
    }
  })();

  /* ================= WEBCRYPTO UTILITIES ================= */
  function b64ToBytes(b64) {
    const std = String(b64 || '').replace(/-/g, '+').replace(/_/g, '/').replace(/\s+/g, '');
    const pad = std + '==='.slice((std.length + 3) % 4);
    const bin = atob(pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function bytesToB64(bytes) {
    let bin = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  async function sha256Bytes(bytesOrStr) {
    const data = typeof bytesOrStr === 'string' ? new TextEncoder().encode(bytesOrStr) : bytesOrStr;
    const buf = await crypto.subtle.digest('SHA-256', data);
    return new Uint8Array(buf);
  }

  async function sha256Hex(str) {
    const arr = await sha256Bytes(String(str || ''));
    let hex = '';
    for (let i = 0; i < arr.length; i++) hex += arr[i].toString(16).padStart(2, '0');
    return hex;
  }

  function dataUriToBlobUrl(dataUri) {
    if (!dataUri || !dataUri.startsWith('data:')) return '';
    const idx = dataUri.indexOf(',');
    if (idx < 0) return '';
    const mimeMatch = dataUri.slice(0, idx).match(/data:([^;]+)/);
    const mime = mimeMatch ? mimeMatch[1] : 'image/webp';
    const bytes = b64ToBytes(dataUri.slice(idx + 1));
    const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
    BlobRegistry.push(url);
    return url;
  }

  /* ================= TOKEN EXTRACTION & URL SCRUBBING ================= */
  function extractPersonalToken() {
    let tok = '';
    try {
      const sp = new URLSearchParams(window.location.search);
      tok = sp.get('u') || sp.get('v') || sp.get('k') || '';
      if (!tok && window.location.hash) {
        const rawH = window.location.hash.slice(1);
        const hp = new URLSearchParams(rawH.includes('=') ? rawH : 'u=' + rawH);
        tok = hp.get('u') || hp.get('v') || '';
      }
      if (tok) {
        // Scrub personal link token immediately from URL bar & browser history
        window.history.replaceState(null, '', window.location.pathname);
        try { sessionStorage.setItem('pv_inv_tok', tok); } catch (_e) {}
        return { token: tok.trim(), freshClick: true };
      }
      const saved = sessionStorage.getItem('pv_inv_tok') || '';
      if (saved) return { token: saved.trim(), freshClick: false };
    } catch (_e) {}
    return { token: '', freshClick: false };
  }

  function lockScreen() {
    clearInterval(heartbeatTimer);
    clearInterval(revCheckTimer);
    SESSION_MASTER_BYTES = null;
    VAULT_DATA = null;
    BlobRegistry.forEach(u => { try { URL.revokeObjectURL(u); } catch (_e) {} });
    BlobRegistry = [];
    MEDIA_URLS = {};
    try { sessionStorage.removeItem('pv_inv_tok'); } catch (_e) {}

    const app = $('#storeApp');
    if (app) {
      app.innerHTML = '';
      app.hidden = true;
    }
    window.location.replace('/not-found');
  }

  async function detectClientIp() {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 1800);
      const r = await fetch('https://api.ipify.org?format=json', { signal: ctrl.signal });
      clearTimeout(timer);
      if (r.ok) {
        const j = await r.json();
        return String(j.ip || '').trim();
      }
    } catch (_e) {}
    return '';
  }

  async function unwrapPersonalToken(tokenStr) {
    try {
      const raw = b64ToBytes(tokenStr);
      if (raw.length !== 40) return null;
      const cidBytes = raw.slice(0, 8);
      const maskedKey = raw.slice(8, 40);
      const clientId = new TextDecoder('ascii').decode(cidBytes).toUpperCase();
      if (!/^[A-Z0-9]{8}$/.test(clientId)) return null;

      const bindDigest = await sha256Bytes('vr-link-bind-v2:' + clientId);
      const masterBytes = new Uint8Array(32);
      for (let i = 0; i < 32; i++) {
        masterBytes[i] = maskedKey[i] ^ bindDigest[i];
      }
      return { clientId, masterBytes };
    } catch (_e) {
      return null;
    }
  }

  async function aesGcmDecryptJson(rawKeyBytes, ivB64, cipherB64) {
    const key = await crypto.subtle.importKey('raw', rawKeyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToBytes(ivB64) },
      key,
      b64ToBytes(cipherB64)
    );
    return JSON.parse(new TextDecoder('utf-8').decode(plainBuf));
  }

  /* ================= AES-256-GCM ENCRYPTED TELEMETRY ================= */
  function detectDevice() {
    const ua = String(navigator.userAgent || '');
    const os = /Android/i.test(ua) ? 'Android'
      : /iPhone|iPad|iPod/i.test(ua) ? 'iOS'
      : /Windows/i.test(ua) ? 'Windows'
      : /Mac OS X/i.test(ua) ? 'macOS'
      : /Linux/i.test(ua) ? 'Linux' : 'Otro';
    const br = /Edg\//i.test(ua) ? 'Edge'
      : /OPR\//i.test(ua) ? 'Opera'
      : /Chrome\//i.test(ua) ? 'Chrome'
      : /Firefox\//i.test(ua) ? 'Firefox'
      : /Safari\//i.test(ua) ? 'Safari' : 'Web';
    return os + ' · ' + br;
  }

  async function sendEncryptedTelemetry(eventType, payloadObj = {}) {
    if (!SESSION_MASTER_BYTES || !ACTIVE_CLIENT_ID) return false;
    try {
      const suffix = new TextEncoder().encode(':telemetry-v2');
      const combined = new Uint8Array(SESSION_MASTER_BYTES.length + suffix.length);
      combined.set(SESSION_MASTER_BYTES, 0);
      combined.set(suffix, SESSION_MASTER_BYTES.length);
      const keyRaw = await crypto.subtle.digest('SHA-256', combined);
      const encKey = await crypto.subtle.importKey('raw', keyRaw, { name: 'AES-GCM' }, false, ['encrypt']);

      const rnd = crypto.getRandomValues(new Uint8Array(8));
      let evId = '';
      for (let i = 0; i < rnd.length; i++) evId += rnd[i].toString(16).padStart(2, '0');

      let savedPhone = '';
      let savedName = '';
      try {
        savedPhone = localStorage.getItem('pv_u_phone') || '';
        savedName = localStorage.getItem('pv_u_name') || '';
      } catch (_e) {}

      const record = {
        id: evId,
        ts: new Date().toISOString(),
        type: eventType,
        cid: ACTIVE_CLIENT_ID,
        sid: SESSION_ID,
        ip: CLIENT_IP,
        device: detectDevice(),
        screen: window.screen ? `${window.screen.width}x${window.screen.height}` : '',
        phone: payloadObj.phone || savedPhone || '',
        name: payloadObj.name || savedName || '',
        ...payloadObj
      };

      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ct = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv },
          encKey,
          new TextEncoder().encode(JSON.stringify(record))
        )
      );
      const packet = 'v2:' + bytesToB64(iv) + ':' + bytesToB64(ct);

      const tasks = [];
      // Local SuperApp instant relay when running on local test server
      if (location.hostname === '127.0.0.1' || location.hostname === 'localhost') {
        tasks.push(
          fetch('/__telemetry', {
            method: 'POST',
            body: packet,
            keepalive: true,
            headers: { 'Content-Type': 'text/plain' }
          }).catch(() => null)
        );
      }
      // Production multi-relay encrypted telemetry (CORS Simple POST -> 0 preflights, keepalive, HA fan-out)
      const relays = LOG_ENDPOINTS.length ? LOG_ENDPOINTS : (LOG_ENDPOINT ? [LOG_ENDPOINT] : []);
      for (const ep of relays) {
        tasks.push(
          fetch(ep, {
            method: 'POST',
            body: packet,
            keepalive: true,
            referrerPolicy: 'no-referrer',
            headers: { 'Content-Type': 'text/plain' }
          }).catch(() => null)
        );
      }
      await Promise.race([
        Promise.all(tasks),
        new Promise(res => setTimeout(res, 850))
      ]);
      return true;
    } catch (_e) {
      return false;
    }
  }

  /* ================= LIVE REVOCATION CHECK ================= */
  async function checkAccessControl() {
    const res = await fetch('access-control.json?t=' + Date.now(), { cache: 'no-store' });
    if (!res.ok) return null;
    return res.json();
  }

  async function isRevokedOrBlocked(ac, idSalt, clientId, ip) {
    if (!ac) return false;
    const revHash = await sha256Hex(idSalt + ':rev:' + clientId);
    if (Array.isArray(ac.revoked) && ac.revoked.includes(revHash)) return 'revoked';
    if (ip && Array.isArray(ac.blockedIps)) {
      const ipHash = await sha256Hex(idSalt + ':ip:' + ip);
      if (ac.blockedIps.includes(ipHash)) return 'ip_blocked';
    }
    return false;
  }

  /* ================= BOOT & VAULT UNLOCK ================= */
  async function boot() {
    const { token, freshClick } = extractPersonalToken();
    if (!token) {
      lockScreen();
      return;
    }

    const unwrapped = await unwrapPersonalToken(token);
    if (!unwrapped) {
      try { sessionStorage.removeItem('pv_inv_tok'); } catch (_e) {}
      lockScreen();
      return;
    }

    try {
      const [vaultDoc, acDoc, ip] = await Promise.all([
        fetch('vault.enc.json?t=' + Date.now(), { cache: 'no-store' }).then(r => { if (!r.ok) throw 0; return r.json(); }),
        checkAccessControl().catch(() => null),
        detectClientIp()
      ]);

      CLIENT_IP = ip;
      ACTIVE_ID_SALT = vaultDoc.idSalt || '';

      const blockReason = await isRevokedOrBlocked(acDoc, ACTIVE_ID_SALT, unwrapped.clientId, CLIENT_IP);
      if (blockReason) {
        try { sessionStorage.removeItem('pv_inv_tok'); } catch (_e) {}
        lockScreen();
        return;
      }

      // Decrypt vault in RAM — throws OperationError if clientId or any bit of token was altered!
      const plainVault = await aesGcmDecryptJson(unwrapped.masterBytes, vaultDoc.iv, vaultDoc.cipher);

      SESSION_MASTER_BYTES = unwrapped.masterBytes;
      ACTIVE_CLIENT_ID = unwrapped.clientId;
      VAULT_DATA = plainVault;
      LOG_ENDPOINT = plainVault.settings?.logEndpoint || '';
      LOG_ENDPOINTS = Array.isArray(plainVault.settings?.logEndpoints)
        ? plainVault.settings.logEndpoints.filter(Boolean)
        : (LOG_ENDPOINT ? [LOG_ENDPOINT] : []);

      if (acDoc?.bcvRate) {
        VAULT_DATA.initialBcvRate = Number(acDoc.bcvRate);
      }

      mountDecryptedStorefront();

      // Report link open immediately
      sendEncryptedTelemetry(freshClick ? 'link_open' : 'session_resume', {
        via: freshClick ? 'unique_link' : 'reload'
      });

      // Decrypt media vault in background & hydrate images into Blob URLs
      hydrateEncryptedMedia();

      // Start live revocation poller every 45s
      revCheckTimer = setInterval(async () => {
        try {
          const freshAc = await checkAccessControl();
          const status = await isRevokedOrBlocked(freshAc, ACTIVE_ID_SALT, ACTIVE_CLIENT_ID, CLIENT_IP);
          if (status) {
            try { sessionStorage.removeItem('pv_inv_tok'); } catch (_e) {}
            lockScreen();
          }
        } catch (_e) {}
      }, 45000);
    } catch (_err) {
      try { sessionStorage.removeItem('pv_inv_tok'); } catch (_e) {}
      lockScreen();
    }
  }

  async function hydrateEncryptedMedia() {
    try {
      const mRes = await fetch('vault-media.enc.json', { cache: 'default' });
      if (!mRes.ok || !SESSION_MASTER_BYTES) return;
      const mDoc = await mRes.json();
      const mediaPlain = await aesGcmDecryptJson(SESSION_MASTER_BYTES, mDoc.iv, mDoc.cipher);

      if (mediaPlain.gym) {
        const gymBlob = dataUriToBlobUrl(mediaPlain.gym);
        document.documentElement.style.setProperty('--hero-bg-img', `url("${gymBlob}")`);
      }
      if (mediaPlain.hero) {
        const heroBlob = dataUriToBlobUrl(mediaPlain.hero);
        const heroImg = $('#heroShowcaseImg');
        if (heroImg) {
          heroImg.src = heroBlob;
          heroImg.hidden = false;
        }
      }
      if (mediaPlain.items) {
        for (const [k, dataUri] of Object.entries(mediaPlain.items)) {
          MEDIA_URLS[k] = dataUriToBlobUrl(dataUri);
        }
      }
      if (typeof window.__refreshStoreMedia === 'function') {
        window.__refreshStoreMedia();
      }
    } catch (_e) {}
  }

  /* ================= RAM-ONLY STOREFRONT ENGINE ================= */
  function mountDecryptedStorefront() {
    const gate = $('#accessGate');
    if (gate) gate.hidden = true;
    document.body.classList.remove('locked');
    document.title = `${VAULT_DATA.brandName} · Suplementos Deportivos`;

    const CATS = {
      proteina: 'Proteínas',
      creatina: 'Creatinas',
      ganador: 'Ganadores',
      pre: 'Pre-entreno',
      amino: 'Aminoácidos',
      quemador: 'Quemadores',
      salud: 'Salud y vitaminas'
    };

    const GOALS = {
      masa: { label: 'Ganar masa', desc: 'Subir volumen muscular y peso magro', icon: '<path d="M4 9v6M20 9v6M7 7v10M17 7v10M7 12h10"/>' },
      fuerza: { label: 'Más fuerza', desc: 'Progresar en cargas y potencia explosiva', icon: '<path d="M5 14c0-4 3-7 7-7s7 3 7 7"/><path d="M8 14h8v5H8z"/><path d="M12 4v3"/>' },
      definicion: { label: 'Definir', desc: 'Oxidar grasa protegiendo tu músculo', icon: '<path d="M12 3c3 4 6 6.5 6 10.5A6 6 0 0 1 6 13.5C6 9.5 9 7 12 3z"/><path d="M12 13v5"/>' },
      energia: { label: 'Energía', desc: 'Máximo enfoque, hidratación y empuje', icon: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>' },
      recuperacion: { label: 'Recuperación', desc: 'Menos fatiga post-entreno y mejor descanso', icon: '<path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 3v5h5"/><path d="M12 8v4l3 2"/>' },
      salud: { label: 'Salud general', desc: 'Vitaminas, articulaciones y bienestar diario', icon: '<path d="M12 21s-8-5-8-11a4.5 4.5 0 0 1 8-2.8A4.5 4.5 0 0 1 20 10c0 6-8 11-8 11z"/><path d="M8 12h2l1-2 2 4 1-2h2"/>' }
    };

    const LEVELS = {
      principiante: { label: 'Principiante', desc: 'Menos de 6 meses o retomando el gym', bars: 1 },
      intermedio: { label: 'Intermedio', desc: 'Entrenando constante de 6 meses a 2 años', bars: 2 },
      avanzado: { label: 'Avanzado', desc: 'Más de 2 años con entrenamientos exigentes', bars: 3 }
    };

    const ROLES = ['01 · Base Principal', '02 · Soporte Clave', '03 · Potenciador'];
    const CONFIG = VAULT_DATA.settings || {};
    const PRODUCTS = (VAULT_DATA.products || []).filter(p => p.visible);
    const BRANDS = VAULT_DATA.brands || [];
    const STACKS = VAULT_DATA.stacks || {};
    const FAQS = VAULT_DATA.faq || [];
    const SVGS = VAULT_DATA.svgs || {};
    const CASHEA_LOGO_URL = VAULT_DATA.casheaLogo ? dataUriToBlobUrl(VAULT_DATA.casheaLogo) : '';

    const app = $('#storeApp');
    app.hidden = false;
    app.innerHTML = `
      <svg width="0" height="0" style="position:absolute" aria-hidden="true">
        <symbol id="vr-mark" viewBox="397 50 206 178"><path d="${esc(SVGS.markPath || '')}"/></symbol>
        <symbol id="vr-word" viewBox="329 260 343 32"><path d="${esc(SVGS.wordPath || '')}"/></symbol>
        <symbol id="ic-wa" viewBox="0 0 24 24"><path d="M12.04 2C6.58 2 2.13 6.45 2.13 11.91c0 1.75.46 3.45 1.32 4.95L2.05 22l5.25-1.38c1.45.79 3.08 1.21 4.74 1.21 5.46 0 9.91-4.45 9.91-9.91C21.95 6.45 17.5 2 12.04 2zm5.8 14.03c-.25.69-1.44 1.32-1.98 1.4-.51.08-1.15.11-1.86-.12-.43-.14-.98-.32-1.68-.62-2.96-1.28-4.89-4.26-5.04-4.46-.15-.2-1.2-1.6-1.2-3.05s.76-2.16 1.03-2.46c.27-.3.59-.37.79-.37h.57c.18 0 .43-.07.67.51.25.59.84 2.04.91 2.19.07.15.12.32.02.52-.1.2-.15.32-.3.49-.15.17-.31.39-.45.52-.15.15-.3.31-.13.61.17.3.77 1.27 1.65 2.06 1.14 1.01 2.09 1.33 2.39 1.48.3.15.47.12.64-.07.17-.2.74-.86.94-1.16.2-.3.39-.25.67-.15.27.1 1.73.82 2.03.97.3.15.49.22.57.35.07.12.07.71-.18 1.4z"/></symbol>
        <symbol id="ic-arrow" viewBox="0 0 24 24"><path d="M4 12h15M13 6l6 6-6 6" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></symbol>
      </svg>

      <div class="topbar">
        <div class="wrap topbar-inner">
          <p class="topbar-msg">${esc(CONFIG.announcement || '')}</p>
          <div class="topbar-tools">
            <span class="rate-pill"><i></i> <span id="rateLabel">BCV: cargando…</span></span>
            <button type="button" class="cur-toggle" id="curToggle">
              <span data-mode="usd">$ USD</span>
              <span data-mode="both" class="on">$ + Bs.</span>
            </button>
          </div>
        </div>
      </div>

      <header class="nav" id="nav">
        <div class="wrap nav-inner">
          <a href="#top" class="brand">
            <svg class="brand-mark" viewBox="0 0 206 178"><use href="#vr-mark"/></svg>
            <svg class="brand-word" viewBox="0 0 343 32"><use href="#vr-word"/></svg>
          </a>
          <nav class="nav-links" id="navLinks">
            <a href="#catalogo">Catálogo</a>
            <a href="#asesor">Asesor</a>
            <a href="#comprar">Cómo comprar</a>
            <a href="#mayor">Al mayor</a>
            <a href="#faq">Preguntas</a>
          </nav>
          <div class="nav-cta">
            <button type="button" class="list-btn" id="openList">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1"><path d="M6 6h15l-1.5 9h-12z"/><path d="M6 6 5 3H2"/><circle cx="9" cy="20" r="1.4"/><circle cx="18" cy="20" r="1.4"/></svg>
              <span>Mi lista</span>
              <span class="count" id="count">0</span>
            </button>
            <button type="button" class="burger" id="burger" aria-label="Menú"><span class="burger-bars"><span></span><span></span><span></span></span></button>
          </div>
        </div>
      </header>

      <main>
        <section class="hero" id="top">
          <div class="hero-bg-media" aria-hidden="true"></div>
          <div class="hero-bg-overlay" aria-hidden="true"></div>
          <div class="wrap hero-grid">
            <div class="hero-copy">
              <div class="hero-badges-top">
                <span class="eyebrow">Suplementos Deportivos · Mayor y Detal${CONFIG.city ? ' · ' + esc(CONFIG.city) : ''}</span>
              </div>
              <h1 class="display">
                <span class="line">Tu</span>
                <span class="line"><span class="rotator" id="rotator"><b class="on">masa muscular</b><b>fuerza máxima</b><b>definición</b><b>energía</b><b>recuperación</b></span></span>
                <span class="line">empieza aquí</span>
              </h1>
              <p class="hero-lead">${esc(CONFIG.heroLead || '').replace(/\*(.+?)\*/g, '<strong>$1</strong>')}</p>
              <div class="hero-actions">
                <a href="#catalogo" class="btn">Explorar catálogo <svg class="arrow-ic"><use href="#ic-arrow"/></svg></a>
                <a href="#asesor" class="btn ghost">Armar mi stack en 30s</a>
              </div>
              <div class="hero-trust">
                <div class="trust-card">
                  <svg viewBox="0 0 24 24"><path d="M12 22s7-6.2 7-12a7 7 0 1 0-14 0c0 5.8 7 12 7 12z"/><circle cx="12" cy="10" r="2.5"/></svg>
                  <div><b>Tienda Física / Pick Up</b><span>${esc(CONFIG.pickup || '')}${CONFIG.city ? ', ' + esc(CONFIG.city) : ''}</span></div>
                </div>
                <div class="trust-card">
                  <svg viewBox="0 0 24 24"><circle cx="6" cy="17" r="3"/><circle cx="18" cy="17" r="3"/><path d="M6 17h3l3-7h4l2 7M12 10 10 6H7"/></svg>
                  <div><b>Delivery Express</b><span>${esc(CONFIG.deliveryZone || '')}</span></div>
                </div>
                <div class="trust-card">
                  <svg viewBox="0 0 24 24"><path d="M3 7l9-4 9 4v10l-9 4-9-4z"/><path d="M3 7l9 4 9-4M12 11v10"/></svg>
                  <div><b>Envíos Nacionales</b><span>MRW · Zoom · Tealca a todo el país</span></div>
                </div>
                <div class="trust-card">
                  <svg viewBox="0 0 24 24"><rect x="2" y="5" width="20" height="14" rx="2"/><path d="M2 10h20M6 15h4"/></svg>
                  <div><b>Pagos a Tasa BCV</b><span>Pago Móvil BCV · Divisas · Tienda física</span></div>
                </div>
              </div>
            </div>

            <div class="hero-visual">
              <span class="hero-floating-badge">✓ 100% Originales Sellados</span>
              <div class="showcase-frame" style="min-height:320px">
                <img id="heroShowcaseImg" alt="Suplementos Originales en Tienda" width="720" height="820" hidden>
                <div class="showcase-caption">
                  <span class="float-chip"><b>${PRODUCTS.length}+</b> suplementos en stock real</span>
                  <span class="float-chip">Asesoría <b>1 a 1 Gratis</b></span>
                </div>
              </div>
            </div>
          </div>
        </section>

        <div class="marquee"><div class="marquee-track">${[...BRANDS, ...BRANDS].map(b => `<span>${esc(b)}</span>`).join('')}</div></div>

        <section class="catalog" id="catalogo">
          <div class="wrap">
            <div class="sec-head">
              <div><p class="eyebrow">Inventario Real en Tienda</p><h2 class="display">Todo lo que <em>buscas</em>,<br>en un solo lugar</h2></div>
              <p>Fotografías reales de nuestra estantería, precios en USD y Bolívares BCV. Arma tu lista y confirma disponibilidad directa por WhatsApp.</p>
            </div>
            <div class="catalog-controls">
              <div class="controls-top">
                <label class="search-box">
                  <svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/></svg>
                  <input id="q" type="search" placeholder="Buscar suplemento, marca, presentación o sabor…">
                </label>
                <div class="filter-selects">
                  <select id="brandFilter" class="sel-input"></select>
                  <select id="sortBy" class="sel-input">
                    <option value="featured">Ordenar: Destacados</option>
                    <option value="price-asc">Precio: Menor a mayor</option>
                    <option value="price-desc">Precio: Mayor a menor</option>
                    <option value="name-asc">Nombre: A – Z</option>
                  </select>
                </div>
              </div>
              <div class="chips" id="chips"></div>
              <div class="goal-filter" id="goalFilter"></div>
            </div>
            <div class="results-meta">
              <span id="resultsCount"></span>
              <button type="button" class="clear-filters" id="clearFilters" hidden>Limpiar filtros ✕</button>
            </div>
            <div class="grid" id="grid"></div>
            <div class="cat-note">
              <p>¿Buscas una presentación o sabor específico? <b>Recibimos mercancía todas las semanas.</b> Escríbenos y te confirmamos stock inmediato.</p>
              <button type="button" class="btn wa" data-wa="Hola 👋 Estoy buscando un suplemento específico en el catálogo: ">
                <svg viewBox="0 0 24 24" style="fill:currentColor"><use href="#ic-wa"/></svg> Consultar disponibilidad
              </button>
            </div>
          </div>
        </section>

        <section class="advisor" id="asesor">
          <div class="wrap">
            <div class="sec-head">
              <div><p class="eyebrow">Asesor Inteligente · 30 Segundos</p><h2 class="display">¿No sabes qué tomar?<br>Armamos tu <em>stack ideal</em></h2></div>
              <p>Elige tu objetivo y nivel de entrenamiento: seleccionamos 3 suplementos compatibles de nuestro stock activo.</p>
            </div>
            <div class="adv-shell">
              <aside class="adv-steps">
                <div class="adv-step on" data-s="1"><span class="n">01</span><div><small>Paso 1</small><strong>Tu objetivo</strong></div></div>
                <div class="adv-step" data-s="2"><span class="n">02</span><div><small>Paso 2</small><strong>Tu nivel</strong></div></div>
                <div class="adv-step" data-s="3"><span class="n">03</span><div><small>Resultado</small><strong>Tu Stack</strong></div></div>
              </aside>
              <div class="adv-body">
                <div class="adv-panel on" data-p="1"><h3>1. ¿Cuál es tu meta principal?</h3><div class="goal-grid" id="goalGrid"></div></div>
                <div class="adv-panel" data-p="2"><h3>2. ¿Cuánto tiempo llevas entrenando?</h3><div class="level-row" id="levelRow"></div><div style="margin-top:1.4rem"><button type="button" class="adv-back" data-back="1">← Cambiar objetivo</button></div></div>
                <div class="adv-panel" data-p="3">
                  <div class="stack-header"><div><span class="eyebrow" id="stackTag"></span><h3 id="stackTitle" style="margin:.4rem 0 .45rem"></h3><p id="stackText"></p></div><div class="stack-summary-badge" id="stackSummary"></div></div>
                  <div class="stack-grid" id="stack"></div>
                  <div class="stack-actions">
                    <button type="button" class="btn" id="stackAdd">+ Agregar stack completo a mi lista</button>
                    <button type="button" class="btn wa" id="stackWa"><svg viewBox="0 0 24 24" style="fill:currentColor"><use href="#ic-wa"/></svg> Asesorarme sobre este stack</button>
                    <button type="button" class="adv-back" data-back="1">↺ Empezar de nuevo</button>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        <section class="how" id="comprar">
          <div class="wrap">
            <div class="sec-head">
              <div><p class="eyebrow">Compra Fácil y Segura</p><h2 class="display">Elige. Cotiza. <em>Entrena.</em></h2></div>
              <p>Arma tu lista, revisa tu monto exacto en USD o Bolívares BCV y coordina tu entrega directa con nuestro equipo.</p>
            </div>
            <div class="how-grid">
              <article class="how-card"><div class="how-top"><span class="how-num">PASO 01 · TIENDA</span><svg viewBox="0 0 24 24"><path d="M12 22s7-6.2 7-12a7 7 0 1 0-14 0c0 5.8 7 12 7 12z"/><circle cx="12" cy="10" r="2.5"/></svg></div><h3>Tienda en ${esc(CONFIG.pickup || '')}</h3><p>Compra o retira tu pedido directamente en nuestra sede física${CONFIG.city ? ' en ' + esc(CONFIG.city) : ''}.</p></article>
              <article class="how-card"><div class="how-top"><span class="how-num">PASO 02 · DELIVERY</span><svg viewBox="0 0 24 24"><circle cx="6" cy="17" r="3"/><circle cx="18" cy="17" r="3"/><path d="M6 17h3l3-7h4l2 7M12 10 10 6H7"/></svg></div><h3>Delivery Express</h3><p>Despacho el mismo día en ${esc(CONFIG.deliveryZone || '')}.</p></article>
              <article class="how-card"><div class="how-top"><span class="how-num">PASO 03 · NACIONAL</span><svg viewBox="0 0 24 24"><path d="M3 7l9-4 9 4v10l-9 4-9-4z"/><path d="M3 7l9 4 9-4M12 11v10"/></svg></div><h3>Envíos a Todo el País</h3><p>Despachamos por <strong>MRW, Zoom o Tealca</strong> a toda Venezuela con guía de rastreo.</p></article>
              <article class="how-card how-card-cashea"><div class="how-top"><span class="how-num">PASO 04 · PAGOS</span>${CASHEA_LOGO_URL ? `<img class="cashea-card-logo" src="${CASHEA_LOGO_URL}" alt="Cashea" width="112" height="28">` : `<svg viewBox="0 0 24 24"><rect x="2" y="5" width="20" height="14" rx="2"/><path d="M2 10h20M6 15h4"/></svg>`}</div><h3>Divisas, BCV y Cashea en Tienda</h3><p>Delivery y envíos con Divisas o Pago Móvil BCV. <strong>Cashea es exclusivo pagando directo en nuestra tienda física.</strong></p></article>
            </div>

            <div class="cashea-calc">
              <div class="cashea-brand-col">
                <div class="cashea-brand-head">
                  ${CASHEA_LOGO_URL ? `<img class="cashea-official-logo" src="${CASHEA_LOGO_URL}" alt="Cashea" width="184" height="46">` : ''}
                  <span class="cashea-store-tag">Exclusivo en Tienda Física</span>
                </div>
                <h3 class="display">Compra en nuestra tienda física con Cashea</h3>
                <p>El pago con Cashea se realiza <strong>únicamente de forma presencial directo en nuestra tienda física (${esc(CONFIG.pickup || '')})</strong>. Simula tu inicial y tus 3 cuotas sin interés cada 14 días.</p>
              </div>
              <div class="cashea-controls">
                <div class="cashea-inputs">
                  <label>Monto ($ USD)<input type="number" id="casheaAmount" min="10" max="2000" step="1" value="60"></label>
                  <label>Nivel en Cashea<select id="casheaLevel"><option value="0.60">Nivel 1 (Inicial 60%)</option><option value="0.50" selected>Nivel 2 (Inicial 50%)</option><option value="0.40">Nivel 3+ (Inicial 40%)</option></select></label>
                </div>
                <div class="cashea-breakdown" id="casheaResult"></div>
              </div>
            </div>
          </div>
        </section>

        <section class="wholesale" id="mayor">
          <div class="wrap ws-grid">
            <div class="ws-copy">
              <p class="eyebrow">Distribución Mayorista B2B</p>
              <h2 class="display">¿Tienes gimnasio o tienda? Surte tu negocio con nosotros</h2>
              <p>Precios especiales por volumen y caja cerrada en las marcas de mayor rotación del país.</p>
              <ul class="ws-list">
                <li><i>✓</i><span><strong>Precios escalonados</strong> a partir de 6 unidades surtidas y por caja.</span></li>
                <li><i>✓</i><span><strong>Asesoría comercial</strong> sobre los productos que más rotan.</span></li>
                <li><i>✓</i><span><strong>Despacho inmediato</strong> a toda Venezuela con mercancía 100% original.</span></li>
              </ul>
            </div>
            <form class="ws-form" id="wsForm">
              <h3 class="display">Solicitar lista al mayor</h3>
              <label>Nombre y Apellido<input name="n" required placeholder="Ej: Carlos Pérez"></label>
              <label>Ciudad / Estado<input name="c" required placeholder="Ej: Valencia"></label>
              <label>WhatsApp de contacto *<input name="p" inputmode="tel" required placeholder="0414 1234567"></label>
              <label>Tipo de negocio<select name="t"><option>Gimnasio / Box</option><option>Tienda de suplementos</option><option>Venta online / Redes</option><option>Farmacia / Naturista</option><option>Entrenador / Otro</option></select></label>
              <label class="full">Volumen estimado<select name="v"><option>6 a 12 unidades surtidas</option><option>12 a 30 unidades</option><option>Más de 30 unidades / Cajas</option></select></label>
              <button class="btn wa" type="submit"><svg viewBox="0 0 24 24" style="fill:currentColor"><use href="#ic-wa"/></svg> Solicitar lista mayorista</button>
            </form>
          </div>
        </section>

        <section class="faq" id="faq">
          <div class="wrap faq-grid">
            <div class="faq-side">
              <p class="eyebrow">Preguntas Frecuentes</p>
              <h2 class="display">Resolvemos todas tus dudas</h2>
              <p>Autenticidad, Cashea presencial en tienda, tasa BCV y envíos nacionales.</p>
              <button type="button" class="btn wa" style="width:100%" data-wa="Hola 👋 Tengo una consulta sobre el catálogo: "><svg viewBox="0 0 24 24" style="fill:currentColor"><use href="#ic-wa"/></svg> Hablar con un asesor</button>
            </div>
            <div>
              <div class="faq-tabs" id="faqTabs">
                <button type="button" class="faq-tab on" data-fcat="all">Todas</button>
                <button type="button" class="faq-tab" data-fcat="originalidad">Originalidad</button>
                <button type="button" class="faq-tab" data-fcat="pagos">Cashea y Pagos</button>
                <button type="button" class="faq-tab" data-fcat="envios">Envíos y Tienda</button>
                <button type="button" class="faq-tab" data-fcat="uso">Asesoría</button>
              </div>
              <div class="faq-list" id="faqList">
                ${FAQS.map((f, idx) => `<details class="faq-item" data-fcat="${esc(f.cat)}" ${idx === 0 ? 'open' : ''}><summary>${esc(f.q)}<i class="faq-icon">+</i></summary><p>${esc(f.a)}</p></details>`).join('')}
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer>
        <div class="wrap">
          <div class="ft-bottom" style="border-top:0;padding-top:0">
            <span>© ${new Date().getFullYear()} ${esc(VAULT_DATA.brandName)}. Todos los derechos reservados.</span>
            <span class="ft-pay-badge">${CASHEA_LOGO_URL ? `<img src="${CASHEA_LOGO_URL}" alt="Cashea" class="ft-cashea-logo" width="88" height="22"> <span>en tienda física ·</span> ` : ''}Suplementos 100% originales</span>
          </div>
        </div>
      </footer>

      <button type="button" class="fab" data-wa="Hola 👋 Quiero asesoría personalizada sobre suplementos." aria-label="WhatsApp"><svg viewBox="0 0 24 24"><use href="#ic-wa"/></svg></button>

      <div class="overlay" id="overlay"></div>

      <aside class="drawer" id="drawer">
        <div class="dr-head"><div><h3>Mi Lista de Pedido</h3><small>Cotiza tu pedido directo por WhatsApp</small></div><button type="button" class="close-x" data-close>×</button></div>
        <div class="dr-list" id="drList"></div>
        <div class="dr-foot">
          <div class="dr-totals" id="drTotals" hidden></div>
          <div class="dr-who">
            <input id="cName" placeholder="Tu nombre *" autocomplete="name">
            <input id="cPhone" placeholder="Tu WhatsApp *" inputmode="tel" autocomplete="tel">
          </div>
          <div class="dr-selects">
            <label>Modalidad de entrega
              <select id="delivery">
                <option>Tienda física / Pick Up en ${esc(CONFIG.pickup || '')}${CONFIG.city ? ' (' + esc(CONFIG.city) + ')' : ''}</option>
                <option>Delivery en ${esc(CONFIG.deliveryZone || '')}</option>
                <option>Envío Nacional (MRW / Zoom / Tealca)</option>
              </select>
            </label>
            <label>Método de pago
              <select id="pay">
                <option value="Pago móvil / Bs. (BCV)">Pago móvil / Bs. (BCV)</option>
                <option value="Divisas / Efectivo">Divisas / Efectivo</option>
                <option value="Cashea (Solo en tienda física)">Cashea (Solo en tienda)</option>
                <option value="Por definir">Por definir</option>
              </select>
            </label>
          </div>
          <button type="button" class="btn wa" id="sendList" style="width:100%"><svg viewBox="0 0 24 24" style="fill:currentColor"><use href="#ic-wa"/></svg> Enviar pedido por WhatsApp</button>
        </div>
      </aside>

      <div class="modal" id="modal" role="dialog" aria-modal="true">
        <div class="modal-box"><div class="m-media" id="mMedia"></div><div class="m-info" id="mInfo"></div></div>
      </div>

      <!-- MANDATORY WHATSAPP PHONE CAPTURE MODAL (VINCULA FACEBOOK <-> TELÉFONO EN SUPERAPP) -->
      <div class="wa-modal" id="waLeadModal" role="dialog" aria-modal="true">
        <form class="wa-modal-box" id="waLeadForm" novalidate>
          <button type="button" class="close-x" id="waLeadClose">×</button>
          <span class="eyebrow">Atención Directa Personalizada</span>
          <h3>Confirma tu número de WhatsApp</h3>
          <p>Ingresa tu número de WhatsApp para asignarte tu asesor y abrir el chat directo con tu solicitud.</p>
          <label class="wa-field">Tu número de WhatsApp *
            <input id="waLeadPhone" type="tel" inputmode="tel" placeholder="Ej: 0414 1234567" autocomplete="tel" required>
          </label>
          <label class="wa-field">Tu nombre
            <input id="waLeadName" type="text" placeholder="Ej: Carlos Mendoza" autocomplete="name">
          </label>
          <span class="wa-err" id="waLeadErr"></span>
          <button type="submit" class="btn wa" style="width:100%">
            <svg viewBox="0 0 24 24" style="fill:currentColor"><use href="#ic-wa"/></svg> Continuar a WhatsApp
          </button>
        </form>
      </div>
    `;

    /* ---------- Storefront Logic ---------- */
    let showBsMode = true;
    let bcvRate = VAULT_DATA.initialBcvRate || CONFIG.lastRate?.usd || 939.32;
    let fCat = 'all', fGoal = null, fBrand = 'all', fSort = 'featured', fQ = '';
    let aGoal = null, aLevel = null;
    let activeViewedProduct = '';
    let cart = {};
    try { cart = JSON.parse(sessionStorage.getItem('pv_cart') || '{}') || {}; } catch (_e) {}

    const nf2 = v => Number(v || 0).toLocaleString('es-VE', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    const fmtUSD = v => '$' + nf2(v);
    const priceOf = p => parseFloat(String(p?.price ?? '').replace(',', '.')) || 0;
    const byId = id => PRODUCTS.find(p => p.id === id);
    const activeRate = () => (showBsMode ? bcvRate : null);

    let toastT = null;
    function toast(msg) {
      const el = $('#toast');
      el.textContent = msg;
      el.classList.add('on');
      clearTimeout(toastT);
      toastT = setTimeout(() => el.classList.remove('on'), 3000);
    }

    function normalizeVePhone(raw) {
      let d = String(raw || '').replace(/\D/g, '');
      if (d.length === 11 && d.startsWith('0')) d = '58' + d.slice(1);
      else if (d.length === 10 && /^4(12|14|24|16|26)/.test(d)) d = '58' + d;
      return d;
    }

    function getSavedCustomer() {
      try {
        return {
          phone: localStorage.getItem('pv_u_phone') || '',
          name: localStorage.getItem('pv_u_name') || ''
        };
      } catch (_e) {
        return { phone: '', name: '' };
      }
    }

    function saveCustomer(phone, name) {
      try {
        if (phone) localStorage.setItem('pv_u_phone', phone);
        if (name) localStorage.setItem('pv_u_name', name);
        if ($('#cPhone') && phone) $('#cPhone').value = phone;
        if ($('#cName') && name) $('#cName').value = name;
      } catch (_e) {}
    }

    // Pre-fill saved name/phone if already captured earlier
    const savedCust = getSavedCustomer();
    if (savedCust.name && $('#cName')) $('#cName').value = savedCust.name;
    if (savedCust.phone && $('#cPhone')) $('#cPhone').value = savedCust.phone;

    async function dispatchWhatsApp(rawMsg, contextType, extraMeta = {}) {
      const cust = getSavedCustomer();
      const normPh = normalizeVePhone(cust.phone);
      if (normPh.length < 11) {
        // Require phone capture modal first!
        pendingWaAction = { rawMsg, contextType, extraMeta };
        if ($('#waLeadPhone')) $('#waLeadPhone').value = cust.phone || '';
        if ($('#waLeadName')) $('#waLeadName').value = cust.name || '';
        $('#waLeadErr').textContent = '';
        $('#waLeadModal').classList.add('on');
        setTimeout(() => $('#waLeadPhone')?.focus(), 60);
        return;
      }

      const finalMsg = rawMsg;
      await sendEncryptedTelemetry('wa_contact', {
        context: contextType,
        phone: '+' + normPh,
        name: cust.name,
        ...extraMeta
      });

      const destPhone = String(CONFIG.whatsappNumber || '').replace(/\D/g, '');
      window.open(`https://wa.me/${destPhone}?text=${encodeURIComponent(finalMsg)}`, '_blank', 'noopener');
    }

    $('#waLeadClose').addEventListener('click', () => {
      $('#waLeadModal').classList.remove('on');
      pendingWaAction = null;
    });

    $('#waLeadForm').addEventListener('submit', async e => {
      e.preventDefault();
      const rawPh = $('#waLeadPhone').value.trim();
      const rawNm = $('#waLeadName').value.trim();
      const norm = normalizeVePhone(rawPh);
      if (norm.length < 11) {
        $('#waLeadErr').textContent = 'Ingresa un número de WhatsApp válido (ej. 0414 1234567).';
        $('#waLeadPhone').focus();
        return;
      }
      saveCustomer(rawPh, rawNm);
      $('#waLeadModal').classList.remove('on');

      await sendEncryptedTelemetry('phone_captured', {
        phone: '+' + norm,
        rawPhone: rawPh,
        name: rawNm,
        trigger: pendingWaAction?.contextType || 'modal'
      });

      if (pendingWaAction) {
        const act = pendingWaAction;
        pendingWaAction = null;
        dispatchWhatsApp(act.rawMsg, act.contextType, act.extraMeta);
      }
    });

    function mediaHTML(p) {
      const blobUrl = p.mediaKey ? MEDIA_URLS[p.mediaKey] : '';
      if (blobUrl) {
        return `<img class="pimg" src="${blobUrl}" alt="${esc(p.name)}" width="400" height="500" loading="lazy" decoding="async">`;
      }
      const short = esc((p.name || '').split(' ').slice(0, 2).join(' ').toUpperCase().slice(0, 14));
      return `<svg class="jar-svg" viewBox="0 0 140 160"><rect x="24" y="14" width="92" height="24" rx="5" fill="#0d1312"/><rect x="18" y="38" width="104" height="112" rx="10" fill="#18504A" stroke="rgba(234,181,52,.35)"/><rect x="18" y="66" width="104" height="54" fill="#EAB534"/><text x="70" y="95" text-anchor="middle" font-family="Montserrat,Arial" font-weight="900" font-size="10" fill="#111">${short}</text></svg>`;
    }

    function updateRateBar() {
      $('#rateLabel').textContent = `BCV: Bs. ${nf2(bcvRate)}`;
      $$('#curToggle span').forEach(sp => {
        const both = sp.dataset.mode === 'both';
        sp.classList.toggle('on', showBsMode ? both : !both);
      });
    }

    // Fetch live BCV rate
    fetch('https://ve.dolarapi.com/v1/dolares/oficial')
      .then(r => r.ok ? r.json() : null)
      .then(d => {
        if (d?.promedio) {
          bcvRate = Number(d.promedio);
          updateRateBar();
          renderGrid();
          renderList();
          renderCashea();
        }
      })
      .catch(() => {});

    $('#curToggle').addEventListener('click', () => {
      showBsMode = !showBsMode;
      updateRateBar();
      renderGrid();
      renderList();
      renderCashea();
      if (aGoal && aLevel) renderStack();
    });

    function renderFilters() {
      const counts = PRODUCTS.reduce((acc, p) => ((acc[p.cat] = (acc[p.cat] || 0) + 1), acc), {});
      $('#chips').innerHTML =
        `<button type="button" class="chip ${fCat === 'all' ? 'on' : ''}" data-cat="all">Todos<sup>${PRODUCTS.length}</sup></button>` +
        Object.entries(CATS).filter(([k]) => counts[k]).map(([k, l]) => `<button type="button" class="chip ${fCat === k ? 'on' : ''}" data-cat="${k}">${esc(l)}<sup>${counts[k]}</sup></button>`).join('');

      $('#goalFilter').innerHTML =
        `<span>Objetivo:</span>` +
        Object.entries(GOALS).map(([k, g]) => `<button type="button" class="goal-pill ${fGoal === k ? 'on' : ''}" data-goal="${k}">${esc(g.label)}</button>`).join('');

      const brands = [...new Set(PRODUCTS.map(p => p.brand).filter(Boolean))].sort();
      $('#brandFilter').innerHTML = `<option value="all">Todas las marcas (${brands.length})</option>` +
        brands.map(b => `<option value="${esc(b)}" ${fBrand === b ? 'selected' : ''}>${esc(b)}</option>`).join('');
    }

    function renderGrid() {
      const q = fQ.trim().toLowerCase();
      const items = PRODUCTS.filter(p => {
        if (fCat !== 'all' && p.cat !== fCat) return false;
        if (fGoal && !(p.goals || []).includes(fGoal)) return false;
        if (fBrand !== 'all' && p.brand !== fBrand) return false;
        if (q && !`${p.name} ${p.brand} ${p.presentation} ${(p.flavors || []).join(' ')} ${p.what} ${p.why}`.toLowerCase().includes(q)) return false;
        return true;
      }).sort((a, b) => {
        if (fSort === 'price-asc') return (priceOf(a) || 9999) - (priceOf(b) || 9999);
        if (fSort === 'price-desc') return priceOf(b) - priceOf(a);
        if (fSort === 'name-asc') return a.name.localeCompare(b.name, 'es');
        return ((b.featured ? 1 : 0) - (a.featured ? 1 : 0)) || ((a.order ?? 999) - (b.order ?? 999));
      });

      $('#resultsCount').textContent = `Mostrando ${items.length} de ${PRODUCTS.length} suplementos disponibles`;
      $('#clearFilters').hidden = !(fCat !== 'all' || fGoal || fBrand !== 'all' || q);

      if (!items.length) {
        $('#grid').innerHTML = `<div class="empty-state"><b>Sin coincidencias exactas</b><p>Escríbenos para verificarlo en almacén.</p><button type="button" class="btn wa" data-wa="Hola 👋 Busco: ${esc(fQ)}">Preguntar por WhatsApp</button></div>`;
        return;
      }

      const r = activeRate();
      $('#grid').innerHTML = items.map(p => {
        const u = priceOf(p);
        const qty = cart[p.id] || 0;
        const flv = (p.flavors && p.flavors.length)
          ? `<div class="flavor-row">${p.flavors.slice(0, 3).map(f => `<span class="flavor-tag">${esc(f)}</span>`).join('')}</div>`
          : '';
        return `
          <article class="card">
            <div class="card-media" data-info="${esc(p.id)}">
              <div class="card-badges-top">
                <span class="badge-cat">${esc(CATS[p.cat] || 'Suplemento')}</span>
                ${p.featured ? '<span class="badge-feat">★ Top Ventas</span>' : ''}
              </div>
              ${mediaHTML(p)}
              <div class="card-badges-bottom">
                ${p.presentation ? `<span class="badge-pres">${esc(p.presentation)}</span>` : '<span></span>'}
                <button type="button" class="quick-btn" data-info="${esc(p.id)}">Ver ficha</button>
              </div>
            </div>
            <div class="card-body">
              <span class="card-brand">${esc(p.brand)}</span>
              <h3 class="card-name" data-info="${esc(p.id)}">${esc(p.name)}${p.presentation ? ' · ' + esc(p.presentation) : ''}</h3>
              ${p.why ? `<p class="card-why">${esc(p.why)}</p>` : ''}
              ${flv}
              <div class="price-block">
                <span class="price-usd">${u ? fmtUSD(u) : 'Consultar'}</span>
                ${u && r ? `<span class="price-bs">Bs. ${nf2(u * r)}</span>` : ''}
              </div>
              ${u ? `<div class="cashea-hint"><b>Cashea en tienda</b> Inicial aprox. ${fmtUSD(u * 0.5)} + 3 cuotas</div>` : ''}
              <div class="tags">${(p.goals || []).filter(g => GOALS[g]).map(g => `<i>${esc(GOALS[g].label)}</i>`).join('')}</div>
              <div class="card-foot">
                <button type="button" class="add-btn ${qty ? 'in' : ''}" data-add="${esc(p.id)}">${qty ? `✓ En tu lista (${qty})` : '+ Agregar a mi lista'}</button>
                <button type="button" class="ask-btn" data-ask="${esc(p.id)}" aria-label="Consultar"><svg viewBox="0 0 24 24"><use href="#ic-wa"/></svg></button>
              </div>
            </div>
          </article>`;
      }).join('');
    }

    window.__refreshStoreMedia = () => {
      renderGrid();
      renderList();
      if (aGoal && aLevel) renderStack();
    };

    $('#chips').addEventListener('click', e => {
      const b = e.target.closest('.chip');
      if (!b) return;
      fCat = b.dataset.cat;
      $$('#chips .chip').forEach(c => c.classList.toggle('on', c.dataset.cat === fCat));
      renderGrid();
    });
    $('#goalFilter').addEventListener('click', e => {
      const b = e.target.closest('[data-goal]');
      if (!b) return;
      fGoal = fGoal === b.dataset.goal ? null : b.dataset.goal;
      $$('#goalFilter [data-goal]').forEach(x => x.classList.toggle('on', x.dataset.goal === fGoal));
      renderGrid();
    });
    $('#brandFilter').addEventListener('change', e => { fBrand = e.target.value; renderGrid(); });
    $('#sortBy').addEventListener('change', e => { fSort = e.target.value; renderGrid(); });
    $('#q').addEventListener('input', e => {
      fQ = e.target.value;
      renderGrid();
      clearTimeout(searchTrackTimer);
      if (fQ.trim().length >= 2) {
        searchTrackTimer = setTimeout(() => sendEncryptedTelemetry('search', { query: fQ.trim() }), 900);
      }
    });
    $('#clearFilters').addEventListener('click', () => {
      fCat = 'all'; fGoal = null; fBrand = 'all'; fQ = ''; $('#q').value = '';
      renderFilters(); renderGrid();
    });

    /* ---------- Cart & Modal ---------- */
    function cartSummary() {
      const ids = Object.keys(cart).filter(byId);
      const sum = ids.reduce((a, id) => a + priceOf(byId(id)) * cart[id], 0);
      const count = ids.reduce((a, id) => a + cart[id], 0);
      const items = ids.map(id => {
        const p = byId(id);
        return { id, name: `${p.name}${p.presentation ? ' (' + p.presentation + ')' : ''}`, brand: p.brand, qty: cart[id], price: priceOf(p) };
      });
      return { ids, sum, count, items };
    }

    function saveCart() {
      try { sessionStorage.setItem('pv_cart', JSON.stringify(cart)); } catch (_e) {}
      renderList();
      renderGrid();
      const T = cartSummary();
      sendEncryptedTelemetry('cart_update', { cartCount: T.count, cartTotalUsd: Number(T.sum.toFixed(2)), items: T.items });
    }

    function addItem(id, silent = false) {
      const p = byId(id);
      if (!p) return;
      cart[id] = (cart[id] || 0) + 1;
      saveCart();
      $('#count').classList.add('bump');
      setTimeout(() => $('#count').classList.remove('bump'), 250);
      if (!silent) toast(`✓ ${p.name} agregado a tu lista`);
    }

    function renderList() {
      const T = cartSummary();
      $('#count').textContent = String(T.count);
      const listEl = $('#drList');
      const totEl = $('#drTotals');

      if (!T.ids.length) {
        totEl.hidden = true;
        listEl.innerHTML = `<div class="dr-empty"><b>Tu lista está vacía</b><br>Agrega suplementos del catálogo o usa el Asesor en 30s.</div>`;
        return;
      }

      const r = activeRate();
      listEl.innerHTML = T.ids.map(id => {
        const p = byId(id), u = priceOf(p);
        return `
          <div class="dr-item">
            <div class="mini">${mediaHTML(p)}</div>
            <div><b>${esc(p.name)}${p.presentation ? ' · ' + esc(p.presentation) : ''}</b><small>${fmtUSD(u)} c/u${r ? ` (Bs. ${nf2(u * r)})` : ''}</small></div>
            <div class="qty"><button type="button" data-q="${esc(id)}" data-d="-1">−</button><span>${cart[id]}</span><button type="button" data-q="${esc(id)}" data-d="1">+</button></div>
          </div>`;
      }).join('');

      const payVal = $('#pay').value || '';
      const ini = T.sum * 0.5, quo = (T.sum - ini) / 3;
      totEl.hidden = false;
      totEl.innerHTML = `
        <div class="tot-row main"><span>Total estimado</span><b>${fmtUSD(T.sum)}</b></div>
        <div class="tot-row sub"><span>Equivalente BCV (Bs. ${nf2(bcvRate)}/$)</span><b>Bs. ${nf2(T.sum * bcvRate)}</b></div>
        ${payVal.includes('Cashea') ? `<div class="tot-cashea"><span class="tot-cashea-lbl">${CASHEA_LOGO_URL ? `<img src="${CASHEA_LOGO_URL}" alt="Cashea" class="dr-cashea-logo" width="76" height="19">` : 'Cashea'} (en tienda):</span><b>Inicial ${fmtUSD(ini)} + 3x ${fmtUSD(quo)}</b></div>` : ''}
      `;
    }

    $('#drList').addEventListener('click', e => {
      const b = e.target.closest('[data-q]');
      if (!b) return;
      const id = b.dataset.q;
      cart[id] = (cart[id] || 0) + Number(b.dataset.d);
      if (cart[id] <= 0) delete cart[id];
      saveCart();
    });

    $('#pay').addEventListener('change', () => {
      if ($('#pay').value.includes('Cashea') && $('#delivery').selectedIndex !== 0) {
        $('#delivery').selectedIndex = 0;
        toast('⚡ Cashea aplica únicamente pagando directo en nuestra tienda física');
      }
      renderList();
    });

    $('#delivery').addEventListener('change', () => {
      if ($('#pay').value.includes('Cashea') && $('#delivery').selectedIndex !== 0) {
        $('#pay').value = 'Pago móvil / Bs. (BCV)';
        toast('Cashea es exclusivo en tienda; cambiamos el pago a Pago móvil / BCV');
        renderList();
      }
    });

    function openDrawer() { $('#drawer').classList.add('on'); $('#overlay').classList.add('on'); document.body.classList.add('overlay-open'); }
    function closeOverlays() { $('#drawer').classList.remove('on'); $('#modal').classList.remove('on'); $('#overlay').classList.remove('on'); document.body.classList.remove('overlay-open'); activeViewedProduct = ''; }

    $('#openList').addEventListener('click', openDrawer);
    $('#overlay').addEventListener('click', closeOverlays);

    $('#sendList').addEventListener('click', async () => {
      const T = cartSummary();
      if (!T.ids.length) { toast('Agrega al menos un producto'); return; }
      const nm = $('#cName').value.trim();
      const ph = $('#cPhone').value.trim();
      if (!nm) { $('#cName').classList.add('bad'); $('#cName').focus(); toast('Escribe tu nombre'); return; }
      $('#cName').classList.remove('bad');
      const norm = normalizeVePhone(ph);
      if (norm.length < 11) { $('#cPhone').classList.add('bad'); $('#cPhone').focus(); toast('Ingresa tu WhatsApp válido (ej. 0414 1234567)'); return; }
      $('#cPhone').classList.remove('bad');

      saveCustomer(ph, nm);
      const delivery = $('#delivery').value;
      const pay = $('#pay').value;

      await sendEncryptedTelemetry('order_sent', {
        phone: '+' + norm,
        rawPhone: ph,
        name: nm,
        delivery,
        pay,
        totalUsd: Number(T.sum.toFixed(2)),
        items: T.items
      });

      const lines = T.items.map(i => `• ${i.qty}x ${i.name} (${i.brand}) — ${fmtUSD(i.price * i.qty)}`).join('\n');
      let extra = `\n\n*Total estimado:* ${fmtUSD(T.sum)}\n*Equivalente BCV:* Bs. ${nf2(T.sum * bcvRate)}`;
      if (pay.includes('Cashea')) extra += `\n*Ref. Cashea en tienda (50%):* Inicial ${fmtUSD(T.sum * 0.5)} + 3x ${fmtUSD((T.sum * 0.5) / 3)}`;

      const msg = `Hola 👋 Soy *${nm}* (${ph}). Quiero confirmar mi pedido del catálogo:\n\n${lines}${extra}\n\n*Modalidad:* ${delivery}\n*Pago:* ${pay}`;
      const destPhone = String(CONFIG.whatsappNumber || '').replace(/\D/g, '');
      window.open(`https://wa.me/${destPhone}?text=${encodeURIComponent(msg)}`, '_blank', 'noopener');
    });

    function openModal(id) {
      const p = byId(id);
      if (!p) return;
      activeViewedProduct = `${p.name} (${p.brand})`;
      sendEncryptedTelemetry('view_product', { productId: p.id, productName: p.name, brand: p.brand, price: priceOf(p) });

      const u = priceOf(p);
      $('#mMedia').innerHTML = mediaHTML(p);
      $('#mInfo').innerHTML = `
        <button type="button" class="close-x" data-close>×</button>
        <span class="eyebrow">${esc(CATS[p.cat] || 'Suplemento')} · ${esc(p.brand)}</span>
        <h3>${esc(p.name)}${p.presentation ? ' · ' + esc(p.presentation) : ''}</h3>
        <div class="m-price-box">
          <div><span class="price-usd">${u ? fmtUSD(u) : 'Consultar'}</span><div class="price-bs">Bs. ${nf2(u * bcvRate)} (BCV)</div></div>
          ${u ? `<div class="cashea-hint"><b>Cashea en tienda</b> Inicial ${fmtUSD(u * 0.5)} + 3x ${fmtUSD((u * 0.5) / 3)}</div>` : ''}
        </div>
        <dl class="m-dl">
          ${(p.flavors && p.flavors.length) ? `<div><dt>Sabores</dt><dd>${p.flavors.map(f => `<span class="flavor-tag" style="margin-right:4px">${esc(f)}</span>`).join('')}</dd></div>` : ''}
          <div><dt>¿Qué es?</dt><dd>${esc(p.what)}</dd></div>
          <div><dt>¿Para qué te sirve?</dt><dd>${esc(p.why)}</dd></div>
          <div><dt>¿Cómo se toma?</dt><dd>${esc(p.how)}</dd></div>
        </dl>
        <div class="m-actions">
          <button type="button" class="btn" data-add="${esc(p.id)}" style="flex:1">${cart[p.id] ? `✓ En tu lista (${cart[p.id]})` : '+ Agregar a mi lista'}</button>
          <button type="button" class="btn wa" data-ask="${esc(p.id)}"><svg viewBox="0 0 24 24" style="fill:currentColor"><use href="#ic-wa"/></svg> Consultar</button>
        </div>
      `;
      $('#modal').classList.add('on');
      $('#overlay').classList.add('on');
      document.body.classList.add('overlay-open');
    }

    app.addEventListener('click', e => {
      const addB = e.target.closest('[data-add]');
      if (addB) {
        const pid = addB.dataset.add;
        if (cart[pid]) { closeOverlays(); openDrawer(); }
        else { addItem(pid); if (addB.closest('#mInfo')) openModal(pid); }
        return;
      }
      const askB = e.target.closest('[data-ask]');
      if (askB) {
        const p = byId(askB.dataset.ask);
        if (!p) return;
        dispatchWhatsApp(
          `Hola 👋 Quiero consultar disponibilidad de *${p.name}${p.presentation ? ' (' + p.presentation + ')' : ''}* de *${p.brand}* (${fmtUSD(priceOf(p))}).`,
          'product_inquiry',
          { productId: p.id, productName: p.name }
        );
        return;
      }
      const infoB = e.target.closest('[data-info]');
      if (infoB) { openModal(infoB.dataset.info); return; }
      const waB = e.target.closest('[data-wa]');
      if (waB) { e.preventDefault(); dispatchWhatsApp(waB.dataset.wa, 'general_inquiry'); return; }
      if (e.target.closest('[data-close]') || e.target.id === 'modal') closeOverlays();
    });

    /* ---------- Asesor ---------- */
    $('#goalGrid').innerHTML = Object.entries(GOALS).map(([k, g]) => `<button type="button" class="goal-card" data-g="${k}"><svg viewBox="0 0 24 24">${g.icon}</svg><div><b>${esc(g.label)}</b><span>${esc(g.desc)}</span></div></button>`).join('');
    $('#levelRow').innerHTML = Object.entries(LEVELS).map(([k, l]) => `<button type="button" class="level-card" data-l="${k}"><div class="bars">${[1, 2, 3].map(n => `<i class="${n <= l.bars ? 'f' : ''}"></i>`).join('')}</div><b>${esc(l.label)}</b><span>${esc(l.desc)}</span></button>`).join('');

    function goStep(n) {
      $$('.adv-panel').forEach(p => p.classList.toggle('on', Number(p.dataset.p) === n));
      $$('.adv-step').forEach(s => { const k = Number(s.dataset.s); s.classList.toggle('on', k === n); s.classList.toggle('done', k < n); });
    }
    function resolveStack() {
      const ids = (STACKS[aGoal] && STACKS[aGoal][aLevel]) || [];
      const chosen = ids.map(byId).filter(Boolean);
      if (chosen.length < 3) {
        for (const p of PRODUCTS) {
          if (chosen.length >= 3) break;
          if (!chosen.includes(p) && (p.goals || []).includes(aGoal)) chosen.push(p);
        }
      }
      return chosen.slice(0, 3);
    }
    function renderStack() {
      const prods = resolveStack();
      const sum = prods.reduce((a, p) => a + priceOf(p), 0);
      $('#stackTag').textContent = `Nivel ${LEVELS[aLevel].label}`;
      $('#stackTitle').textContent = `Stack · ${GOALS[aGoal].label}`;
      $('#stackText').textContent = STACKS[aGoal]?.text || '';
      $('#stackSummary').innerHTML = `<small>Total Stack</small><b>${fmtUSD(sum)}</b><div style="font-size:.72rem;color:var(--gold-light)">Bs. ${nf2(sum * bcvRate)} · Cashea en tienda: Inicial ${fmtUSD(sum * 0.5)}</div>`;
      $('#stack').innerHTML = prods.map((p, i) => `
        <div class="stack-item">
          <span class="stack-role">${ROLES[i]}</span>
          <div class="stack-thumb" data-info="${esc(p.id)}" style="cursor:pointer">${mediaHTML(p)}</div>
          <b>${esc(p.name)}${p.presentation ? ' · ' + esc(p.presentation) : ''}</b>
          <span style="font-weight:900;color:var(--gold-light)">${fmtUSD(priceOf(p))}</span>
          <p>${esc(p.why)}</p>
        </div>`).join('');
      sendEncryptedTelemetry('advisor_stack', { goal: GOALS[aGoal].label, level: LEVELS[aLevel].label, totalUsd: sum });
    }

    $('#goalGrid').addEventListener('click', e => { const b = e.target.closest('.goal-card'); if (!b) return; aGoal = b.dataset.g; goStep(2); });
    $('#levelRow').addEventListener('click', e => { const b = e.target.closest('.level-card'); if (!b) return; aLevel = b.dataset.l; renderStack(); goStep(3); });
    $$('[data-back]').forEach(b => b.addEventListener('click', () => goStep(Number(b.dataset.back))));
    $('#stackAdd').addEventListener('click', () => { resolveStack().forEach(p => { if (!cart[p.id]) addItem(p.id, true); }); toast('✓ Stack agregado'); openDrawer(); });
    $('#stackWa').addEventListener('click', () => {
      const prods = resolveStack();
      dispatchWhatsApp(`Hola 👋 Usé el Asesor (${GOALS[aGoal].label} · ${LEVELS[aLevel].label}):\n` + prods.map(p => `• ${p.name} (${p.brand})`).join('\n'), 'advisor_inquiry');
    });

    /* ---------- Cashea Simulator, Wholesale, FAQ & Nav ---------- */
    function renderCashea() {
      const amt = Math.max(0, parseFloat($('#casheaAmount').value) || 0);
      const pct = parseFloat($('#casheaLevel').value) || 0.5;
      const ini = amt * pct, q = (amt - ini) / 3;
      const r = activeRate();
      $('#casheaResult').innerHTML = `
        <div class="cb-box hi"><small>Inicial en tienda (${Math.round(pct * 100)}%)</small><b>${fmtUSD(ini)}</b>${r ? `<div style="font-size:.73rem;color:var(--text-sec)">Bs. ${nf2(ini * r)}</div>` : ''}</div>
        <div class="cb-box"><small>3 cuotas cada 14 días</small><b>${fmtUSD(q)} c/u</b>${r ? `<div style="font-size:.73rem;color:var(--text-sec)">Bs. ${nf2(q * r)} c/u</div>` : ''}</div>
      `;
    }
    $('#casheaAmount').addEventListener('input', renderCashea);
    $('#casheaLevel').addEventListener('change', renderCashea);

    $('#wsForm').addEventListener('submit', async e => {
      e.preventDefault();
      const f = new FormData(e.target);
      const nm = String(f.get('n') || '').trim();
      const ph = String(f.get('p') || '').trim();
      const ct = String(f.get('c') || '').trim();
      const bz = String(f.get('t') || '').trim();
      const vl = String(f.get('v') || '').trim();
      const norm = normalizeVePhone(ph);
      if (norm.length < 11) { toast('Ingresa un WhatsApp válido'); return; }
      saveCustomer(ph, nm);
      await sendEncryptedTelemetry('wholesale_lead', { phone: '+' + norm, rawPhone: ph, name: nm, city: ct, business: bz, volume: vl });
      const msg = `Hola 👋 Solicito *lista al mayor (B2B)*:\n• Nombre: ${nm}\n• WhatsApp: ${ph}\n• Ciudad: ${ct}\n• Negocio: ${bz}\n• Volumen: ${vl}`;
      const destPhone = String(CONFIG.whatsappNumber || '').replace(/\D/g, '');
      window.open(`https://wa.me/${destPhone}?text=${encodeURIComponent(msg)}`, '_blank', 'noopener');
    });

    $('#faqTabs').addEventListener('click', e => {
      const b = e.target.closest('[data-fcat]');
      if (!b) return;
      $$('#faqTabs .faq-tab').forEach(t => t.classList.toggle('on', t === b));
      $$('#faqList .faq-item').forEach(it => { it.hidden = !(b.dataset.fcat === 'all' || it.dataset.fcat === b.dataset.fcat); });
    });

    $('#burger').addEventListener('click', () => $('#navLinks').classList.toggle('on'));
    $$('#navLinks a').forEach(a => a.addEventListener('click', () => $('#navLinks').classList.remove('on')));
    window.addEventListener('scroll', () => $('#nav')?.classList.toggle('scrolled', window.scrollY > 24), { passive: true });

    (() => {
      const words = $$('#rotator b');
      let i = 0;
      setInterval(() => {
        words[i].classList.remove('on'); words[i].classList.add('out');
        const prev = words[i]; setTimeout(() => prev.classList.remove('out'), 550);
        i = (i + 1) % words.length; words[i].classList.add('on');
      }, 2500);
    })();

    // Heartbeat every 30s while open + instant ping when returning to tab
    const emitHeartbeat = () => {
      if (document.visibilityState === 'visible') {
        const T = cartSummary();
        sendEncryptedTelemetry('heartbeat', {
          activeProduct: activeViewedProduct,
          cartCount: T.count,
          cartTotalUsd: Number(T.sum.toFixed(2))
        });
      }
    };
    heartbeatTimer = setInterval(emitHeartbeat, 30000);
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') emitHeartbeat();
    });

    updateRateBar();
    renderFilters();
    renderGrid();
    renderList();
    renderCashea();
  }

  boot();
})();
