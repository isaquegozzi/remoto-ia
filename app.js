'use strict';

// Remove any legacy plaintext pairing token left in localStorage by v2.0.
try { localStorage.removeItem('remoto.token'); } catch {}

const defaultLocalUrl = (window.location.protocol === 'http:' || window.location.protocol === 'https:')
  && /^(127\.0\.0\.1|localhost|\[::1\])$/.test(window.location.hostname)
  ? window.location.origin
  : 'http://127.0.0.1:8081';

function readLocal(key, fallback = '') {
  try { return localStorage.getItem(key) ?? fallback; } catch { return fallback; }
}
function writeLocal(key, value) {
  try {
    if (value === null || value === undefined) localStorage.removeItem(key);
    else localStorage.setItem(key, String(value));
  } catch {}
}
function readSession(key, fallback = '') {
  try { return sessionStorage.getItem(key) ?? fallback; } catch { return fallback; }
}
function writeSession(key, value) {
  try {
    if (value === null || value === undefined) sessionStorage.removeItem(key);
    else sessionStorage.setItem(key, String(value));
  } catch {}
}

const state = {
  agent: 'codex',
  mode: readLocal('remoto.transport', 'local') === 'relay' ? 'relay' : 'local',
  localUrl: readLocal('remoto.localUrl', defaultLocalUrl).replace(/\/$/, ''),
  relayUrl: readLocal('remoto.relayUrl', ''),
  hostId: readLocal('remoto.hostId', ''),
  // Signed accessToken lives ONLY in memory; refreshToken lives in HttpOnly cookie (same-origin) or sessionStorage.
  accessToken: '',
  refreshToken: readSession('remoto.refreshToken', ''),
  sessionId: '',
  accessExpiresAt: null,
  connected: false,
  status: null,
  threads: { codex: [], claude: [] },
  current: { codex: null, claude: null },
  selectedProject: {
    codex: readLocal('remoto.project.codex', ''),
    claude: readLocal('remoto.project.claude', '')
  },
  sendMode: 'queue',
  liveBuffers: { codex: '', claude: '' },
  sseAbort: null,
  sseReconnectTimer: null,
  refreshPromise: null,
  pendingRotateKeysConfirm: false,
  picker: {
    agent: 'codex',
    purpose: 'create', // 'create' | 'select'
    currentPath: '',
    parentPath: null,
    roots: [],
    directories: []
  }
};

const $ = (id) => document.getElementById(id);

function clearNode(el) {
  if (el) el.replaceChildren();
}

function isSameOriginLocal() {
  try {
    return new URL(state.localUrl).origin === window.location.origin;
  } catch {
    return false;
  }
}

function createNonce() {
  if (window.crypto?.randomUUID) return window.crypto.randomUUID();
  const arr = new Uint8Array(16);
  window.crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function hmacSha256Hex(secret, message) {
  if (!window.crypto?.subtle) {
    throw new Error('WebCrypto indisponível neste contexto. Use HTTPS ou localhost/127.0.0.1.');
  }
  const enc = new TextEncoder();
  const key = await window.crypto.subtle.importKey(
    'raw',
    enc.encode(String(secret)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await window.crypto.subtle.sign('HMAC', key, enc.encode(String(message)));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, '0')).join('');
}

/* ==========================================================================
   TOASTS & ACCESSIBLE NOTIFICATIONS (replaces alert/confirm)
   ========================================================================== */
function showToast(message, kind = 'info', durationMs = 4500) {
  const text = String(message || '');
  const region = $('toast-region');
  if (!region) return;

  const item = document.createElement('div');
  item.className = `toast-item ${kind === 'error' ? 'toast-error' : kind === 'success' ? 'toast-success' : ''}`;
  const span = document.createElement('span');
  span.textContent = text;
  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'btn-close-modal';
  closeBtn.setAttribute('aria-label', 'Fechar notificação');
  closeBtn.textContent = '✕';
  closeBtn.addEventListener('click', () => item.remove());
  item.append(span, closeBtn);
  region.appendChild(item);

  if (kind === 'error') {
    const alertRegion = $('alert-region');
    if (alertRegion) alertRegion.textContent = text;
  }

  setTimeout(() => { item.remove(); }, durationMs);
}

function showError(err) {
  console.error(err);
  showToast(err?.message || String(err), 'error', 6000);
}

function showInfoDialog(title, buildBodyFn) {
  const dialog = $('modal-info');
  $('info-dialog-title').textContent = title;
  const body = $('info-dialog-body');
  clearNode(body);
  buildBodyFn(body);
  if (!dialog.open) dialog.showModal();
}

/* ==========================================================================
   DARK MODE TOGGLE (Modern Web Guidance: color-scheme + system default)
   ========================================================================== */
const colorSchemeMeta = document.querySelector('meta[name="color-scheme"]');
const prefersDarkMedia = window.matchMedia('(prefers-color-scheme: dark)');

function getStoredColorScheme() {
  const val = readLocal('remoto.colorScheme', '');
  return val === 'light' || val === 'dark' ? val : null;
}

function getEffectiveScheme() {
  const stored = getStoredColorScheme();
  if (stored) return stored;
  return prefersDarkMedia.matches ? 'dark' : 'light';
}

function applyColorScheme() {
  const stored = getStoredColorScheme();
  if (colorSchemeMeta) {
    colorSchemeMeta.content = stored || 'light dark';
  }
  if (stored) {
    document.documentElement.dataset.theme = stored;
  } else {
    delete document.documentElement.dataset.theme;
  }
  const effective = getEffectiveScheme();
  const btn = $('theme-toggle-btn');
  if (btn) {
    btn.textContent = effective === 'dark' ? 'Tema: Escuro' : 'Tema: Claro';
    btn.setAttribute('aria-label', effective === 'dark' ? 'Alternar para tema claro' : 'Alternar para tema escuro');
  }
}

function toggleTheme() {
  const currentRendered = getEffectiveScheme();
  const target = currentRendered === 'dark' ? 'light' : 'dark';
  const systemPref = prefersDarkMedia.matches ? 'dark' : 'light';
  if (target === systemPref) {
    writeLocal('remoto.colorScheme', null);
  } else {
    writeLocal('remoto.colorScheme', target);
  }
  applyColorScheme();
}

/* ==========================================================================
   DIALOG LIGHT-DISMISS FALLBACK (Modern Web Guidance for Safari < closedBy)
   ========================================================================== */
function installDialogLightDismissFallback() {
  if ('closedBy' in HTMLDialogElement.prototype) return;
  const isOutside = (e, dialog) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  for (const dialog of document.querySelectorAll('dialog[closedby="any"]')) {
    let pressedOutside = false;
    dialog.addEventListener('pointerdown', (e) => { pressedOutside = isOutside(e, dialog); });
    dialog.addEventListener('pointerup', (e) => {
      if (pressedOutside && isOutside(e, dialog)) dialog.close();
    });
  }
}

/* ==========================================================================
   SESSION STATE HELPERS
   ========================================================================== */
function applySession(session) {
  if (!session) return;
  if (session.accessToken) state.accessToken = session.accessToken;
  if (session.refreshToken) {
    state.refreshToken = session.refreshToken;
    // In same-origin local mode the refresh token is already in an HttpOnly cookie.
    if (state.mode === 'relay' || !isSameOriginLocal()) {
      writeSession('remoto.refreshToken', session.refreshToken);
    }
  }
  if (session.sessionId) state.sessionId = session.sessionId;
  if (session.accessExpiresAt) state.accessExpiresAt = session.accessExpiresAt;
  if (session.hostId) {
    state.hostId = session.hostId;
    writeLocal('remoto.hostId', state.hostId);
  }
  updateSessionSecurityPanel();
}

function clearSessionState() {
  state.accessToken = '';
  state.refreshToken = '';
  state.sessionId = '';
  state.accessExpiresAt = null;
  state.connected = false;
  writeSession('remoto.refreshToken', null);
  stopSse();
  relayTransport.disconnect();
  updateHostStatus();
  updateSessionSecurityPanel();
}

/* ==========================================================================
   RELAY TRANSPORT (Challenge-Response HMAC v2 + Replay Nonce)
   ========================================================================== */
class RelayTransport {
  constructor() {
    this.ws = null;
    this.pending = new Map();
    this.connectPromise = null;
  }

  disconnect() {
    if (this.ws) {
      try { this.ws.close(1000, 'client_disconnect'); } catch {}
      this.ws = null;
    }
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(new Error('Conexão Relay encerrada.'));
    }
    this.pending.clear();
  }

  async connect({ pairingToken = '' } = {}) {
    if (!state.relayUrl || !state.hostId) {
      throw new Error('Preencha WebSocket Relay e Host ID.');
    }
    if (this.ws && this.ws.readyState === WebSocket.OPEN && !pairingToken) return;
    if (this.connectPromise && !pairingToken) return this.connectPromise;

    this.disconnect();
    this.connectPromise = new Promise((resolve, reject) => {
      let settled = false;
      const finish = (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        this.connectPromise = null;
        if (err) reject(err);
        else resolve();
      };

      const ws = new WebSocket(state.relayUrl);
      this.ws = ws;
      const timer = setTimeout(() => {
        try { ws.close(); } catch {}
        finish(new Error('Timeout conectando ao Relay.'));
      }, 10_000);

      ws.onmessage = async (ev) => {
        let m;
        try { m = JSON.parse(ev.data); } catch { return; }

        if (m.type === 'auth/challenge' && m.challenge) {
          try {
            const ts = Date.now();
            const nonce = createNonce();
            let auth;

            if (pairingToken) {
              const proof = await hmacSha256Hex(
                pairingToken,
                `pair|${state.hostId}|${m.challenge}|${ts}|${nonce}`
              );
              auth = { mode: 'pairing', ts, nonce, proof, clientLabel: 'web-client' };
            } else if (state.accessToken && (!state.accessExpiresAt || Date.parse(state.accessExpiresAt) - Date.now() > 15_000)) {
              const proof = await hmacSha256Hex(
                state.accessToken,
                `ws|${state.hostId}|${m.challenge}|${ts}|${nonce}`
              );
              auth = { mode: 'session', accessToken: state.accessToken, ts, nonce, proof };
            } else if (state.refreshToken) {
              const proof = await hmacSha256Hex(
                state.refreshToken,
                `refresh|${state.hostId}|${m.challenge}|${ts}|${nonce}`
              );
              auth = { mode: 'refresh', refreshToken: state.refreshToken, ts, nonce, proof };
            } else {
              ws.close();
              return finish(new Error('Informe o pairing token nas configurações para autenticar via Relay.'));
            }

            ws.send(JSON.stringify({ type: 'hello', role: 'client', hostId: state.hostId, auth }));
          } catch (err) {
            try { ws.close(); } catch {}
            finish(err);
          }
          return;
        }

        if (m.type === 'hello/ok') {
          if (m.session) applySession(m.session);
          finish(null);
          return;
        }

        if (m.type === 'auth/error') {
          const msgMap = {
            host_offline: 'Host não está conectado ao Relay.',
            pairing_invalid: 'Pairing token inválido.',
            pairing_expired: 'Pairing token expirado. Gere um novo no host.',
            token_expired: 'Sessão expirada.',
            rate_limited: 'Muitas tentativas. Aguarde antes de tentar novamente.'
          };
          finish(new Error(msgMap[m.error] || `Falha na autenticação Relay (${m.error}).`));
          return;
        }

        if (m.type === 'auth/revoked') {
          clearSessionState();
          showToast('Sessão revogada pelo Host. Faça pareamento novamente.', 'error');
          openSettingsModal();
          return;
        }

        if (m.type === 'host/offline') {
          state.connected = false;
          updateHostStatus();
          showToast('Host desconectou do Relay.', 'error');
          return;
        }

        if (m.type === 'event') {
          handleAgentEvent(m.event);
          return;
        }

        if (m.type === 'response') {
          const p = this.pending.get(m.id);
          if (!p) return;
          this.pending.delete(m.id);
          clearTimeout(p.timer);
          if (m.error) p.reject(new Error(m.error));
          else p.resolve(m.result);
        }
      };

      ws.onerror = () => finish(new Error('Falha na conexão WebSocket com o Relay.'));
      ws.onclose = () => {
        if (this.ws === ws) this.ws = null;
        if (!settled) {
          finish(new Error('Conexão Relay encerrada durante o handshake.'));
        } else {
          state.connected = false;
          updateHostStatus();
        }
      };
    });

    return this.connectPromise;
  }

  async rawRequest(method, reqPath, body = {}, query = {}) {
    await this.connect();
    const id = createNonce();
    const ts = Date.now();
    const nonce = createNonce();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error('Timeout da requisição Relay.'));
      }, 30_000);
      this.pending.set(id, { resolve, reject, timer });
      this.ws.send(JSON.stringify({
        type: 'request',
        id,
        ts,
        nonce,
        accessToken: state.accessToken,
        request: { method, path: reqPath, body, query }
      }));
    });
  }
}

const relayTransport = new RelayTransport();

/* ==========================================================================
   LOCAL AUTH HANDSHAKE, TOKEN REFRESH & API CLIENT
   ========================================================================== */
async function authenticateLocalWithPairing(pairingToken) {
  const res = await fetch(`${state.localUrl}/api/auth/session`, {
    method: 'POST',
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      'X-Remoto-Request': '1'
    },
    body: JSON.stringify({ pairingToken, clientLabel: 'web-ui' })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  applySession(data);
  return data;
}

async function refreshActiveSession() {
  if (state.refreshPromise) return state.refreshPromise;
  state.refreshPromise = (async () => {
    if (state.mode === 'relay') {
      if (!state.refreshToken) throw new Error('Refresh token ausente.');
      const result = await relayTransport.rawRequest('POST', '/api/auth/refresh', {
        refreshToken: state.refreshToken
      });
      if (!result || result.status >= 400) {
        throw new Error(result?.body?.error || 'Falha ao renovar sessão.');
      }
      applySession(result.body);
      return result.body;
    }

    const res = await fetch(`${state.localUrl}/api/auth/refresh`, {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        'X-Remoto-Request': '1'
      },
      body: JSON.stringify(state.refreshToken ? { refreshToken: state.refreshToken } : {})
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    applySession(data);
    return data;
  })().finally(() => {
    state.refreshPromise = null;
  });

  return state.refreshPromise;
}

async function api(method, reqPath, body = null, query = {}, allowRetry = true) {
  if (state.mode === 'relay') {
    const result = await relayTransport.rawRequest(method, reqPath, body || {}, query);
    if (result.status === 401 && allowRetry && state.refreshToken) {
      await refreshActiveSession();
      return api(method, reqPath, body, query, false);
    }
    if (result.status >= 400) {
      throw new Error(result.body?.error || `HTTP ${result.status}`);
    }
    return result.body;
  }

  const url = new URL(`${state.localUrl}${reqPath}`);
  Object.entries(query).forEach(([k, v]) => {
    if (v !== null && v !== undefined && v !== '') url.searchParams.set(k, String(v));
  });

  const headers = {
    'X-Remoto-Request': '1'
  };
  if (state.accessToken) {
    headers.Authorization = `Bearer ${state.accessToken}`;
  }
  const upper = method.toUpperCase();
  const isMutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(upper);
  if (isMutating) {
    headers['Content-Type'] = 'application/json';
    headers['X-Remoto-Timestamp'] = String(Date.now());
    headers['X-Remoto-Nonce'] = createNonce();
  }

  const res = await fetch(url, {
    method: upper,
    credentials: 'include',
    headers,
    body: isMutating ? JSON.stringify(body || {}) : undefined
  });

  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && allowRetry) {
    try {
      await refreshActiveSession();
      return api(method, reqPath, body, query, false);
    } catch {
      throw new Error(data.error || 'Sessão expirada. Faça pareamento novamente.');
    }
  }
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

/* ==========================================================================
   HEADER-AUTHENTICATED SSE STREAM VIA FETCH (ZERO TOKEN IN QUERY STRING!)
   ========================================================================== */
function stopSse() {
  clearTimeout(state.sseReconnectTimer);
  state.sseReconnectTimer = null;
  if (state.sseAbort) {
    state.sseAbort.abort();
    state.sseAbort = null;
  }
}

async function startSse() {
  stopSse();
  if (state.mode !== 'local') return;

  const controller = new AbortController();
  state.sseAbort = controller;

  const headers = {
    Accept: 'text/event-stream',
    'X-Remoto-Request': '1'
  };
  if (state.accessToken) {
    headers.Authorization = `Bearer ${state.accessToken}`;
  }

  try {
    const res = await fetch(`${state.localUrl}/api/events`, {
      method: 'GET',
      credentials: 'include',
      headers,
      signal: controller.signal
    });

    if (res.status === 401) {
      await refreshActiveSession();
      if (!controller.signal.aborted) startSse();
      return;
    }
    if (!res.ok || !res.body) {
      throw new Error(`SSE HTTP ${res.status}`);
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let eventName = 'message';

    while (!controller.signal.aborted) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() || '';

      for (const line of lines) {
        if (!line) {
          eventName = 'message';
          continue;
        }
        if (line.startsWith(':')) continue;
        if (line.startsWith('event:')) {
          eventName = line.slice(6).trim();
          continue;
        }
        if (line.startsWith('data:')) {
          const raw = line.slice(5).trim();
          if (eventName === 'auth/expired') {
            await refreshActiveSession().catch(() => {});
            break;
          }
          if (eventName === 'auth/revoked') {
            clearSessionState();
            showToast('Sessão revogada pelo Host.', 'error');
            openSettingsModal();
            return;
          }
          try {
            handleAgentEvent(JSON.parse(raw));
          } catch {}
        }
      }
    }
  } catch (err) {
    if (controller.signal.aborted) return;
    console.warn('SSE desconectado:', err.message);
  }

  if (!controller.signal.aborted && state.connected && state.mode === 'local') {
    state.sseReconnectTimer = setTimeout(() => {
      if (state.connected && state.mode === 'local') startSse();
    }, 2500);
  }
}

/* ==========================================================================
   CONNECTION LIFECYCLE & SETTINGS MODAL
   ========================================================================== */
async function reconnect({ pairingToken = '' } = {}) {
  state.connected = false;
  updateHostStatus();
  stopSse();

  if (state.mode === 'relay') {
    await relayTransport.connect({ pairingToken });
  } else {
    if (pairingToken) {
      await authenticateLocalWithPairing(pairingToken);
    } else if (!state.accessToken && !isSameOriginLocal()) {
      await refreshActiveSession();
    }
  }

  const status = await api('GET', '/api/status');
  state.status = status;
  if (status.security?.accessExpiresAt) state.accessExpiresAt = status.security.accessExpiresAt;
  if (status.security?.sessionId) state.sessionId = status.security.sessionId;
  state.connected = true;
  if (status.hostname) {
    state.hostId = status.hostname;
    writeLocal('remoto.hostId', state.hostId);
  }

  // Initialize active project selection within host allowlist.
  const defaultCwd = status.cwd || status.allowedRoots?.[0]?.path || '';
  for (const ag of ['codex', 'claude']) {
    if (!state.selectedProject[ag] && defaultCwd) {
      state.selectedProject[ag] = defaultCwd;
    }
    updateProjectLabel(ag);
  }

  updateHostStatus();
  updateAgentBadges();
  updateSessionSecurityPanel();

  if (state.mode === 'local') {
    startSse();
  }

  await Promise.all([syncThreads('codex'), syncThreads('claude')]);
}

function updateHostStatus() {
  const hostEl = $('nav-host-id');
  const dot = $('nav-dot-indicator');
  if (hostEl) {
    hostEl.textContent = state.connected
      ? (state.status?.hostname || state.hostId || 'Online')
      : 'Host offline';
  }
  if (dot) {
    dot.className = `status-indicator-dot ${state.connected ? 'dot-green' : ''}`;
  }
}

function updateAgentBadges() {
  const c = state.status?.agents?.codex;
  const a = state.status?.agents?.claude;
  const codexBadge = $('codex-sub-badge');
  const claudeBadge = $('claude-sub-badge');

  if (codexBadge) {
    codexBadge.textContent = c?.ready
      ? (c.authenticated ? 'ChatGPT conectado' : 'Codex online')
      : (c?.error ? 'Codex indisponível' : 'Offline');
    codexBadge.className = `badge-pill-sm ${c?.ready ? 'badge-ok' : ''}`;
  }
  if (claudeBadge) {
    claudeBadge.textContent = a?.installed
      ? (a.authenticated ? 'Claude conectado' : 'Claude não logado')
      : 'Claude indisponível';
    claudeBadge.className = `badge-pill-sm ${a?.installed && a?.authenticated ? 'badge-ok' : ''}`;
  }
}

function updateProjectLabel(agent) {
  const label = $(`${agent}-active-project-label`);
  if (!label) return;
  const current = state.selectedProject[agent] || state.status?.cwd || '';
  label.textContent = current || 'Escolher pasta do projeto';
}

function updateSessionSecurityPanel() {
  const panel = $('session-security-panel');
  const text = $('session-info-text');
  if (!panel || !text) return;

  if (!state.connected) {
    panel.classList.add('hidden');
    return;
  }
  panel.classList.remove('hidden');
  const exp = state.accessExpiresAt ? new Date(state.accessExpiresAt).toLocaleTimeString() : 'ativa';
  const keyId = state.status?.security?.keyId || '—';
  text.textContent = `${state.mode === 'relay' ? 'Relay' : 'Local'} · chave ${keyId} · token até ${exp}`;
}

function selectConnectionMode(mode) {
  state.mode = mode === 'relay' ? 'relay' : 'local';
  $('mode-sub-btn').classList.toggle('active', state.mode === 'local');
  $('mode-relay-btn').classList.toggle('active', state.mode === 'relay');
  $('form-sub-container').classList.toggle('hidden', state.mode !== 'local');
  $('form-relay-container').classList.toggle('hidden', state.mode !== 'relay');
}

function openSettingsModal() {
  selectConnectionMode(state.mode);
  $('local-bridgeurl-input').value = state.localUrl;
  $('local-token-input').value = '';
  $('relay-bridgeurl-input').value = state.relayUrl;
  $('relay-hostid-input').value = state.hostId;
  $('relay-token-input').value = '';
  $('rotated-pairing-box').classList.add('hidden');
  state.pendingRotateKeysConfirm = false;
  $('btn-rotate-keys').textContent = 'Revogar todas';
  updateSessionSecurityPanel();
  const dialog = $('modal-gateway');
  if (!dialog.open) dialog.showModal();
}

function toggleSecretInput(inputId, btnId) {
  const input = $(inputId);
  const btn = $(btnId);
  if (!input || !btn) return;
  const showing = input.type === 'text';
  input.type = showing ? 'password' : 'text';
  btn.textContent = showing ? 'Mostrar' : 'Ocultar';
  btn.setAttribute('aria-pressed', String(!showing));
}

function readPendingConnectionInputs() {
  if (state.mode === 'relay') {
    const relayUrl = $('relay-bridgeurl-input').value.trim();
    const hostId = $('relay-hostid-input').value.trim();
    const pairingToken = $('relay-token-input').value.trim();
    if (relayUrl) state.relayUrl = relayUrl;
    if (hostId) state.hostId = hostId;
    return pairingToken;
  }
  const localUrl = $('local-bridgeurl-input').value.trim().replace(/\/$/, '');
  const pairingToken = $('local-token-input').value.trim();
  if (localUrl) state.localUrl = localUrl;
  return pairingToken;
}

async function saveConnectionSettings() {
  const pairingToken = readPendingConnectionInputs();
  writeLocal('remoto.transport', state.mode);
  writeLocal('remoto.localUrl', state.localUrl);
  writeLocal('remoto.relayUrl', state.relayUrl);
  writeLocal('remoto.hostId', state.hostId);

  try {
    await reconnect({ pairingToken });
    $('local-token-input').value = '';
    $('relay-token-input').value = '';
    $('modal-gateway').close();
    showToast(`Conectado a ${state.status?.hostname || state.hostId}.`, 'success');
  } catch (err) {
    showError(err);
  }
}

async function runPingTest() {
  const box = $('ping-test-result');
  const text = $('ping-test-text');
  const dot = $('ping-dot');
  const dialog = $('modal-gateway');
  const pairingToken = dialog?.open ? readPendingConnectionInputs() : '';

  if (box) box.classList.remove('hidden');
  if (text) text.textContent = 'Testando conexão...';
  if (dot) dot.className = 'status-indicator-dot dot-warn';

  try {
    await reconnect({ pairingToken });
    const summary = `Conectado a ${state.status.hostname} (${state.status.platform}). Codex: ${state.status.agents.codex.ready ? 'OK' : 'falha'} · Claude: ${state.status.agents.claude.installed ? 'OK' : 'falha'}`;
    if (text) text.textContent = summary;
    if (dot) dot.className = 'status-indicator-dot dot-green';
    if (!dialog?.open) showToast(summary, 'success');
  } catch (err) {
    state.connected = false;
    updateHostStatus();
    if (text) text.textContent = `Falha: ${err.message}`;
    if (dot) dot.className = 'status-indicator-dot dot-red';
    if (!dialog?.open) showError(err);
  }
}

async function handleRotatePairing() {
  try {
    const res = await api('POST', '/api/auth/rotate-pairing', {});
    if (!res.rotated) {
      showToast(res.message || 'Pairing token é gerenciado por variável de ambiente.', 'info');
      return;
    }
    $('rotated-pairing-value').textContent = res.pairingToken;
    $('rotated-pairing-box').classList.remove('hidden');
    showToast('Novo pairing token gerado no Host.', 'success');
  } catch (err) {
    showError(err);
  }
}

async function handleLogoutSession() {
  try {
    await api('POST', '/api/auth/logout', {});
  } catch {}
  clearSessionState();
  showToast('Sessão encerrada.', 'info');
}

async function handleRotateKeys() {
  const btn = $('btn-rotate-keys');
  if (!state.pendingRotateKeysConfirm) {
    state.pendingRotateKeysConfirm = true;
    btn.textContent = 'Confirmar revogação';
    showToast('Clique novamente para revogar todas as sessões e rotacionar as chaves.', 'info');
    return;
  }
  state.pendingRotateKeysConfirm = false;
  btn.textContent = 'Revogar todas';
  try {
    const res = await api('POST', '/api/auth/rotate-keys', {});
    clearSessionState();
    if (res.pairingToken) {
      $('rotated-pairing-value').textContent = res.pairingToken;
      $('rotated-pairing-box').classList.remove('hidden');
    }
    showToast(`Chaves rotacionadas (${res.revokedSessions || 0} sessões revogadas).`, 'success');
  } catch (err) {
    showError(err);
  }
}

async function connectSubscriptionOneClick(provider) {
  try {
    if (provider === 'codex') {
      const r = await api('POST', '/api/codex/login/device', {});
      const url = r.verificationUrl || r.verification_url || 'https://auth.openai.com/codex/device';
      const code = r.userCode || r.user_code || '';
      showInfoDialog('Login Codex por Device Code', (body) => {
        const p1 = document.createElement('p');
        p1.className = 'body-sm';
        p1.textContent = 'Abra o link oficial da OpenAI e informe o código abaixo:';
        const link = document.createElement('a');
        link.href = url;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
        link.textContent = url;
        const codeBox = document.createElement('div');
        codeBox.className = 'device-code-display';
        codeBox.textContent = code || '(código não retornado)';
        const p2 = document.createElement('p');
        p2.className = 'caption-sm text-mute';
        p2.textContent = 'Após concluir o login no navegador, clique em Atualizar.';
        body.append(p1, link, codeBox, p2);
      });
    } else {
      const s = await api('GET', '/api/status');
      const claude = s.agents?.claude;
      showInfoDialog('Status do Claude Code', (body) => {
        const p = document.createElement('p');
        p.className = 'body-sm';
        if (claude?.installed && claude?.authenticated) {
          p.textContent = `Claude Code ${claude.version || ''} está instalado e autenticado no Host. Aprovações interativas remotas via protocolo stdio estão ativas.`;
        } else if (claude?.installed) {
          p.textContent = 'Claude Code está instalado, mas ainda não autenticado no Host. Execute "claude" uma vez no terminal do PC para concluir o login oficial.';
        } else {
          p.textContent = claude?.error || 'Claude Code CLI não foi encontrado no PATH do Host (ou configure REMOTO_CLAUDE_BIN).';
        }
        body.appendChild(p);
      });
    }
  } catch (err) {
    showError(err);
  }
}

/* ==========================================================================
   SAFE PROJECT FOLDER PICKER & NEW TASK DIALOG (replaces prompt())
   ========================================================================== */
async function loadProjectDirectory(targetPath = '') {
  const listEl = $('project-dir-list');
  clearNode(listEl);
  const loadingLi = document.createElement('li');
  loadingLi.className = 'dir-empty-row';
  loadingLi.textContent = 'Carregando pastas permitidas...';
  listEl.appendChild(loadingLi);

  const data = await api('GET', '/api/projects', null, targetPath ? { path: targetPath } : {});
  state.picker.currentPath = data.current;
  state.picker.parentPath = data.parent;
  state.picker.roots = data.roots || [];
  state.picker.directories = data.directories || [];

  $('project-current-path').textContent = data.current;
  $('btn-dir-up').disabled = !data.parent;

  renderRootChips();
  renderDirectoryList($('project-dir-filter').value || '');
}

function renderRootChips() {
  const container = $('project-roots-chips');
  clearNode(container);
  for (const root of state.picker.roots) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `root-chip-btn ${state.picker.currentPath === root.path ? 'active' : ''}`;
    btn.textContent = root.name;
    btn.title = root.path;
    btn.addEventListener('click', () => {
      $('project-dir-filter').value = '';
      loadProjectDirectory(root.path).catch(showError);
    });
    container.appendChild(btn);
  }
}

function renderDirectoryList(filter = '') {
  const listEl = $('project-dir-list');
  clearNode(listEl);
  const needle = filter.trim().toLowerCase();
  const dirs = state.picker.directories.filter((d) => d.name.toLowerCase().includes(needle));

  if (!dirs.length) {
    const li = document.createElement('li');
    li.className = 'dir-empty-row';
    li.textContent = needle ? 'Nenhuma subpasta correspondente.' : 'Sem subpastas neste diretório. Você pode usar a pasta atual.';
    listEl.appendChild(li);
    return;
  }

  for (const dir of dirs) {
    const li = document.createElement('li');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'dir-item-btn';

    const nameSpan = document.createElement('span');
    nameSpan.textContent = dir.name;
    btn.appendChild(nameSpan);

    if (dir.isGit) {
      const badge = document.createElement('span');
      badge.className = 'badge-pill-sm';
      badge.textContent = 'git';
      btn.appendChild(badge);
    }

    btn.addEventListener('click', () => {
      $('project-dir-filter').value = '';
      loadProjectDirectory(dir.path).catch(showError);
    });
    li.appendChild(btn);
    listEl.appendChild(li);
  }
}

async function openProjectModal(agent, purpose = 'create') {
  if (!state.connected) {
    showToast('Conecte-se ao Host antes de escolher um projeto.', 'error');
    openSettingsModal();
    return;
  }

  state.picker.agent = agent;
  state.picker.purpose = purpose;

  const isCreate = purpose === 'create';
  $('new-task-dialog-title').textContent = isCreate
    ? (agent === 'codex' ? 'Nova tarefa Codex' : 'Nova sessão Claude')
    : 'Selecionar pasta do projeto';
  $('new-task-dialog-subtitle').textContent = 'Somente pastas dentro da allowlist do host podem ser abertas';
  $('new-task-fields').classList.toggle('hidden', !isCreate);
  $('new-task-codex-opts').classList.toggle('hidden', !isCreate || agent !== 'codex');
  $('new-task-claude-opts').classList.toggle('hidden', !isCreate || agent !== 'claude');
  $('btn-confirm-new-task').textContent = isCreate ? 'Criar e abrir' : 'Usar esta pasta';
  $('new-task-title-input').value = '';
  $('project-dir-filter').value = '';
  if (agent === 'claude') {
    $('new-task-claude-model').value = $('claude-model-select').value;
  }

  const dialog = $('modal-new-task');
  if (!dialog.open) dialog.showModal();

  const initialPath = state.selectedProject[agent] || state.status?.cwd || '';
  try {
    await loadProjectDirectory(initialPath);
  } catch {
    await loadProjectDirectory('').catch(showError);
  }
}

async function confirmProjectModal() {
  const { agent, purpose, currentPath } = state.picker;
  if (!currentPath) {
    showToast('Selecione uma pasta válida.', 'error');
    return;
  }

  state.selectedProject[agent] = currentPath;
  writeLocal(`remoto.project.${agent}`, currentPath);
  updateProjectLabel(agent);

  if (purpose === 'select') {
    $('modal-new-task').close();
    showToast(`Projeto ativo: ${currentPath}`, 'success');
    return;
  }

  try {
    const title = $('new-task-title-input').value.trim()
      || (agent === 'codex' ? 'Nova tarefa Codex' : 'Nova sessão Claude');
    const payload = { agent, cwd: currentPath, title };
    if (agent === 'codex') {
      payload.approvalPolicy = $('new-task-codex-approval').value;
      payload.sandbox = $('new-task-codex-sandbox').value;
    } else {
      payload.model = $('new-task-claude-model').value;
      payload.permissionMode = $('new-task-claude-perm').value;
      $('claude-model-select').value = payload.model;
    }

    const thread = await api('POST', '/api/threads', payload);
    $('modal-new-task').close();
    await syncThreads(agent);
    await openThreadDetail(agent, thread.id, { resume: false });
  } catch (err) {
    showError(err);
  }
}

/* ==========================================================================
   TABS, THREAD LISTING & FULL THREAD RESUMPTION
   ========================================================================== */
function switchAgentTab(agent) {
  state.agent = agent;
  for (const a of ['codex', 'claude']) {
    const isActive = a === agent;
    const tab = $(`tab-btn-${a}`);
    tab.classList.toggle('active', isActive);
    tab.setAttribute('aria-selected', String(isActive));
    $(`${a}-remote-container`).classList.toggle('active', isActive);
  }
}

function threadTitle(t) {
  return t.title || t.name || t.preview || t.id || 'Sem título';
}

async function syncThreads(agent) {
  try {
    const query = agent === 'claude' ? { agent, includeNative: '1' } : { agent };
    const r = await api('GET', '/api/threads', null, query);
    state.threads[agent] = r.data || [];
    const filterInput = $(`${agent}-search-input`);
    renderThreads(agent, filterInput ? filterInput.value : '');
  } catch (err) {
    renderEmpty(agent, err.message);
  }
}

function renderEmpty(agent, message) {
  const el = $(`${agent}-threads-list`);
  clearNode(el);
  const li = document.createElement('li');
  const card = document.createElement('div');
  card.className = 'empty-state-card';
  const title = document.createElement('div');
  title.className = 'empty-title';
  title.textContent = message;
  const desc = document.createElement('div');
  desc.className = 'empty-desc';
  desc.textContent = 'Crie uma nova tarefa ou atualize para carregar sessões existentes.';
  card.append(title, desc);
  li.appendChild(card);
  el.appendChild(li);
}

function renderThreads(agent, filter = '') {
  const el = $(`${agent}-threads-list`);
  const needle = filter.trim().toLowerCase();
  const list = state.threads[agent].filter((t) => {
    const titleMatch = threadTitle(t).toLowerCase().includes(needle);
    const cwdMatch = String(t.cwd || '').toLowerCase().includes(needle);
    return !needle || titleMatch || cwdMatch;
  });

  if (!list.length) {
    return renderEmpty(agent, needle ? 'Nenhuma thread correspondente.' : 'Nenhuma tarefa ainda.');
  }

  clearNode(el);
  for (const t of list) {
    const li = document.createElement('li');
    li.className = 'thread-list-li';

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'thread-card-item';

    const meta = document.createElement('div');
    meta.className = 'thread-card-meta';
    const titleEl = document.createElement('div');
    titleEl.className = 'thread-title';
    titleEl.textContent = threadTitle(t);
    const subEl = document.createElement('div');
    subEl.className = 'caption-sm text-mute';
    subEl.textContent = t.cwd || t.id;
    meta.append(titleEl, subEl);

    const badges = document.createElement('div');
    badges.className = 'thread-badges';

    if (t.source === 'native') {
      const cliBadge = document.createElement('span');
      cliBadge.className = 'badge-pill-sm';
      cliBadge.textContent = 'CLI local';
      badges.appendChild(cliBadge);
    }

    if (Array.isArray(t.pendingApprovals) && t.pendingApprovals.length > 0) {
      const appBadge = document.createElement('span');
      appBadge.className = 'badge-pill-sm badge-warn';
      appBadge.textContent = 'Aprovação';
      badges.appendChild(appBadge);
    }

    const statusBadge = document.createElement('span');
    statusBadge.className = 'badge-pill-sm';
    if (agent === 'codex' && t.loaded === false) {
      statusBadge.textContent = 'Retomar';
    } else if (t.status === 'waiting_approval') {
      statusBadge.className = 'badge-pill-sm badge-warn';
      statusBadge.textContent = 'Aguardando';
    } else {
      statusBadge.textContent = t.status || 'idle';
    }
    badges.appendChild(statusBadge);

    btn.append(meta, badges);
    btn.addEventListener('click', () => {
      const shouldResume = (agent === 'codex' && t.loaded === false) || t.source === 'native';
      openThreadDetail(agent, t.id, { resume: shouldResume });
    });

    li.appendChild(btn);
    el.appendChild(li);
  }
}

async function openThreadDetail(agent, id, { resume = false } = {}) {
  try {
    let t;
    if (resume) {
      t = await api('POST', '/api/threads/resume', { agent, threadId: id });
    } else {
      t = await api('GET', '/api/thread', null, { agent, id });
    }

    const resolvedId = t.id || id;
    state.current[agent] = resolvedId;
    $(`${agent}-list-screen`).classList.remove('active');
    $(`${agent}-detail-screen`).classList.add('active');
    $(`${agent}-chat-title`).textContent = threadTitle(t);
    const sub = $(`${agent}-chat-sub`);
    if (sub) sub.textContent = t.cwd || resolvedId;

    if (agent === 'claude' && t.model) {
      const sel = $('claude-model-select');
      if ([...sel.options].some((o) => o.value === t.model)) sel.value = t.model;
    }

    renderConversation(agent, t);
    state.liveBuffers[agent] = '';

    if (Array.isArray(t.pendingApprovals)) {
      for (const req of t.pendingApprovals) {
        renderApprovalCard(agent, req);
      }
    }
  } catch (err) {
    showError(err);
  }
}

async function resumeCurrentThread(agent) {
  const id = state.current[agent];
  if (!id) return;
  try {
    await openThreadDetail(agent, id, { resume: true });
    showToast('Thread retomada e sincronizada com o host.', 'success');
  } catch (err) {
    showError(err);
  }
}

function closeThreadDetail(agent) {
  $(`${agent}-detail-screen`).classList.remove('active');
  $(`${agent}-list-screen`).classList.add('active');
  state.current[agent] = null;
  syncThreads(agent);
}

/* ==========================================================================
   CHAT RENDERING, MESSAGING & REMOTE APPROVALS (CODEX + CLAUDE)
   ========================================================================== */
function extractCodexMessages(t) {
  const out = [];
  const turns = Array.isArray(t.turns) ? t.turns : [];
  for (const turn of turns) {
    for (const item of turn.items || []) {
      const type = String(item.type || '');
      const isUser = type.toLowerCase().includes('user') || item.role === 'user';
      if (type === 'commandExecution' || type === 'fileChange') {
        const summary = item.command || item.path || type;
        out.push({ role: 'tool', content: `${type}: ${summary}` });
        continue;
      }
      const text = item.text
        || (Array.isArray(item.content) ? item.content.map((x) => x.text || '').join('') : '')
        || item.message
        || '';
      if (text) out.push({ role: isUser ? 'user' : 'assistant', content: text });
    }
  }
  return out;
}

function createBubbleNode(role, text, id = '') {
  const div = document.createElement('div');
  if (role === 'user') div.className = 'chat-bubble user-message';
  else if (role === 'tool') div.className = 'chat-bubble tool-chip';
  else div.className = 'chat-bubble agent-response-text';
  if (id) div.id = id;
  div.textContent = text;
  return div;
}

function appendBubble(agent, role, text, id = '') {
  const feed = $(`${agent}-chat-feed`);
  const div = createBubbleNode(role, text, id);
  feed.appendChild(div);
  feed.scrollTop = feed.scrollHeight;
  return div;
}

function renderConversation(agent, t) {
  const feed = $(`${agent}-chat-feed`);
  clearNode(feed);
  const msgs = agent === 'claude' ? (t.messages || []) : extractCodexMessages(t);
  if (!msgs.length) {
    appendBubble(agent, 'assistant', 'Sessão pronta. Envie uma instrução.');
    return;
  }
  for (const m of msgs) {
    appendBubble(agent, m.role, m.content);
  }
}

function toggleSendMode() {
  state.sendMode = state.sendMode === 'queue' ? 'steer' : 'queue';
  const btn = $('btn-codex-send-mode');
  $('codex-mode-label').textContent = state.sendMode === 'queue' ? 'Sequência' : 'Steer';
  $('codex-mode-icon').textContent = state.sendMode === 'queue' ? '+' : '↳';
  btn.setAttribute('aria-pressed', String(state.sendMode === 'steer'));
}

async function sendChatMessage(agent) {
  const id = state.current[agent];
  if (!id) return;
  const input = $(`${agent}-input-field`);
  const promptText = input.value.trim();
  if (!promptText) return;
  input.value = '';

  appendBubble(agent, 'user', promptText);
  state.liveBuffers[agent] = '';
  const live = appendBubble(agent, 'assistant', '...', `live-${agent}`);

  try {
    await api('POST', '/api/message', {
      agent,
      threadId: id,
      prompt: promptText,
      sendMode: agent === 'codex' ? state.sendMode : 'queue',
      model: agent === 'claude' ? $('claude-model-select').value : undefined
    });
  } catch (err) {
    live.textContent = `Erro: ${err.message}`;
  }
}

async function interruptCurrent(agent) {
  const id = state.current[agent];
  if (!id) return;
  try {
    const res = await api('POST', '/api/interrupt', { agent, threadId: id });
    showToast(res.interrupted ? 'Execução interrompida.' : 'Nenhum turno ativo para interromper.', 'info');
  } catch (err) {
    showError(err);
  }
}

function formatApprovalDetail(ev) {
  const p = (ev && typeof ev.params === 'object' && ev.params) ? ev.params : (ev || {});
  if (typeof p.command === 'string' && p.command) return p.command;
  if (p.input && typeof p.input === 'object') {
    if (typeof p.input.command === 'string') return p.input.command;
    const targetFile = typeof p.input.file_path === 'string'
      ? p.input.file_path
      : (typeof p.input.notebook_path === 'string' ? p.input.notebook_path : (typeof p.input.path === 'string' ? p.input.path : ''));
    if (targetFile) {
      return `${p.toolName || 'Edit'}: ${targetFile}\n${JSON.stringify(p.input, null, 2).slice(0, 600)}`;
    }
    return JSON.stringify(p.input, null, 2).slice(0, 800);
  }
  if (typeof p.reason === 'string' && p.reason) return p.reason;
  return JSON.stringify(p, null, 2).slice(0, 600);
}

function renderApprovalCard(agent, ev) {
  const p = (ev && typeof ev.params === 'object' && ev.params) ? ev.params : (ev || {});
  const threadId = p.threadId || ev.threadId;
  if (state.current[agent] && threadId && threadId !== state.current[agent]) return;

  const requestId = ev.requestId;
  const cardId = `approval-${agent}-${String(requestId)}`;
  if ($(cardId)) return;

  const feed = $(`${agent}-chat-feed`);
  if (!feed) return;

  const box = document.createElement('div');
  box.id = cardId;
  box.className = 'chat-bubble approval-card';

  const heading = document.createElement('strong');
  heading.textContent = `Aprovação necessária (${agent === 'claude' ? 'Claude Code' : 'Codex'})`;

  const methodEl = document.createElement('span');
  methodEl.className = 'caption-sm';
  methodEl.textContent = ev.approvalMethod || ev.method || p.toolName || 'tool';

  const detailEl = document.createElement('code');
  detailEl.className = 'approval-code';
  detailEl.textContent = formatApprovalDetail(ev);

  box.append(heading, methodEl, detailEl);

  if (p.reason || p.blockedPath) {
    const note = document.createElement('span');
    note.className = 'caption-sm text-mute';
    note.textContent = [p.reason, p.blockedPath].filter(Boolean).join(' · ');
    box.appendChild(note);
  }

  const actions = document.createElement('div');
  actions.className = 'approval-actions';

  const claudeSessionSafeTools = new Set([
    'Read', 'Glob', 'Grep', 'LS', 'Edit', 'MultiEdit', 'Write', 'NotebookEdit', 'TodoRead', 'TodoWrite'
  ]);
  const showSessionBtn = agent !== 'claude'
    || (claudeSessionSafeTools.has(String(p.toolName || '')) && !p.blockedPath);
  const decisions = [
    { id: 'accept', label: 'Aprovar', cls: 'button-primary btn-compact' },
    ...(showSessionBtn ? [{ id: 'acceptForSession', label: 'Aprovar na sessão', cls: 'button-secondary btn-compact' }] : []),
    { id: 'decline', label: 'Negar', cls: 'button-secondary btn-compact' },
    { id: 'cancel', label: 'Cancelar turno', cls: 'button-danger btn-compact' }
  ];

  for (const d of decisions) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = d.cls;
    btn.textContent = d.label;
    btn.addEventListener('click', async () => {
      for (const b of actions.querySelectorAll('button')) b.disabled = true;
      try {
        await api('POST', '/api/approval', { agent, requestId, decision: d.id });
        markApprovalCardResolved(agent, requestId, d.label);
      } catch (err) {
        for (const b of actions.querySelectorAll('button')) b.disabled = false;
        showError(err);
      }
    });
    actions.appendChild(btn);
  }

  box.appendChild(actions);
  feed.appendChild(box);
  feed.scrollTop = feed.scrollHeight;
}

function markApprovalCardResolved(agent, requestId, label) {
  const card = $(`approval-${agent}-${String(requestId)}`);
  if (!card) return;
  const actions = card.querySelector('.approval-actions');
  if (actions) {
    clearNode(actions);
    const done = document.createElement('span');
    done.className = 'caption-sm';
    done.textContent = `Decisão enviada: ${label}`;
    actions.appendChild(done);
  }
}

function handleAgentEvent(ev) {
  if (!ev || !ev.agent) return;
  const agent = ev.agent;
  const p = ev.params || {};
  const threadId = p.threadId || p.thread?.id;

  if (ev.method === 'approval/request' && (agent === 'codex' || agent === 'claude')) {
    renderApprovalCard(agent, ev);
    if (state.current[agent] !== threadId) {
      showToast(`Aprovação pendente no ${agent}.`, 'info');
      syncThreads(agent);
    }
    return;
  }

  if (ev.method === 'approval/resolved' && ev.requestId !== undefined) {
    markApprovalCardResolved(agent, ev.requestId, p.decision || 'resolvida');
    return;
  }

  if (ev.method === 'item/agentMessage/delta' && threadId === state.current[agent]) {
    const delta = p.delta || p.text || '';
    state.liveBuffers[agent] += delta;
    let live = $(`live-${agent}`);
    if (!live) live = appendBubble(agent, 'assistant', '', `live-${agent}`);
    live.textContent = state.liveBuffers[agent];
    live.parentElement.scrollTop = live.parentElement.scrollHeight;
    return;
  }

  if (ev.method === 'item/toolUse' && threadId === state.current[agent]) {
    appendBubble(agent, 'tool', `Ferramenta: ${p.name || 'tool'}`);
    return;
  }

  if (ev.method === 'turn/completed') {
    if (threadId === state.current[agent]) {
      const live = $(`live-${agent}`);
      if (live) live.removeAttribute('id');
      state.liveBuffers[agent] = '';
      setTimeout(() => openThreadDetail(agent, threadId, { resume: false }).catch(() => {}), 300);
    }
    syncThreads(agent);
    return;
  }

  if (ev.method === 'turn/error' && threadId === state.current[agent]) {
    const live = $(`live-${agent}`);
    if (live && live.textContent === '...') live.remove();
    appendBubble(agent, 'assistant', `Erro: ${p.message || 'execução falhou'}`);
  }
}

/* ==========================================================================
   EVENT WIRING (ZERO INLINE HANDLERS — STRICT CSP COMPLIANT)
   ========================================================================== */
function bindEvents() {
  $('btn-host-status').addEventListener('click', openSettingsModal);
  $('btn-open-settings').addEventListener('click', openSettingsModal);
  $('btn-refresh-status').addEventListener('click', runPingTest);
  $('theme-toggle-btn').addEventListener('click', toggleTheme);

  // Accessible tab switching + arrow keys
  const tabs = [$('tab-btn-codex'), $('tab-btn-claude')];
  tabs[0].addEventListener('click', () => switchAgentTab('codex'));
  tabs[1].addEventListener('click', () => switchAgentTab('claude'));
  for (let i = 0; i < tabs.length; i++) {
    tabs[i].addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
        e.preventDefault();
        const next = tabs[(i + 1) % tabs.length];
        next.focus();
        switchAgentTab(next.id === 'tab-btn-codex' ? 'codex' : 'claude');
      }
    });
  }

  // Search filters
  $('codex-search-input').addEventListener('input', (e) => renderThreads('codex', e.target.value));
  $('claude-search-input').addEventListener('input', (e) => renderThreads('claude', e.target.value));

  // Project pickers & new task buttons
  $('btn-codex-pick-project').addEventListener('click', () => openProjectModal('codex', 'select'));
  $('btn-claude-pick-project').addEventListener('click', () => openProjectModal('claude', 'select'));
  $('btn-codex-new-top').addEventListener('click', () => openProjectModal('codex', 'create'));
  $('btn-codex-new-float').addEventListener('click', () => openProjectModal('codex', 'create'));
  $('btn-claude-new-top').addEventListener('click', () => openProjectModal('claude', 'create'));
  $('btn-claude-new-float').addEventListener('click', () => openProjectModal('claude', 'create'));

  // Detail screen controls
  $('btn-codex-back').addEventListener('click', () => closeThreadDetail('codex'));
  $('btn-claude-back').addEventListener('click', () => closeThreadDetail('claude'));
  $('btn-codex-resume').addEventListener('click', () => resumeCurrentThread('codex'));
  $('btn-claude-resume').addEventListener('click', () => resumeCurrentThread('claude'));
  $('btn-codex-interrupt').addEventListener('click', () => interruptCurrent('codex'));
  $('btn-claude-interrupt').addEventListener('click', () => interruptCurrent('claude'));
  $('btn-codex-send-mode').addEventListener('click', toggleSendMode);

  // Chat forms
  $('codex-chat-form').addEventListener('submit', (e) => {
    e.preventDefault();
    sendChatMessage('codex');
  });
  $('claude-chat-form').addEventListener('submit', (e) => {
    e.preventDefault();
    sendChatMessage('claude');
  });

  // Settings dialog
  $('mode-sub-btn').addEventListener('click', () => selectConnectionMode('local'));
  $('mode-relay-btn').addEventListener('click', () => selectConnectionMode('relay'));
  $('btn-toggle-local-token').addEventListener('click', () => toggleSecretInput('local-token-input', 'btn-toggle-local-token'));
  $('btn-toggle-relay-token').addEventListener('click', () => toggleSecretInput('relay-token-input', 'btn-toggle-relay-token'));
  $('btn-codex-device-login').addEventListener('click', () => connectSubscriptionOneClick('codex'));
  $('btn-claude-check-auth').addEventListener('click', () => connectSubscriptionOneClick('claude'));
  $('btn-test-connection').addEventListener('click', runPingTest);
  $('btn-save-connection').addEventListener('click', saveConnectionSettings);
  $('btn-rotate-pairing').addEventListener('click', handleRotatePairing);
  $('btn-logout-session').addEventListener('click', handleLogoutSession);
  $('btn-rotate-keys').addEventListener('click', handleRotateKeys);

  // Project browser dialog
  $('btn-dir-up').addEventListener('click', () => {
    if (state.picker.parentPath) {
      $('project-dir-filter').value = '';
      loadProjectDirectory(state.picker.parentPath).catch(showError);
    }
  });
  $('project-dir-filter').addEventListener('input', (e) => renderDirectoryList(e.target.value));
  $('btn-confirm-new-task').addEventListener('click', confirmProjectModal);

  // Reset returnValue on native dialog close per Modern Web Guidance
  for (const dialog of document.querySelectorAll('dialog.app-dialog')) {
    dialog.addEventListener('close', () => { dialog.returnValue = ''; });
  }

  // Sync color scheme across tabs & OS theme changes
  window.addEventListener('storage', (e) => {
    if (e.key === 'remoto.colorScheme') applyColorScheme();
  });
  prefersDarkMedia.addEventListener('change', () => applyColorScheme());
}

window.addEventListener('DOMContentLoaded', async () => {
  applyColorScheme();
  installDialogLightDismissFallback();
  bindEvents();
  updateHostStatus();

  // Attempt silent session restore (HttpOnly cookie in same-origin local mode, or sessionStorage refreshToken).
  try {
    if (state.mode === 'local' || state.refreshToken) {
      await reconnect();
      return;
    }
  } catch (err) {
    console.warn('Sessão inicial não restaurada:', err.message);
  }
  updateHostStatus();
  openSettingsModal();
});
