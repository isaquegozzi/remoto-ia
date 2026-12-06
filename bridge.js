const fs = require('fs');
const http = require('http');
const os = require('os');
const path = require('path');
const { StringDecoder } = require('string_decoder');
const { URL } = require('url');
const { StateStore } = require('./lib/state-store');
const { CodexAppServer, APPROVAL_DECISIONS: CODEX_DECISIONS } = require('./lib/codex-app-server');
const { ClaudeCli, APPROVAL_DECISIONS: CLAUDE_DECISIONS } = require('./lib/claude-cli');
const { WorkspacePolicy, WorkspaceError } = require('./lib/workspace-policy');
const {
  AuthManager,
  ReplayGuard,
  RateLimiter,
  parseCookies,
  serializeCookie,
  buildSecurityHeaders
} = require('./lib/security');
const { RelayClient } = require('./relay/relay-client');

const ROOT = __dirname;
const SESSION_COOKIE = 'remoto_session';
const REFRESH_COOKIE = 'remoto_refresh';
const FORBIDDEN_QUERY_TOKEN_KEYS = ['token', 'access_token', 'pairing_token', 'auth'];
const LOOPBACK_HOST_RE = /^(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i;

const STATIC_FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'application/javascript; charset=utf-8'],
  '/styles.css': ['styles.css', 'text/css; charset=utf-8']
};

class HttpError extends Error {
  constructor(status, message, code = 'bad_request') {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function json(status, body, extra = {}) {
  return { status, body, ...extra };
}

function requireString(value, name) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new HttpError(400, `${name} é obrigatório.`, 'missing_field');
  }
  return value.trim();
}

function extractThread(result) {
  return result?.thread || result?.data?.thread || result;
}

function parseList(raw) {
  if (!raw || typeof raw !== 'string') return [];
  return raw.split(',').map((s) => s.trim()).filter(Boolean);
}

function getClientIp(req, trustProxy = false) {
  if (trustProxy) {
    const forwarded = req.headers['x-forwarded-for'];
    if (typeof forwarded === 'string' && forwarded.trim()) {
      return forwarded.split(',')[0].trim();
    }
  }
  return req.socket?.remoteAddress || '127.0.0.1';
}

function createHostServer(options = {}) {
  const rootDir = options.rootDir || ROOT;
  const port = options.port !== undefined ? Number(options.port) : Number(process.env.REMOTO_PORT || 8081);
  const bindHost = options.bindHost || '127.0.0.1';
  const hostId = options.hostId || process.env.REMOTO_HOST_ID || os.hostname();
  const trustProxy = options.trustProxy !== undefined
    ? Boolean(options.trustProxy)
    : process.env.REMOTO_TRUST_PROXY === '1' || process.env.REMOTO_TRUST_PROXY === 'true';

  const workspacePolicy = options.workspacePolicy || new WorkspacePolicy({
    allowedRoots: options.allowedRoots !== undefined ? options.allowedRoots : process.env.REMOTO_ALLOWED_ROOTS,
    fallbackCwd: options.cwd || process.cwd()
  });

  const store = options.store || new StateStore(rootDir, {
    stateFile: options.stateFile || null,
    pairingTtlSec: options.pairingTtlSec
  });

  const replayGuard = options.replayGuard || new ReplayGuard({
    windowMs: options.replayWindowMs || 60_000,
    maxEntries: 10_000
  });

  const rateLimiter = options.rateLimiter || new RateLimiter();
  const authManager = options.authManager || new AuthManager({
    store,
    hostId,
    accessTtlSec: options.accessTtlSec,
    refreshTtlSec: options.refreshTtlSec,
    pairingTtlSec: options.pairingTtlSec,
    replayGuard
  });

  const codex = options.codex || new CodexAppServer({ cwd: workspacePolicy.defaultCwd });
  const claude = options.claude || new ClaudeCli({ store, cwd: workspacePolicy.defaultCwd, workspacePolicy });
  if (!claude.workspacePolicy) {
    claude.workspacePolicy = workspacePolicy;
  }

  const allowedOrigins = new Set(
    options.allowedOrigins
      ? [...options.allowedOrigins]
      : parseList(
        process.env.REMOTO_ALLOWED_ORIGINS ||
        'http://localhost:3000,http://127.0.0.1:3000,http://localhost:8080,http://127.0.0.1:8080'
      )
  );
  const allowedHosts = new Set(
    options.allowedHosts ? [...options.allowedHosts] : parseList(process.env.REMOTO_ALLOWED_HOSTS || '')
  );

  const authRateLimit = options.authRateLimit || { limit: 15, windowMs: 60_000 };
  const authFailLimit = options.authFailLimit || { limit: 10, windowMs: 5 * 60_000 };
  const apiRateLimit = options.apiRateLimit || { limit: 120, windowMs: 60_000 };
  const maxSseClients = options.maxSseClients || 20;

  const sseClients = new Set(); // Set<{ res, sessionId, exp }>
  const relayUrl = options.relayUrl !== undefined ? options.relayUrl : (process.env.REMOTO_RELAY_URL || '');
  const relaySecret = options.relaySecret !== undefined ? options.relaySecret : (process.env.REMOTO_RELAY_SECRET || '');
  let relayStatus = relayUrl ? 'connecting' : 'disabled';
  let actualPort = port;
  let relay = null;

  function emitEvent(event) {
    const payload = `data: ${JSON.stringify(event)}\n\n`;
    const now = Date.now();
    for (const client of [...sseClients]) {
      if (client.exp && now >= client.exp) {
        try {
          client.res.write('event: auth/expired\ndata: {"code":"token_expired"}\n\n');
          client.res.end();
        } catch {}
        sseClients.delete(client);
        continue;
      }
      try {
        client.res.write(payload);
      } catch {
        sseClients.delete(client);
      }
    }
    relay?.event(event);
  }

  function closeSseForSession(sessionId) {
    for (const client of [...sseClients]) {
      if (sessionId === '*' || client.sessionId === sessionId) {
        try {
          client.res.write('event: auth/revoked\ndata: {"code":"session_revoked"}\n\n');
          client.res.end();
        } catch {}
        sseClients.delete(client);
      }
    }
  }

  const onCodexEvent = (ev) => emitEvent(ev);
  const onCodexServerRequest = (req) => emitEvent({ ...req, approvalMethod: req.method, method: 'approval/request' });
  const onCodexDiagnostic = (text) => emitEvent({ agent: 'codex', method: 'diagnostic', params: { text } });
  const onCodexOffline = (err) => emitEvent({ agent: 'codex', method: 'host/offline', params: { message: err.message } });
  const onClaudeEvent = (ev) => emitEvent(ev);
  const onClaudeDiagnostic = (text) => emitEvent({ agent: 'claude', method: 'diagnostic', params: { text } });

  codex.on('event', onCodexEvent);
  codex.on('serverRequest', onCodexServerRequest);
  codex.on('diagnostic', onCodexDiagnostic);
  codex.on('offline', onCodexOffline);
  claude.on('event', onClaudeEvent);
  claude.on('diagnostic', onClaudeDiagnostic);

  async function codexStatus() {
    try {
      await codex.start();
      const account = await codex.accountRead();
      return {
        installed: true,
        ready: true,
        authenticated: !!(account?.account || account?.email || account?.type || account?.planType),
        account,
        capabilities: { remoteApproval: true, resume: true, steer: true }
      };
    } catch (err) {
      return {
        installed: false,
        ready: false,
        authenticated: false,
        error: err.message,
        capabilities: { remoteApproval: true, resume: true, steer: true }
      };
    }
  }

  function assertAllowedHostHeader(req) {
    const hostHeader = String(req.headers.host || '').trim();
    if (!hostHeader) return true;
    if (LOOPBACK_HOST_RE.test(hostHeader)) return true;
    if (allowedHosts.has(hostHeader)) return true;
    const hostOnly = hostHeader.replace(/:\d+$/, '');
    if (allowedHosts.has(hostOnly)) return true;
    return false;
  }

  function isOwnOrigin(origin) {
    if (!origin) return false;
    return origin === `http://127.0.0.1:${actualPort}`
      || origin === `http://localhost:${actualPort}`
      || origin === `https://127.0.0.1:${actualPort}`
      || origin === `https://localhost:${actualPort}`;
  }

  function isOriginAllowed(origin) {
    if (!origin) return true;
    return isOwnOrigin(origin) || allowedOrigins.has(origin);
  }

  function applyCors(req, res) {
    const origin = req.headers.origin;
    res.setHeader('Vary', 'Origin, Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site');
    if (!origin) return { allowed: true, crossOrigin: false };
    if (!isOriginAllowed(origin)) return { allowed: false, crossOrigin: true };
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization,X-Pairing-Token,X-Remoto-Timestamp,X-Remoto-Nonce,X-Remoto-Request');
    res.setHeader('Access-Control-Max-Age', '600');
    return { allowed: true, crossOrigin: !isOwnOrigin(origin) };
  }

  function buildSessionCookies(session, isHttps) {
    const sameSite = 'Strict';
    return [
      serializeCookie(SESSION_COOKIE, session.accessToken, {
        maxAge: authManager.accessTtlSec,
        path: '/',
        httpOnly: true,
        sameSite,
        secure: isHttps
      }),
      serializeCookie(REFRESH_COOKIE, session.refreshToken, {
        maxAge: authManager.refreshTtlSec,
        path: '/api/auth',
        httpOnly: true,
        sameSite,
        secure: isHttps
      })
    ];
  }

  function buildClearCookies(isHttps) {
    const sameSite = 'Strict';
    return [
      serializeCookie(SESSION_COOKIE, '', { maxAge: 0, path: '/', httpOnly: true, sameSite, secure: isHttps }),
      serializeCookie(REFRESH_COOKIE, '', { maxAge: 0, path: '/api/auth', httpOnly: true, sameSite, secure: isHttps })
    ];
  }

  function assertStrictAllowedWorkspace(cwd, missingMessage) {
    if (typeof cwd !== 'string' || !cwd.trim()) {
      throw new WorkspaceError(
        missingMessage || 'Não foi possível resolver o diretório (cwd) da thread dentro de REMOTO_ALLOWED_ROOTS.',
        403,
        'unresolvable_workspace'
      );
    }
    try {
      return workspacePolicy.assertAllowedDirectory(cwd);
    } catch (err) {
      if (err instanceof WorkspaceError) {
        throw new WorkspaceError(
          err.message || 'Esta thread pertence a um diretório fora de REMOTO_ALLOWED_ROOTS.',
          403,
          err.code === 'outside_allowlist' ? 'outside_allowlist' : 'unresolvable_workspace'
        );
      }
      throw err;
    }
  }

  async function resolveCodexThreadCwd(threadId) {
    let realCwd = null;
    if (typeof codex.peekThread === 'function') {
      try {
        const peeked = await codex.peekThread(threadId);
        const thread = extractThread(peeked);
        if (typeof thread?.cwd === 'string' && thread.cwd.trim()) {
          realCwd = thread.cwd.trim();
        }
      } catch {
        // Fallback to non-mutating thread/list scan below (never call thread/resume).
      }
    }

    if (!realCwd && typeof codex.listThreads === 'function') {
      let cursor = null;
      const seenCursors = new Set();
      for (let page = 0; page < 5; page++) {
        let listed;
        try {
          listed = await codex.listThreads(cursor);
        } catch {
          break;
        }
        const items = Array.isArray(listed?.data)
          ? listed.data
          : (Array.isArray(listed?.threads) ? listed.threads : []);
        const found = items.find((t) => t && t.id === threadId);
        if (found) {
          if (typeof found.cwd === 'string' && found.cwd.trim()) {
            realCwd = found.cwd.trim();
          }
          break;
        }
        const nextCursor = listed?.nextCursor || listed?.cursor || null;
        if (!nextCursor || seenCursors.has(nextCursor)) break;
        seenCursors.add(nextCursor);
        cursor = nextCursor;
      }
    }

    return realCwd;
  }

  async function resolveAndAssertCodexThreadCwd(threadId) {
    try {
      const cachedCwd = store.codexMeta[threadId]?.cwd;
      if (cachedCwd) {
        assertStrictAllowedWorkspace(cachedCwd);
      }
      const realCwd = await resolveCodexThreadCwd(threadId);
      return assertStrictAllowedWorkspace(
        realCwd,
        'Não foi possível resolver um diretório válido para a thread Codex dentro de REMOTO_ALLOWED_ROOTS.'
      );
    } catch (err) {
      codex.loadedThreads?.delete?.(threadId);
      throw err;
    }
  }

  async function handleApi(req, ctx = {}) {
    const method = String(req.method || 'GET').toUpperCase();
    const pathname = req.path || '/';
    const query = req.query || {};
    const body = req.body || {};
    const auth = ctx.auth || null;

    // --- Auth management endpoints (authenticated) ---
    if (pathname === '/api/auth/me' && method === 'GET') {
      const pairing = authManager.getActivePairingToken();
      return json(200, {
        sessionId: auth?.payload?.sid || null,
        hostId,
        keyId: store.keyId,
        accessExpiresAt: auth?.payload?.exp ? new Date(auth.payload.exp * 1000).toISOString() : null,
        pairingExpiresAt: pairing.expiresAt ? new Date(pairing.expiresAt).toISOString() : null,
        pairingEnvManaged: pairing.envManaged,
        activeSessions: authManager.listSessions()
      });
    }

    if (pathname === '/api/auth/logout' && method === 'POST') {
      const sid = auth?.payload?.sid || ctx.sessionId;
      if (sid) {
        authManager.revokeSession(sid);
        closeSseForSession(sid);
        relay?.revokeSession(sid, 'logout');
      }
      return json(200, { ok: true }, { clearCookies: true });
    }

    if (pathname === '/api/auth/rotate-pairing' && method === 'POST') {
      const rotated = authManager.rotatePairingToken();
      return json(200, rotated);
    }

    if (pathname === '/api/auth/rotate-keys' && method === 'POST') {
      const rotated = authManager.rotateSigningKeys();
      closeSseForSession('*');
      relay?.revokeSession('*', 'keys_rotated');
      return json(200, rotated, { clearCookies: true });
    }

    // --- Host status & safe workspace picker ---
    if (pathname === '/api/status' && method === 'GET') {
      const [codexInfo, claudeInfo] = await Promise.all([codexStatus(), claude.checkInstalled()]);
      const pairing = authManager.getActivePairingToken();
      return json(200, {
        status: 'online',
        hostname: hostId,
        platform: os.platform(),
        arch: os.arch(),
        nodeVersion: process.version,
        cwd: workspacePolicy.defaultCwd,
        allowedRoots: workspacePolicy.getRoots(),
        relayStatus,
        security: {
          authVersion: 'v1',
          keyId: store.keyId,
          sessionId: auth?.payload?.sid || null,
          accessExpiresAt: auth?.payload?.exp ? new Date(auth.payload.exp * 1000).toISOString() : null,
          pairingExpiresAt: pairing.expiresAt ? new Date(pairing.expiresAt).toISOString() : null,
          replayProtection: true
        },
        agents: {
          codex: codexInfo,
          claude: {
            ...claudeInfo,
            authNote: 'Usa o login oficial do Claude Code no host e aprovações interativas via protocolo stdio.'
          }
        }
      });
    }

    if (pathname === '/api/projects' && method === 'GET') {
      const listing = workspacePolicy.listDirectory(query.path || '');
      return json(200, listing);
    }

    if (pathname === '/api/codex/login/device' && method === 'POST') {
      const result = await codex.startDeviceLogin();
      return json(200, result);
    }

    // --- Threads listing, creation, reading, and resumption ---
    if (pathname === '/api/threads' && method === 'GET') {
      const agent = requireString(query.agent, 'agent');
      if (agent === 'claude') {
        const includeNative = query.includeNative !== '0' && query.includeNative !== 'false';
        return json(200, { data: claude.listThreads({ includeNative, workspacePolicy }) });
      }
      if (agent !== 'codex') throw new HttpError(400, 'agent inválido', 'invalid_agent');
      const result = await codex.listThreads(query.cursor || null);
      const list = Array.isArray(result?.data)
        ? result.data
        : (Array.isArray(result?.threads) ? result.threads : []);
      const decorated = [];
      for (const t of list) {
        if (!t || !t.id) continue;
        const meta = store.codexMeta[t.id] || {};
        const realCwd = typeof t.cwd === 'string' && t.cwd.trim() ? t.cwd.trim() : null;
        const metaCwd = typeof meta.cwd === 'string' && meta.cwd.trim() ? meta.cwd.trim() : null;
        if (!realCwd || !workspacePolicy.isAllowed(realCwd)) continue;
        if (metaCwd && !workspacePolicy.isAllowed(metaCwd)) continue;
        const canonicalCwd = workspacePolicy.assertAllowedDirectory(realCwd);
        decorated.push({
          ...t,
          ...meta,
          cwd: canonicalCwd,
          loaded: codex.loadedThreads.has(t.id),
          allowedWorkspace: true,
          pendingApprovals: codex.listPendingApprovals(t.id)
        });
      }
      const { threads: _rawThreads, data: _rawData, ...rest } = result || {};
      return json(200, { ...rest, data: decorated });
    }

    if (pathname === '/api/threads' && method === 'POST') {
      const agent = requireString(body.agent, 'agent');
      const cwd = workspacePolicy.assertAllowedDirectory(body.cwd);
      const title = (typeof body.title === 'string' && body.title.trim())
        ? body.title.trim().slice(0, 120)
        : `Nova tarefa ${agent}`;

      if (agent === 'claude') {
        const thread = claude.createThread({
          cwd,
          title,
          model: body.model,
          permissionMode: body.permissionMode
        });
        return json(201, thread);
      }
      if (agent !== 'codex') throw new HttpError(400, 'agent inválido', 'invalid_agent');

      const result = await codex.startThread({
        cwd,
        model: body.model,
        approvalPolicy: body.approvalPolicy,
        sandbox: body.sandbox
      });
      const thread = extractThread(result);
      const id = thread?.id || result?.threadId;
      if (!id) throw new Error('Codex não retornou o ID da thread.');
      store.setCodexMeta(id, { id, title, cwd, createdAt: new Date().toISOString() });
      return json(201, { ...thread, ...store.codexMeta[id], loaded: true, pendingApprovals: [] });
    }

    if (pathname === '/api/threads/resume' && method === 'POST') {
      const agent = requireString(body.agent, 'agent');
      if (agent === 'claude') {
        const cwd = body.cwd ? workspacePolicy.assertAllowedDirectory(body.cwd) : null;
        const thread = claude.resumeThread({
          threadId: body.threadId || null,
          sessionId: body.sessionId || null,
          cwd,
          title: body.title || null,
          model: body.model || null,
          permissionMode: body.permissionMode || null,
          workspacePolicy
        });
        return json(200, thread);
      }
      if (agent !== 'codex') throw new HttpError(400, 'agent inválido', 'invalid_agent');

      const threadId = requireString(body.threadId, 'threadId');
      const requestedCwd = body.cwd ? workspacePolicy.assertAllowedDirectory(body.cwd) : null;
      const existingRealCwd = await resolveAndAssertCodexThreadCwd(threadId);

      const result = await codex.resumeThread(threadId, {
        cwd: requestedCwd || undefined,
        model: body.model || undefined,
        approvalPolicy: body.approvalPolicy || undefined,
        sandbox: body.sandbox || undefined
      });
      const thread = extractThread(result);
      let threadCwd;
      try {
        if (typeof thread?.cwd === 'string' && thread.cwd.trim()) {
          assertStrictAllowedWorkspace(thread.cwd);
        }
        threadCwd = assertStrictAllowedWorkspace(requestedCwd || thread?.cwd || existingRealCwd);
      } catch (err) {
        codex.loadedThreads?.delete?.(threadId);
        throw err;
      }
      store.setCodexMeta(threadId, {
        id: threadId,
        cwd: threadCwd,
        ...(body.title ? { title: String(body.title).trim().slice(0, 120) } : {}),
        resumedAt: new Date().toISOString()
      });
      return json(200, {
        ...thread,
        ...(store.codexMeta[threadId] || {}),
        cwd: threadCwd,
        loaded: true,
        resumed: true,
        pendingApprovals: codex.listPendingApprovals(threadId)
      });
    }

    if (pathname === '/api/thread' && method === 'GET') {
      const agent = requireString(query.agent, 'agent');
      const id = requireString(query.id, 'id');
      if (agent === 'claude') {
        if (id.startsWith('native:')) {
          const resumed = claude.resumeThread({ threadId: id, workspacePolicy });
          return json(200, resumed);
        }
        const thread = claude.getThread(id);
        if (!thread) return json(404, { error: 'Sessão Claude não encontrada.' });
        assertStrictAllowedWorkspace(thread.cwd);
        return json(200, thread);
      }
      if (agent !== 'codex') throw new HttpError(400, 'agent inválido', 'invalid_agent');

      const validatedCwd = await resolveAndAssertCodexThreadCwd(id);
      const result = await codex.readThread(id);
      const thread = extractThread(result);
      const meta = store.codexMeta[id] || {};
      const cwd = typeof thread?.cwd === 'string' && thread.cwd.trim()
        ? assertStrictAllowedWorkspace(thread.cwd)
        : validatedCwd;
      return json(200, {
        ...thread,
        ...meta,
        cwd,
        loaded: codex.loadedThreads.has(id),
        pendingApprovals: codex.listPendingApprovals(id)
      });
    }

    // --- Messaging, interruption, and approvals ---
    if (pathname === '/api/message' && method === 'POST') {
      const agent = requireString(body.agent, 'agent');
      const threadId = requireString(body.threadId, 'threadId');
      const prompt = requireString(body.prompt, 'prompt');

      if (agent === 'claude') {
        const thread = claude.getThread(threadId);
        if (!thread) return json(404, { error: 'Sessão Claude não encontrada.' });
        assertStrictAllowedWorkspace(thread.cwd);
        claude.send(threadId, prompt, {
          model: body.model,
          permissionMode: body.permissionMode
        }).catch((err) => {
          emitEvent({ agent: 'claude', method: 'turn/error', params: { threadId, message: err.message } });
        });
        return json(202, { accepted: true, threadId });
      }
      if (agent !== 'codex') throw new HttpError(400, 'agent inválido', 'invalid_agent');

      const validatedCwd = await resolveAndAssertCodexThreadCwd(threadId);
      const result = await codex.send(
        threadId,
        prompt,
        body.sendMode === 'steer' ? 'steer' : 'queue',
        { approvalPolicy: body.approvalPolicy, cwd: validatedCwd }
      );
      return json(202, result);
    }

    if (pathname === '/api/interrupt' && method === 'POST') {
      const agent = requireString(body.agent, 'agent');
      const threadId = requireString(body.threadId, 'threadId');
      if (agent === 'claude') {
        const thread = claude.getThread(threadId);
        if (thread) assertStrictAllowedWorkspace(thread.cwd);
        return json(200, claude.interrupt(threadId));
      }
      if (agent === 'codex') {
        await resolveAndAssertCodexThreadCwd(threadId);
        return json(200, await codex.interrupt(threadId));
      }
      throw new HttpError(400, 'agent inválido', 'invalid_agent');
    }

    if (pathname === '/api/approvals' && method === 'GET') {
      const agent = query.agent || null;
      const threadId = query.threadId || null;
      const data = [
        ...(!agent || agent === 'codex' ? codex.listPendingApprovals(threadId) : []),
        ...(!agent || agent === 'claude' ? claude.listPendingApprovals(threadId) : [])
      ];
      return json(200, { data });
    }

    if (pathname === '/api/approval' && method === 'POST') {
      const agent = requireString(body.agent, 'agent');
      const requestId = body.requestId;
      if (requestId === undefined || requestId === null || String(requestId).trim() === '') {
        throw new HttpError(400, 'requestId é obrigatório.', 'missing_field');
      }

      if (agent === 'claude') {
        const decision = CLAUDE_DECISIONS.has(body.decision) ? body.decision : 'decline';
        const outcome = claude.respondApproval(String(requestId), decision, {
          message: typeof body.message === 'string' ? body.message.slice(0, 500) : null,
          updatedInput: body.updatedInput && typeof body.updatedInput === 'object' ? body.updatedInput : null
        });
        return json(200, outcome);
      }

      if (agent === 'codex') {
        const decision = CODEX_DECISIONS.has(body.decision) ? body.decision : 'decline';
        codex.respondServerRequest(requestId, { decision });
        return json(200, { ok: true, decision, requestId });
      }

      throw new HttpError(400, 'agent inválido', 'invalid_agent');
    }

    return json(404, { error: 'Endpoint não encontrado.' });
  }

  async function readBody(req) {
    const decoder = new StringDecoder('utf8');
    let raw = '';
    let totalBytes = 0;
    for await (const chunk of req) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > 1024 * 1024) {
        throw new HttpError(413, 'Body muito grande.', 'payload_too_large');
      }
      raw += decoder.write(buf);
    }
    raw += decoder.end();
    if (!raw.trim()) return {};
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch {
      throw new HttpError(400, 'JSON inválido no corpo da requisição.', 'invalid_json');
    }
  }

  function extractBearerOrCookie(req) {
    const authHeader = req.headers.authorization || '';
    if (/^Bearer\s+/i.test(authHeader)) {
      return { token: authHeader.replace(/^Bearer\s+/i, '').trim(), viaCookie: false };
    }
    const cookies = parseCookies(req.headers.cookie || '');
    if (cookies[SESSION_COOKIE]) {
      return { token: cookies[SESSION_COOKIE], viaCookie: true };
    }
    return { token: null, viaCookie: false };
  }

  function sendJsonResponse(res, status, body, headers = {}) {
    res.writeHead(status, {
      ...headers,
      'Content-Type': 'application/json; charset=utf-8'
    });
    res.end(JSON.stringify(body));
  }

  const server = http.createServer(async (req, res) => {
    const forwardedProto = trustProxy && typeof req.headers['x-forwarded-proto'] === 'string'
      ? req.headers['x-forwarded-proto'].split(',')[0].trim().toLowerCase()
      : '';
    const isHttps = forwardedProto === 'https' || Boolean(req.socket?.encrypted);
    const ip = getClientIp(req, trustProxy);
    let url;

    try {
      if (!assertAllowedHostHeader(req)) {
        const sec = buildSecurityHeaders({ isHttps, isApi: true });
        return sendJsonResponse(res, 403, { error: 'Host header não permitido.' }, sec);
      }

      url = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);

      // Static frontend assets
      if (req.method === 'GET' && STATIC_FILES[url.pathname]) {
        const [file, contentType] = STATIC_FILES[url.pathname];
        const sec = buildSecurityHeaders({ isHttps, isApi: false });
        res.writeHead(200, { ...sec, 'Content-Type': contentType });
        return fs.createReadStream(path.join(rootDir, file)).pipe(res);
      }

      const cors = applyCors(req, res);
      const apiSecHeaders = buildSecurityHeaders({
        isHttps,
        isApi: true,
        allowCrossOriginResource: cors.crossOrigin && cors.allowed
      });

      if (!cors.allowed) {
        return sendJsonResponse(res, 403, { error: 'Origin não permitida.' }, apiSecHeaders);
      }

      if (req.method === 'OPTIONS') {
        res.writeHead(204, apiSecHeaders);
        return res.end();
      }

      // Fetch Metadata check (before auth, to prevent cross-site leaks / CSRF)
      const fetchSite = req.headers['sec-fetch-site'];
      if (fetchSite === 'cross-site' && !(req.headers.origin && cors.allowed)) {
        return sendJsonResponse(res, 403, { error: 'Requisição cross-site bloqueada.' }, apiSecHeaders);
      }

      // Reject any credential passed in URL query string!
      for (const forbidden of FORBIDDEN_QUERY_TOKEN_KEYS) {
        if (url.searchParams.has(forbidden)) {
          return sendJsonResponse(
            res,
            400,
            {
              error: 'Tokens em query string não são permitidos por segurança. Use autenticação via sessão/header.',
              code: 'query_token_forbidden'
            },
            apiSecHeaders
          );
        }
      }

      // --- Public Auth Handshake & Refresh routes ---
      if (url.pathname === '/api/auth/session' && req.method === 'POST') {
        const rl = rateLimiter.check(`auth:${ip}`, authRateLimit);
        const failRl = rateLimiter.peek(`authfail:${ip}`, authFailLimit);
        if (!rl.allowed || !failRl.allowed) {
          const retry = Math.max(rl.retryAfterSec, failRl.retryAfterSec);
          return sendJsonResponse(
            res,
            429,
            { error: 'Muitas tentativas de autenticação. Aguarde antes de tentar novamente.' },
            { ...apiSecHeaders, 'Retry-After': String(retry) }
          );
        }

        const body = await readBody(req);
        const pairingToken = typeof body.pairingToken === 'string' && body.pairingToken.trim()
          ? body.pairingToken.trim()
          : String(req.headers['x-pairing-token'] || '').trim();

        const valid = authManager.verifyPairingToken(pairingToken);
        if (!valid.ok) {
          rateLimiter.check(`authfail:${ip}`, authFailLimit);
          const msg = valid.error === 'pairing_expired'
            ? 'Pairing token expirado. Gere um novo no host.'
            : 'Pairing token inválido.';
          return sendJsonResponse(res, 401, { error: msg, code: valid.error }, apiSecHeaders);
        }

        rateLimiter.reset(`authfail:${ip}`);
        const session = authManager.createSession({
          clientLabel: body.clientLabel || req.headers['user-agent']?.slice(0, 48) || 'browser',
          transport: 'local'
        });

        const cookies = buildSessionCookies(session, isHttps);
        return sendJsonResponse(
          res,
          200,
          { ...session, hostId },
          { ...apiSecHeaders, 'Set-Cookie': cookies }
        );
      }

      if (url.pathname === '/api/auth/refresh' && req.method === 'POST') {
        const rl = rateLimiter.check(`auth:${ip}`, authRateLimit);
        if (!rl.allowed) {
          return sendJsonResponse(
            res,
            429,
            { error: 'Muitas tentativas de renovação de sessão.' },
            { ...apiSecHeaders, 'Retry-After': String(rl.retryAfterSec) }
          );
        }

        const body = await readBody(req);
        const cookies = parseCookies(req.headers.cookie || '');
        const refreshToken = (typeof body.refreshToken === 'string' && body.refreshToken.trim())
          ? body.refreshToken.trim()
          : (cookies[REFRESH_COOKIE] || '');

        if (!refreshToken) {
          return sendJsonResponse(res, 401, { error: 'Refresh token ausente.', code: 'missing_refresh' }, apiSecHeaders);
        }

        const refreshed = authManager.refreshSession(refreshToken);
        if (!refreshed.ok) {
          const clear = buildClearCookies(isHttps);
          return sendJsonResponse(
            res,
            401,
            { error: 'Sessão inválida ou expirada. Faça pareamento novamente.', code: refreshed.error },
            { ...apiSecHeaders, 'Set-Cookie': clear }
          );
        }

        const nextCookies = buildSessionCookies(refreshed, isHttps);
        return sendJsonResponse(
          res,
          200,
          {
            sessionId: refreshed.sessionId,
            hostId,
            keyId: refreshed.keyId,
            accessToken: refreshed.accessToken,
            refreshToken: refreshed.refreshToken,
            accessExpiresAt: refreshed.accessExpiresAt,
            refreshExpiresAt: refreshed.refreshExpiresAt,
            accessTtlSec: refreshed.accessTtlSec
          },
          { ...apiSecHeaders, 'Set-Cookie': nextCookies }
        );
      }

      // --- General API Rate Limiting ---
      const apiRl = rateLimiter.check(`api:${ip}`, apiRateLimit);
      if (!apiRl.allowed) {
        return sendJsonResponse(
          res,
          429,
          { error: 'Limite de requisições excedido.' },
          { ...apiSecHeaders, 'Retry-After': String(apiRl.retryAfterSec) }
        );
      }

      // --- Authenticated Routes ---
      const { token, viaCookie } = extractBearerOrCookie(req);
      const verified = authManager.verifyAccessToken(token);
      if (!verified.ok) {
        return sendJsonResponse(
          res,
          401,
          { error: 'Sessão inválida ou expirada.', code: verified.error },
          apiSecHeaders
        );
      }

      // CSRF + Replay protection on mutating HTTP requests
      const isMutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method);
      if (isMutating) {
        if (viaCookie && req.headers['x-remoto-request'] !== '1') {
          return sendJsonResponse(
            res,
            403,
            { error: 'Cabeçalho X-Remoto-Request obrigatório para mutações via cookie.', code: 'csrf_header_missing' },
            apiSecHeaders
          );
        }

        const isLogout = url.pathname === '/api/auth/logout';
        const tsHeader = req.headers['x-remoto-timestamp'];
        const nonceHeader = req.headers['x-remoto-nonce'];
        if (!isLogout) {
          const replay = replayGuard.check(`http:${verified.payload.sid}`, nonceHeader, tsHeader);
          if (!replay.ok) {
            return sendJsonResponse(
              res,
              400,
              { error: `Proteção contra replay rejeitou a requisição (${replay.error}).`, code: replay.error },
              apiSecHeaders
            );
          }
        }
      }

      // --- Authenticated SSE Event Stream (Header or HttpOnly Cookie ONLY — never query string!) ---
      if (url.pathname === '/api/events' && req.method === 'GET') {
        if (sseClients.size >= maxSseClients) {
          return sendJsonResponse(res, 429, { error: 'Limite de conexões SSE simultâneas atingido.' }, apiSecHeaders);
        }

        res.writeHead(200, {
          ...apiSecHeaders,
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache, no-store',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no'
        });
        res.write(': connected\n\n');

        const clientEntry = {
          res,
          sessionId: verified.payload.sid,
          exp: verified.payload.exp * 1000
        };
        sseClients.add(clientEntry);
        req.on('close', () => sseClients.delete(clientEntry));
        return;
      }

      const body = isMutating ? await readBody(req) : {};
      const result = await handleApi(
        { method: req.method, path: url.pathname, query: Object.fromEntries(url.searchParams), body },
        { auth: verified, sessionId: verified.payload.sid, transport: 'local' }
      );

      const extraHeaders = { ...apiSecHeaders };
      if (result.clearCookies) {
        extraHeaders['Set-Cookie'] = buildClearCookies(isHttps);
        if (!cors.crossOrigin) {
          extraHeaders['Clear-Site-Data'] = '"cookies"';
        }
      }

      return sendJsonResponse(res, result.status, result.body, extraHeaders);
    } catch (err) {
      const status = (err instanceof HttpError || err instanceof WorkspaceError) ? err.status : 500;
      const code = err.code || (status === 500 ? 'internal_error' : 'error');
      const sec = buildSecurityHeaders({ isHttps, isApi: true });
      return sendJsonResponse(res, status, { error: err.message, code }, sec);
    }
  });

  // Periodic SSE keepalive & expiry sweep
  const sseKeepalive = setInterval(() => {
    const now = Date.now();
    for (const client of [...sseClients]) {
      if (client.exp && now >= client.exp) {
        try {
          client.res.write('event: auth/expired\ndata: {"code":"token_expired"}\n\n');
          client.res.end();
        } catch {}
        sseClients.delete(client);
        continue;
      }
      try {
        client.res.write(': keepalive\n\n');
      } catch {
        sseClients.delete(client);
      }
    }
  }, 25_000);
  sseKeepalive.unref?.();

  // Optional hardened Relay client
  if (relayUrl) {
    relay = new RelayClient({
      url: relayUrl,
      hostId,
      hostIdentity: store.hostIdentity,
      relaySecret,
      onAuthVerify: async ({ challenge, auth }) => {
        if (!auth || typeof auth !== 'object') {
          return { ok: false, error: 'missing_auth' };
        }
        if (auth.mode === 'pairing') {
          const check = authManager.verifyPairingProof({
            hostId,
            challenge,
            ts: auth.ts,
            nonce: auth.nonce,
            proof: auth.proof
          });
          if (!check.ok) return { ok: false, error: check.error };
          const session = authManager.createSession({
            clientLabel: auth.clientLabel || 'relay-client',
            transport: 'relay'
          });
          return { ok: true, session: { ...session, hostId } };
        }
        if (auth.mode === 'session') {
          const check = authManager.verifySessionProof({
            accessToken: auth.accessToken,
            hostId,
            challenge,
            ts: auth.ts,
            nonce: auth.nonce,
            proof: auth.proof
          });
          if (!check.ok) return { ok: false, error: check.error };
          return {
            ok: true,
            session: {
              sessionId: check.payload.sid,
              hostId,
              keyId: store.keyId,
              accessExpiresAt: new Date(check.payload.exp * 1000).toISOString()
            }
          };
        }
        if (auth.mode === 'refresh') {
          const refreshed = authManager.verifyRefreshProofAndRotate({
            refreshToken: auth.refreshToken,
            hostId,
            challenge,
            ts: auth.ts,
            nonce: auth.nonce,
            proof: auth.proof
          });
          if (!refreshed.ok) return { ok: false, error: refreshed.error };
          return {
            ok: true,
            session: {
              sessionId: refreshed.sessionId,
              hostId,
              keyId: refreshed.keyId,
              accessToken: refreshed.accessToken,
              refreshToken: refreshed.refreshToken,
              accessExpiresAt: refreshed.accessExpiresAt,
              refreshExpiresAt: refreshed.refreshExpiresAt,
              accessTtlSec: refreshed.accessTtlSec
            }
          };
        }
        return { ok: false, error: 'unsupported_auth_mode' };
      },
      onRequest: async ({ ts, nonce, accessToken, sessionId, request }) => {
        const reqPath = request?.path || '/';
        const reqMethod = String(request?.method || 'GET').toUpperCase();

        // Replay protection on every Relay request
        const replay = replayGuard.check(`relay:${sessionId || 'anon'}`, nonce, ts);
        if (!replay.ok) {
          return {
            result: json(400, { error: `Replay/timestamp inválido (${replay.error}).`, code: replay.error })
          };
        }

        // Token refresh over Relay
        if (reqPath === '/api/auth/refresh' && reqMethod === 'POST') {
          const refreshToken = request?.body?.refreshToken;
          const refreshed = authManager.refreshSession(refreshToken);
          if (!refreshed.ok) {
            return { result: json(401, { error: 'Sessão inválida ou expirada.', code: refreshed.error }) };
          }
          return {
            result: json(200, {
              sessionId: refreshed.sessionId,
              hostId,
              keyId: refreshed.keyId,
              accessToken: refreshed.accessToken,
              refreshToken: refreshed.refreshToken,
              accessExpiresAt: refreshed.accessExpiresAt,
              refreshExpiresAt: refreshed.refreshExpiresAt,
              accessTtlSec: refreshed.accessTtlSec
            }),
            newAccessExpiresAt: refreshed.accessExpiresAt
          };
        }

        // Verify signed access token for all other Relay API requests
        const verified = authManager.verifyAccessToken(accessToken);
        if (!verified.ok) {
          return { result: json(401, { error: 'Sessão inválida ou expirada.', code: verified.error }) };
        }
        if (sessionId && verified.payload.sid !== sessionId) {
          return { result: json(401, { error: 'Sessão inconsistente.', code: 'session_mismatch' }) };
        }

        try {
          const res = await handleApi(request, { auth: verified, sessionId: verified.payload.sid, transport: 'relay' });
          return { result: { status: res.status, body: res.body } };
        } catch (err) {
          const status = (err instanceof HttpError || err instanceof WorkspaceError) ? err.status : 500;
          return { result: { status, body: { error: err.message, code: err.code || 'error' } } };
        }
      },
      onStatus: (s) => { relayStatus = s; }
    });
  }

  function start(listenPort = port, listenHost = bindHost) {
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(listenPort, listenHost, () => {
        server.off('error', reject);
        const addr = server.address();
        actualPort = typeof addr === 'object' && addr ? addr.port : listenPort;
        relay?.start();
        resolve(addr);
      });
    });
  }

  async function close() {
    clearInterval(sseKeepalive);
    relay?.stop();
    closeSseForSession('*');
    codex.off('event', onCodexEvent);
    codex.off('serverRequest', onCodexServerRequest);
    codex.off('diagnostic', onCodexDiagnostic);
    codex.off('offline', onCodexOffline);
    claude.off('event', onClaudeEvent);
    claude.off('diagnostic', onClaudeDiagnostic);
    claude.shutdown?.();
    codex.shutdown?.();
    await new Promise((resolve) => server.close(() => resolve()));
  }

  return {
    server,
    start,
    close,
    store,
    authManager,
    workspacePolicy,
    codex,
    claude,
    get relay() { return relay; },
    get relayStatus() { return relayStatus; }
  };
}

if (require.main === module) {
  const hostApp = createHostServer();
  hostApp.start().then((addr) => {
    const active = hostApp.authManager.getActivePairingToken();
    const expText = active.expiresAt ? new Date(active.expiresAt).toLocaleString() : 'gerenciado por env';
    console.log('=======================================================');
    console.log(' REMOTO IA V2.1 — HOST SEGURO');
    console.log(` Host: ${process.env.REMOTO_HOST_ID || os.hostname()}`);
    console.log(` Local: http://${addr.address}:${addr.port}`);
    console.log(` Pairing token: ${active.token}`);
    console.log(` Expiração pairing: ${expText}`);
    console.log(` Allowlist diretórios: ${hostApp.workspacePolicy.roots.join(', ')}`);
    console.log(` Relay: ${process.env.REMOTO_RELAY_URL || 'desativado'}`);
    console.log('=======================================================');
  }).catch((err) => {
    console.error('Falha ao iniciar host:', err);
    process.exit(1);
  });

  const shutdown = () => {
    hostApp.close().finally(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = { createHostServer };
