const http = require('http');
const { WebSocketServer } = require('ws');
const {
  randomToken,
  safeEqual,
  buildRelaySecretProof,
  verifyHostChallenge,
  ReplayGuard,
  RateLimiter,
  buildSecurityHeaders
} = require('../lib/security');

const HOST_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const LOOPBACK_ORIGIN_RE = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/i;

function parseOriginSet(raw) {
  if (!raw || typeof raw !== 'string') return new Set();
  return new Set(raw.split(',').map((s) => s.trim()).filter(Boolean));
}

function getClientIp(req, trustProxy = false) {
  if (trustProxy) {
    const forwarded = req.headers['x-forwarded-for'];
    if (typeof forwarded === 'string' && forwarded.trim()) {
      return forwarded.split(',')[0].trim();
    }
  }
  return req.socket?.remoteAddress || 'unknown';
}

function sendJson(ws, obj) {
  if (ws && ws.readyState === 1) {
    try {
      ws.send(JSON.stringify(obj));
    } catch {}
  }
}

function writeHttpReject(socket, statusCode, statusText) {
  try {
    socket.end(`HTTP/1.1 ${statusCode} ${statusText}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  } catch {}
}

function createRelayServer(options = {}) {
  const port = options.port !== undefined ? Number(options.port) : Number(process.env.PORT || 8787);
  const host = options.host || process.env.REMOTO_RELAY_BIND || '0.0.0.0';
  const relaySecret = options.relaySecret !== undefined ? options.relaySecret : (process.env.REMOTO_RELAY_SECRET || '');
  const trustProxy = options.trustProxy !== undefined
    ? Boolean(options.trustProxy)
    : process.env.REMOTO_TRUST_PROXY === '1' || process.env.REMOTO_TRUST_PROXY === 'true';
  const allowedOrigins = options.allowedOrigins instanceof Set
    ? options.allowedOrigins
    : parseOriginSet(
      typeof options.allowedOrigins === 'string'
        ? options.allowedOrigins
        : (process.env.REMOTO_RELAY_ALLOWED_ORIGINS || '')
    );
  const maxPayload = options.maxPayload || 1024 * 1024;
  const authTimeoutMs = options.authTimeoutMs || 5000;
  const pingIntervalMs = options.pingIntervalMs || 30_000;
  const maxConnectionsPerIp = options.maxConnectionsPerIp || 20;
  const upgradeLimit = options.upgradeLimit || { limit: 30, windowMs: 60_000 };
  const httpLimit = options.httpLimit || { limit: 60, windowMs: 60_000 };
  const authFailureLimit = options.authFailureLimit || { limit: 15, windowMs: 5 * 60_000 };
  const clientMessageLimit = options.clientMessageLimit || { limit: 60, windowMs: 10_000 };
  const hostMessageLimit = options.hostMessageLimit || { limit: 600, windowMs: 10_000 };
  const pinnedHostTtlMs = Math.max(1, Number(options.pinnedHostTtlMs) || 24 * 60 * 60 * 1000);
  const maxPinnedHosts = Math.max(1, Number(options.maxPinnedHosts) || 1000);

  const rateLimiter = new RateLimiter();
  const replayGuard = new ReplayGuard({ windowMs: 60_000, maxEntries: 10_000 });

  const hosts = new Map(); // hostId -> ws
  const pinnedHostKeys = new Map(); // hostId -> { publicKey, lastSeen }
  const hostClients = new Map(); // hostId -> Set<ws>
  const clientsById = new Map(); // clientId -> ws
  const pendingClients = new Map(); // clientId -> { ws, hostId, ip, timer }
  const ipConnections = new Map(); // ip -> number

  function prunePinnedHostKeys(now = Date.now()) {
    for (const [id, entry] of [...pinnedHostKeys.entries()]) {
      if (hosts.has(id)) {
        entry.lastSeen = now;
        continue;
      }
      if (!entry || now - entry.lastSeen >= pinnedHostTtlMs) {
        pinnedHostKeys.delete(id);
      }
    }
    if (pinnedHostKeys.size > maxPinnedHosts) {
      evictOldestInactivePinnedHosts(pinnedHostKeys.size - maxPinnedHosts);
    }
  }

  function evictOldestInactivePinnedHosts(count = 1) {
    const inactive = [];
    for (const [id, entry] of pinnedHostKeys.entries()) {
      if (!hosts.has(id)) {
        inactive.push([id, entry?.lastSeen || 0]);
      }
    }
    if (!inactive.length) return 0;
    inactive.sort((a, b) => a[1] - b[1]);
    let evicted = 0;
    for (const [id] of inactive) {
      if (evicted >= count) break;
      pinnedHostKeys.delete(id);
      evicted += 1;
    }
    return evicted;
  }

  function isOriginAllowed(origin) {
    if (!origin) return true; // Non-browser clients (e.g. Node RelayClient host) omit Origin.
    if (allowedOrigins.size > 0) return allowedOrigins.has(origin);
    return LOOPBACK_ORIGIN_RE.test(origin);
  }

  function clientGroup(hostId) {
    if (!hostClients.has(hostId)) hostClients.set(hostId, new Set());
    return hostClients.get(hostId);
  }

  function incIp(ip) {
    const next = (ipConnections.get(ip) || 0) + 1;
    ipConnections.set(ip, next);
    return next;
  }

  function decIp(ip) {
    const next = (ipConnections.get(ip) || 1) - 1;
    if (next <= 0) ipConnections.delete(ip);
    else ipConnections.set(ip, next);
  }

  const server = http.createServer((req, res) => {
    const ip = getClientIp(req, trustProxy);
    const forwardedProto = trustProxy && typeof req.headers['x-forwarded-proto'] === 'string'
      ? req.headers['x-forwarded-proto'].split(',')[0].trim().toLowerCase()
      : '';
    const isHttps = forwardedProto === 'https' || Boolean(req.socket?.encrypted);
    const secHeaders = buildSecurityHeaders({ isHttps, isApi: true });

    const limitRes = rateLimiter.check(`http:${ip}`, httpLimit);
    if (!limitRes.allowed) {
      res.writeHead(429, {
        ...secHeaders,
        'Content-Type': 'application/json; charset=utf-8',
        'Retry-After': String(limitRes.retryAfterSec)
      });
      return res.end(JSON.stringify({ error: 'Muitas requisições.' }));
    }

    if (req.method === 'GET' && (req.url === '/' || req.url === '/health')) {
      res.writeHead(200, { ...secHeaders, 'Content-Type': 'application/json; charset=utf-8' });
      return res.end(JSON.stringify({ service: 'remoto-ia-relay', status: 'online', protocol: 2 }));
    }

    res.writeHead(404, { ...secHeaders, 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  const wss = new WebSocketServer({ noServer: true, maxPayload });
  wss.on('error', () => {});

  server.on('upgrade', (req, socket, head) => {
    socket.on('error', () => {});

    const ip = getClientIp(req, trustProxy);
    const origin = req.headers.origin;
    if (!isOriginAllowed(origin)) {
      return writeHttpReject(socket, 403, 'Forbidden');
    }

    const upgCheck = rateLimiter.check(`upgrade:${ip}`, upgradeLimit);
    if (!upgCheck.allowed) {
      return writeHttpReject(socket, 429, 'Too Many Requests');
    }

    const currentConns = ipConnections.get(ip) || 0;
    if (currentConns >= maxConnectionsPerIp) {
      return writeHttpReject(socket, 429, 'Too Many Requests');
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      ws._ip = ip;
      ws._origin = origin || null;
      wss.emit('connection', ws, req);
    });
  });

  function clearAuthTimeout(ws) {
    if (ws._authTimer) {
      clearTimeout(ws._authTimer);
      ws._authTimer = null;
    }
  }

  function recordAuthFailure(ip) {
    return rateLimiter.check(`authfail:${ip}`, authFailureLimit);
  }

  wss.on('connection', (ws) => {
    ws.on('error', () => {
      clearAuthTimeout(ws);
      try { ws.terminate(); } catch {}
    });

    const ip = ws._ip || 'unknown';
    incIp(ip);

    ws.isAlive = true;
    ws.meta = null;
    ws._challenge = randomToken(32);
    ws._authTimer = setTimeout(() => {
      if (!ws.meta) {
        try { ws.close(1008, 'Timeout de autenticação'); } catch {}
      }
    }, authTimeoutMs);
    ws._authTimer.unref?.();

    ws.on('pong', () => { ws.isAlive = true; });

    sendJson(ws, {
      type: 'auth/challenge',
      challenge: ws._challenge,
      ts: Date.now(),
      protocol: 2
    });

    ws.on('message', (raw) => {
      let msg;
      try {
        msg = JSON.parse(raw.toString('utf8'));
      } catch {
        return sendJson(ws, { type: 'error', error: 'invalid_json' });
      }
      if (!msg || typeof msg !== 'object') {
        return sendJson(ws, { type: 'error', error: 'invalid_message' });
      }

      if (!ws.meta) {
        if (msg.type !== 'hello') {
          return ws.close(1008, 'Handshake hello obrigatório');
        }

        const failCheck = rateLimiter.peek(`authfail:${ip}`, authFailureLimit);
        if (!failCheck.allowed) {
          sendJson(ws, { type: 'auth/error', error: 'rate_limited', retryAfterSec: failCheck.retryAfterSec });
          return ws.close(1008, 'Muitas tentativas de autenticação');
        }

        const hostId = String(msg.hostId || '').trim();
        if (!HOST_ID_RE.test(hostId)) {
          recordAuthFailure(ip);
          return ws.close(1008, 'Host ID inválido');
        }

        if (msg.role === 'host') {
          const ts = msg.ts;
          const nonce = msg.nonce;
          const publicKey = String(msg.publicKey || '');
          const signature = String(msg.signature || '');

          const replay = replayGuard.check(`host-hello:${hostId}`, nonce, ts);
          if (!replay.ok) {
            recordAuthFailure(ip);
            return ws.close(1008, `Handshake inválido (${replay.error})`);
          }

          if (relaySecret) {
            const expectedRelayProof = buildRelaySecretProof({
              relaySecret,
              role: 'host',
              hostId,
              challenge: ws._challenge,
              ts,
              nonce
            });
            if (!safeEqual(String(msg.relayProof || ''), expectedRelayProof)) {
              recordAuthFailure(ip);
              return ws.close(1008, 'Segredo do relay inválido');
            }
          }

          const validSig = verifyHostChallenge({
            publicKeyB64: publicKey,
            signatureB64: signature,
            hostId,
            challenge: ws._challenge,
            ts,
            nonce
          });
          if (!validSig) {
            recordAuthFailure(ip);
            return ws.close(1008, 'Assinatura do host inválida');
          }

          const now = Date.now();
          prunePinnedHostKeys(now);
          const pinned = pinnedHostKeys.get(hostId);
          const activeHost = hosts.get(hostId);
          if (pinned && (activeHost || now - pinned.lastSeen < pinnedHostTtlMs)) {
            if (!safeEqual(pinned.publicKey, publicKey)) {
              recordAuthFailure(ip);
              return ws.close(1008, 'Host ID já registrado com outra chave');
            }
          } else if (pinned) {
            pinnedHostKeys.delete(hostId);
          }

          if (!pinnedHostKeys.has(hostId) && pinnedHostKeys.size >= maxPinnedHosts) {
            const evicted = evictOldestInactivePinnedHosts(pinnedHostKeys.size - maxPinnedHosts + 1);
            if (evicted === 0 || pinnedHostKeys.size >= maxPinnedHosts) {
              recordAuthFailure(ip);
              return ws.close(1013, 'Limite de hosts registrados atingido');
            }
          }

          pinnedHostKeys.delete(hostId);
          pinnedHostKeys.set(hostId, { publicKey, lastSeen: now });
          if (activeHost && activeHost !== ws) {
            try { activeHost.close(1012, 'Host reconectado'); } catch {}
          }

          clearAuthTimeout(ws);
          ws.meta = { role: 'host', hostId, publicKey };
          hosts.set(hostId, ws);
          return sendJson(ws, { type: 'hello/ok', role: 'host', hostId, protocol: 2 });
        }

        if (msg.role === 'client') {
          const hostWs = hosts.get(hostId);
          if (!hostWs || hostWs.readyState !== 1) {
            sendJson(ws, { type: 'auth/error', error: 'host_offline' });
            return ws.close(1008, 'Host offline');
          }

          if (!msg.auth || typeof msg.auth !== 'object') {
            recordAuthFailure(ip);
            return ws.close(1008, 'Credenciais ausentes');
          }

          if (ws._pendingClientId) {
            return ws.close(1008, 'Autenticação já em andamento');
          }

          const clientId = `cli_${randomToken(12)}`;
          ws._pendingClientId = clientId;
          const pendingTimer = setTimeout(() => {
            if (pendingClients.delete(clientId)) {
              try { ws.close(1008, 'Timeout validando sessão no host'); } catch {}
            }
          }, authTimeoutMs);
          pendingTimer.unref?.();

          pendingClients.set(clientId, { ws, hostId, ip, timer: pendingTimer });
          sendJson(hostWs, {
            type: 'auth/verify',
            clientId,
            challenge: ws._challenge,
            auth: msg.auth
          });
          return;
        }

        recordAuthFailure(ip);
        return ws.close(1008, 'Papel inválido');
      }

      // Authenticated message handling
      const msgLimit = ws.meta.role === 'host' ? hostMessageLimit : clientMessageLimit;
      const msgCheck = rateLimiter.check(`msg:${ws.meta.role}:${ws.meta.clientId || ws.meta.hostId}`, msgLimit);
      if (!msgCheck.allowed) {
        return sendJson(ws, { type: 'error', error: 'rate_limited', retryAfterSec: msgCheck.retryAfterSec });
      }

      if (ws.meta.role === 'client') {
        if (msg.type !== 'request') return;
        const hostWs = hosts.get(ws.meta.hostId);
        if (!hostWs || hostWs.readyState !== 1) {
          return sendJson(ws, { type: 'response', id: msg.id, error: 'host_offline' });
        }

        const reqPath = msg.request?.path || '';
        const isRefresh = reqPath === '/api/auth/refresh' || reqPath === '/api/auth/logout';
        if (!isRefresh && ws.meta.expiresAt && Date.now() >= ws.meta.expiresAt) {
          return sendJson(ws, {
            type: 'response',
            id: msg.id,
            result: { status: 401, body: { error: 'Sessão expirada.', code: 'token_expired' } }
          });
        }

        sendJson(hostWs, {
          type: 'request',
          id: msg.id,
          clientId: ws.meta.clientId,
          sessionId: ws.meta.sessionId,
          ts: msg.ts,
          nonce: msg.nonce,
          accessToken: msg.accessToken,
          request: msg.request || {}
        });
        return;
      }

      if (ws.meta.role === 'host') {
        if (msg.type === 'auth/result') {
          const pending = pendingClients.get(msg.clientId);
          if (!pending || pending.hostId !== ws.meta.hostId) return;
          pendingClients.delete(msg.clientId);
          clearTimeout(pending.timer);
          const clientWs = pending.ws;
          delete clientWs._pendingClientId;

          if (clientWs.readyState !== 1) return;

          if (!msg.ok) {
            recordAuthFailure(pending.ip);
            sendJson(clientWs, { type: 'auth/error', error: msg.error || 'auth_failed' });
            return clientWs.close(1008, 'Pareamento inválido');
          }

          clearAuthTimeout(clientWs);
          const expiresAt = msg.session?.accessExpiresAt ? Date.parse(msg.session.accessExpiresAt) : null;
          clientWs.meta = {
            role: 'client',
            hostId: ws.meta.hostId,
            clientId: msg.clientId,
            sessionId: msg.session?.sessionId || null,
            expiresAt: Number.isFinite(expiresAt) ? expiresAt : null
          };
          clientsById.set(msg.clientId, clientWs);
          clientGroup(ws.meta.hostId).add(clientWs);
          sendJson(clientWs, {
            type: 'hello/ok',
            role: 'client',
            hostId: ws.meta.hostId,
            clientId: msg.clientId,
            session: msg.session || null,
            protocol: 2
          });
          return;
        }

        if (msg.type === 'response') {
          const target = clientsById.get(msg.clientId);
          if (!target || target.meta?.hostId !== ws.meta.hostId) return;
          if (msg.newAccessExpiresAt) {
            const parsedExp = Date.parse(msg.newAccessExpiresAt);
            if (Number.isFinite(parsedExp)) target.meta.expiresAt = parsedExp;
          }
          sendJson(target, {
            type: 'response',
            id: msg.id,
            result: msg.result,
            error: msg.error
          });
          return;
        }

        if (msg.type === 'event') {
          const now = Date.now();
          for (const client of clientGroup(ws.meta.hostId)) {
            if (client.meta?.expiresAt && now >= client.meta.expiresAt) continue;
            sendJson(client, { type: 'event', event: msg.event });
          }
          return;
        }

        if (msg.type === 'client/revoke') {
          const targetSid = msg.sessionId;
          for (const client of [...clientGroup(ws.meta.hostId)]) {
            if (targetSid === '*' || (targetSid && client.meta?.sessionId === targetSid)) {
              sendJson(client, { type: 'auth/revoked', reason: msg.reason || 'session_revoked' });
              try { client.close(1008, 'Sessão revogada'); } catch {}
            }
          }
        }
      }
    });

    ws.on('close', () => {
      if (ws._cleanedUp) return;
      ws._cleanedUp = true;
      clearAuthTimeout(ws);
      decIp(ip);

      if (ws._pendingClientId) {
        const p = pendingClients.get(ws._pendingClientId);
        if (p) {
          clearTimeout(p.timer);
          pendingClients.delete(ws._pendingClientId);
        }
      }

      if (!ws.meta) return;
      if (ws.meta.role === 'host' && hosts.get(ws.meta.hostId) === ws) {
        hosts.delete(ws.meta.hostId);
        const pinned = pinnedHostKeys.get(ws.meta.hostId);
        if (pinned) {
          pinnedHostKeys.delete(ws.meta.hostId);
          pinnedHostKeys.set(ws.meta.hostId, { ...pinned, lastSeen: Date.now() });
        }
        // Notify connected clients that host went offline.
        for (const client of clientGroup(ws.meta.hostId)) {
          sendJson(client, { type: 'host/offline', hostId: ws.meta.hostId });
        }
      }
      if (ws.meta.role === 'client') {
        clientsById.delete(ws.meta.clientId);
        const grp = hostClients.get(ws.meta.hostId);
        if (grp) {
          grp.delete(ws);
          if (grp.size === 0) hostClients.delete(ws.meta.hostId);
        }
      }
    });
  });

  const pingInterval = setInterval(() => {
    prunePinnedHostKeys();
    for (const ws of wss.clients) {
      if (ws.isAlive === false) {
        try { ws.terminate(); } catch {}
        continue;
      }
      ws.isAlive = false;
      try { ws.ping(); } catch {}
    }
  }, pingIntervalMs);
  pingInterval.unref?.();

  function close() {
    clearInterval(pingInterval);
    for (const p of pendingClients.values()) clearTimeout(p.timer);
    pendingClients.clear();
    for (const ws of wss.clients) {
      try { ws.close(1001, 'Relay encerrando'); } catch {}
    }
    return new Promise((resolve) => {
      wss.close(() => server.close(() => resolve()));
    });
  }

  function start(listenPort = port, listenHost = host) {
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(listenPort, listenHost, () => {
        server.off('error', reject);
        resolve(server.address());
      });
    });
  }

  return { server, wss, start, close, hosts, hostClients, pinnedHostKeys, prunePinnedHostKeys };
}

if (require.main === module) {
  const relay = createRelayServer();
  relay.start().then((addr) => {
    const allowed = process.env.REMOTO_RELAY_ALLOWED_ORIGINS || '(somente localhost/127.0.0.1)';
    console.log(`REMOTO IA Relay v2: ws://${addr.address}:${addr.port}`);
    console.log(`Origens browser permitidas: ${allowed}`);
    if (!process.env.REMOTO_RELAY_SECRET) {
      console.log('Dica: defina REMOTO_RELAY_SECRET para restringir quais hosts podem registrar neste relay.');
    }
  }).catch((err) => {
    console.error('Falha ao iniciar Relay:', err);
    process.exit(1);
  });

  const shutdown = () => {
    relay.close().finally(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = { createRelayServer };
