const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const WebSocket = require('ws');

const { createRelayServer } = require('../relay/relay-server');
const { createHostServer } = require('../bridge');
const { ClaudeCli } = require('../lib/claude-cli');
const { CodexAppServer } = require('../lib/codex-app-server');
const { StateStore } = require('../lib/state-store');
const { WorkspacePolicy } = require('../lib/workspace-policy');
const {
  buildPairingProof,
  buildSessionProof,
  generateHostIdentityKeyPair,
  signHostChallenge,
  buildRelaySecretProof
} = require('../lib/security');

const MOCK_CLAUDE = path.join(__dirname, 'fixtures', 'mock-claude.js');
const MOCK_CODEX = path.join(__dirname, 'fixtures', 'mock-codex.js');

function waitForRelayStatus(hostApp, expected = 'online', timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const timer = setInterval(() => {
      if (hostApp.relayStatus === expected) {
        clearInterval(timer);
        resolve();
      } else if (Date.now() - start > timeoutMs) {
        clearInterval(timer);
        reject(new Error(`Timeout waiting for relay status ${expected} (got ${hostApp.relayStatus})`));
      }
    }, 30);
  });
}

function connectRelayClient({ relayUrl, origin, hostId, pairingToken = null, accessToken = null }) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(relayUrl, origin ? { headers: { Origin: origin } } : undefined);
    const events = [];
    const pending = new Map();

    ws.on('error', reject);
    ws.on('message', (raw) => {
      const msg = JSON.parse(raw.toString('utf8'));
      if (msg.type === 'auth/challenge') {
        const ts = Date.now();
        const nonce = crypto.randomUUID();
        const auth = pairingToken
          ? {
            mode: 'pairing',
            ts,
            nonce,
            proof: buildPairingProof({ pairingToken, hostId, challenge: msg.challenge, ts, nonce })
          }
          : {
            mode: 'session',
            accessToken,
            ts,
            nonce,
            proof: buildSessionProof({ accessToken, hostId, challenge: msg.challenge, ts, nonce })
          };
        ws.send(JSON.stringify({ type: 'hello', role: 'client', hostId, auth }));
        return;
      }
      if (msg.type === 'hello/ok') {
        const token = msg.session?.accessToken || accessToken;
        return resolve({
          ws,
          session: msg.session,
          events,
          request(method, reqPath, body = {}, query = {}, customNonce = null) {
            const id = crypto.randomUUID();
            return new Promise((res, rej) => {
              pending.set(id, { res, rej });
              ws.send(JSON.stringify({
                type: 'request',
                id,
                ts: Date.now(),
                nonce: customNonce || crypto.randomUUID(),
                accessToken: token,
                request: { method, path: reqPath, body, query }
              }));
            });
          }
        });
      }
      if (msg.type === 'auth/error') {
        return reject(new Error(msg.error));
      }
      if (msg.type === 'event') {
        events.push(msg.event);
        return;
      }
      if (msg.type === 'response') {
        const p = pending.get(msg.id);
        if (p) {
          pending.delete(msg.id);
          p.res(msg);
        } else {
          events.push({ leakedResponse: msg });
        }
      }
    });
  });
}

test('Relay enforces Origin allowlist, Ed25519 anti-hijack, challenge-response auth, targeted routing, and replay protection', async () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'remoto-relay-'));
  const projectsDir = path.join(base, 'proj');
  fs.mkdirSync(projectsDir, { recursive: true });

  const relaySecret = 'super-secret-relay-key-1234567890';
  const relay = createRelayServer({
    port: 0,
    host: '127.0.0.1',
    relaySecret,
    allowedOrigins: new Set(['https://app.remoto.test']),
    authTimeoutMs: 800
  });
  const relayAddr = await relay.start(0, '127.0.0.1');
  const relayUrl = `ws://127.0.0.1:${relayAddr.port}`;

  const store = new StateStore(base, { stateFile: path.join(base, 'state.json') });
  const workspacePolicy = new WorkspacePolicy({ allowedRoots: projectsDir });
  const hostApp = createHostServer({
    port: 0,
    hostId: 'PC-SECURE',
    store,
    workspacePolicy,
    codex: new CodexAppServer({ cwd: projectsDir, bin: process.execPath, binPrefixArgs: [MOCK_CODEX] }),
    claude: new ClaudeCli({ store, cwd: projectsDir, bin: process.execPath, binPrefixArgs: [MOCK_CLAUDE] }),
    relayUrl,
    relaySecret
  });

  await hostApp.start(0, '127.0.0.1');
  await waitForRelayStatus(hostApp, 'online');

  const pairingToken = hostApp.authManager.getActivePairingToken().token;

  try {
    // 1. Disallowed browser Origin rejected at WS upgrade (403)
    await assert.rejects(
      () => new Promise((resolve, reject) => {
        const ws = new WebSocket(relayUrl, { headers: { Origin: 'https://evil.test' } });
        ws.on('open', () => resolve());
        ws.on('unexpected-response', (_req, res) => reject(new Error(`HTTP ${res.statusCode}`)));
        ws.on('error', reject);
      }),
      /403/
    );

    // 2. Host hijacking with a different Ed25519 key is rejected!
    const rogueKey = generateHostIdentityKeyPair();
    const rogueCloseCode = await new Promise((resolve) => {
      const ws = new WebSocket(relayUrl);
      ws.on('message', (raw) => {
        const msg = JSON.parse(raw.toString('utf8'));
        if (msg.type === 'auth/challenge') {
          const ts = Date.now();
          const nonce = crypto.randomUUID();
          ws.send(JSON.stringify({
            type: 'hello',
            role: 'host',
            hostId: 'PC-SECURE',
            publicKey: rogueKey.publicKey,
            ts,
            nonce,
            signature: signHostChallenge({ privateKeyB64: rogueKey.privateKey, hostId: 'PC-SECURE', challenge: msg.challenge, ts, nonce }),
            relayProof: buildRelaySecretProof({ relaySecret, role: 'host', hostId: 'PC-SECURE', challenge: msg.challenge, ts, nonce })
          }));
        }
      });
      ws.on('close', (code) => resolve(code));
    });
    assert.equal(rogueCloseCode, 1008);

    // 3. Unauthenticated socket is dropped after authTimeoutMs
    const idleCloseCode = await new Promise((resolve) => {
      const ws = new WebSocket(relayUrl);
      ws.on('close', (code) => resolve(code));
    });
    assert.equal(idleCloseCode, 1008);

    // 4. Two legitimate clients pair via HMAC challenge-response (zero plaintext token sent!)
    const clientA = await connectRelayClient({
      relayUrl,
      origin: 'https://app.remoto.test',
      hostId: 'PC-SECURE',
      pairingToken
    });
    const clientB = await connectRelayClient({
      relayUrl,
      origin: 'https://app.remoto.test',
      hostId: 'PC-SECURE',
      pairingToken
    });

    assert.ok(clientA.session.accessToken);
    assert.ok(clientB.session.accessToken);

    // 5. Targeted response routing: Client A's response MUST NOT leak to Client B!
    const statusA = await clientA.request('GET', '/api/status');
    assert.equal(statusA.result.status, 200);
    assert.equal(statusA.result.body.hostname, 'PC-SECURE');

    await new Promise((r) => setTimeout(r, 80));
    assert.equal(clientB.events.some((e) => e.leakedResponse), false);

    // 6. Replay protection: reusing the same nonce on Relay request is rejected!
    const dupNonce = crypto.randomUUID();
    const okReq = await clientA.request('GET', '/api/projects', {}, {}, dupNonce);
    assert.equal(okReq.result.status, 200);
    const replayedReq = await clientA.request('GET', '/api/projects', {}, {}, dupNonce);
    assert.equal(replayedReq.result.status, 400);
    assert.equal(replayedReq.result.body.code, 'replay_detected');

    // 7. Reconnecting with signed session token (without pairing token) succeeds!
    const clientA2 = await connectRelayClient({
      relayUrl,
      origin: 'https://app.remoto.test',
      hostId: 'PC-SECURE',
      accessToken: clientA.session.accessToken
    });
    const checkA2 = await clientA2.request('GET', '/api/auth/me');
    assert.equal(checkA2.result.status, 200);
    assert.equal(checkA2.result.body.sessionId, clientA.session.sessionId);

    clientA.ws.close();
    clientA2.ws.close();
    clientB.ws.close();
  } finally {
    await hostApp.close();
    await relay.close();
    fs.rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

function registerMockHost({ relayUrl, hostId, keyPair, relaySecret = '' }) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(relayUrl);
    let settled = false;
    ws.on('error', (err) => {
      if (!settled) { settled = true; reject(err); }
    });
    ws.on('message', (raw) => {
      const msg = JSON.parse(raw.toString('utf8'));
      if (msg.type === 'auth/challenge') {
        const ts = Date.now();
        const nonce = crypto.randomUUID();
        const hello = {
          type: 'hello',
          role: 'host',
          hostId,
          publicKey: keyPair.publicKey,
          ts,
          nonce,
          signature: signHostChallenge({
            privateKeyB64: keyPair.privateKey,
            hostId,
            challenge: msg.challenge,
            ts,
            nonce
          })
        };
        if (relaySecret) {
          hello.relayProof = buildRelaySecretProof({
            relaySecret,
            role: 'host',
            hostId,
            challenge: msg.challenge,
            ts,
            nonce
          });
        }
        ws.send(JSON.stringify(hello));
      } else if (msg.type === 'hello/ok') {
        if (!settled) { settled = true; resolve({ ws, ok: true }); }
      }
    });
    ws.on('close', (code) => {
      if (!settled) { settled = true; resolve({ ws, ok: false, code }); }
    });
  });
}

function closeWs(ws) {
  return new Promise((resolve) => {
    if (!ws || ws.readyState === WebSocket.CLOSED) return resolve();
    ws.once('close', () => resolve());
    ws.close();
  });
}

test('Relay survives malformed WebSocket frames and ws error events without crashing', async () => {
  const relay = createRelayServer({ port: 0, host: '127.0.0.1', authTimeoutMs: 3000 });
  const addr = await relay.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Send a raw malformed WebSocket frame with illegal RSV1 bit set (triggers WS_ERR_UNEXPECTED_RSV_1 on server ws)
    await new Promise((resolve, reject) => {
      const sock = net.connect(addr.port, '127.0.0.1', () => {
        const key = crypto.randomBytes(16).toString('base64');
        sock.write(
          'GET / HTTP/1.1\r\n' +
          `Host: 127.0.0.1:${addr.port}\r\n` +
          'Upgrade: websocket\r\n' +
          'Connection: Upgrade\r\n' +
          `Sec-WebSocket-Key: ${key}\r\n` +
          'Sec-WebSocket-Version: 13\r\n\r\n'
        );
      });
      let upgraded = false;
      sock.on('data', (chunk) => {
        if (!upgraded && chunk.toString('utf8').includes('101 Switching Protocols')) {
          upgraded = true;
          // FIN=1, RSV1=1 (invalid without permessage-deflate), opcode=1, MASK=1, len=0, 4-byte mask
          sock.write(Buffer.from([0xc1, 0x80, 0x11, 0x22, 0x33, 0x44]));
        }
      });
      sock.on('close', () => resolve());
      sock.on('error', () => resolve());
      setTimeout(() => { sock.destroy(); reject(new Error('Malformed frame socket did not close')); }, 3000);
    });

    // 2. Programmatically emit an error event on a server-side ws connection
    const probeWs = new WebSocket(`ws://127.0.0.1:${addr.port}`);
    probeWs.on('error', () => {});
    await new Promise((resolve) => probeWs.once('open', resolve));
    const serverWs = [...relay.wss.clients][0];
    assert.ok(serverWs);
    assert.doesNotThrow(() => serverWs.emit('error', new Error('simulated ws error')));
    await closeWs(probeWs);

    // 3. Relay server must still be alive and responsive
    const health = await fetch(`${baseUrl}/health`);
    assert.equal(health.status, 200);
    const body = await health.json();
    assert.equal(body.status, 'online');
  } finally {
    await relay.close();
  }
});

test('Relay enforces bounded capacity and TTL expiration on pinnedHostKeys', async () => {
  const relay = createRelayServer({
    port: 0,
    host: '127.0.0.1',
    pinnedHostTtlMs: 80,
    maxPinnedHosts: 2
  });
  const addr = await relay.start(0, '127.0.0.1');
  const relayUrl = `ws://127.0.0.1:${addr.port}`;

  try {
    // Register HOST-1 and disconnect
    const h1 = await registerMockHost({ relayUrl, hostId: 'HOST-1', keyPair: generateHostIdentityKeyPair() });
    assert.equal(h1.ok, true);
    await closeWs(h1.ws);

    await new Promise((r) => setTimeout(r, 15));

    // Register HOST-2 and disconnect
    const h2 = await registerMockHost({ relayUrl, hostId: 'HOST-2', keyPair: generateHostIdentityKeyPair() });
    assert.equal(h2.ok, true);
    await closeWs(h2.ws);
    assert.equal(relay.pinnedHostKeys.size, 2);

    // Register HOST-3 within TTL: capacity cap (2) MUST evict oldest inactive (HOST-1)
    const h3 = await registerMockHost({ relayUrl, hostId: 'HOST-3', keyPair: generateHostIdentityKeyPair() });
    assert.equal(h3.ok, true);
    assert.equal(relay.pinnedHostKeys.size, 2);
    assert.equal(relay.pinnedHostKeys.has('HOST-1'), false);
    assert.equal(relay.pinnedHostKeys.has('HOST-2'), true);
    assert.equal(relay.pinnedHostKeys.has('HOST-3'), true);
    await closeWs(h3.ws);

    // Wait past TTL (80ms) -> expired inactive entries MUST be purged
    await new Promise((r) => setTimeout(r, 110));
    relay.prunePinnedHostKeys();
    assert.equal(relay.pinnedHostKeys.size, 0);

    // Active connected hosts MUST NOT be evicted when capacity is full; new host rejected with 1013
    const activeA = await registerMockHost({ relayUrl, hostId: 'ACTIVE-A', keyPair: generateHostIdentityKeyPair() });
    const activeB = await registerMockHost({ relayUrl, hostId: 'ACTIVE-B', keyPair: generateHostIdentityKeyPair() });
    assert.equal(activeA.ok, true);
    assert.equal(activeB.ok, true);
    assert.equal(relay.pinnedHostKeys.size, 2);

    const overflow = await registerMockHost({ relayUrl, hostId: 'ACTIVE-C', keyPair: generateHostIdentityKeyPair() });
    assert.equal(overflow.ok, false);
    assert.equal(overflow.code, 1013);
    assert.equal(relay.pinnedHostKeys.size, 2);
    assert.equal(relay.pinnedHostKeys.has('ACTIVE-A'), true);
    assert.equal(relay.pinnedHostKeys.has('ACTIVE-B'), true);

    await closeWs(activeA.ws);
    await closeWs(activeB.ws);
  } finally {
    await relay.close();
  }
});

test('Relay ignores X-Forwarded-Proto unless trustProxy is explicitly enabled', async () => {
  const untrusted = createRelayServer({ port: 0, host: '127.0.0.1', trustProxy: false });
  const trusted = createRelayServer({ port: 0, host: '127.0.0.1', trustProxy: true });
  const addrUntrusted = await untrusted.start(0, '127.0.0.1');
  const addrTrusted = await trusted.start(0, '127.0.0.1');

  try {
    const resUntrusted = await fetch(`http://127.0.0.1:${addrUntrusted.port}/health`, {
      headers: { 'X-Forwarded-Proto': 'https' }
    });
    assert.equal(resUntrusted.status, 200);
    assert.equal(resUntrusted.headers.get('strict-transport-security'), null);

    const resTrusted = await fetch(`http://127.0.0.1:${addrTrusted.port}/health`, {
      headers: { 'X-Forwarded-Proto': 'https' }
    });
    assert.equal(resTrusted.status, 200);
    assert.match(resTrusted.headers.get('strict-transport-security') || '', /max-age=/);
  } finally {
    await untrusted.close();
    await trusted.close();
  }
});
