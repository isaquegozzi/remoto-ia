const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const { createHostServer } = require('../bridge');
const { ClaudeCli } = require('../lib/claude-cli');
const { CodexAppServer } = require('../lib/codex-app-server');
const { StateStore } = require('../lib/state-store');
const { WorkspacePolicy } = require('../lib/workspace-policy');

const MOCK_CLAUDE = path.join(__dirname, 'fixtures', 'mock-claude.js');
const MOCK_CODEX = path.join(__dirname, 'fixtures', 'mock-codex.js');

async function startTestHost(extraOpts = {}) {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'remoto-http-'));
  const projectsDir = path.join(base, 'projects');
  const appDir = path.join(projectsDir, 'demo-app');
  const outsideDir = path.join(base, 'outside');
  fs.mkdirSync(path.join(appDir, '.git'), { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });

  const store = new StateStore(base, { stateFile: path.join(base, 'state.json') });
  const workspacePolicy = new WorkspacePolicy({ allowedRoots: projectsDir });
  const codexPrefixArgs = Array.isArray(extraOpts.codexSeedThreads)
    ? [MOCK_CODEX, '--seed-threads', JSON.stringify(extraOpts.codexSeedThreads)]
    : [MOCK_CODEX];
  const codex = new CodexAppServer({ cwd: workspacePolicy.defaultCwd, bin: process.execPath, binPrefixArgs: codexPrefixArgs });
  const claude = new ClaudeCli({
    store,
    cwd: workspacePolicy.defaultCwd,
    workspacePolicy,
    bin: process.execPath,
    binPrefixArgs: [MOCK_CLAUDE],
    claudeConfigDir: path.join(base, '.claude')
  });

  const hostApp = createHostServer({
    port: 0,
    hostId: 'TEST-HOST',
    store,
    workspacePolicy,
    codex,
    claude,
    relayUrl: '',
    allowedOrigins: new Set(['https://allowed.example']),
    ...extraOpts
  });
  const addr = await hostApp.start(0, '127.0.0.1');
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  return {
    base,
    projectsDir,
    appDir,
    outsideDir,
    hostApp,
    baseUrl,
    port: addr.port,
    pairingToken: hostApp.authManager.getActivePairingToken().token,
    cleanup: async () => {
      await hostApp.close();
      fs.rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  };
}

function replayHeaders(extra = {}) {
  return {
    'X-Remoto-Request': '1',
    'X-Remoto-Timestamp': String(Date.now()),
    'X-Remoto-Nonce': crypto.randomUUID(),
    ...extra
  };
}

function rawHttpRequest({ port, path: reqPath, method = 'GET', headers = {} }) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path: reqPath, method, headers }, (res) => {
      let body = '';
      res.on('data', (c) => { body += c; });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

test('Bridge enforces security headers, DNS rebinding check, CORS, query-token ban, replay guard, and rate limits', async () => {
  const ctx = await startTestHost({ authRateLimit: { limit: 4, windowMs: 60_000 } });
  try {
    // 1. Static HTML includes strict CSP & security headers
    const htmlRes = await fetch(`${ctx.baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(htmlRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(htmlRes.headers.get('referrer-policy'), 'no-referrer');
    assert.match(htmlRes.headers.get('content-security-policy'), /script-src 'self'/);
    assert.doesNotMatch(htmlRes.headers.get('content-security-policy'), /unsafe-inline/);

    // 2. DNS rebinding protection: unknown Host header rejected with 403
    const rebind = await rawHttpRequest({ port: ctx.port, path: '/api/status', headers: { Host: 'evil.attacker.test' } });
    assert.equal(rebind.status, 403);

    // 3. Disallowed Origin rejected with 403
    const badCors = await fetch(`${ctx.baseUrl}/api/status`, { headers: { Origin: 'https://evil.example' } });
    assert.equal(badCors.status, 403);

    // 4. Token in query string is explicitly rejected (including on /api/events!)
    const queryTok = await fetch(`${ctx.baseUrl}/api/events?token=${ctx.pairingToken}`);
    assert.equal(queryTok.status, 400);
    const queryTokBody = await queryTok.json();
    assert.equal(queryTokBody.code, 'query_token_forbidden');

    // 5. Pairing -> signed session + HttpOnly cookies
    const sessionRes = await fetch(`${ctx.baseUrl}/api/auth/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Remoto-Request': '1' },
      body: JSON.stringify({ pairingToken: ctx.pairingToken, clientLabel: 'test-suite' })
    });
    assert.equal(sessionRes.status, 200);
    const setCookies = sessionRes.headers.getSetCookie();
    assert.ok(setCookies.some((c) => c.startsWith('remoto_session=') && c.includes('HttpOnly') && c.includes('SameSite=Strict')));
    assert.ok(setCookies.some((c) => c.startsWith('remoto_refresh=') && c.includes('HttpOnly')));

    const session = await sessionRes.json();
    assert.ok(session.accessToken);
    assert.ok(session.refreshToken);

    // 6. Authenticated GET /api/status works with Bearer token
    const statusRes = await fetch(`${ctx.baseUrl}/api/status`, {
      headers: { Authorization: `Bearer ${session.accessToken}` }
    });
    assert.equal(statusRes.status, 200);
    const statusBody = await statusRes.json();
    assert.equal(statusBody.hostname, 'TEST-HOST');
    assert.equal(statusBody.security.replayProtection, true);

    // 7. Replay protection on mutating POST: missing nonce rejected, duplicate nonce rejected
    const noReplay = await fetch(`${ctx.baseUrl}/api/threads`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${session.accessToken}` },
      body: JSON.stringify({ agent: 'claude', cwd: ctx.appDir, title: 'No replay headers' })
    });
    assert.equal(noReplay.status, 400);

    const fixedNonce = crypto.randomUUID();
    const fixedTs = String(Date.now());
    const firstPost = await fetch(`${ctx.baseUrl}/api/threads`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session.accessToken}`,
        'X-Remoto-Timestamp': fixedTs,
        'X-Remoto-Nonce': fixedNonce
      },
      body: JSON.stringify({ agent: 'claude', cwd: ctx.appDir, title: 'First OK' })
    });
    assert.equal(firstPost.status, 201);

    const replayedPost = await fetch(`${ctx.baseUrl}/api/threads`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${session.accessToken}`,
        'X-Remoto-Timestamp': fixedTs,
        'X-Remoto-Nonce': fixedNonce
      },
      body: JSON.stringify({ agent: 'claude', cwd: ctx.appDir, title: 'Replayed!' })
    });
    assert.equal(replayedPost.status, 400);
    assert.equal((await replayedPost.json()).code, 'replay_detected');

    // 8. Refresh rotation works and reusing old refresh token revokes the session!
    const refresh1 = await fetch(`${ctx.baseUrl}/api/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: session.refreshToken })
    });
    assert.equal(refresh1.status, 200);
    const rotated = await refresh1.json();

    const reusedRefresh = await fetch(`${ctx.baseUrl}/api/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: session.refreshToken })
    });
    assert.equal(reusedRefresh.status, 401);

    const afterRevoke = await fetch(`${ctx.baseUrl}/api/status`, {
      headers: { Authorization: `Bearer ${rotated.accessToken}` }
    });
    assert.equal(afterRevoke.status, 401);

    // 9. Auth rate limiting returns 429 after limit exceeded
    for (let i = 0; i < 3; i++) {
      await fetch(`${ctx.baseUrl}/api/auth/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pairingToken: 'wrong-token-00000000000000' })
      });
    }
    const limited = await fetch(`${ctx.baseUrl}/api/auth/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pairingToken: 'wrong-token-00000000000000' })
    });
    assert.equal(limited.status, 429);
    assert.ok(limited.headers.get('retry-after'));
  } finally {
    await ctx.cleanup();
  }
});

test('Bridge supports safe project picker, header-auth SSE, Claude remote approval, and thread resume', async () => {
  const ctx = await startTestHost();
  try {
    const sessRes = await fetch(`${ctx.baseUrl}/api/auth/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pairingToken: ctx.pairingToken })
    });
    const { accessToken } = await sessRes.json();
    const authHeaders = () => ({ Authorization: `Bearer ${accessToken}` });

    // Project allowlist browser: inside allowed root works, outside blocked with 403
    const projOk = await fetch(`${ctx.baseUrl}/api/projects`, { headers: authHeaders() });
    assert.equal(projOk.status, 200);
    const projBody = await projOk.json();
    assert.equal(projBody.directories.length, 1);
    assert.equal(projBody.directories[0].name, 'demo-app');
    assert.equal(projBody.directories[0].isGit, true);

    const projBlocked = await fetch(
      `${ctx.baseUrl}/api/projects?path=${encodeURIComponent(ctx.outsideDir)}`,
      { headers: authHeaders() }
    );
    assert.equal(projBlocked.status, 403);

    // Creating a thread outside allowlist is rejected with 403
    const threadBlocked = await fetch(`${ctx.baseUrl}/api/threads`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'claude', cwd: ctx.outsideDir, title: 'Escape attempt' })
    });
    assert.equal(threadBlocked.status, 403);

    // Connect header-authenticated SSE stream (no token in URL!)
    const sseAbort = new AbortController();
    const sseRes = await fetch(`${ctx.baseUrl}/api/events`, {
      headers: { Accept: 'text/event-stream', ...authHeaders() },
      signal: sseAbort.signal
    });
    assert.equal(sseRes.status, 200);

    const reader = sseRes.body.getReader();
    const decoder = new TextDecoder();
    const events = [];
    let sseBuf = '';
    const waitForEvent = (predicate) => new Promise((resolve, reject) => {
      const checkExisting = events.find(predicate);
      if (checkExisting) return resolve(checkExisting);
      const timer = setTimeout(() => reject(new Error('Timeout waiting for SSE event')), 8000);
      const poll = async () => {
        try {
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            sseBuf += decoder.decode(value, { stream: true });
            const lines = sseBuf.split(/\r?\n/);
            sseBuf = lines.pop() || '';
            for (const line of lines) {
              if (!line.startsWith('data:')) continue;
              const ev = JSON.parse(line.slice(5).trim());
              events.push(ev);
              if (predicate(ev)) {
                clearTimeout(timer);
                return resolve(ev);
              }
            }
          }
        } catch (err) {
          clearTimeout(timer);
          reject(err);
        }
      };
      poll();
    });

    // Create Claude thread inside allowed directory & trigger interactive approval!
    const claudeThreadRes = await fetch(`${ctx.baseUrl}/api/threads`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'claude', cwd: ctx.appDir, title: 'Aprovação HTTP' })
    });
    assert.equal(claudeThreadRes.status, 201);
    const claudeThread = await claudeThreadRes.json();

    const msgRes = await fetch(`${ctx.baseUrl}/api/message`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'claude', threadId: claudeThread.id, prompt: 'NEED_APPROVAL http test' })
    });
    assert.equal(msgRes.status, 202);

    const approvalEv = await waitForEvent((e) => e.agent === 'claude' && e.method === 'approval/request');
    assert.equal(approvalEv.params.toolName, 'Bash');

    // Reopening the thread via GET /api/thread while approval is pending MUST return full approval params (not empty {})
    const reopenedRes = await fetch(
      `${ctx.baseUrl}/api/thread?agent=claude&id=${encodeURIComponent(claudeThread.id)}`,
      { headers: authHeaders() }
    );
    assert.equal(reopenedRes.status, 200);
    const reopenedThread = await reopenedRes.json();
    assert.equal(reopenedThread.pendingApprovals.length, 1);
    assert.equal(reopenedThread.pendingApprovals[0].params.toolName, 'Bash');
    assert.equal(reopenedThread.pendingApprovals[0].params.input.command, 'npm test');
    assert.equal(reopenedThread.pendingApprovals[0].params.threadId, claudeThread.id);

    const approveRes = await fetch(`${ctx.baseUrl}/api/approval`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'claude', requestId: approvalEv.requestId, decision: 'accept' })
    });
    assert.equal(approveRes.status, 200);

    await waitForEvent((e) => e.agent === 'claude' && e.method === 'turn/completed' && e.params?.threadId === claudeThread.id);
    sseAbort.abort();

    // Resume Codex thread via POST /api/threads/resume
    const codexResumeRes = await fetch(`${ctx.baseUrl}/api/threads/resume`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'codex', threadId: 'thr-history-1', cwd: ctx.appDir })
    });
    assert.equal(codexResumeRes.status, 200);
    const resumedCodex = await codexResumeRes.json();
    assert.equal(resumedCodex.resumed, true);
    assert.equal(resumedCodex.turns.length, 1);
  } finally {
    await ctx.cleanup();
  }
});

test('Bridge enforces Codex & Claude workspace allowlist on threads, message (uncached), thread read, and resume', async () => {
  const scratchBase = fs.mkdtempSync(path.join(os.tmpdir(), 'remoto-codex-out-'));
  const externalDir = path.join(scratchBase, 'secret-outside');
  fs.mkdirSync(externalDir, { recursive: true });

  const ctx = await startTestHost({
    codexSeedThreads: [
      {
        id: 'thr-outside-1',
        name: 'Secret Outside Thread',
        cwd: externalDir,
        turns: [{ id: 'turn-out-1', items: [{ type: 'agentMessage', text: 'CONFIDENTIAL' }] }]
      },
      {
        id: 'thr-nocwd-1',
        name: 'No CWD Thread',
        cwd: null,
        turns: []
      }
    ]
  });

  try {
    const sessRes = await fetch(`${ctx.baseUrl}/api/auth/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pairingToken: ctx.pairingToken })
    });
    const { accessToken } = await sessRes.json();
    const authHeaders = () => ({ Authorization: `Bearer ${accessToken}` });

    // 1. GET /api/threads?agent=codex MUST filter out disallowed and unresolvable-cwd threads
    const codexListRes = await fetch(`${ctx.baseUrl}/api/threads?agent=codex`, { headers: authHeaders() });
    assert.equal(codexListRes.status, 200);
    const codexListBody = await codexListRes.json();
    assert.deepEqual(codexListBody.data.map((t) => t.id), ['thr-history-1']);
    assert.equal(codexListBody.threads, undefined);

    // Also verify GET /api/threads?agent=claude filters out stored threads with disallowed or missing cwd
    ctx.hostApp.store.setClaudeThread('claude-outside-1', { id: 'claude-outside-1', title: 'Out', cwd: externalDir, messages: [] });
    ctx.hostApp.store.setClaudeThread('claude-nocwd-1', { id: 'claude-nocwd-1', title: 'NoCwd', cwd: null, messages: [] });
    const claudeListRes = await fetch(`${ctx.baseUrl}/api/threads?agent=claude`, { headers: authHeaders() });
    assert.equal(claudeListRes.status, 200);
    const claudeListBody = await claudeListRes.json();
    assert.deepEqual(claudeListBody.data, []);

    // 2. POST /api/message for uncached Codex thread outside allowlist MUST fail closed with 403
    assert.equal(ctx.hostApp.store.codexMeta['thr-outside-1'], undefined);
    const msgOutside = await fetch(`${ctx.baseUrl}/api/message`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'codex', threadId: 'thr-outside-1', prompt: 'dump secrets' })
    });
    assert.equal(msgOutside.status, 403);
    assert.equal(ctx.hostApp.codex.loadedThreads.has('thr-outside-1'), false);

    // 3. POST /api/message for uncached Codex thread with unresolvable/missing cwd MUST fail closed with 403
    const msgNoCwd = await fetch(`${ctx.baseUrl}/api/message`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'codex', threadId: 'thr-nocwd-1', prompt: 'hello' })
    });
    assert.equal(msgNoCwd.status, 403);

    const msgUnknown = await fetch(`${ctx.baseUrl}/api/message`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'codex', threadId: 'thr-unknown-999', prompt: 'hello' })
    });
    assert.equal(msgUnknown.status, 403);

    // Even if codexMeta cache were stale/poisoned with an allowed cwd, real Codex cwd MUST still block it
    ctx.hostApp.store.setCodexMeta('thr-outside-1', { id: 'thr-outside-1', cwd: ctx.appDir });
    const msgPoisoned = await fetch(`${ctx.baseUrl}/api/message`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'codex', threadId: 'thr-outside-1', prompt: 'bypass via cache' })
    });
    assert.equal(msgPoisoned.status, 403);
    delete ctx.hostApp.store.codexMeta['thr-outside-1'];
    ctx.hostApp.store.save();

    // 4. POST /api/threads/resume MUST reject forbidden threads BEFORE loading or mutating state
    const resumeOutside = await fetch(`${ctx.baseUrl}/api/threads/resume`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'codex', threadId: 'thr-outside-1' })
    });
    assert.equal(resumeOutside.status, 403);
    assert.equal(ctx.hostApp.codex.loadedThreads.has('thr-outside-1'), false);
    assert.equal(ctx.hostApp.store.codexMeta['thr-outside-1'], undefined);

    // Attempting to launder a forbidden thread by supplying an allowed cwd override MUST ALSO fail with 403
    const resumeLaunder = await fetch(`${ctx.baseUrl}/api/threads/resume`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'codex', threadId: 'thr-outside-1', cwd: ctx.appDir })
    });
    assert.equal(resumeLaunder.status, 403);
    assert.equal(ctx.hostApp.codex.loadedThreads.has('thr-outside-1'), false);
    assert.equal(ctx.hostApp.store.codexMeta['thr-outside-1'], undefined);
    // Confirm the thread's real cwd in mock-codex was NOT mutated by an early resume call
    const peeked = await ctx.hostApp.codex.peekThread('thr-outside-1');
    assert.equal(peeked.thread.cwd, externalDir);

    // Unresolvable cwd on resume also fails closed without mutating active state
    const resumeNoCwd = await fetch(`${ctx.baseUrl}/api/threads/resume`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'codex', threadId: 'thr-nocwd-1' })
    });
    assert.equal(resumeNoCwd.status, 403);
    assert.equal(ctx.hostApp.codex.loadedThreads.has('thr-nocwd-1'), false);

    // 5. GET /api/thread for forbidden Codex thread fails closed BEFORE loading
    const getOutside = await fetch(`${ctx.baseUrl}/api/thread?agent=codex&id=thr-outside-1`, { headers: authHeaders() });
    assert.equal(getOutside.status, 403);
    assert.equal(ctx.hostApp.codex.loadedThreads.has('thr-outside-1'), false);

    // 6. Legitimate uncached allowed Codex thread still accepts POST /api/message
    assert.equal(ctx.hostApp.store.codexMeta['thr-history-1'], undefined);
    const msgAllowed = await fetch(`${ctx.baseUrl}/api/message`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'codex', threadId: 'thr-history-1', prompt: 'Oi permitido' })
    });
    assert.equal(msgAllowed.status, 202);

    // 7. Claude POST /api/threads/resume fails closed for bare unknown sessionId and sessionId overwrite attempts
    const bareUnknownClaude = await fetch(`${ctx.baseUrl}/api/threads/resume`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'claude', sessionId: 'unverified-claude-session-99' })
    });
    assert.equal(bareUnknownClaude.status, 403);

    const flagClaude = await fetch(`${ctx.baseUrl}/api/threads/resume`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'claude', sessionId: '--dangerously-skip-permissions' })
    });
    assert.equal(flagClaude.status, 400);

    const allowedClaudeRes = await fetch(`${ctx.baseUrl}/api/threads`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'claude', cwd: ctx.appDir, title: 'Allowed Claude' })
    });
    assert.equal(allowedClaudeRes.status, 201);
    const allowedClaude = await allowedClaudeRes.json();

    const overwriteClaude = await fetch(`${ctx.baseUrl}/api/threads/resume`, {
      method: 'POST',
      headers: replayHeaders({ 'Content-Type': 'application/json', ...authHeaders() }),
      body: JSON.stringify({ agent: 'claude', threadId: allowedClaude.id, sessionId: 'unverified-claude-session-99' })
    });
    assert.equal(overwriteClaude.status, 403);
    assert.equal(ctx.hostApp.claude.getThread(allowedClaude.id).sessionId, null);
  } finally {
    await ctx.cleanup();
    fs.rmSync(scratchBase, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('Bridge ignores X-Forwarded-Proto unless trustProxy is explicitly enabled', async () => {
  const untrusted = await startTestHost({ trustProxy: false });
  const trusted = await startTestHost({ trustProxy: true });

  try {
    const htmlUntrusted = await fetch(`${untrusted.baseUrl}/`, {
      headers: { 'X-Forwarded-Proto': 'https' }
    });
    assert.equal(htmlUntrusted.status, 200);
    assert.equal(htmlUntrusted.headers.get('strict-transport-security'), null);

    const sessUntrusted = await fetch(`${untrusted.baseUrl}/api/auth/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-Proto': 'https' },
      body: JSON.stringify({ pairingToken: untrusted.pairingToken })
    });
    assert.equal(sessUntrusted.status, 200);
    const untrustedCookies = sessUntrusted.headers.getSetCookie();
    assert.ok(untrustedCookies.length >= 2);
    for (const c of untrustedCookies) {
      assert.equal(/;\s*Secure\b/i.test(c), false);
    }

    const htmlTrusted = await fetch(`${trusted.baseUrl}/`, {
      headers: { 'X-Forwarded-Proto': 'https' }
    });
    assert.equal(htmlTrusted.status, 200);
    assert.match(htmlTrusted.headers.get('strict-transport-security') || '', /max-age=/);

    const sessTrusted = await fetch(`${trusted.baseUrl}/api/auth/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-Proto': 'https' },
      body: JSON.stringify({ pairingToken: trusted.pairingToken })
    });
    assert.equal(sessTrusted.status, 200);
    const trustedCookies = sessTrusted.headers.getSetCookie();
    assert.ok(trustedCookies.length >= 2);
    for (const c of trustedCookies) {
      assert.equal(/;\s*Secure\b/i.test(c), true);
    }
  } finally {
    await untrusted.cleanup();
    await trusted.cleanup();
  }
});
