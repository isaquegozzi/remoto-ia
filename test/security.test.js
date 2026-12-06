const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const { StateStore } = require('../lib/state-store');
const {
  safeEqual,
  signToken,
  verifyToken,
  ReplayGuard,
  RateLimiter,
  AuthManager,
  generateHostIdentityKeyPair,
  signHostChallenge,
  verifyHostChallenge,
  buildPairingProof,
  buildSessionProof,
  buildRefreshProof,
  buildSecurityHeaders
} = require('../lib/security');

function makeTempStore() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'remoto-sec-'));
  const store = new StateStore(dir, { stateFile: path.join(dir, 'state.json') });
  return { dir, store, cleanup: () => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }) };
}

test('safeEqual performs constant-time equality checks accurately', () => {
  assert.equal(safeEqual('secret-123', 'secret-123'), true);
  assert.equal(safeEqual('secret-123', 'secret-124'), false);
  assert.equal(safeEqual('short', 'much-longer-value'), false);
  assert.equal(safeEqual('', ''), true);
  assert.equal(safeEqual(null, 'abc'), false);
});

test('signToken and verifyToken enforce signature, expiry, type, hostId, and keyId', () => {
  const secret = 'a-very-strong-signing-secret-1234567890';
  const now = 1_700_000_000_000;
  const iat = Math.floor(now / 1000);
  const token = signToken({
    typ: 'access',
    hostId: 'HOST-A',
    kid: 'k_1',
    sid: 's_1',
    iat,
    exp: iat + 300
  }, secret);

  const ok = verifyToken(token, secret, {
    expectedType: 'access',
    expectedHostId: 'HOST-A',
    expectedKeyId: 'k_1',
    nowMs: now
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.payload.sid, 's_1');

  // Tamper payload
  const [v, body, sig] = token.split('.');
  const tamperedBody = Buffer.from(JSON.stringify({ ...ok.payload, hostId: 'EVIL' })).toString('base64url');
  assert.equal(verifyToken(`${v}.${tamperedBody}.${sig}`, secret, { nowMs: now }).error, 'token_signature_invalid');

  // Expired token (beyond 30s skew)
  assert.equal(verifyToken(token, secret, { nowMs: now + 400_000 }).error, 'token_expired');

  // Wrong type / host / key
  assert.equal(verifyToken(token, secret, { expectedType: 'refresh', nowMs: now }).error, 'token_wrong_type');
  assert.equal(verifyToken(token, secret, { expectedHostId: 'OTHER', nowMs: now }).error, 'token_wrong_host');
  assert.equal(verifyToken(token, secret, { expectedKeyId: 'k_2', nowMs: now }).error, 'token_key_rotated');
});

test('AuthManager handles pairing expiry, refresh rotation, reuse detection, and key rotation', () => {
  const { store, cleanup } = makeTempStore();
  try {
    const auth = new AuthManager({ store, hostId: 'PC-TEST', accessTtlSec: 120, refreshTtlSec: 3600, pairingTtlSec: 600 });
    const now = Date.now();
    const active = auth.getActivePairingToken(now);

    assert.equal(auth.verifyPairingToken(active.token, now).ok, true);
    assert.equal(auth.verifyPairingToken('wrong-token-value-123456', now).ok, false);

    // Issue session
    const s1 = auth.createSession({ clientLabel: 'unit-test', nowMs: now });
    assert.equal(auth.verifyAccessToken(s1.accessToken, now).ok, true);

    // Refresh rotates both tokens
    const s2 = auth.refreshSession(s1.refreshToken, now + 5000);
    assert.equal(s2.ok, true);
    assert.notEqual(s2.accessToken, s1.accessToken);
    assert.notEqual(s2.refreshToken, s1.refreshToken);

    // Replaying the old rotated refresh token MUST revoke the entire session!
    const replay = auth.refreshSession(s1.refreshToken, now + 6000);
    assert.equal(replay.ok, false);
    assert.equal(replay.error, 'refresh_token_reused');
    assert.equal(auth.verifyAccessToken(s2.accessToken, now + 7000).error, 'session_revoked');

    // Challenge-response pairing & refresh proofs
    const s3 = auth.createSession({ nowMs: now });
    const challenge = 'c'.repeat(32);
    const nonce1 = 'nonce-pair-001';
    const pairProof = buildPairingProof({ pairingToken: active.token, hostId: 'PC-TEST', challenge, ts: now, nonce: nonce1 });
    assert.equal(auth.verifyPairingProof({ hostId: 'PC-TEST', challenge, ts: now, nonce: nonce1, proof: pairProof, nowMs: now }).ok, true);
    // Replaying same pairing proof nonce must fail
    assert.equal(auth.verifyPairingProof({ hostId: 'PC-TEST', challenge, ts: now, nonce: nonce1, proof: pairProof, nowMs: now }).error, 'replay_detected');

    const nonce2 = 'nonce-ws-001';
    const sessProof = buildSessionProof({ accessToken: s3.accessToken, hostId: 'PC-TEST', challenge, ts: now, nonce: nonce2 });
    assert.equal(auth.verifySessionProof({ accessToken: s3.accessToken, hostId: 'PC-TEST', challenge, ts: now, nonce: nonce2, proof: sessProof, nowMs: now }).ok, true);

    const nonce3 = 'nonce-ref-001';
    const refProof = buildRefreshProof({ refreshToken: s3.refreshToken, hostId: 'PC-TEST', challenge, ts: now, nonce: nonce3 });
    const rotatedViaProof = auth.verifyRefreshProofAndRotate({ refreshToken: s3.refreshToken, hostId: 'PC-TEST', challenge, ts: now, nonce: nonce3, proof: refProof, nowMs: now });
    assert.equal(rotatedViaProof.ok, true);

    // Rotating signing keys invalidates all prior tokens immediately (signature no longer matches new key)
    const keyRot = auth.rotateSigningKeys(now + 10_000);
    assert.equal(keyRot.rotated, true);
    assert.equal(auth.verifyAccessToken(rotatedViaProof.accessToken, now + 10_000).error, 'token_signature_invalid');
  } finally {
    cleanup();
  }
});

test('Ed25519 host identity signs and verifies relay challenges', () => {
  const kp = generateHostIdentityKeyPair();
  const other = generateHostIdentityKeyPair();
  const ts = Date.now();
  const sig = signHostChallenge({
    privateKeyB64: kp.privateKey,
    hostId: 'HOST-1',
    challenge: 'chal-1234567890abcdef',
    ts,
    nonce: 'nonce-12345678'
  });

  assert.equal(verifyHostChallenge({
    publicKeyB64: kp.publicKey,
    signatureB64: sig,
    hostId: 'HOST-1',
    challenge: 'chal-1234567890abcdef',
    ts,
    nonce: 'nonce-12345678'
  }), true);

  assert.equal(verifyHostChallenge({
    publicKeyB64: other.publicKey,
    signatureB64: sig,
    hostId: 'HOST-1',
    challenge: 'chal-1234567890abcdef',
    ts,
    nonce: 'nonce-12345678'
  }), false);
});

test('ReplayGuard and RateLimiter reject replays, stale timestamps, and bursts', () => {
  const rg = new ReplayGuard({ windowMs: 30_000 });
  const now = 1_700_000_000_000;
  assert.equal(rg.check('s1', 'nonce-aaaa1111', now, now).ok, true);
  assert.equal(rg.check('s1', 'nonce-aaaa1111', now, now).error, 'replay_detected');
  assert.equal(rg.check('s1', 'nonce-bbbb2222', now - 60_000, now).error, 'timestamp_out_of_window');
  assert.equal(rg.check('s1', 'short', now, now).error, 'invalid_nonce');

  const rl = new RateLimiter();
  assert.equal(rl.check('ip:1', { limit: 2, windowMs: 1000 }, now).allowed, true);
  assert.equal(rl.check('ip:1', { limit: 2, windowMs: 1000 }, now).allowed, true);
  assert.equal(rl.peek('ip:1', { limit: 2, windowMs: 1000 }, now).allowed, false);
  const blocked = rl.check('ip:1', { limit: 2, windowMs: 1000 }, now);
  assert.equal(blocked.allowed, false);
  assert.equal(rl.check('ip:1', { limit: 2, windowMs: 1000 }, now + 1500).allowed, true);

  const headers = buildSecurityHeaders({ isHttps: true, isApi: false });
  assert.equal(headers['X-Frame-Options'], 'DENY');
  assert.equal(headers['X-Content-Type-Options'], 'nosniff');
  assert.match(headers['Content-Security-Policy'], /script-src 'self'/);
  assert.ok(headers['Strict-Transport-Security']);
});

test('claude-channel/channel.mjs fails closed when token is unset or invalid and enforces Host/body checks', async () => {
  const channelUrl = pathToFileURL(path.join(__dirname, '..', 'claude-channel', 'channel.mjs')).href;
  const { createChannelHttpServer } = await import(channelUrl);

  const listen = (srv) => new Promise((resolve) => {
    srv.listen(0, '127.0.0.1', () => resolve(srv.address().port));
  });
  const close = (srv) => new Promise((resolve) => srv.close(() => resolve()));

  // 1. Empty token MUST fail closed (403) on BOTH GET /events and POST /
  const noTokenChannel = createChannelHttpServer({ token: '' });
  const portNoTok = await listen(noTokenChannel.server);
  try {
    const getEventsNoTok = await fetch(`http://127.0.0.1:${portNoTok}/events`);
    assert.equal(getEventsNoTok.status, 403);

    const getEventsEmptyHdr = await fetch(`http://127.0.0.1:${portNoTok}/events`, {
      headers: { 'x-remoto-token': '' }
    });
    assert.equal(getEventsEmptyHdr.status, 403);

    const postNoTok = await fetch(`http://127.0.0.1:${portNoTok}/`, {
      method: 'POST',
      body: 'yes abcde'
    });
    assert.equal(postNoTok.status, 403);
  } finally {
    await close(noTokenChannel.server);
  }

  // 2. Configured token rejects missing/wrong token and bad Host, allows valid token
  const permissions = [];
  const messages = [];
  const secret = 'channel-test-token-0123456789abcdef';
  const authChannel = createChannelHttpServer({
    token: secret,
    maxBodyBytes: 64,
    onPermission: async (p) => permissions.push(p),
    onMessage: async (m) => messages.push(m)
  });
  const portAuth = await listen(authChannel.server);
  try {
    const getWrong = await fetch(`http://127.0.0.1:${portAuth}/events`, {
      headers: { 'x-remoto-token': 'wrong-token' }
    });
    assert.equal(getWrong.status, 403);

    const postWrong = await fetch(`http://127.0.0.1:${portAuth}/`, {
      method: 'POST',
      headers: { 'x-remoto-token': 'wrong-token' },
      body: 'hi'
    });
    assert.equal(postWrong.status, 403);

    // Non-loopback Host header rejected (DNS rebinding protection)
    const badHostStatus = await new Promise((resolve, reject) => {
      const req = http.request({
        host: '127.0.0.1',
        port: portAuth,
        path: '/events',
        method: 'GET',
        headers: { Host: 'evil.attacker.test', 'x-remoto-token': secret }
      }, (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      req.on('error', reject);
      req.end();
    });
    assert.equal(badHostStatus, 403);

    // Valid token allows SSE GET /events
    const ac = new AbortController();
    const sseRes = await fetch(`http://127.0.0.1:${portAuth}/events`, {
      headers: { 'x-remoto-token': secret },
      signal: ac.signal
    });
    assert.equal(sseRes.status, 200);
    ac.abort();

    // Valid token allows permission verdict and message POST
    const permRes = await fetch(`http://127.0.0.1:${portAuth}/`, {
      method: 'POST',
      headers: { 'x-remoto-token': secret },
      body: 'yes abcde'
    });
    assert.equal(permRes.status, 200);
    assert.deepEqual(permissions, [{ request_id: 'abcde', behavior: 'allow' }]);

    const msgRes = await fetch(`http://127.0.0.1:${portAuth}/`, {
      method: 'POST',
      headers: { 'x-remoto-token': secret },
      body: 'Olá canal 🚀'
    });
    assert.equal(msgRes.status, 200);
    assert.equal(messages[0].content, 'Olá canal 🚀');

    // Oversized body rejected with 413
    const tooBig = await fetch(`http://127.0.0.1:${portAuth}/`, {
      method: 'POST',
      headers: { 'x-remoto-token': secret },
      body: 'x'.repeat(100)
    });
    assert.equal(tooBig.status, 413);
  } finally {
    for (const res of [...authChannel.listeners]) {
      try { res.end(); } catch {}
    }
    await close(authChannel.server);
  }
});

test('Linux start scripts are executable and systemd --user units avoid namespace directives', () => {
  const rootDir = path.join(__dirname, '..');

  for (const script of ['start-host.sh', 'start-relay.sh']) {
    const full = path.join(rootDir, script);
    const content = fs.readFileSync(full, 'utf8');
    assert.ok(content.startsWith('#!/usr/bin/env bash\n'), `${script} must use LF bash shebang`);
    assert.equal(content.includes('\r'), false, `${script} must not contain CRLF`);
    if (process.platform !== 'win32') {
      const stat = fs.statSync(full);
      assert.notEqual(stat.mode & 0o111, 0, `${script} must have executable bit set`);
    }
  }

  for (const unit of ['deploy/remoto-ia-host.service', 'deploy/remoto-ia-relay.service']) {
    const content = fs.readFileSync(path.join(rootDir, unit), 'utf8');
    assert.doesNotMatch(content, /^\s*PrivateTmp\s*=/m, `${unit} must not set PrivateTmp for systemd --user`);
    assert.doesNotMatch(content, /^\s*ProtectSystem\s*=/m, `${unit} must not set ProtectSystem for systemd --user`);
    assert.doesNotMatch(content, /^\s*ProtectHome\s*=/m, `${unit} must not set ProtectHome for systemd --user`);
  }

  // Windows CI compatibility: explicit test file list (no shell glob) and .gitattributes LF rules
  const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
  assert.equal(pkg.scripts.test.includes('*'), false, 'package.json test script must not rely on shell globs for Windows compatibility');
  const gitattrs = fs.readFileSync(path.join(rootDir, '.gitattributes'), 'utf8');
  assert.match(gitattrs, /^\*\.sh text eol=lf$/m);
  assert.match(gitattrs, /^\*\.service text eol=lf$/m);
  assert.match(gitattrs, /^\*\.bat text eol=crlf$/m);
});
