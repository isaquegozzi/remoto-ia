const crypto = require('crypto');

const TOKEN_VERSION = 'v1';
const DEFAULT_CLOCK_SKEW_MS = 60_000;

function sha256Hex(value) {
  return crypto.createHash('sha256').update(String(value ?? ''), 'utf8').digest('hex');
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  const sameHash = crypto.timingSafeEqual(hashA, hashB);
  return sameHash && a.length === b.length;
}

function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

function hmacSha256Hex(secret, message) {
  return crypto.createHmac('sha256', String(secret)).update(String(message), 'utf8').digest('hex');
}

function hmacSha256Base64Url(secret, message) {
  return crypto.createHmac('sha256', String(secret)).update(String(message), 'utf8').digest('base64url');
}

function signToken(payload, secret) {
  if (!secret || typeof secret !== 'string' || secret.length < 16) {
    throw new Error('Signing secret inválido.');
  }
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signingInput = `${TOKEN_VERSION}.${body}`;
  const signature = hmacSha256Base64Url(secret, signingInput);
  return `${signingInput}.${signature}`;
}

function verifyToken(token, secret, options = {}) {
  const {
    expectedType = null,
    expectedHostId = null,
    expectedKeyId = null,
    nowMs = Date.now(),
    clockSkewMs = 30_000
  } = options;

  if (typeof token !== 'string' || !secret) return { ok: false, error: 'token_invalid' };
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== TOKEN_VERSION) {
    return { ok: false, error: 'token_malformed' };
  }

  const [version, body, sig] = parts;
  const expectedSig = hmacSha256Base64Url(secret, `${version}.${body}`);
  if (!safeEqual(sig, expectedSig)) {
    return { ok: false, error: 'token_signature_invalid' };
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return { ok: false, error: 'token_payload_invalid' };
  }

  if (!payload || typeof payload !== 'object') {
    return { ok: false, error: 'token_payload_invalid' };
  }

  const nowSec = Math.floor(nowMs / 1000);
  const skewSec = Math.floor(clockSkewMs / 1000);

  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    return { ok: false, error: 'token_missing_exp' };
  }
  if (nowSec >= payload.exp + skewSec) {
    return { ok: false, error: 'token_expired' };
  }
  if (typeof payload.iat === 'number' && payload.iat > nowSec + skewSec) {
    return { ok: false, error: 'token_not_yet_valid' };
  }
  if (expectedType && payload.typ !== expectedType) {
    return { ok: false, error: 'token_wrong_type' };
  }
  if (expectedHostId && payload.hostId !== expectedHostId) {
    return { ok: false, error: 'token_wrong_host' };
  }
  if (expectedKeyId && payload.kid !== expectedKeyId) {
    return { ok: false, error: 'token_key_rotated' };
  }

  return { ok: true, payload };
}

function buildPairingProof({ pairingToken, hostId, challenge, ts, nonce }) {
  return hmacSha256Hex(pairingToken, `pair|${hostId}|${challenge}|${ts}|${nonce}`);
}

function buildSessionProof({ accessToken, hostId, challenge, ts, nonce }) {
  return hmacSha256Hex(accessToken, `ws|${hostId}|${challenge}|${ts}|${nonce}`);
}

function buildRefreshProof({ refreshToken, hostId, challenge, ts, nonce }) {
  return hmacSha256Hex(refreshToken, `refresh|${hostId}|${challenge}|${ts}|${nonce}`);
}

function generateHostIdentityKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64url')
  };
}

function signHostChallenge({ privateKeyB64, hostId, challenge, ts, nonce }) {
  const privateKey = crypto.createPrivateKey({
    key: Buffer.from(privateKeyB64, 'base64url'),
    format: 'der',
    type: 'pkcs8'
  });
  const payload = Buffer.from(`host|${hostId}|${challenge}|${ts}|${nonce}`, 'utf8');
  return crypto.sign(null, payload, privateKey).toString('base64url');
}

function verifyHostChallenge({ publicKeyB64, signatureB64, hostId, challenge, ts, nonce }) {
  try {
    if (!publicKeyB64 || !signatureB64) return false;
    const publicKey = crypto.createPublicKey({
      key: Buffer.from(publicKeyB64, 'base64url'),
      format: 'der',
      type: 'spki'
    });
    const payload = Buffer.from(`host|${hostId}|${challenge}|${ts}|${nonce}`, 'utf8');
    const sig = Buffer.from(signatureB64, 'base64url');
    return crypto.verify(null, payload, publicKey, sig);
  } catch {
    return false;
  }
}

function buildHostBindProof({ hostSecret, hostId, challenge, ts, nonce }) {
  return hmacSha256Hex(hostSecret, `host|${hostId}|${challenge}|${ts}|${nonce}`);
}

function buildRelaySecretProof({ relaySecret, role, hostId, challenge, ts, nonce }) {
  return hmacSha256Hex(relaySecret, `relay|${role}|${hostId}|${challenge}|${ts}|${nonce}`);
}

class ReplayGuard {
  constructor({ windowMs = DEFAULT_CLOCK_SKEW_MS, maxEntries = 10_000 } = {}) {
    this.windowMs = windowMs;
    this.maxEntries = maxEntries;
    this.seen = new Map();
  }

  prune(nowMs = Date.now()) {
    for (const [k, exp] of this.seen) {
      if (exp <= nowMs) this.seen.delete(k);
    }
    if (this.seen.size > this.maxEntries) {
      const overflow = this.seen.size - this.maxEntries;
      let removed = 0;
      for (const k of this.seen.keys()) {
        this.seen.delete(k);
        if (++removed >= overflow) break;
      }
    }
  }

  check(scope, nonce, ts, nowMs = Date.now()) {
    const numTs = Number(ts);
    if (!Number.isFinite(numTs)) {
      return { ok: false, error: 'invalid_timestamp' };
    }
    if (Math.abs(nowMs - numTs) > this.windowMs) {
      return { ok: false, error: 'timestamp_out_of_window' };
    }
    if (typeof nonce !== 'string' || nonce.length < 8 || nonce.length > 128) {
      return { ok: false, error: 'invalid_nonce' };
    }

    if (this.seen.size > this.maxEntries * 0.8) {
      this.prune(nowMs);
    }

    const key = `${scope}:${nonce}`;
    const existing = this.seen.get(key);
    if (existing && existing > nowMs) {
      return { ok: false, error: 'replay_detected' };
    }

    this.seen.set(key, nowMs + this.windowMs * 2);
    return { ok: true };
  }
}

class RateLimiter {
  constructor({ maxKeys = 5_000 } = {}) {
    this.maxKeys = maxKeys;
    this.buckets = new Map();
  }

  prune(nowMs = Date.now()) {
    for (const [key, entry] of this.buckets) {
      if (entry.resetAt <= nowMs) this.buckets.delete(key);
    }
    if (this.buckets.size > this.maxKeys) {
      const overflow = this.buckets.size - this.maxKeys;
      let removed = 0;
      for (const key of this.buckets.keys()) {
        this.buckets.delete(key);
        if (++removed >= overflow) break;
      }
    }
  }

  check(key, { limit = 60, windowMs = 60_000 } = {}, nowMs = Date.now()) {
    if (this.buckets.size > this.maxKeys * 0.8) this.prune(nowMs);
    const id = String(key || 'anonymous');
    let entry = this.buckets.get(id);
    if (!entry || entry.resetAt <= nowMs) {
      entry = { count: 0, resetAt: nowMs + windowMs };
      this.buckets.set(id, entry);
    }
    entry.count += 1;
    const allowed = entry.count <= limit;
    const remaining = Math.max(0, limit - entry.count);
    const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - nowMs) / 1000));
    return { allowed, remaining, retryAfterSec, limit, resetAt: entry.resetAt };
  }

  peek(key, { limit = 60, windowMs = 60_000 } = {}, nowMs = Date.now()) {
    const id = String(key || 'anonymous');
    const entry = this.buckets.get(id);
    if (!entry || entry.resetAt <= nowMs) {
      return { allowed: true, remaining: limit, retryAfterSec: 0, limit, resetAt: nowMs + windowMs };
    }
    const allowed = entry.count < limit;
    const remaining = Math.max(0, limit - entry.count);
    const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - nowMs) / 1000));
    return { allowed, remaining, retryAfterSec, limit, resetAt: entry.resetAt };
  }

  reset(key) {
    this.buckets.delete(String(key || 'anonymous'));
  }
}

class AuthManager {
  constructor({
    store,
    hostId,
    accessTtlSec = Number(process.env.REMOTO_ACCESS_TTL_SEC || 900),
    refreshTtlSec = Number(process.env.REMOTO_REFRESH_TTL_SEC || 604800),
    pairingTtlSec = Number(process.env.REMOTO_PAIRING_TTL_SEC || 86400),
    maxSessions = 50,
    replayGuard = new ReplayGuard()
  }) {
    this.store = store;
    this.hostId = hostId;
    this.accessTtlSec = Math.max(60, Number(accessTtlSec) || 900);
    this.refreshTtlSec = Math.max(300, Number(refreshTtlSec) || 604800);
    this.pairingTtlSec = Math.max(60, Number(pairingTtlSec) || 86400);
    this.maxSessions = maxSessions;
    this.replayGuard = replayGuard;
  }

  getActivePairingToken(nowMs = Date.now()) {
    if (process.env.REMOTO_PAIRING_TOKEN) {
      return { token: process.env.REMOTO_PAIRING_TOKEN, expiresAt: null, envManaged: true };
    }
    return this.store.ensurePairingToken(this.pairingTtlSec, nowMs);
  }

  verifyPairingToken(candidate, nowMs = Date.now()) {
    if (typeof candidate !== 'string' || candidate.length < 16) {
      return { ok: false, error: 'pairing_invalid' };
    }
    const active = this.getActivePairingToken(nowMs);
    if (!active.envManaged && active.expiresAt && nowMs >= active.expiresAt) {
      return { ok: false, error: 'pairing_expired' };
    }
    if (!safeEqual(candidate, active.token)) {
      return { ok: false, error: 'pairing_invalid' };
    }
    return { ok: true };
  }

  verifyPairingProof({ hostId, challenge, ts, nonce, proof, nowMs = Date.now() }) {
    if (hostId !== this.hostId) return { ok: false, error: 'host_mismatch' };
    if (typeof challenge !== 'string' || challenge.length < 16) return { ok: false, error: 'invalid_challenge' };
    if (typeof proof !== 'string' || proof.length !== 64) return { ok: false, error: 'invalid_proof' };

    const replay = this.replayGuard.check(`pair:${challenge}`, nonce, ts, nowMs);
    if (!replay.ok) return replay;

    const active = this.getActivePairingToken(nowMs);
    if (!active.envManaged && active.expiresAt && nowMs >= active.expiresAt) {
      return { ok: false, error: 'pairing_expired' };
    }
    const expected = buildPairingProof({
      pairingToken: active.token,
      hostId: this.hostId,
      challenge,
      ts,
      nonce
    });
    if (!safeEqual(proof, expected)) {
      return { ok: false, error: 'pairing_invalid' };
    }
    return { ok: true };
  }

  verifySessionProof({ accessToken, hostId, challenge, ts, nonce, proof, nowMs = Date.now() }) {
    if (hostId !== this.hostId) return { ok: false, error: 'host_mismatch' };
    if (typeof challenge !== 'string' || challenge.length < 16) return { ok: false, error: 'invalid_challenge' };
    if (typeof proof !== 'string' || proof.length !== 64) return { ok: false, error: 'invalid_proof' };

    const replay = this.replayGuard.check(`ws:${challenge}`, nonce, ts, nowMs);
    if (!replay.ok) return replay;

    const verified = this.verifyAccessToken(accessToken, nowMs);
    if (!verified.ok) return verified;

    const expected = buildSessionProof({
      accessToken,
      hostId: this.hostId,
      challenge,
      ts,
      nonce
    });
    if (!safeEqual(proof, expected)) {
      return { ok: false, error: 'session_proof_invalid' };
    }
    return { ok: true, session: verified.session, payload: verified.payload };
  }

  verifyRefreshProofAndRotate({ refreshToken, hostId, challenge, ts, nonce, proof, nowMs = Date.now() }) {
    if (hostId !== this.hostId) return { ok: false, error: 'host_mismatch' };
    if (typeof challenge !== 'string' || challenge.length < 16) return { ok: false, error: 'invalid_challenge' };
    if (typeof proof !== 'string' || proof.length !== 64) return { ok: false, error: 'invalid_proof' };

    const replay = this.replayGuard.check(`ws-refresh:${challenge}`, nonce, ts, nowMs);
    if (!replay.ok) return replay;

    const expected = buildRefreshProof({
      refreshToken: String(refreshToken || ''),
      hostId: this.hostId,
      challenge,
      ts,
      nonce
    });
    if (!safeEqual(proof, expected)) {
      return { ok: false, error: 'refresh_proof_invalid' };
    }
    return this.refreshSession(refreshToken, nowMs);
  }

  _pruneSessions(nowMs = Date.now()) {
    const sessions = this.store.sessions;
    let changed = false;
    for (const [sid, session] of Object.entries(sessions)) {
      if (!session || session.expiresAt <= nowMs) {
        delete sessions[sid];
        changed = true;
      }
    }
    const entries = Object.entries(sessions);
    if (entries.length > this.maxSessions) {
      entries.sort((a, b) => (a[1].lastSeenAt || 0) - (b[1].lastSeenAt || 0));
      const toRemove = entries.length - this.maxSessions;
      for (let i = 0; i < toRemove; i++) {
        delete sessions[entries[i][0]];
        changed = true;
      }
    }
    if (changed) this.store.save();
  }

  createSession({ clientLabel = 'browser', transport = 'local', nowMs = Date.now() } = {}) {
    this._pruneSessions(nowMs);
    const sid = `sess_${randomToken(18)}`;
    const nowSec = Math.floor(nowMs / 1000);
    const accessExp = nowSec + this.accessTtlSec;
    const refreshExp = nowSec + this.refreshTtlSec;
    const accessJti = randomToken(16);
    const refreshJti = randomToken(16);
    const kid = this.store.keyId;

    const accessToken = signToken({
      typ: 'access',
      sid,
      kid,
      hostId: this.hostId,
      jti: accessJti,
      iat: nowSec,
      exp: accessExp
    }, this.store.signingKey);

    const refreshToken = signToken({
      typ: 'refresh',
      sid,
      kid,
      hostId: this.hostId,
      jti: refreshJti,
      rot: 0,
      iat: nowSec,
      exp: refreshExp
    }, this.store.signingKey);

    this.store.setSession(sid, {
      sid,
      kid,
      clientLabel: String(clientLabel || 'browser').slice(0, 64),
      transport,
      rot: 0,
      refreshHash: sha256Hex(refreshJti),
      createdAt: nowMs,
      lastSeenAt: nowMs,
      expiresAt: refreshExp * 1000
    });

    return {
      sessionId: sid,
      keyId: kid,
      accessToken,
      refreshToken,
      accessExpiresAt: new Date(accessExp * 1000).toISOString(),
      refreshExpiresAt: new Date(refreshExp * 1000).toISOString(),
      accessTtlSec: this.accessTtlSec,
      refreshTtlSec: this.refreshTtlSec
    };
  }

  verifyAccessToken(token, nowMs = Date.now()) {
    const res = verifyToken(token, this.store.signingKey, {
      expectedType: 'access',
      expectedHostId: this.hostId,
      expectedKeyId: this.store.keyId,
      nowMs
    });
    if (!res.ok) return res;
    const session = this.store.sessions[res.payload.sid];
    if (!session || session.expiresAt <= nowMs) {
      return { ok: false, error: 'session_revoked' };
    }
    session.lastSeenAt = nowMs;
    return { ok: true, payload: res.payload, session };
  }

  refreshSession(refreshToken, nowMs = Date.now()) {
    const res = verifyToken(refreshToken, this.store.signingKey, {
      expectedType: 'refresh',
      expectedHostId: this.hostId,
      expectedKeyId: this.store.keyId,
      nowMs
    });
    if (!res.ok) return res;

    const { sid, jti, rot } = res.payload;
    const session = this.store.sessions[sid];
    if (!session || session.expiresAt <= nowMs) {
      return { ok: false, error: 'session_revoked' };
    }

    const presentedHash = sha256Hex(jti);
    if (!safeEqual(presentedHash, session.refreshHash) || rot !== session.rot) {
      // Refresh token reuse detected — revoke entire session immediately.
      this.store.deleteSession(sid);
      return { ok: false, error: 'refresh_token_reused' };
    }

    const nowSec = Math.floor(nowMs / 1000);
    const accessExp = nowSec + this.accessTtlSec;
    const refreshExp = Math.min(Math.floor(session.expiresAt / 1000), nowSec + this.refreshTtlSec);
    const nextRot = (session.rot || 0) + 1;
    const nextAccessJti = randomToken(16);
    const nextRefreshJti = randomToken(16);
    const kid = this.store.keyId;

    const accessToken = signToken({
      typ: 'access',
      sid,
      kid,
      hostId: this.hostId,
      jti: nextAccessJti,
      iat: nowSec,
      exp: accessExp
    }, this.store.signingKey);

    const nextRefreshToken = signToken({
      typ: 'refresh',
      sid,
      kid,
      hostId: this.hostId,
      jti: nextRefreshJti,
      rot: nextRot,
      iat: nowSec,
      exp: refreshExp
    }, this.store.signingKey);

    this.store.setSession(sid, {
      ...session,
      rot: nextRot,
      refreshHash: sha256Hex(nextRefreshJti),
      lastSeenAt: nowMs
    });

    return {
      ok: true,
      sessionId: sid,
      keyId: kid,
      accessToken,
      refreshToken: nextRefreshToken,
      accessExpiresAt: new Date(accessExp * 1000).toISOString(),
      refreshExpiresAt: new Date(refreshExp * 1000).toISOString(),
      accessTtlSec: this.accessTtlSec
    };
  }

  revokeSession(sid) {
    if (!sid) return false;
    return this.store.deleteSession(sid);
  }

  rotatePairingToken(nowMs = Date.now()) {
    if (process.env.REMOTO_PAIRING_TOKEN) {
      return {
        rotated: false,
        envManaged: true,
        message: 'REMOTO_PAIRING_TOKEN é gerenciado por variável de ambiente.'
      };
    }
    const next = this.store.rotatePairingToken(this.pairingTtlSec, nowMs);
    return {
      rotated: true,
      envManaged: false,
      pairingToken: next.token,
      expiresAt: new Date(next.expiresAt).toISOString()
    };
  }

  rotateSigningKeys(nowMs = Date.now()) {
    const info = this.store.rotateSigningKey(this.pairingTtlSec, nowMs);
    return {
      rotated: true,
      keyId: info.keyId,
      pairingToken: process.env.REMOTO_PAIRING_TOKEN ? null : info.pairingToken,
      pairingExpiresAt: info.pairingExpiresAt ? new Date(info.pairingExpiresAt).toISOString() : null,
      revokedSessions: info.revokedSessions
    };
  }

  listSessions(nowMs = Date.now()) {
    this._pruneSessions(nowMs);
    return Object.values(this.store.sessions).map((s) => ({
      sessionId: s.sid,
      clientLabel: s.clientLabel,
      transport: s.transport,
      createdAt: new Date(s.createdAt).toISOString(),
      lastSeenAt: new Date(s.lastSeenAt).toISOString(),
      expiresAt: new Date(s.expiresAt).toISOString()
    }));
  }
}

function parseCookies(header) {
  const out = {};
  if (!header || typeof header !== 'string') return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!name) continue;
    try { out[name] = decodeURIComponent(val); }
    catch { out[name] = val; }
  }
  return out;
}

function serializeCookie(name, value, options = {}) {
  const parts = [`${name}=${encodeURIComponent(value)}`];
  if (options.maxAge !== undefined) parts.push(`Max-Age=${Math.max(0, Math.floor(options.maxAge))}`);
  parts.push(`Path=${options.path || '/'}`);
  if (options.httpOnly !== false) parts.push('HttpOnly');
  if (options.sameSite) parts.push(`SameSite=${options.sameSite}`);
  if (options.secure) parts.push('Secure');
  return parts.join('; ');
}

function buildSecurityHeaders({ isHttps = false, isApi = false, allowCrossOriginResource = false } = {}) {
  const headers = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), geolocation=(), microphone=(), payment=(), usb=()',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': allowCrossOriginResource ? 'cross-origin' : 'same-origin',
    'Cache-Control': 'no-store'
  };

  if (isHttps) {
    headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
  }

  if (!isApi) {
    headers['Content-Security-Policy'] = [
      "default-src 'none'",
      "script-src 'self'",
      "style-src 'self' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com",
      "img-src 'self' data:",
      "connect-src 'self' http://127.0.0.1:* http://localhost:* ws://127.0.0.1:* ws://localhost:* https: wss:",
      "object-src 'none'",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'"
    ].join('; ');
  } else {
    headers['Content-Security-Policy'] = "default-src 'none'; frame-ancestors 'none'";
  }

  return headers;
}

module.exports = {
  TOKEN_VERSION,
  DEFAULT_CLOCK_SKEW_MS,
  sha256Hex,
  safeEqual,
  randomToken,
  hmacSha256Hex,
  hmacSha256Base64Url,
  signToken,
  verifyToken,
  buildPairingProof,
  buildSessionProof,
  buildRefreshProof,
  buildHostBindProof,
  buildRelaySecretProof,
  generateHostIdentityKeyPair,
  signHostChallenge,
  verifyHostChallenge,
  ReplayGuard,
  RateLimiter,
  AuthManager,
  parseCookies,
  serializeCookie,
  buildSecurityHeaders
};
