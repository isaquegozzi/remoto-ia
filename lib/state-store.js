const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DEFAULT_PAIRING_TTL_SEC = 86400;

function safeChmod600(filePath) {
  if (process.platform === 'win32') return;
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {
    // Filesystems such as NTFS/FUSE/exFAT may reject chmod; ignore gracefully.
  }
}

class StateStore {
  constructor(rootDir, { stateFile = null, pairingTtlSec = DEFAULT_PAIRING_TTL_SEC } = {}) {
    this.file = stateFile
      ? path.resolve(stateFile)
      : (process.env.REMOTO_STATE_FILE
        ? path.resolve(process.env.REMOTO_STATE_FILE)
        : path.join(rootDir, '.remoto-state.json'));
    this.pairingTtlSec = Math.max(60, Number(pairingTtlSec) || DEFAULT_PAIRING_TTL_SEC);
    this.state = this.load();

    let dirty = false;
    if (!this.state.signingKey || typeof this.state.signingKey !== 'string' || this.state.signingKey.length < 32) {
      this.state.signingKey = crypto.randomBytes(32).toString('base64url');
      this.state.keyId = `k_${crypto.randomBytes(8).toString('hex')}`;
      dirty = true;
    }
    if (!this.state.keyId) {
      this.state.keyId = `k_${crypto.randomBytes(8).toString('hex')}`;
      dirty = true;
    }
    if (!this.state.hostSecret || typeof this.state.hostSecret !== 'string' || this.state.hostSecret.length < 32) {
      this.state.hostSecret = crypto.randomBytes(32).toString('base64url');
      dirty = true;
    }
    if (!this.state.hostIdentity?.publicKey || !this.state.hostIdentity?.privateKey) {
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
      this.state.hostIdentity = {
        publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
        privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64url')
      };
      dirty = true;
    }
    if (!this.state.pairingToken) {
      this.state.pairingToken = crypto.randomBytes(32).toString('base64url');
      this.state.pairingExpiresAt = Date.now() + this.pairingTtlSec * 1000;
      dirty = true;
    }
    if (!this.state.pairingExpiresAt) {
      this.state.pairingExpiresAt = Date.now() + this.pairingTtlSec * 1000;
      dirty = true;
    }
    if (!this.state.sessions || typeof this.state.sessions !== 'object') {
      this.state.sessions = {};
      dirty = true;
    }
    if (!this.state.codexMeta || typeof this.state.codexMeta !== 'object') {
      this.state.codexMeta = {};
      dirty = true;
    }
    if (!this.state.claudeThreads || typeof this.state.claudeThreads !== 'object') {
      this.state.claudeThreads = {};
      dirty = true;
    }

    // Reset stale 'working' or 'waiting_approval' Claude statuses after an unclean shutdown.
    for (const thread of Object.values(this.state.claudeThreads)) {
      if (thread && (thread.status === 'working' || thread.status === 'waiting_approval')) {
        thread.status = 'idle';
        dirty = true;
      }
    }

    if (dirty) this.save();
    else safeChmod600(this.file);
  }

  load() {
    try {
      return JSON.parse(fs.readFileSync(this.file, 'utf8'));
    } catch {
      return {
        signingKey: null,
        keyId: null,
        hostSecret: null,
        pairingToken: null,
        pairingExpiresAt: null,
        sessions: {},
        codexMeta: {},
        claudeThreads: {}
      };
    }
  }

  save() {
    const dir = path.dirname(this.file);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${this.file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2), { mode: 0o600 });
    safeChmod600(tmp);
    fs.renameSync(tmp, this.file);
    safeChmod600(this.file);
  }

  get token() {
    return process.env.REMOTO_PAIRING_TOKEN || this.state.pairingToken;
  }

  get pairingExpiresAt() {
    return process.env.REMOTO_PAIRING_TOKEN ? null : this.state.pairingExpiresAt;
  }

  get signingKey() {
    return this.state.signingKey;
  }

  get keyId() {
    return this.state.keyId;
  }

  get hostSecret() {
    return this.state.hostSecret;
  }

  get hostIdentity() {
    return this.state.hostIdentity;
  }

  get sessions() {
    return (this.state.sessions ||= {});
  }

  get codexMeta() {
    return (this.state.codexMeta ||= {});
  }

  get claudeThreads() {
    return (this.state.claudeThreads ||= {});
  }

  ensurePairingToken(ttlSec = this.pairingTtlSec, nowMs = Date.now()) {
    if (!this.state.pairingToken || (this.state.pairingExpiresAt && nowMs >= this.state.pairingExpiresAt)) {
      this.state.pairingToken = crypto.randomBytes(32).toString('base64url');
      this.state.pairingExpiresAt = nowMs + ttlSec * 1000;
      this.save();
    }
    return {
      token: this.state.pairingToken,
      expiresAt: this.state.pairingExpiresAt,
      envManaged: false
    };
  }

  rotatePairingToken(ttlSec = this.pairingTtlSec, nowMs = Date.now()) {
    this.state.pairingToken = crypto.randomBytes(32).toString('base64url');
    this.state.pairingExpiresAt = nowMs + ttlSec * 1000;
    this.save();
    return {
      token: this.state.pairingToken,
      expiresAt: this.state.pairingExpiresAt
    };
  }

  rotateSigningKey(pairingTtlSec = this.pairingTtlSec, nowMs = Date.now()) {
    const revokedSessions = Object.keys(this.sessions).length;
    this.state.signingKey = crypto.randomBytes(32).toString('base64url');
    this.state.keyId = `k_${crypto.randomBytes(8).toString('hex')}`;
    this.state.sessions = {};
    if (!process.env.REMOTO_PAIRING_TOKEN) {
      this.state.pairingToken = crypto.randomBytes(32).toString('base64url');
      this.state.pairingExpiresAt = nowMs + pairingTtlSec * 1000;
    }
    this.save();
    return {
      keyId: this.state.keyId,
      pairingToken: this.state.pairingToken,
      pairingExpiresAt: this.state.pairingExpiresAt,
      revokedSessions
    };
  }

  setSession(sid, data) {
    this.sessions[sid] = data;
    this.save();
    return this.sessions[sid];
  }

  deleteSession(sid) {
    if (!Object.prototype.hasOwnProperty.call(this.sessions, sid)) return false;
    delete this.sessions[sid];
    this.save();
    return true;
  }

  setCodexMeta(id, patch) {
    this.codexMeta[id] = { ...(this.codexMeta[id] || {}), ...patch };
    this.save();
    return this.codexMeta[id];
  }

  setClaudeThread(id, patch) {
    this.claudeThreads[id] = { ...(this.claudeThreads[id] || {}), ...patch };
    this.save();
    return this.claudeThreads[id];
  }
}

module.exports = { StateStore };
