const WebSocket = require('ws');
const {
  randomToken,
  signHostChallenge,
  buildRelaySecretProof
} = require('../lib/security');

class RelayClient {
  constructor({
    url,
    hostId,
    hostIdentity,
    relaySecret = '',
    onAuthVerify,
    onRequest,
    onStatus,
    reconnectMinMs = 1500,
    reconnectMaxMs = 30_000
  }) {
    this.url = url;
    this.hostId = hostId;
    this.hostIdentity = hostIdentity;
    this.relaySecret = relaySecret;
    this.onAuthVerify = onAuthVerify;
    this.onRequest = onRequest;
    this.onStatus = onStatus;
    this.reconnectMinMs = reconnectMinMs;
    this.reconnectMaxMs = reconnectMaxMs;
    this.ws = null;
    this.timer = null;
    this.stopped = false;
    this.attempt = 0;
  }

  start() {
    if (!this.url) return;
    this.stopped = false;
    this.connect();
  }

  stop() {
    this.stopped = true;
    clearTimeout(this.timer);
    this.timer = null;
    if (this.ws) {
      try { this.ws.close(1000, 'Host encerrando'); } catch {}
      this.ws = null;
    }
    this.onStatus?.('offline');
  }

  connect() {
    if (this.stopped || !this.url) return;
    this.onStatus?.('connecting');
    const ws = new WebSocket(this.url);
    this.ws = ws;

    ws.on('message', async (raw) => {
      let msg;
      try {
        msg = JSON.parse(raw.toString('utf8'));
      } catch {
        return;
      }

      if (msg.type === 'auth/challenge' && msg.challenge) {
        const ts = Date.now();
        const nonce = randomToken(16);
        const signature = signHostChallenge({
          privateKeyB64: this.hostIdentity.privateKey,
          hostId: this.hostId,
          challenge: msg.challenge,
          ts,
          nonce
        });
        const hello = {
          type: 'hello',
          role: 'host',
          hostId: this.hostId,
          publicKey: this.hostIdentity.publicKey,
          ts,
          nonce,
          signature
        };
        if (this.relaySecret) {
          hello.relayProof = buildRelaySecretProof({
            relaySecret: this.relaySecret,
            role: 'host',
            hostId: this.hostId,
            challenge: msg.challenge,
            ts,
            nonce
          });
        }
        this.send(hello);
        return;
      }

      if (msg.type === 'hello/ok') {
        this.attempt = 0;
        this.onStatus?.('online');
        return;
      }

      if (msg.type === 'auth/verify') {
        try {
          const result = await this.onAuthVerify({
            clientId: msg.clientId,
            challenge: msg.challenge,
            auth: msg.auth
          });
          this.send({ type: 'auth/result', clientId: msg.clientId, ...result });
        } catch (err) {
          this.send({ type: 'auth/result', clientId: msg.clientId, ok: false, error: err.message });
        }
        return;
      }

      if (msg.type === 'request') {
        try {
          const outcome = await this.onRequest({
            id: msg.id,
            clientId: msg.clientId,
            sessionId: msg.sessionId,
            ts: msg.ts,
            nonce: msg.nonce,
            accessToken: msg.accessToken,
            request: msg.request || {}
          });
          const payload = {
            type: 'response',
            id: msg.id,
            clientId: msg.clientId,
            result: outcome?.result ?? outcome
          };
          if (outcome?.newAccessExpiresAt) {
            payload.newAccessExpiresAt = outcome.newAccessExpiresAt;
          }
          this.send(payload);
        } catch (err) {
          this.send({
            type: 'response',
            id: msg.id,
            clientId: msg.clientId,
            result: { status: err.status || 400, body: { error: err.message } }
          });
        }
      }
    });

    ws.on('close', () => {
      if (this.ws === ws) this.ws = null;
      this.reconnect();
    });

    ws.on('error', () => {
      // Handled by close event.
    });
  }

  reconnect() {
    if (this.stopped) return;
    this.onStatus?.('offline');
    clearTimeout(this.timer);
    const delay = Math.min(this.reconnectMaxMs, this.reconnectMinMs * (2 ** Math.min(this.attempt, 5)));
    this.attempt += 1;
    this.timer = setTimeout(() => this.connect(), delay);
    this.timer.unref?.();
  }

  send(obj) {
    if (this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(obj));
    }
  }

  event(event) {
    this.send({ type: 'event', event });
  }

  revokeSession(sessionId, reason = 'session_revoked') {
    this.send({ type: 'client/revoke', sessionId, reason });
  }
}

module.exports = { RelayClient };
