const readline = require('readline');
const { EventEmitter } = require('events');
const { StringDecoder } = require('string_decoder');
const { resolveExecutable, spawnSafe, killProcessTree } = require('./process-utils');

const APPROVAL_POLICIES = new Set(['untrusted', 'on-request', 'never']);
const SANDBOX_MODES = new Set(['read-only', 'workspace-write', 'danger-full-access']);
const APPROVAL_DECISIONS = new Set(['accept', 'acceptForSession', 'decline', 'cancel']);

function normalizeApprovalPolicy(policy) {
  if (policy === 'unlessTrusted') return 'untrusted';
  if (typeof policy === 'string' && APPROVAL_POLICIES.has(policy)) return policy;
  return 'on-request';
}

function normalizeSandbox(sandbox) {
  if (sandbox === 'workspaceWrite') return 'workspace-write';
  if (sandbox === 'readOnly') return 'read-only';
  if (typeof sandbox === 'string' && SANDBOX_MODES.has(sandbox)) return sandbox;
  return 'workspace-write';
}

class CodexAppServer extends EventEmitter {
  constructor({ cwd = process.cwd(), bin = null, binPrefixArgs = [] } = {}) {
    super();
    this.cwd = cwd;
    this.bin = bin;
    this.binPrefixArgs = Array.isArray(binPrefixArgs) ? binPrefixArgs : [];
    this.proc = null;
    this.pending = new Map();
    this.pendingApprovals = new Map();
    this.loadedThreads = new Set();
    this.nextId = 1;
    this.ready = false;
    this.starting = null;
    this.activeTurns = new Map();
    this.turnToThread = new Map();
    this.queues = new Map();
  }

  _resolveBinary() {
    if (this.bin) return this.bin;
    return resolveExecutable('codex', process.env.REMOTO_CODEX_BIN || '');
  }

  async start() {
    if (this.ready && this.proc) return;
    if (this.starting) return this.starting;
    this.starting = this._start();
    try { await this.starting; } finally { this.starting = null; }
  }

  async _start() {
    const bin = this._resolveBinary();
    const proc = spawnSafe(bin, [...this.binPrefixArgs, 'app-server'], {
      cwd: this.cwd,
      stdio: ['pipe', 'pipe', 'pipe'],
      detachedGroup: true
    });
    this.proc = proc;

    proc.on('error', (err) => this._die(err, proc));
    proc.on('exit', (code, signal) => this._die(new Error(`codex app-server encerrou (${code ?? signal})`), proc));
    const stderrDecoder = new StringDecoder('utf8');
    proc.stderr.on('data', (d) => {
      const text = stderrDecoder.write(d);
      if (text) this.emit('diagnostic', text);
    });
    proc.stderr.on('end', () => {
      const rest = stderrDecoder.end();
      if (rest) this.emit('diagnostic', rest);
    });

    const rl = readline.createInterface({ input: proc.stdout });
    rl.on('line', (line) => {
      line = line.trim();
      if (!line) return;
      try { this._onMessage(JSON.parse(line)); }
      catch (err) { this.emit('diagnostic', `JSON inválido do Codex: ${err.message}\n${line}`); }
    });

    await this.request('initialize', {
      clientInfo: { name: 'remoto-ia', title: 'Remoto IA', version: '2.1.0' },
      capabilities: {}
    }, 15000);
    this.notify('initialized', {});
    this.ready = true;
    this.emit('ready');
  }

  _die(err, dyingProc = null) {
    if (dyingProc && this.proc && dyingProc !== this.proc) return;
    this.ready = false;
    this.proc = null;
    this.loadedThreads.clear();
    this.activeTurns.clear();
    this.turnToThread.clear();
    this.pendingApprovals.clear();
    const pending = [...this.pending.values()];
    this.pending.clear();
    for (const p of pending) {
      clearTimeout(p.timer);
      p.reject(err);
    }
    this.emit('offline', err);
  }

  _onMessage(msg) {
    if (Object.prototype.hasOwnProperty.call(msg, 'id') && !msg.method) {
      const p = this.pending.get(msg.id);
      if (!p) return;
      this.pending.delete(msg.id);
      clearTimeout(p.timer);
      if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
      else p.resolve(msg.result);
      return;
    }

    if (msg.method && Object.prototype.hasOwnProperty.call(msg, 'id')) {
      const params = { ...(msg.params || {}) };
      const turnId = params.turnId || params.turn?.id;
      if (!params.threadId && turnId && this.turnToThread.has(turnId)) {
        params.threadId = this.turnToThread.get(turnId);
      }
      const req = {
        agent: 'codex',
        requestId: msg.id,
        method: msg.method,
        params,
        createdAt: new Date().toISOString()
      };
      this.pendingApprovals.set(String(msg.id), req);
      this.emit('serverRequest', req);
      return;
    }

    if (msg.method) {
      const params = { ...(msg.params || {}) };
      const turnId = params.turnId || params.turn?.id;
      if (!params.threadId && turnId && this.turnToThread.has(turnId)) {
        params.threadId = this.turnToThread.get(turnId);
      }
      const event = { agent: 'codex', method: msg.method, params };
      this._trackLifecycle(event);
      this.emit('event', event);
    }
  }

  _trackLifecycle(event) {
    const p = event.params || {};
    const turnId = p.turnId || p.turn?.id;
    const threadId = p.threadId || (turnId ? this.turnToThread.get(turnId) : null);
    if (event.method === 'turn/started' && threadId && turnId) {
      this.activeTurns.set(threadId, turnId);
      this.turnToThread.set(turnId, threadId);
    }
    if (event.method === 'turn/completed' && threadId) {
      this.activeTurns.delete(threadId);
      if (turnId) this.turnToThread.delete(turnId);
      const queue = this.queues.get(threadId) || [];
      const next = queue.shift();
      if (queue.length) this.queues.set(threadId, queue); else this.queues.delete(threadId);
      if (next) {
        this.startTurn(threadId, next.prompt, next.options).catch((err) => this.emit('diagnostic', err.message));
      }
    }
  }

  _write(obj) {
    if (!this.proc?.stdin?.writable) throw new Error('Codex App Server não está conectado.');
    this.proc.stdin.write(`${JSON.stringify(obj)}\n`);
  }

  request(method, params = {}, timeoutMs = 30000) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Timeout em ${method}`));
      }, timeoutMs);
      timer.unref?.();
      this.pending.set(id, { resolve, reject, timer, method });
      try {
        this._write({ jsonrpc: '2.0', id, method, params });
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err);
      }
    });
  }

  notify(method, params = {}) { this._write({ jsonrpc: '2.0', method, params }); }

  async accountRead() { await this.start(); return this.request('account/read', {}); }
  async startDeviceLogin() { await this.start(); return this.request('account/login/start', { type: 'chatgptDeviceCode' }); }

  async listThreads(cursor = null) {
    await this.start();
    return this.request('thread/list', { limit: 50, cursor, sourceKinds: ['cli', 'vscode', 'appServer'] });
  }

  async startThread({ cwd, model, approvalPolicy = 'on-request', sandbox = 'workspace-write' } = {}) {
    await this.start();
    const params = {
      cwd: cwd || this.cwd,
      approvalPolicy: normalizeApprovalPolicy(approvalPolicy),
      sandbox: normalizeSandbox(sandbox),
      serviceName: 'remoto_ia'
    };
    if (model) params.model = model;
    const result = await this.request('thread/start', params);
    const id = result?.thread?.id || result?.data?.thread?.id || result?.threadId || result?.id;
    if (id) this.loadedThreads.add(id);
    return result;
  }

  async resumeThread(threadId, options = {}) {
    await this.start();
    const params = { threadId };
    if (options.cwd) params.cwd = options.cwd;
    if (options.model) params.model = options.model;
    if (options.approvalPolicy) params.approvalPolicy = normalizeApprovalPolicy(options.approvalPolicy);
    if (options.sandbox) params.sandbox = normalizeSandbox(options.sandbox);
    const result = await this.request('thread/resume', params);
    this.loadedThreads.add(threadId);
    return result;
  }

  async ensureThreadLoaded(threadId, options = {}) {
    if (this.loadedThreads.has(threadId)) return;
    await this.resumeThread(threadId, options);
  }

  async peekThread(threadId) {
    await this.start();
    return this.request('thread/read', { threadId, includeTurns: false });
  }

  async readThread(threadId) {
    await this.start();
    try {
      const result = await this.request('thread/read', { threadId, includeTurns: true });
      const turns = result?.thread?.turns || result?.turns;
      if (!this.loadedThreads.has(threadId) && (!Array.isArray(turns) || turns.length === 0)) {
        try {
          return await this.resumeThread(threadId);
        } catch {
          return result;
        }
      }
      return result;
    } catch {
      return this.resumeThread(threadId);
    }
  }

  async startTurn(threadId, prompt, options = {}) {
    await this.start();
    await this.ensureThreadLoaded(threadId, options);

    const params = {
      threadId,
      input: [{ type: 'text', text: prompt }],
      approvalPolicy: normalizeApprovalPolicy(options.approvalPolicy)
    };
    if (options.cwd) params.cwd = options.cwd;
    if (options.model) params.model = options.model;
    if (options.sandboxPolicy) params.sandboxPolicy = options.sandboxPolicy;

    let result;
    try {
      result = await this.request('turn/start', params, 60000);
    } catch (err) {
      if (/not\s*(found|loaded|active)|resume/i.test(err.message)) {
        this.loadedThreads.delete(threadId);
        await this.resumeThread(threadId, options);
        result = await this.request('turn/start', params, 60000);
      } else {
        throw err;
      }
    }

    const turnId = result?.turn?.id || result?.turnId;
    if (turnId) {
      this.activeTurns.set(threadId, turnId);
      this.turnToThread.set(turnId, threadId);
    }
    return result;
  }

  async send(threadId, prompt, mode = 'queue', options = {}) {
    await this.start();
    const activeTurnId = this.activeTurns.get(threadId);
    if (activeTurnId && mode === 'steer') {
      return this.request('turn/steer', {
        threadId,
        input: [{ type: 'text', text: prompt }],
        expectedTurnId: activeTurnId
      });
    }
    if (activeTurnId) {
      const q = this.queues.get(threadId) || [];
      q.push({ prompt, options });
      this.queues.set(threadId, q);
      return { queued: true, position: q.length };
    }
    return this.startTurn(threadId, prompt, options);
  }

  async interrupt(threadId) {
    await this.start();
    const turnId = this.activeTurns.get(threadId);
    if (!turnId) return { interrupted: false, reason: 'no_active_turn' };
    return this.request('turn/interrupt', { threadId, turnId });
  }

  listPendingApprovals(threadId = null) {
    const out = [];
    for (const req of this.pendingApprovals.values()) {
      if (threadId && req.params?.threadId && req.params.threadId !== threadId) continue;
      out.push(req);
    }
    return out;
  }

  respondServerRequest(requestId, result) {
    const key = String(requestId);
    const pending = this.pendingApprovals.get(key);
    this.pendingApprovals.delete(key);
    this._write({ jsonrpc: '2.0', id: pending ? pending.requestId : requestId, result });
    this.emit('event', {
      agent: 'codex',
      method: 'approval/resolved',
      requestId: pending ? pending.requestId : requestId,
      params: {
        threadId: pending?.params?.threadId || null,
        decision: result?.decision || null
      }
    });
  }

  getStatus() {
    return {
      installed: !!this.proc || this.ready,
      ready: this.ready,
      activeTurns: this.activeTurns.size,
      loadedThreads: this.loadedThreads.size
    };
  }

  shutdown() {
    if (this.proc) {
      const proc = this.proc;
      this.proc = null;
      this.ready = false;
      killProcessTree(proc, { signal: 'SIGTERM', forceAfterMs: 1500 });
    }
  }
}

module.exports = {
  CodexAppServer,
  APPROVAL_POLICIES,
  SANDBOX_MODES,
  APPROVAL_DECISIONS,
  normalizeApprovalPolicy,
  normalizeSandbox
};
