'use strict';

const readline = require('readline');

const VALID_APPROVAL_POLICIES = new Set(['untrusted', 'on-request', 'never']);
const VALID_SANDBOX_MODES = new Set(['read-only', 'workspace-write', 'danger-full-access']);

const threads = new Map();
const loaded = new Set();
const activeTurns = new Map();
let nextThreadNum = 1;
let nextTurnNum = 1;

// Pre-seeded historical CLI thread (not loaded until thread/resume is called!)
threads.set('thr-history-1', {
  id: 'thr-history-1',
  name: 'Historical CLI Thread',
  cwd: process.cwd(),
  turns: [
    {
      id: 'turn-hist-1',
      items: [
        { type: 'userMessage', text: 'Oi Codex antigo' },
        { type: 'agentMessage', text: 'Olá do histórico!' }
      ]
    }
  ]
});

// Optional extra seeded threads passed by tests via --seed-threads '<json>'
const seedIdx = process.argv.indexOf('--seed-threads');
if (seedIdx >= 0 && process.argv[seedIdx + 1]) {
  try {
    const extra = JSON.parse(process.argv[seedIdx + 1]);
    if (Array.isArray(extra)) {
      for (const item of extra) {
        if (item && item.id) {
          threads.set(item.id, {
            id: item.id,
            name: item.name || item.id,
            cwd: Object.prototype.hasOwnProperty.call(item, 'cwd') ? item.cwd : process.cwd(),
            turns: Array.isArray(item.turns) ? item.turns : []
          });
        }
      }
    }
  } catch {}
}

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

function reply(id, result) {
  send({ jsonrpc: '2.0', id, result });
}

function replyError(id, message) {
  send({ jsonrpc: '2.0', id, error: { code: -32000, message } });
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
const pendingServerRequests = new Map();

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try { msg = JSON.parse(trimmed); } catch { return; }

  // Response from client to a server-initiated approval request
  if (Object.prototype.hasOwnProperty.call(msg, 'id') && !msg.method) {
    const req = pendingServerRequests.get(msg.id);
    if (req) {
      pendingServerRequests.delete(msg.id);
      const decision = msg.result?.decision || 'decline';
      const thr = threads.get(req.threadId);
      const text = `codex-approval:${decision}`;
      if (thr) {
        thr.turns.push({
          id: req.turnId,
          items: [
            { type: 'userMessage', text: req.prompt },
            { type: 'agentMessage', text }
          ]
        });
      }
      send({ jsonrpc: '2.0', method: 'item/agentMessage/delta', params: { threadId: req.threadId, turnId: req.turnId, delta: text } });
      activeTurns.delete(req.threadId);
      send({ jsonrpc: '2.0', method: 'turn/completed', params: { threadId: req.threadId, turnId: req.turnId } });
    }
    return;
  }

  const { id, method, params = {} } = msg;

  if (method === 'initialize') {
    return reply(id, { serverInfo: { name: 'mock-codex', version: '0.174.0' } });
  }
  if (method === 'initialized') return;

  if (method === 'account/read') {
    return reply(id, { account: { email: 'codex@example.com' }, planType: 'plus' });
  }
  if (method === 'account/login/start') {
    return reply(id, { verificationUrl: 'https://auth.openai.com/codex/device', userCode: 'MOCK-1234' });
  }
  if (method === 'thread/list') {
    const data = [...threads.values()].map((t) => ({ id: t.id, name: t.name, cwd: t.cwd }));
    return reply(id, { data });
  }
  if (method === 'thread/start') {
    if (params.approvalPolicy && !VALID_APPROVAL_POLICIES.has(params.approvalPolicy)) {
      return replyError(id, `Invalid approvalPolicy: ${params.approvalPolicy}`);
    }
    if (params.sandbox && !VALID_SANDBOX_MODES.has(params.sandbox)) {
      return replyError(id, `Invalid sandbox: ${params.sandbox}`);
    }
    const tid = `thr-new-${nextThreadNum++}`;
    const thr = {
      id: tid,
      name: params.cwd || tid,
      cwd: params.cwd || process.cwd(),
      approvalPolicy: params.approvalPolicy || 'on-request',
      sandbox: params.sandbox || 'workspace-write',
      turns: []
    };
    threads.set(tid, thr);
    loaded.add(tid);
    return reply(id, { thread: thr });
  }
  if (method === 'thread/resume') {
    const thr = threads.get(params.threadId);
    if (!thr) return replyError(id, 'Thread not found');
    if (params.cwd) thr.cwd = params.cwd;
    loaded.add(thr.id);
    return reply(id, { thread: thr });
  }
  if (method === 'thread/read') {
    const thr = threads.get(params.threadId);
    if (!thr) return replyError(id, 'Thread not found');
    // Mimic real Codex: unloaded thread returns empty turns on thread/read until resumed.
    const out = loaded.has(thr.id) ? thr : { ...thr, turns: [] };
    return reply(id, { thread: out });
  }
  if (method === 'turn/start') {
    const thr = threads.get(params.threadId);
    if (!thr) return replyError(id, 'Thread not found');
    if (!loaded.has(thr.id)) {
      return replyError(id, 'Thread not loaded; call thread/resume first');
    }
    if (params.approvalPolicy && !VALID_APPROVAL_POLICIES.has(params.approvalPolicy)) {
      return replyError(id, `Invalid approvalPolicy: ${params.approvalPolicy}`);
    }
    const turnId = `turn-${nextTurnNum++}`;
    const prompt = params.input?.map((x) => x.text).join('') || '';
    activeTurns.set(thr.id, { turnId, prompt });
    reply(id, { turn: { id: turnId } });
    send({ jsonrpc: '2.0', method: 'turn/started', params: { threadId: thr.id, turnId } });

    if (prompt.includes('NEED_APPROVAL')) {
      const reqId = `codex-req-${nextTurnNum}`;
      pendingServerRequests.set(reqId, { threadId: thr.id, turnId, prompt });
      send({
        jsonrpc: '2.0',
        id: reqId,
        method: 'item/commandExecution/requestApproval',
        params: { threadId: thr.id, turnId, command: 'rm -rf ./dist' }
      });
      return;
    }

    if (prompt.includes('HOLD_TURN')) {
      return;
    }

    const answer = `echo:${prompt}`;
    thr.turns.push({
      id: turnId,
      items: [
        { type: 'userMessage', text: prompt },
        { type: 'agentMessage', text: answer }
      ]
    });
    send({ jsonrpc: '2.0', method: 'item/agentMessage/delta', params: { threadId: thr.id, turnId, delta: answer } });
    activeTurns.delete(thr.id);
    send({ jsonrpc: '2.0', method: 'turn/completed', params: { threadId: thr.id, turnId } });
    return;
  }
  if (method === 'turn/steer') {
    const active = activeTurns.get(params.threadId);
    if (!active || active.turnId !== params.expectedTurnId) {
      return replyError(id, 'No matching active turn');
    }
    const text = params.input?.map((x) => x.text).join('') || '';
    reply(id, { steered: true, turnId: active.turnId });
    send({ jsonrpc: '2.0', method: 'item/agentMessage/delta', params: { threadId: params.threadId, turnId: active.turnId, delta: `steered:${text}` } });
    activeTurns.delete(params.threadId);
    send({ jsonrpc: '2.0', method: 'turn/completed', params: { threadId: params.threadId, turnId: active.turnId } });
    return;
  }
  if (method === 'turn/interrupt') {
    const active = activeTurns.get(params.threadId);
    if (!active) return reply(id, { interrupted: false });
    activeTurns.delete(params.threadId);
    reply(id, { interrupted: true });
    send({ jsonrpc: '2.0', method: 'turn/completed', params: { threadId: params.threadId, turnId: active.turnId } });
    return;
  }

  replyError(id, `Unknown method: ${method}`);
});
