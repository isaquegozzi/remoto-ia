const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const { CodexAppServer } = require('../lib/codex-app-server');

const MOCK_CODEX = path.join(__dirname, 'fixtures', 'mock-codex.js');

test('CodexAppServer uses valid v2 enums, auto-resumes unloaded threads, steers, and handles approvals', async () => {
  const codex = new CodexAppServer({
    cwd: process.cwd(),
    bin: process.execPath,
    binPrefixArgs: [MOCK_CODEX]
  });

  try {
    await codex.start();
    const account = await codex.accountRead();
    assert.equal(account.planType, 'plus');

    // Start new thread with default v2 approvalPolicy ('on-request') and sandbox ('workspace-write')
    const started = await codex.startThread({ cwd: process.cwd() });
    assert.equal(started.thread.approvalPolicy, 'on-request');
    assert.equal(started.thread.sandbox, 'workspace-write');

    // Historical thread isn't loaded yet -> readThread falls back to thread/resume and returns turns!
    const readHist = await codex.readThread('thr-history-1');
    assert.equal(readHist.thread.turns.length, 1);
    assert.equal(codex.loadedThreads.has('thr-history-1'), true);

    // Simulate restart forgetting loadedThreads and verify send() auto-resumes before turn/start!
    codex.loadedThreads.clear();
    const completed = new Promise((resolve) => {
      codex.on('event', function handler(ev) {
        if (ev.method === 'turn/completed' && ev.params.threadId === 'thr-history-1') {
          codex.off('event', handler);
          resolve();
        }
      });
    });
    await codex.send('thr-history-1', 'Continuar tarefa antiga');
    await completed;
    assert.equal(codex.loadedThreads.has('thr-history-1'), true);

    // Approval flow
    const approvalReq = new Promise((resolve) => codex.once('serverRequest', resolve));
    const approvalDone = new Promise((resolve) => {
      const deltas = [];
      codex.on('event', function handler(ev) {
        if (ev.method === 'item/agentMessage/delta') deltas.push(ev.params.delta);
        if (ev.method === 'turn/completed') {
          codex.off('event', handler);
          resolve(deltas.join(''));
        }
      });
    });

    await codex.send(started.thread.id, 'NEED_APPROVAL');
    const req = await approvalReq;
    assert.equal(codex.listPendingApprovals(started.thread.id).length, 1);
    codex.respondServerRequest(req.requestId, { decision: 'acceptForSession' });
    const output = await approvalDone;
    assert.equal(output, 'codex-approval:acceptForSession');
    assert.equal(codex.listPendingApprovals(started.thread.id).length, 0);

    // Steer an active turn
    await codex.send(started.thread.id, 'HOLD_TURN');
    const steered = await codex.send(started.thread.id, 'Ajuste rápido', 'steer');
    assert.equal(steered.steered, true);
  } finally {
    codex.shutdown();
  }
});
