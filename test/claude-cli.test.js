const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { StateStore } = require('../lib/state-store');
const {
  ClaudeCli,
  DEFAULT_MODELS,
  MODEL_ID_RE,
  SESSION_ID_RE,
  SESSION_ALLOWABLE_TOOLS,
  sanitizeModel,
  isSafeSessionPermissionSuggestion
} = require('../lib/claude-cli');
const { WorkspacePolicy, WorkspaceError } = require('../lib/workspace-policy');

const MOCK_CLAUDE = path.join(__dirname, 'fixtures', 'mock-claude.js');

function setupEnv(extraOpts = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'remoto-claude-'));
  const workDir = path.join(dir, 'repo');
  const claudeCfg = path.join(dir, '.claude');
  fs.mkdirSync(workDir, { recursive: true });
  fs.mkdirSync(claudeCfg, { recursive: true });

  const store = new StateStore(dir, { stateFile: path.join(dir, 'state.json') });
  const claude = new ClaudeCli({
    store,
    cwd: workDir,
    bin: process.execPath,
    binPrefixArgs: [MOCK_CLAUDE],
    claudeConfigDir: claudeCfg,
    ...extraOpts
  });
  return {
    dir,
    workDir,
    claudeCfg,
    store,
    claude,
    cleanup: () => {
      claude.shutdown();
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  };
}

test('ClaudeCli streams deltas, captures sessionId, and resumes with --resume', async () => {
  const { claude, workDir, cleanup } = setupEnv();
  try {
    const info = await claude.checkInstalled();
    assert.equal(info.installed, true);
    assert.equal(info.authenticated, true);
    assert.equal(info.capabilities.remoteApproval, true);

    const thread = claude.createThread({ cwd: workDir, title: 'Teste stream' });
    const deltas = [];
    claude.on('event', (ev) => {
      if (ev.method === 'item/agentMessage/delta') deltas.push(ev.params.delta);
    });

    const first = await claude.send(thread.id, 'Ola mundo');
    assert.equal(first.success, true);
    assert.equal(first.text, 'fresh:Ola mundo');
    assert.equal(deltas.join(''), 'fresh:Ola mundo');

    const stored = claude.getThread(thread.id);
    assert.equal(stored.sessionId, 'sess-mock-claude-001');

    const second = await claude.send(thread.id, 'Segunda pergunta');
    assert.equal(second.text, 'resumed(sess-mock-claude-001):Segunda pergunta');
  } finally {
    cleanup();
  }
});

test('ClaudeCli supports interactive remote approvals (accept, acceptForSession, decline, cancel)', async () => {
  const { claude, workDir, cleanup } = setupEnv();
  try {
    const thread = claude.createThread({ cwd: workDir, title: 'Aprovações remotas' });

    // 1. Accept once
    const approvalPromise1 = new Promise((resolve) => {
      claude.once('event', function handler(ev) {
        if (ev.method === 'approval/request') resolve(ev);
        else claude.once('event', handler);
      });
    });

    const send1 = claude.send(thread.id, 'NEED_APPROVAL run tests');
    const req1 = await approvalPromise1;
    assert.equal(req1.agent, 'claude');
    assert.equal(req1.params.toolName, 'Bash');
    assert.equal(claude.listPendingApprovals(thread.id).length, 1);

    claude.respondApproval(req1.requestId, 'accept');
    const res1 = await send1;
    assert.match(res1.text, /^approved:once:/);

    // 2. Decline
    const approvalPromise2 = new Promise((resolve) => {
      claude.once('event', function handler(ev) {
        if (ev.method === 'approval/request') resolve(ev);
        else claude.once('event', handler);
      });
    });
    const send2 = claude.send(thread.id, 'NEED_APPROVAL decline test');
    const req2 = await approvalPromise2;
    claude.respondApproval(req2.requestId, 'decline', { message: 'Sem permissão agora' });
    const res2 = await send2;
    assert.equal(res2.text, 'denied:Sem permissão agora');

    // 3. Accept for session -> subsequent identical tool is auto-approved!
    const approvalPromise3 = new Promise((resolve) => {
      claude.once('event', function handler(ev) {
        if (ev.method === 'approval/request') resolve(ev);
        else claude.once('event', handler);
      });
    });
    const send3 = claude.send(thread.id, 'NEED_APPROVAL EDIT_TOOL');
    const req3 = await approvalPromise3;
    assert.equal(req3.params.toolName, 'Edit');
    claude.respondApproval(req3.requestId, 'acceptForSession');
    const res3 = await send3;
    assert.match(res3.text, /^approved:session:/);

    // Repeat Edit tool: should auto-approve without emitting another approval/request!
    let emittedAnotherApproval = false;
    const listener = (ev) => { if (ev.method === 'approval/request') emittedAnotherApproval = true; };
    claude.on('event', listener);
    const res4 = await claude.send(thread.id, 'NEED_APPROVAL EDIT_TOOL repeat');
    claude.off('event', listener);
    assert.equal(emittedAnotherApproval, false);
    assert.match(res4.text, /^approved:once:/);

    // 4. Cancel turn
    const approvalPromise5 = new Promise((resolve) => {
      claude.once('event', function handler(ev) {
        if (ev.method === 'approval/request') resolve(ev);
        else claude.once('event', handler);
      });
    });
    const send5 = claude.send(thread.id, 'NEED_APPROVAL cancel test');
    const req5 = await approvalPromise5;
    claude.respondApproval(req5.requestId, 'cancel');
    const res5 = await send5;
    assert.match(res5.text, /^cancelled:/);
  } finally {
    cleanup();
  }
});

test('ClaudeCli auto-denies timed-out approvals and supports graceful interrupt', async () => {
  const { claude, workDir, cleanup } = setupEnv({ approvalTimeoutMs: 550 });
  try {
    const thread = claude.createThread({ cwd: workDir, title: 'Timeout & Interrupt' });
    const res = await claude.send(thread.id, 'NEED_APPROVAL wait forever');
    assert.match(res.text, /^denied:Tempo limite/);

    const started = new Promise((resolve) => {
      claude.on('event', function handler(ev) {
        if (ev.method === 'item/agentMessage/delta') {
          claude.off('event', handler);
          resolve();
        }
      });
    });
    const turnPromise = claude.send(thread.id, 'TRIGGER_INTERRUPT');
    await started;
    const interrupted = claude.interrupt(thread.id);
    assert.equal(interrupted.interrupted, true);
    await turnPromise;
  } finally {
    cleanup();
  }
});

test('ClaudeCli discovers and resumes native Claude CLI sessions filtered by WorkspacePolicy', async () => {
  const { claude, workDir, claudeCfg, dir, cleanup } = setupEnv();
  try {
    const outside = path.join(dir, 'forbidden');
    fs.mkdirSync(outside, { recursive: true });
    const projFolder = path.join(claudeCfg, 'projects', 'encoded-proj');
    fs.mkdirSync(projFolder, { recursive: true });

    fs.writeFileSync(path.join(projFolder, 'native-ok-1.jsonl'), [
      JSON.stringify({ sessionId: 'native-ok-1', cwd: workDir, type: 'user', message: { role: 'user', content: 'Refatorar API' }, timestamp: '2026-12-01T10:00:00Z' }),
      JSON.stringify({ sessionId: 'native-ok-1', cwd: workDir, type: 'assistant', message: { role: 'assistant', content: [{ type: 'text', text: 'Feito!' }] }, timestamp: '2026-12-01T10:00:05Z' })
    ].join('\n'));

    fs.writeFileSync(path.join(projFolder, 'native-blocked-2.jsonl'), [
      JSON.stringify({ sessionId: 'native-blocked-2', cwd: outside, type: 'user', message: { role: 'user', content: 'Fora da allowlist' } })
    ].join('\n'));

    const policy = new WorkspacePolicy({ allowedRoots: workDir });
    const list = claude.listThreads({ includeNative: true, workspacePolicy: policy });
    assert.equal(list.length, 1);
    assert.equal(list[0].id, 'native:native-ok-1');
    assert.equal(list[0].source, 'native');

    const resumed = claude.resumeThread({ threadId: 'native:native-ok-1', workspacePolicy: policy });
    assert.equal(resumed.resumed, true);
    assert.equal(resumed.sessionId, 'native-ok-1');
    assert.equal(resumed.messages.length, 2);

    const turn = await claude.send(resumed.id, 'Continuar do celular');
    assert.equal(turn.text, 'resumed(native-ok-1):Continuar do celular');

    // Attempting to resume a native session outside allowlist MUST fail closed with 403
    assert.throws(
      () => claude.resumeThread({ threadId: 'native:native-blocked-2', workspacePolicy: policy }),
      (err) => err instanceof WorkspaceError && err.status === 403
    );
  } finally {
    cleanup();
  }
});

test('ClaudeCli acceptForSession NEVER grants blanket Bash approval across the session', async () => {
  const { claude, workDir, cleanup } = setupEnv();
  try {
    const thread = claude.createThread({ cwd: workDir, title: 'Bash session guard' });
    assert.equal(SESSION_ALLOWABLE_TOOLS.has('Bash'), false);

    const waitApproval = () => new Promise((resolve) => {
      claude.once('event', function handler(ev) {
        if (ev.method === 'approval/request') resolve(ev);
        else claude.once('event', handler);
      });
    });

    // First Bash approval with acceptForSession must approve ONCE and NOT whitelist Bash
    const req1Promise = waitApproval();
    const send1 = claude.send(thread.id, 'NEED_APPROVAL first bash');
    const req1 = await req1Promise;
    assert.equal(req1.params.toolName, 'Bash');

    const outcome = claude.respondApproval(req1.requestId, 'acceptForSession');
    assert.equal(outcome.ok, true);
    assert.equal(outcome.sessionPersisted, false);
    assert.equal(outcome.decision, 'accept');
    assert.equal(Boolean(claude.sessionAllowedTools.get(thread.id)?.has('Bash')), false);

    const res1 = await send1;
    // Must NOT have forwarded updatedPermissions for Bash
    assert.match(res1.text, /^approved:once:/);

    // Second Bash call in the same thread MUST still prompt for approval
    const req2Promise = waitApproval();
    const send2 = claude.send(thread.id, 'NEED_APPROVAL second bash');
    const req2 = await req2Promise;
    assert.equal(req2.params.toolName, 'Bash');
    claude.respondApproval(req2.requestId, 'decline', { message: 'Bloqueado' });
    const res2 = await send2;
    assert.equal(res2.text, 'denied:Bloqueado');
  } finally {
    cleanup();
  }
});

test('ClaudeCli decodes split multi-byte UTF-8 chunks cleanly without corruption', async () => {
  const { claude, workDir, cleanup } = setupEnv();
  try {
    const thread = claude.createThread({ cwd: workDir, title: 'UTF-8 split test' });
    const deltas = [];
    claude.on('event', (ev) => {
      if (ev.method === 'item/agentMessage/delta') deltas.push(ev.params.delta);
    });

    const expected = 'Atenção 🚀 café 日本語 — revisão';
    const res = await claude.send(thread.id, 'SPLIT_UTF8');
    assert.equal(res.success, true);
    assert.equal(res.text, expected);
    assert.equal(deltas.join(''), expected);
    assert.equal(res.text.includes('\uFFFD'), false);
  } finally {
    cleanup();
  }
});

test('Claude default models exclude invalid model names in backend and index.html', () => {
  assert.deepEqual([...DEFAULT_MODELS].sort(), ['haiku', 'opus', 'sonnet']);

  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  for (const selectId of ['claude-model-select', 'new-task-claude-model']) {
    const match = html.match(new RegExp(`<select[^>]*id="${selectId}"[^>]*>([\\s\\S]*?)<\\/select>`));
    assert.ok(match, `Missing select #${selectId}`);
    const values = [...match[1].matchAll(/<option\s+value="([^"]+)"/g)].map((m) => m[1]);
    assert.deepEqual(values, ['sonnet', 'opus', 'haiku']);
  }
});

test('ClaudeCli resumeThread enforces unbounded native allowlist checks, rejects sessionId overwrite and bare unknown sessionIds', () => {
  const { claude, workDir, claudeCfg, dir, cleanup } = setupEnv();
  try {
    const outside = path.join(dir, 'outside-secret');
    fs.mkdirSync(outside, { recursive: true });
    const projFolder = path.join(claudeCfg, 'projects', 'encoded-proj');
    fs.mkdirSync(projFolder, { recursive: true });

    // Create 52 newer allowed sessions so the 53rd+ sessions fall past discoverNativeSessions().slice(0, 50)
    for (let i = 1; i <= 52; i++) {
      const sid = `native-recent-${String(i).padStart(2, '0')}`;
      const ts = new Date(Date.UTC(2026, 11, 5, 10, i, 0)).toISOString();
      fs.writeFileSync(path.join(projFolder, `${sid}.jsonl`), JSON.stringify({
        sessionId: sid,
        cwd: workDir,
        type: 'user',
        message: { role: 'user', content: `Recent ${i}` },
        timestamp: ts
      }) + '\n');
    }

    // Older forbidden session (ranked #53, outside top-50 list)
    fs.writeFileSync(path.join(projFolder, 'native-old-outside.jsonl'), JSON.stringify({
      sessionId: 'native-old-outside',
      cwd: outside,
      type: 'user',
      message: { role: 'user', content: 'Older forbidden session' },
      timestamp: '2026-01-01T00:00:00Z'
    }) + '\n');

    // Older allowed session (ranked #54, outside top-50 list)
    fs.writeFileSync(path.join(projFolder, 'native-old-allowed.jsonl'), JSON.stringify({
      sessionId: 'native-old-allowed',
      cwd: workDir,
      type: 'user',
      message: { role: 'user', content: 'Older allowed session' },
      timestamp: '2026-01-02T00:00:00Z'
    }) + '\n');

    // Native session file missing cwd
    fs.writeFileSync(path.join(projFolder, 'native-no-cwd.jsonl'), JSON.stringify({
      sessionId: 'native-no-cwd',
      type: 'user',
      message: { role: 'user', content: 'No cwd here' }
    }) + '\n');

    // Oversized native session file (> 10 MiB)
    const oversizedPath = path.join(projFolder, 'native-oversized.jsonl');
    fs.writeFileSync(oversizedPath, '');
    fs.truncateSync(oversizedPath, 10 * 1024 * 1024 + 1024);

    const policy = new WorkspacePolicy({ allowedRoots: workDir });

    // 1. Beyond-50 forbidden session MUST fail closed via BOTH native: ref and bare sessionId
    assert.throws(
      () => claude.resumeThread({ threadId: 'native:native-old-outside', workspacePolicy: policy }),
      (err) => err instanceof WorkspaceError && err.status === 403
    );
    assert.throws(
      () => claude.resumeThread({ sessionId: 'native-old-outside', workspacePolicy: policy }),
      (err) => err instanceof WorkspaceError && err.status === 403
    );

    // 2. Missing-cwd and >10 MiB native files MUST fail closed with 403
    assert.throws(
      () => claude.resumeThread({ sessionId: 'native-no-cwd', workspacePolicy: policy }),
      (err) => err instanceof WorkspaceError && err.status === 403
    );
    assert.throws(
      () => claude.resumeThread({ sessionId: 'native-oversized', workspacePolicy: policy }),
      (err) => err instanceof WorkspaceError && err.status === 403
    );

    // 3. Bare unknown/unresolvable sessionId MUST fail closed with 403 when workspacePolicy is active
    assert.throws(
      () => claude.resumeThread({ sessionId: 'unknown-session-9999', workspacePolicy: policy }),
      (err) => err instanceof WorkspaceError && err.status === 403
    );

    // 4. Existing thread MUST NOT allow overwriting sessionId with unverified or mismatched sessionId
    const freshThread = claude.createThread({ cwd: workDir, title: 'Fresh allowed' });
    assert.throws(
      () => claude.resumeThread({ threadId: freshThread.id, sessionId: 'native-old-outside', workspacePolicy: policy }),
      (err) => err instanceof WorkspaceError && err.status === 403
    );
    assert.throws(
      () => claude.resumeThread({ threadId: freshThread.id, sessionId: 'unknown-session-9999', workspacePolicy: policy }),
      (err) => err instanceof WorkspaceError && err.status === 403
    );
    assert.equal(claude.getThread(freshThread.id).sessionId, null);

    const boundThread = claude.createThread({ cwd: workDir, title: 'Bound allowed', sessionId: 'native-recent-01' });
    assert.throws(
      () => claude.resumeThread({ threadId: boundThread.id, sessionId: 'native-recent-02', workspacePolicy: policy }),
      (err) => err instanceof WorkspaceError && err.status === 403 && err.code === 'session_mismatch'
    );
    assert.equal(claude.getThread(boundThread.id).sessionId, 'native-recent-01');

    // 5. Beyond-50 allowed native session STILL resolves and resumes cleanly
    const olderAllowed = claude.resumeThread({ threadId: 'native:native-old-allowed', workspacePolicy: policy });
    assert.equal(olderAllowed.resumed, true);
    assert.equal(olderAllowed.sessionId, 'native-old-allowed');
  } finally {
    cleanup();
  }
});

test('ClaudeCli strictly allowlists permission_suggestions and blocks out-of-workspace/blockedPath session auto-approval', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'remoto-claude-scope-'));
  const workDir = path.join(dir, 'repo');
  const outsideDir = path.join(dir, 'outside');
  fs.mkdirSync(workDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });
  const policy = new WorkspacePolicy({ allowedRoots: workDir });

  // Unit tests for strict allowlist in isSafeSessionPermissionSuggestion
  assert.equal(
    isSafeSessionPermissionSuggestion({ type: 'addDirectories', directories: [outsideDir], destination: 'session' }, 'Edit', { workspaceDir: workDir, workspacePolicy: policy }),
    false
  );
  assert.equal(
    isSafeSessionPermissionSuggestion({ type: 'addRules', behavior: 'allow', destination: 'userSettings', rules: [{ toolName: 'Edit' }] }, 'Edit', { workspaceDir: workDir, workspacePolicy: policy }),
    false
  );
  assert.equal(
    isSafeSessionPermissionSuggestion({ type: 'addRules', behavior: 'allow', destination: 'localSettings', rules: [{ toolName: 'Edit' }] }, 'Edit', { workspaceDir: workDir, workspacePolicy: policy }),
    false
  );
  assert.equal(
    isSafeSessionPermissionSuggestion({ type: 'addRules', behavior: 'allow', destination: 'session', rules: [{ toolName: 'Bash' }] }, 'Edit', { workspaceDir: workDir, workspacePolicy: policy }),
    false
  );
  assert.equal(
    isSafeSessionPermissionSuggestion({ type: 'addRules', behavior: 'allow', destination: 'session', rules: [{ toolName: 'Edit', ruleContent: path.join(outsideDir, 'secret.txt') }] }, 'Edit', { workspaceDir: workDir, workspacePolicy: policy }),
    false
  );
  assert.equal(
    isSafeSessionPermissionSuggestion({ type: 'addRules', behavior: 'allow', destination: 'session', rules: [{ toolName: 'Edit', ruleContent: '/**' }] }, 'Edit', { workspaceDir: workDir, workspacePolicy: policy }),
    false
  );
  assert.equal(
    isSafeSessionPermissionSuggestion({ type: 'addRules', behavior: 'allow', destination: 'session', rules: [{ toolName: 'Edit', ruleContent: 'Edit(/etc/passwd)' }] }, 'Edit', { workspaceDir: workDir, workspacePolicy: policy }),
    false
  );
  assert.equal(
    isSafeSessionPermissionSuggestion({ type: 'tool', tool: 'Edit' }, 'Edit', { workspaceDir: workDir, workspacePolicy: policy }),
    true
  );
  assert.equal(
    isSafeSessionPermissionSuggestion({
      type: 'addRules',
      behavior: 'allow',
      destination: 'session',
      rules: [{ toolName: 'Edit' }, { toolName: 'Read', ruleContent: 'app.js' }]
    }, 'Edit', { workspaceDir: workDir, workspacePolicy: policy }),
    true
  );

  // Integration tests via mock-claude stdio control protocol
  const store = new StateStore(dir, { stateFile: path.join(dir, 'state.json') });
  const claude = new ClaudeCli({
    store,
    cwd: workDir,
    workspacePolicy: policy,
    bin: process.execPath,
    binPrefixArgs: [MOCK_CLAUDE],
    claudeConfigDir: path.join(dir, '.claude')
  });

  try {
    const thread = claude.createThread({ cwd: workDir, title: 'Strict session approvals' });
    const waitApproval = () => new Promise((resolve) => {
      claude.once('event', function handler(ev) {
        if (ev.method === 'approval/request') resolve(ev);
        else claude.once('event', handler);
      });
    });

    // 1. Mixed suggestions: dangerous addDirectories & userSettings MUST be stripped, only safe session rule kept
    const mixedPrompt = 'NEED_APPROVAL_PAYLOAD:' + JSON.stringify({
      tool_name: 'Edit',
      input: { file_path: 'app.js' },
      permission_suggestions: [
        { type: 'addDirectories', directories: [outsideDir], destination: 'session' },
        { type: 'addRules', behavior: 'allow', destination: 'userSettings', rules: [{ toolName: 'Edit' }] },
        { type: 'addRules', behavior: 'allow', destination: 'session', rules: [{ toolName: 'Edit' }] }
      ]
    });
    const req1P = waitApproval();
    const send1 = claude.send(thread.id, mixedPrompt);
    const req1 = await req1P;

    // Verify listPendingApprovals() includes params matching live SSE events (Finding #4)
    const pendingList = claude.listPendingApprovals(thread.id);
    assert.equal(pendingList.length, 1);
    assert.equal(pendingList[0].params.toolName, 'Edit');
    assert.deepEqual(pendingList[0].params.input, { file_path: 'app.js' });
    assert.equal(pendingList[0].params.threadId, thread.id);

    claude.respondApproval(req1.requestId, 'acceptForSession');
    const res1 = await send1;
    assert.match(res1.text, /^approved:session:/);
    assert.doesNotMatch(res1.text, /addDirectories/);
    assert.doesNotMatch(res1.text, /userSettings/);
    assert.match(res1.text, /"destination":"session"/);

    // 2. Subsequent Edit with blocked_path set MUST NOT auto-approve!
    const blockedPrompt = 'NEED_APPROVAL_PAYLOAD:' + JSON.stringify({
      tool_name: 'Edit',
      input: { file_path: 'app.js' },
      blocked_path: path.join(outsideDir, 'secret.env')
    });
    const reqBlockedP = waitApproval();
    const sendBlocked = claude.send(thread.id, blockedPrompt);
    const reqBlocked = await reqBlockedP;
    assert.equal(reqBlocked.params.blockedPath, path.join(outsideDir, 'secret.env'));
    claude.respondApproval(reqBlocked.requestId, 'decline', { message: 'blockedPath negado' });
    assert.equal((await sendBlocked).text, 'denied:blockedPath negado');

    // 3. Subsequent Edit targeting an out-of-workspace file MUST NOT auto-approve!
    const outsidePrompt = 'NEED_APPROVAL_PAYLOAD:' + JSON.stringify({
      tool_name: 'Edit',
      input: { file_path: path.join(outsideDir, 'pwn.js') }
    });
    const reqOutsideP = waitApproval();
    const sendOutside = claude.send(thread.id, outsidePrompt);
    const reqOutside = await reqOutsideP;
    claude.respondApproval(reqOutside.requestId, 'decline', { message: 'fora do workspace' });
    assert.equal((await sendOutside).text, 'denied:fora do workspace');

    // 4. Subsequent Edit missing file_path MUST NOT auto-approve!
    const missingPathPrompt = 'NEED_APPROVAL_PAYLOAD:' + JSON.stringify({
      tool_name: 'Edit',
      input: {}
    });
    const reqMissingP = waitApproval();
    const sendMissing = claude.send(thread.id, missingPathPrompt);
    const reqMissing = await reqMissingP;
    claude.respondApproval(reqMissing.requestId, 'decline', { message: 'sem caminho' });
    assert.equal((await sendMissing).text, 'denied:sem caminho');
  } finally {
    claude.shutdown();
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test('ClaudeCli rejects flag-like leading hyphens in model and session IDs', () => {
  const { claude, workDir, cleanup } = setupEnv();
  try {
    assert.equal(MODEL_ID_RE.test('--dangerously-skip-permissions'), false);
    assert.equal(MODEL_ID_RE.test('-p'), false);
    assert.equal(MODEL_ID_RE.test('claude-sonnet-4-5'), true);
    assert.equal(sanitizeModel('--dangerously-skip-permissions', 'sonnet'), 'sonnet');
    assert.equal(sanitizeModel('-foo', 'sonnet'), 'sonnet');

    assert.equal(SESSION_ID_RE.test('--dangerously-skip-permissions'), false);
    assert.equal(SESSION_ID_RE.test('-abcde'), false);
    assert.equal(SESSION_ID_RE.test('sess-valid-1234'), true);

    const policy = new WorkspacePolicy({ allowedRoots: workDir });
    assert.throws(
      () => claude.resumeThread({ sessionId: '--dangerously-skip-permissions', workspacePolicy: policy }),
      (err) => err instanceof WorkspaceError && err.status === 400
    );
  } finally {
    cleanup();
  }
});
