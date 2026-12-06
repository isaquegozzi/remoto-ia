'use strict';

const readline = require('readline');

const args = process.argv.slice(2);

if (args.includes('--version')) {
  process.stdout.write('2.1.0 (Mock Claude Code)\n');
  process.exit(0);
}

if (args[0] === 'auth' && args[1] === 'status') {
  process.stdout.write(JSON.stringify({ loggedIn: true, email: 'dev@example.com' }) + '\n');
  process.exit(0);
}

const resumeIdx = args.indexOf('--resume');
const resumedSessionId = resumeIdx >= 0 ? args[resumeIdx + 1] : null;
const sessionId = resumedSessionId || 'sess-mock-claude-001';
const usesStdioControl = args.includes('--permission-prompt-tool') && args.includes('stdio');

function emit(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
let waitingApproval = null;
let promptText = '';
let holdForInterrupt = false;

function finishTurn(finalMessage) {
  emit({
    type: 'stream_event',
    session_id: sessionId,
    event: {
      type: 'content_block_delta',
      delta: { type: 'text_delta', text: finalMessage }
    }
  });
  emit({
    type: 'result',
    session_id: sessionId,
    result: finalMessage
  });
}

rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let msg;
  try { msg = JSON.parse(trimmed); } catch {
    promptText = trimmed;
    finishTurn(`legacy:${promptText}`);
    return;
  }

  if (msg.type === 'user') {
    promptText = typeof msg.message?.content === 'string'
      ? msg.message.content
      : JSON.stringify(msg.message?.content || '');

    if (promptText.includes('TRIGGER_INTERRUPT')) {
      holdForInterrupt = true;
      emit({
        type: 'stream_event',
        session_id: sessionId,
        event: { type: 'content_block_delta', delta: { type: 'text_delta', text: 'working...' } }
      });
      return;
    }

    if (promptText.includes('SPLIT_UTF8')) {
      const sample = 'Atenção 🚀 café 日本語 — revisão';
      const deltaLine = JSON.stringify({
        type: 'stream_event',
        session_id: sessionId,
        event: {
          type: 'content_block_delta',
          delta: { type: 'text_delta', text: sample }
        }
      }) + '\n';
      // Deliberately omit trailing newline on the final result line to exercise flush on close/end.
      const resultLine = JSON.stringify({
        type: 'result',
        session_id: sessionId,
        result: sample
      });
      const buf = Buffer.from(deltaLine + resultLine, 'utf8');
      let offset = 0;
      const step = () => {
        if (offset >= buf.length) {
          process.exit(0);
          return;
        }
        // Write 2-byte slices so 2-, 3-, and 4-byte UTF-8 sequences are split across chunks.
        const end = Math.min(buf.length, offset + 2);
        process.stdout.write(buf.subarray(offset, end));
        offset = end;
        setTimeout(step, 1);
      };
      step();
      return;
    }

    if (usesStdioControl && promptText.startsWith('NEED_APPROVAL_PAYLOAD:')) {
      const cfg = JSON.parse(promptText.slice('NEED_APPROVAL_PAYLOAD:'.length));
      const toolName = cfg.tool_name || 'Edit';
      const reqId = cfg.request_id || `req-custom-${Date.now()}`;
      waitingApproval = { reqId, toolName };
      emit({
        type: 'control_request',
        request_id: reqId,
        request: {
          subtype: 'can_use_tool',
          tool_name: toolName,
          input: cfg.input !== undefined ? cfg.input : {},
          decision_reason: cfg.decision_reason || 'Custom approval test',
          blocked_path: cfg.blocked_path || '',
          permission_suggestions: Array.isArray(cfg.permission_suggestions) ? cfg.permission_suggestions : []
        }
      });
      return;
    }

    if (usesStdioControl && promptText.includes('NEED_APPROVAL')) {
      const toolName = promptText.includes('EDIT_TOOL') ? 'Edit' : 'Bash';
      const reqId = `req-${toolName.toLowerCase()}-1`;
      waitingApproval = { reqId, toolName };
      emit({
        type: 'control_request',
        request_id: reqId,
        request: {
          subtype: 'can_use_tool',
          tool_name: toolName,
          input: toolName === 'Bash' ? { command: 'npm test' } : { file_path: 'app.js' },
          decision_reason: 'Requires user confirmation',
          permission_suggestions: [{ type: 'tool', tool: toolName }]
        }
      });
      return;
    }

    const prefix = resumedSessionId ? `resumed(${resumedSessionId}):` : 'fresh:';
    finishTurn(`${prefix}${promptText}`);
    return;
  }

  if (msg.type === 'control_request' && msg.request?.subtype === 'interrupt') {
    if (holdForInterrupt) {
      process.exit(0);
    }
    return;
  }

  if (msg.type === 'control_response' && waitingApproval) {
    const resp = msg.response?.response || {};
    const reqId = msg.response?.request_id;
    if (reqId !== waitingApproval.reqId) return;
    waitingApproval = null;

    if (resp.behavior === 'allow') {
      const hasPerms = Array.isArray(resp.updatedPermissions) && resp.updatedPermissions.length > 0;
      const permsTag = hasPerms ? `|perms=${JSON.stringify(resp.updatedPermissions)}` : '';
      finishTurn(`approved:${hasPerms ? 'session' : 'once'}:${JSON.stringify(resp.updatedInput || {})}${permsTag}`);
    } else if (resp.interrupt) {
      finishTurn(`cancelled:${resp.message || ''}`);
    } else {
      finishTurn(`denied:${resp.message || ''}`);
    }
  }
});

rl.on('close', () => {
  if (!usesStdioControl && promptText) {
    process.exit(0);
  }
});
