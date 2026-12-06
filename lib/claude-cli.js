const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { EventEmitter } = require('events');
const { StringDecoder } = require('string_decoder');
const { resolveExecutable, spawnSafe, killProcessTree } = require('./process-utils');
const { WorkspaceError, expandHome, isPathWithinRoot } = require('./workspace-policy');

const DEFAULT_MODELS = new Set(['sonnet', 'opus', 'haiku']);
const MODEL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$/;
const SESSION_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{3,127}$/;
const PERMISSION_MODES = new Set(['default', 'acceptEdits', 'plan']);
const APPROVAL_DECISIONS = new Set(['accept', 'acceptForSession', 'decline', 'cancel']);
// Only non-shell, workspace-scoped file/search tools may be remembered for the session.
// Arbitrary command execution tools such as Bash MUST always require per-call approval.
const SESSION_ALLOWABLE_TOOLS = new Set([
  'Read',
  'Glob',
  'Grep',
  'LS',
  'Edit',
  'MultiEdit',
  'Write',
  'NotebookEdit',
  'TodoRead',
  'TodoWrite'
]);
const FILE_PATH_REQUIRED_TOOLS = new Set([
  'Read',
  'Edit',
  'MultiEdit',
  'Write',
  'NotebookEdit'
]);
const ALLOWED_TOOL_SUGGESTION_KEYS = new Set(['type', 'tool', 'destination']);
const ALLOWED_ADD_RULES_KEYS = new Set(['type', 'behavior', 'destination', 'rules']);
const ALLOWED_RULE_KEYS = new Set(['toolName', 'ruleContent']);

function resolveRealPathWithAncestors(candidatePath) {
  const resolved = path.resolve(candidatePath);
  const trailingSegments = [];
  let current = resolved;
  while (true) {
    try {
      const realAncestor = fs.realpathSync(current);
      return trailingSegments.length
        ? path.join(realAncestor, ...trailingSegments.reverse())
        : realAncestor;
    } catch {
      const parent = path.dirname(current);
      if (parent === current) return null;
      trailingSegments.push(path.basename(current));
      current = parent;
    }
  }
}

function isTargetPathWithinWorkspace(rawTargetPath, workspaceDir, workspacePolicy = null) {
  if (typeof rawTargetPath !== 'string' || !rawTargetPath.trim() || rawTargetPath.includes('\0')) {
    return false;
  }
  if (typeof workspaceDir !== 'string' || !workspaceDir.trim()) {
    return false;
  }
  let realWorkspace;
  try {
    realWorkspace = fs.realpathSync(path.resolve(expandHome(workspaceDir)));
  } catch {
    return false;
  }
  if (workspacePolicy && !workspacePolicy.findContainingRoot(realWorkspace)) {
    return false;
  }

  const expanded = expandHome(rawTargetPath);
  const candidate = path.isAbsolute(expanded)
    ? path.resolve(expanded)
    : path.resolve(realWorkspace, expanded);
  const realTarget = resolveRealPathWithAncestors(candidate);
  if (!realTarget) return false;
  if (!isPathWithinRoot(realTarget, realWorkspace)) return false;
  if (workspacePolicy && !workspacePolicy.findContainingRoot(realTarget)) return false;
  return true;
}

function isSafeRuleContent(ruleContent, workspaceDir, workspacePolicy = null) {
  if (ruleContent === undefined || ruleContent === null || ruleContent === '') return true;
  if (typeof ruleContent !== 'string') return false;
  const trimmed = ruleContent.trim();
  if (!trimmed) return true;
  // Reject wildcards, globs, DSL wrappers (e.g. "Edit(/etc/passwd)"), schemes, UNC/double-slash, and traversal.
  if (/[\0*?[\]{}~()<>|;&$`"'!]/.test(trimmed)) return false;
  if (/^(\/\/|\\\\|[A-Za-z][A-Za-z0-9+.-]*:\/\/)/.test(trimmed)) return false;
  if (/(^|[\\/])\.\.([\\/]|$)/.test(trimmed)) return false;
  if (!workspaceDir) return false;
  return isTargetPathWithinWorkspace(trimmed, workspaceDir, workspacePolicy);
}

function isSafeSessionPermissionSuggestion(suggestion, toolName, { workspaceDir = null, workspacePolicy = null } = {}) {
  if (!suggestion || typeof suggestion !== 'object' || Array.isArray(suggestion)) return false;
  if (!SESSION_ALLOWABLE_TOOLS.has(toolName)) return false;

  // Reject any destination other than 'session' when specified, and always reject addDirectories.
  if (suggestion.destination !== undefined && suggestion.destination !== 'session') return false;
  if (suggestion.type === 'addDirectories' || suggestion.directories !== undefined) return false;

  if (suggestion.type === 'tool') {
    for (const key of Object.keys(suggestion)) {
      if (!ALLOWED_TOOL_SUGGESTION_KEYS.has(key)) return false;
    }
    return typeof suggestion.tool === 'string'
      && suggestion.tool === toolName
      && SESSION_ALLOWABLE_TOOLS.has(suggestion.tool);
  }

  if (suggestion.type === 'addRules') {
    for (const key of Object.keys(suggestion)) {
      if (!ALLOWED_ADD_RULES_KEYS.has(key)) return false;
    }
    if (suggestion.behavior !== 'allow') return false;
    if (suggestion.destination !== 'session') return false;
    if (!Array.isArray(suggestion.rules) || suggestion.rules.length === 0) return false;

    for (const rule of suggestion.rules) {
      if (!rule || typeof rule !== 'object' || Array.isArray(rule)) return false;
      for (const key of Object.keys(rule)) {
        if (!ALLOWED_RULE_KEYS.has(key)) return false;
      }
      if (typeof rule.toolName !== 'string' || !SESSION_ALLOWABLE_TOOLS.has(rule.toolName)) {
        return false;
      }
      if (!isSafeRuleContent(rule.ruleContent, workspaceDir, workspacePolicy)) {
        return false;
      }
    }
    return true;
  }

  return false;
}

function extractToolInputPaths(input) {
  const paths = [];
  if (!input || typeof input !== 'object') return paths;
  for (const key of ['file_path', 'path', 'notebook_path']) {
    if (Object.prototype.hasOwnProperty.call(input, key) && input[key] !== undefined && input[key] !== null) {
      paths.push(input[key]);
    }
  }
  if (Array.isArray(input.edits)) {
    for (const item of input.edits) {
      if (item && typeof item === 'object') {
        for (const key of ['file_path', 'path']) {
          if (Object.prototype.hasOwnProperty.call(item, key) && item[key] !== undefined && item[key] !== null) {
            paths.push(item[key]);
          }
        }
      }
    }
  }
  return paths;
}

function canAutoApproveToolInput(toolName, input, blockedPath, workspaceDir, workspacePolicy = null) {
  if (!SESSION_ALLOWABLE_TOOLS.has(toolName)) return false;
  if (typeof blockedPath === 'string' && blockedPath.trim().length > 0) return false;
  if (typeof workspaceDir !== 'string' || !workspaceDir.trim()) return false;

  let realWorkspace;
  try {
    realWorkspace = fs.realpathSync(path.resolve(expandHome(workspaceDir)));
  } catch {
    return false;
  }
  if (workspacePolicy && !workspacePolicy.findContainingRoot(realWorkspace)) return false;

  const targetPaths = extractToolInputPaths(input);
  if (FILE_PATH_REQUIRED_TOOLS.has(toolName) && targetPaths.length === 0) {
    return false;
  }
  for (const targetPath of targetPaths) {
    if (!isTargetPathWithinWorkspace(targetPath, realWorkspace, workspacePolicy)) {
      return false;
    }
  }

  // For search tools (Glob/Grep/LS) with no explicit path, reject absolute or parent-traversing patterns.
  if (typeof input?.pattern === 'string') {
    const pat = input.pattern.trim();
    if (path.isAbsolute(pat) || /^[A-Za-z]:[\\/]/.test(pat) || /(^|[\\/])\.\.([\\/]|$)/.test(pat) || pat.startsWith('~')) {
      return false;
    }
  }

  return true;
}

function sanitizeModel(model, fallback = 'sonnet') {
  if (typeof model === 'string') {
    const trimmed = model.trim();
    if (DEFAULT_MODELS.has(trimmed) || MODEL_ID_RE.test(trimmed)) return trimmed;
  }
  return fallback;
}

function sanitizePermissionMode(mode, fallback = 'default') {
  if (typeof mode === 'string' && PERMISSION_MODES.has(mode.trim())) {
    return mode.trim();
  }
  return fallback;
}

function extractTextFromContent(content) {
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content
      .map((block) => {
        if (typeof block === 'string') return block;
        if (block?.type === 'text' && typeof block.text === 'string') return block.text;
        return '';
      })
      .filter(Boolean)
      .join('\n');
  }
  return '';
}

function parseNativeSessionFile(filePath) {
  let raw;
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile() || stat.size === 0 || stat.size > 10 * 1024 * 1024) return null;
    raw = fs.readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }

  let sessionId = path.basename(filePath, '.jsonl');
  let cwd = null;
  let title = null;
  let createdAt = null;
  let updatedAt = null;
  const messages = [];

  for (const line of raw.split(/\r?\n/)) {
    if (!line.trim()) continue;
    let obj;
    try { obj = JSON.parse(line); } catch { continue; }
    if (!obj || typeof obj !== 'object') continue;

    if (typeof obj.sessionId === 'string' && SESSION_ID_RE.test(obj.sessionId)) {
      sessionId = obj.sessionId;
    }
    if (!cwd && typeof obj.cwd === 'string' && obj.cwd.trim()) {
      cwd = obj.cwd.trim();
    }
    const ts = typeof obj.timestamp === 'string' ? obj.timestamp : null;
    if (ts) {
      if (!createdAt) createdAt = ts;
      updatedAt = ts;
    }

    if (obj.type === 'user' && obj.message) {
      const text = extractTextFromContent(obj.message.content ?? obj.message);
      if (text && !obj.isMeta) {
        if (!title) title = text.replace(/\s+/g, ' ').trim().slice(0, 72);
        messages.push({ role: 'user', content: text, at: ts || new Date().toISOString() });
      }
    } else if (obj.type === 'assistant' && obj.message) {
      const text = extractTextFromContent(obj.message.content ?? obj.message);
      if (text) {
        messages.push({ role: 'assistant', content: text, at: ts || new Date().toISOString() });
      }
    }
  }

  if (!cwd || !SESSION_ID_RE.test(sessionId)) return null;

  let mtimeIso;
  try { mtimeIso = fs.statSync(filePath).mtime.toISOString(); } catch { mtimeIso = new Date().toISOString(); }

  return {
    sessionId,
    cwd,
    title: title || `Sessão Claude ${sessionId.slice(0, 8)}`,
    createdAt: createdAt || mtimeIso,
    updatedAt: updatedAt || mtimeIso,
    messages: messages.slice(-100),
    source: 'native'
  };
}

class ClaudeCli extends EventEmitter {
  constructor({
    store,
    cwd = process.cwd(),
    workspacePolicy = null,
    bin = null,
    binPrefixArgs = [],
    approvalMode = null,
    approvalTimeoutMs = Number(process.env.REMOTO_APPROVAL_TIMEOUT_MS || 300_000),
    claudeConfigDir = null,
    checkTimeoutMs = 8_000
  }) {
    super();
    this.store = store;
    this.cwd = cwd;
    this.workspacePolicy = workspacePolicy;
    this.bin = bin;
    this.binPrefixArgs = Array.isArray(binPrefixArgs) ? binPrefixArgs : [];
    const envApprovalMode = (process.env.REMOTO_CLAUDE_APPROVAL_MODE || 'stdio').trim().toLowerCase();
    this.approvalMode = approvalMode || (envApprovalMode === 'off' ? 'off' : 'stdio');
    this.approvalTimeoutMs = Math.max(500, Number(approvalTimeoutMs) || 300_000);
    this.claudeConfigDir = claudeConfigDir || process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), '.claude');
    this.checkTimeoutMs = Math.max(1000, Number(checkTimeoutMs) || 8_000);

    this.running = new Map(); // threadId -> { proc, ctx }
    this.pendingApprovals = new Map(); // requestId -> pending record
    this.sessionAllowedTools = new Map(); // threadId -> Set<toolName>
  }

  _resolveBinary() {
    if (this.bin) return this.bin;
    return resolveExecutable('claude', process.env.REMOTO_CLAUDE_BIN || '');
  }

  _runQuickCheck(args) {
    return new Promise((resolve) => {
      const bin = this._resolveBinary();
      let proc;
      try {
        proc = spawnSafe(bin, [...this.binPrefixArgs, ...args], {
          cwd: this.cwd,
          stdio: ['ignore', 'pipe', 'pipe'],
          detachedGroup: true
        });
      } catch (err) {
        return resolve({ code: -1, out: '', error: err.message });
      }

      const stdoutDecoder = new StringDecoder('utf8');
      const stderrDecoder = new StringDecoder('utf8');
      let out = '';
      let done = false;
      const finish = (result) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve(result);
      };

      const timer = setTimeout(() => {
        killProcessTree(proc, { signal: 'SIGTERM', forceAfterMs: 1000 });
        out += stdoutDecoder.end() + stderrDecoder.end();
        finish({ code: -1, out: out.trim(), timedOut: true });
      }, this.checkTimeoutMs);
      timer.unref?.();

      proc.stdout.on('data', (d) => { out += stdoutDecoder.write(d); });
      proc.stderr.on('data', (d) => { out += stderrDecoder.write(d); });
      proc.on('error', (err) => finish({ code: -1, out: '', error: err.message }));
      proc.on('close', (code) => {
        out += stdoutDecoder.end() + stderrDecoder.end();
        finish({ code: code ?? -1, out: out.trim() });
      });
    });
  }

  async checkInstalled() {
    const version = await this._runQuickCheck(['--version']);
    if (version.code !== 0) {
      return {
        installed: false,
        authenticated: false,
        approvalProtocol: this.approvalMode,
        error: version.timedOut ? 'Timeout ao verificar Claude CLI.' : 'Claude Code CLI não encontrado no PATH.'
      };
    }

    const auth = await this._runQuickCheck(['auth', 'status']);
    let authData = null;
    try { authData = JSON.parse(auth.out); } catch {}
    const authenticated = authData && typeof authData.loggedIn === 'boolean'
      ? authData.loggedIn
      : auth.code === 0;

    return {
      installed: true,
      version: version.out || null,
      authenticated,
      auth: authData,
      approvalProtocol: this.approvalMode,
      capabilities: {
        remoteApproval: this.approvalMode === 'stdio',
        resume: true,
        nativeSessionDiscovery: true
      }
    };
  }

  discoverNativeSessions(workspacePolicy = null) {
    const projectsDir = path.join(this.claudeConfigDir, 'projects');
    if (!fs.existsSync(projectsDir)) return [];

    const existingBySession = new Map();
    for (const thread of Object.values(this.store.claudeThreads)) {
      if (thread?.sessionId) existingBySession.set(thread.sessionId, thread);
    }

    const results = [];
    let projectFolders = [];
    try {
      projectFolders = fs.readdirSync(projectsDir, { withFileTypes: true });
    } catch {
      return [];
    }

    for (const dirEnt of projectFolders) {
      if (!dirEnt.isDirectory()) continue;
      const folderPath = path.join(projectsDir, dirEnt.name);
      let files = [];
      try {
        files = fs.readdirSync(folderPath, { withFileTypes: true });
      } catch {
        continue;
      }

      for (const fileEnt of files) {
        if (!fileEnt.isFile() || !fileEnt.name.endsWith('.jsonl')) continue;
        const parsed = parseNativeSessionFile(path.join(folderPath, fileEnt.name));
        if (!parsed) continue;
        if (workspacePolicy && !workspacePolicy.isAllowed(parsed.cwd)) continue;
        if (existingBySession.has(parsed.sessionId)) continue;

        results.push({
          id: `native:${parsed.sessionId}`,
          sessionId: parsed.sessionId,
          title: parsed.title,
          cwd: parsed.cwd,
          model: 'sonnet',
          permissionMode: 'default',
          status: 'resumable',
          source: 'native',
          createdAt: parsed.createdAt,
          updatedAt: parsed.updatedAt,
          messageCount: parsed.messages.length,
          messages: parsed.messages
        });
      }
    }

    results.sort((a, b) => (b.updatedAt || '').localeCompare(a.updatedAt || ''));
    return results.slice(0, 50);
  }

  resolveNativeSessionById(targetSessionId) {
    if (typeof targetSessionId !== 'string' || !SESSION_ID_RE.test(targetSessionId)) {
      return { found: false, session: null, error: 'invalid_session_id' };
    }
    const projectsDir = path.join(this.claudeConfigDir, 'projects');
    if (!fs.existsSync(projectsDir)) {
      return { found: false, session: null, error: null };
    }

    let projectFolders = [];
    try {
      projectFolders = fs.readdirSync(projectsDir, { withFileTypes: true });
    } catch {
      return { found: false, session: null, error: 'projects_unreadable' };
    }

    const expectedFileName = `${targetSessionId}.jsonl`;
    for (const dirEnt of projectFolders) {
      if (!dirEnt.isDirectory()) continue;
      const folderPath = path.join(projectsDir, dirEnt.name);
      let files = [];
      try {
        files = fs.readdirSync(folderPath, { withFileTypes: true });
      } catch {
        continue;
      }

      for (const fileEnt of files) {
        if (!fileEnt.name.endsWith('.jsonl')) continue;
        const filePath = path.join(folderPath, fileEnt.name);
        const filenameMatches = fileEnt.name === expectedFileName;

        if (filenameMatches) {
          let stat;
          try {
            stat = fs.statSync(filePath);
          } catch {
            return { found: true, session: null, filePath, error: 'session_file_unreadable' };
          }
          if (!stat.isFile() || stat.size === 0 || stat.size > 10 * 1024 * 1024) {
            return { found: true, session: null, filePath, error: 'session_file_invalid_size' };
          }
          const parsed = parseNativeSessionFile(filePath);
          if (!parsed || !parsed.cwd) {
            return { found: true, session: null, filePath, error: 'session_missing_cwd' };
          }
          return { found: true, session: parsed, filePath, error: null };
        }

        if (!fileEnt.isFile()) continue;
        const parsed = parseNativeSessionFile(filePath);
        if (parsed && parsed.sessionId === targetSessionId) {
          return { found: true, session: parsed, filePath, error: null };
        }
      }
    }

    return { found: false, session: null, error: null };
  }

  _assertNativeSessionAllowed(rawSessionId, workspacePolicy) {
    const resolved = this.resolveNativeSessionById(rawSessionId);
    if (resolved.error === 'projects_unreadable' && workspacePolicy) {
      throw new WorkspaceError(
        'Não foi possível validar o diretório da sessão nativa Claude; acesso negado.',
        403,
        'unresolvable_workspace'
      );
    }
    if (resolved.found) {
      if (resolved.error || !resolved.session?.cwd) {
        throw new WorkspaceError(
          'Arquivo de sessão nativa Claude ilegível, muito grande ou sem cwd válido; acesso bloqueado por segurança.',
          403,
          'unresolvable_workspace'
        );
      }
      if (workspacePolicy && !workspacePolicy.isAllowed(resolved.session.cwd)) {
        throw new WorkspaceError(
          'Esta sessão nativa Claude pertence a um diretório fora de REMOTO_ALLOWED_ROOTS.',
          403,
          'outside_allowlist'
        );
      }
    }
    return resolved;
  }

  listThreads({ includeNative = false, workspacePolicy = null } = {}) {
    const stored = Object.values(this.store.claudeThreads)
      .filter((t) => !workspacePolicy || workspacePolicy.isAllowed(t?.cwd))
      .map((t) => ({
        ...t,
        source: t.source || 'remoto',
        pendingApprovals: this.listPendingApprovals(t.id)
      }));

    if (!includeNative) {
      return stored.sort((a, b) => (b.updatedAt || '').localeCompare(a.updatedAt || ''));
    }

    const native = this.discoverNativeSessions(workspacePolicy).map(({ messages, ...summary }) => ({
      ...summary,
      pendingApprovals: []
    }));

    return [...stored, ...native].sort((a, b) => (b.updatedAt || '').localeCompare(a.updatedAt || ''));
  }

  createThread({ cwd, title, model, permissionMode = 'default', sessionId = null, messages = [], source = 'remoto' }) {
    const id = `claude-${crypto.randomUUID()}`;
    const validSessionId = typeof sessionId === 'string' && SESSION_ID_RE.test(sessionId.trim())
      ? sessionId.trim()
      : null;
    const now = new Date().toISOString();
    const thread = {
      id,
      title: (title || 'Nova tarefa Claude').trim(),
      cwd: cwd || this.cwd,
      model: sanitizeModel(model, 'sonnet'),
      permissionMode: sanitizePermissionMode(permissionMode, 'default'),
      sessionId: validSessionId,
      status: 'idle',
      source,
      createdAt: now,
      updatedAt: now,
      messages: Array.isArray(messages) ? messages : []
    };
    this.store.setClaudeThread(id, thread);
    return thread;
  }

  getThread(id) {
    const stored = this.store.claudeThreads[id];
    if (!stored) return null;
    return {
      ...stored,
      pendingApprovals: this.listPendingApprovals(id)
    };
  }

  resumeThread({ threadId = null, sessionId = null, cwd = null, title = null, model = null, permissionMode = null, workspacePolicy = null } = {}) {
    const effectivePolicy = workspacePolicy || this.workspacePolicy || null;
    const normalizedSessionArg = typeof sessionId === 'string' && sessionId.trim() ? sessionId.trim() : null;
    if (sessionId !== null && sessionId !== undefined && normalizedSessionArg !== null && !SESSION_ID_RE.test(normalizedSessionArg)) {
      throw new WorkspaceError('sessionId inválido para retomada no Claude Code.', 400, 'invalid_session_id');
    }

    if (threadId && !String(threadId).startsWith('native:')) {
      const existing = this.store.claudeThreads[threadId];
      if (!existing) throw new Error('Sessão Claude não encontrada.');
      if (effectivePolicy) {
        if (!existing.cwd || !effectivePolicy.isAllowed(existing.cwd)) {
          throw new WorkspaceError('Esta sessão Claude pertence a um diretório fora de REMOTO_ALLOWED_ROOTS.', 403, 'outside_allowlist');
        }
        if (cwd) {
          effectivePolicy.assertAllowedDirectory(cwd);
        }
        if (existing.sessionId) {
          this._assertNativeSessionAllowed(existing.sessionId, effectivePolicy);
        }
        if (normalizedSessionArg) {
          if (existing.sessionId && normalizedSessionArg !== existing.sessionId) {
            throw new WorkspaceError('Não é permitido sobrescrever o sessionId de uma thread Claude existente.', 403, 'session_mismatch');
          }
          if (!existing.sessionId) {
            const matchedStored = Object.values(this.store.claudeThreads).find((t) => t?.sessionId === normalizedSessionArg);
            if (matchedStored) {
              if (!matchedStored.cwd || !effectivePolicy.isAllowed(matchedStored.cwd)) {
                throw new WorkspaceError('Esta sessão Claude pertence a um diretório fora de REMOTO_ALLOWED_ROOTS.', 403, 'outside_allowlist');
              }
            }
            const resolvedNative = this._assertNativeSessionAllowed(normalizedSessionArg, effectivePolicy);
            if (!matchedStored && !resolvedNative.found) {
              throw new WorkspaceError('sessionId não pôde ser verificado dentro de REMOTO_ALLOWED_ROOTS.', 403, 'unresolvable_workspace');
            }
          }
        }
      }
      const patch = {
        updatedAt: new Date().toISOString()
      };
      if (!this.running.has(threadId) && existing.status !== 'idle') {
        patch.status = 'idle';
      }
      if (cwd) patch.cwd = cwd;
      if (model) patch.model = sanitizeModel(model, existing.model || 'sonnet');
      if (permissionMode) patch.permissionMode = sanitizePermissionMode(permissionMode, existing.permissionMode || 'default');
      if (normalizedSessionArg && !existing.sessionId) patch.sessionId = normalizedSessionArg;
      const updated = this.store.setClaudeThread(threadId, patch);
      return { ...updated, pendingApprovals: this.listPendingApprovals(threadId), resumed: true };
    }

    const isNativeRef = typeof threadId === 'string' && threadId.startsWith('native:');
    const nativeId = isNativeRef ? threadId.slice('native:'.length).trim() : null;
    if (isNativeRef && normalizedSessionArg && nativeId !== normalizedSessionArg) {
      throw new WorkspaceError('threadId nativo e sessionId informados são incompatíveis.', 403, 'session_mismatch');
    }
    const rawSessionId = nativeId || normalizedSessionArg;
    if (!rawSessionId || !SESSION_ID_RE.test(rawSessionId)) {
      throw new WorkspaceError('sessionId inválido para retomada no Claude Code.', 400, 'invalid_session_id');
    }

    // Reuse an already-imported thread if one exists for this sessionId.
    const existingBySession = Object.values(this.store.claudeThreads).find((t) => t.sessionId === rawSessionId);
    if (existingBySession) {
      return this.resumeThread({
        threadId: existingBySession.id,
        cwd,
        model,
        permissionMode,
        workspacePolicy: effectivePolicy
      });
    }

    const resolvedNative = this._assertNativeSessionAllowed(rawSessionId, effectivePolicy);
    if (!resolvedNative.found && (isNativeRef || effectivePolicy)) {
      throw new WorkspaceError('Sessão Claude não encontrada na allowlist configurada (REMOTO_ALLOWED_ROOTS).', 403, 'unresolvable_workspace');
    }

    const native = resolvedNative.session || null;
    const resolvedCwd = cwd || native?.cwd || this.cwd;
    if (effectivePolicy) {
      effectivePolicy.assertAllowedDirectory(resolvedCwd);
    }

    const created = this.createThread({
      cwd: resolvedCwd,
      title: title || native?.title || `Sessão Claude ${rawSessionId.slice(0, 8)}`,
      model: model || 'sonnet',
      permissionMode: permissionMode || 'default',
      sessionId: rawSessionId,
      messages: native?.messages || [],
      source: native ? 'native-imported' : 'resumed'
    });
    return { ...created, pendingApprovals: [], resumed: true };
  }

  listPendingApprovals(threadId = null) {
    const list = [];
    for (const item of this.pendingApprovals.values()) {
      if (threadId && item.threadId !== threadId) continue;
      list.push({
        agent: 'claude',
        method: 'approval/request',
        requestId: item.requestId,
        threadId: item.threadId,
        approvalMethod: `claude/${item.toolName}`,
        toolName: item.toolName,
        input: item.input,
        reason: item.reason,
        blockedPath: item.blockedPath,
        params: {
          threadId: item.threadId,
          toolName: item.toolName,
          input: item.input,
          reason: item.reason,
          blockedPath: item.blockedPath
        },
        createdAt: new Date(item.createdAt).toISOString()
      });
    }
    return list;
  }

  _writeStdinJson(proc, payload) {
    if (!proc?.stdin || proc.stdin.destroyed || !proc.stdin.writable) return false;
    try {
      proc.stdin.write(`${JSON.stringify(payload)}\n`);
      return true;
    } catch {
      return false;
    }
  }

  _sendControlResponse(proc, requestId, responsePayload) {
    return this._writeStdinJson(proc, {
      type: 'control_response',
      response: {
        subtype: 'success',
        request_id: requestId,
        response: responsePayload
      }
    });
  }

  _sendControlError(proc, requestId, message) {
    return this._writeStdinJson(proc, {
      type: 'control_response',
      response: {
        subtype: 'error',
        request_id: requestId,
        error: message
      }
    });
  }

  respondApproval(requestId, decision, { message = null, updatedInput = null } = {}) {
    const key = String(requestId || '');
    const pending = this.pendingApprovals.get(key);
    if (!pending) {
      throw new Error('Solicitação de aprovação Claude não encontrada ou já respondida.');
    }

    const normalizedDecision = APPROVAL_DECISIONS.has(decision) ? decision : 'decline';
    clearTimeout(pending.timer);
    this.pendingApprovals.delete(key);

    let responseBody;
    let effectiveDecision = normalizedDecision;
    let sessionPersisted = false;
    if (normalizedDecision === 'accept' || normalizedDecision === 'acceptForSession') {
      responseBody = {
        behavior: 'allow',
        updatedInput: updatedInput && typeof updatedInput === 'object' ? updatedInput : (pending.input || {})
      };
      if (normalizedDecision === 'acceptForSession') {
        const pendingThread = this.store.claudeThreads[pending.threadId];
        const workspaceDir = pendingThread?.cwd || this.cwd;
        const canPersistTool = SESSION_ALLOWABLE_TOOLS.has(pending.toolName)
          && !(typeof pending.blockedPath === 'string' && pending.blockedPath.trim().length > 0);
        if (canPersistTool) {
          if (!this.sessionAllowedTools.has(pending.threadId)) {
            this.sessionAllowedTools.set(pending.threadId, new Set());
          }
          this.sessionAllowedTools.get(pending.threadId).add(pending.toolName);
          sessionPersisted = true;
          const safeSuggestions = Array.isArray(pending.suggestions)
            ? pending.suggestions.filter((s) => isSafeSessionPermissionSuggestion(s, pending.toolName, {
              workspaceDir,
              workspacePolicy: this.workspacePolicy
            }))
            : [];
          if (safeSuggestions.length > 0) {
            responseBody.updatedPermissions = safeSuggestions;
          }
        } else {
          // Never grant unrestricted blanket session approval for Bash, blocked paths, or non-allowlisted tools.
          effectiveDecision = 'accept';
        }
      }
    } else if (normalizedDecision === 'cancel') {
      responseBody = {
        behavior: 'deny',
        message: message || 'Execução cancelada remotamente pelo usuário.',
        interrupt: true
      };
    } else {
      responseBody = {
        behavior: 'deny',
        message: message || 'Ação negada remotamente pelo usuário.'
      };
    }

    const written = this._sendControlResponse(pending.proc, key, responseBody);
    const current = this.store.claudeThreads[pending.threadId];
    if (current) {
      this.store.setClaudeThread(pending.threadId, {
        status: effectiveDecision === 'cancel' ? 'idle' : 'working',
        updatedAt: new Date().toISOString()
      });
    }

    this.emit('event', {
      agent: 'claude',
      method: 'approval/resolved',
      requestId: key,
      params: {
        threadId: pending.threadId,
        toolName: pending.toolName,
        decision: effectiveDecision,
        sessionPersisted
      }
    });

    return { ok: written, decision: effectiveDecision, requestId: key, sessionPersisted };
  }

  _clearPendingApprovalsForThread(threadId, reason = 'Turno encerrado.') {
    for (const [reqId, pending] of [...this.pendingApprovals.entries()]) {
      if (pending.threadId !== threadId) continue;
      clearTimeout(pending.timer);
      this.pendingApprovals.delete(reqId);
      this._sendControlResponse(pending.proc, reqId, {
        behavior: 'deny',
        message: reason,
        interrupt: true
      });
      this.emit('event', {
        agent: 'claude',
        method: 'approval/resolved',
        requestId: reqId,
        params: { threadId, toolName: pending.toolName, decision: 'cancel', reason }
      });
    }
  }

  async send(id, prompt, { model, permissionMode } = {}) {
    const thread = this.store.claudeThreads[id];
    if (!thread) throw new Error('Sessão Claude não encontrada.');
    if (this.running.has(id)) {
      throw new Error('Esta sessão Claude já está executando. Interrompa antes de enviar outra mensagem.');
    }

    const selectedModel = sanitizeModel(model, sanitizeModel(thread.model, 'sonnet'));
    const selectedPermissionMode = sanitizePermissionMode(
      permissionMode,
      sanitizePermissionMode(thread.permissionMode, 'default')
    );

    const args = [
      '-p',
      '--output-format', 'stream-json',
      '--verbose',
      '--include-partial-messages',
      '--model', selectedModel
    ];
    if (selectedPermissionMode !== 'default') {
      args.push('--permission-mode', selectedPermissionMode);
    }
    if (thread.sessionId && SESSION_ID_RE.test(thread.sessionId)) {
      args.push('--resume', thread.sessionId);
    }

    const useStdioControl = this.approvalMode === 'stdio';
    if (useStdioControl) {
      args.push('--input-format', 'stream-json', '--permission-prompt-tool', 'stdio');
    }

    const bin = this._resolveBinary();
    const proc = spawnSafe(bin, [...this.binPrefixArgs, ...args], {
      cwd: thread.cwd || this.cwd,
      stdio: ['pipe', 'pipe', 'pipe'],
      detachedGroup: true
    });

    const ctx = {
      threadId: id,
      proc,
      useStdioControl,
      finalText: '',
      streamedText: '',
      stderr: '',
      gotResult: false,
      interrupted: false
    };
    this.running.set(id, ctx);

    const now = new Date().toISOString();
    thread.messages ||= [];
    thread.messages.push({ role: 'user', content: prompt, at: now });
    this.store.setClaudeThread(id, {
      messages: thread.messages,
      status: 'working',
      model: selectedModel,
      permissionMode: selectedPermissionMode,
      updatedAt: now
    });
    this.emit('event', { agent: 'claude', method: 'turn/started', params: { threadId: id } });

    const stdoutDecoder = new StringDecoder('utf8');
    const stderrDecoder = new StringDecoder('utf8');
    let stdoutBuffer = '';
    const drainStdout = (flush = false) => {
      if (flush) {
        stdoutBuffer += stdoutDecoder.end();
      }
      const lines = stdoutBuffer.split(/\r?\n/);
      stdoutBuffer = flush ? '' : (lines.pop() ?? '');
      for (const line of lines) {
        if (line.trim()) {
          this._consumeLine(id, line, ctx);
        }
      }
    };
    const flushStderr = () => {
      const rest = stderrDecoder.end();
      if (rest) {
        ctx.stderr += rest;
        this.emit('diagnostic', rest);
      }
    };
    proc.stdout.on('data', (chunk) => {
      stdoutBuffer += stdoutDecoder.write(chunk);
      drainStdout(false);
    });
    proc.stdout.on('end', () => {
      drainStdout(true);
    });
    proc.stderr.on('data', (d) => {
      const text = stderrDecoder.write(d);
      if (text) {
        ctx.stderr += text;
        this.emit('diagnostic', text);
      }
    });
    proc.stderr.on('end', flushStderr);

    if (useStdioControl) {
      this._writeStdinJson(proc, {
        type: 'user',
        message: { role: 'user', content: prompt }
      });
    } else {
      proc.stdin.write(prompt);
      proc.stdin.end();
    }

    return new Promise((resolve, reject) => {
      proc.on('error', (err) => {
        this._clearPendingApprovalsForThread(id, 'Erro no processo Claude.');
        this.running.delete(id);
        this.store.setClaudeThread(id, { status: 'error', updatedAt: new Date().toISOString() });
        this.emit('event', { agent: 'claude', method: 'turn/error', params: { threadId: id, message: err.message } });
        reject(err);
      });

      proc.on('close', (code, signal) => {
        drainStdout(true);
        flushStderr();
        this._clearPendingApprovalsForThread(id, 'Processo Claude encerrado.');
        this.running.delete(id);

        const current = this.store.claudeThreads[id];
        if (!current) return resolve({ success: true, threadId: id });

        const resolvedText = (ctx.finalText || ctx.streamedText || '').trim();
        if (code === 0 || (ctx.gotResult && !ctx.interrupted)) {
          if (resolvedText) {
            const last = current.messages[current.messages.length - 1];
            if (!last || last.role !== 'assistant' || last.content !== resolvedText) {
              current.messages.push({ role: 'assistant', content: resolvedText, at: new Date().toISOString() });
            }
          }
          this.store.setClaudeThread(id, {
            messages: current.messages,
            status: 'idle',
            updatedAt: new Date().toISOString()
          });
          this.emit('event', { agent: 'claude', method: 'turn/completed', params: { threadId: id } });
          resolve({ success: true, threadId: id, text: resolvedText });
          return;
        }

        if (ctx.interrupted) {
          if (resolvedText) {
            current.messages.push({ role: 'assistant', content: resolvedText, at: new Date().toISOString() });
          }
          this.store.setClaudeThread(id, {
            messages: current.messages,
            status: 'idle',
            updatedAt: new Date().toISOString()
          });
          this.emit('event', { agent: 'claude', method: 'turn/completed', params: { threadId: id, interrupted: true } });
          resolve({ success: false, interrupted: true, threadId: id });
          return;
        }

        const message = ctx.stderr.trim() || `Claude encerrou com código ${code ?? signal}`;
        current.messages.push({ role: 'system', content: message, at: new Date().toISOString() });
        this.store.setClaudeThread(id, {
          messages: current.messages,
          status: 'error',
          updatedAt: new Date().toISOString()
        });
        this.emit('event', { agent: 'claude', method: 'turn/error', params: { threadId: id, message } });
        reject(new Error(message));
      });
    });
  }

  _consumeLine(threadId, line, ctx) {
    if (!line.trim()) return;
    let msg;
    try { msg = JSON.parse(line); } catch { return; }
    if (!msg || typeof msg !== 'object') return;

    const thread = this.store.claudeThreads[threadId];
    const sessionId = msg.session_id || msg.sessionId;
    if (thread && typeof sessionId === 'string' && SESSION_ID_RE.test(sessionId) && sessionId !== thread.sessionId) {
      this.store.setClaudeThread(threadId, { sessionId });
    }

    if (msg.type === 'control_request') {
      const requestId = String(msg.request_id || crypto.randomUUID());
      const req = msg.request || {};
      if (req.subtype === 'can_use_tool') {
        const toolName = String(req.tool_name || 'Tool');
        const input = req.input && typeof req.input === 'object' ? req.input : {};
        const suggestions = Array.isArray(req.permission_suggestions) ? req.permission_suggestions : [];
        const reason = typeof req.decision_reason === 'string' ? req.decision_reason : '';
        const blockedPath = typeof req.blocked_path === 'string' ? req.blocked_path : '';

        const workspaceDir = thread?.cwd || this.cwd;
        if (
          SESSION_ALLOWABLE_TOOLS.has(toolName)
          && this.sessionAllowedTools.get(threadId)?.has(toolName)
          && canAutoApproveToolInput(toolName, input, blockedPath, workspaceDir, this.workspacePolicy)
        ) {
          this._sendControlResponse(ctx.proc, requestId, {
            behavior: 'allow',
            updatedInput: input
          });
          this.emit('event', {
            agent: 'claude',
            method: 'item/toolUse',
            params: { threadId, name: `${toolName} (aprovado na sessão)`, input }
          });
          return;
        }

        const timer = setTimeout(() => {
          if (!this.pendingApprovals.has(requestId)) return;
          try {
            this.respondApproval(requestId, 'decline', {
              message: 'Tempo limite de aprovação remota excedido.'
            });
          } catch {}
        }, this.approvalTimeoutMs);
        timer.unref?.();

        this.pendingApprovals.set(requestId, {
          requestId,
          threadId,
          proc: ctx.proc,
          toolName,
          input,
          suggestions,
          reason,
          blockedPath,
          createdAt: Date.now(),
          timer
        });

        if (thread) {
          this.store.setClaudeThread(threadId, {
            status: 'waiting_approval',
            updatedAt: new Date().toISOString()
          });
        }

        this.emit('event', {
          agent: 'claude',
          method: 'approval/request',
          requestId,
          approvalMethod: `claude/${toolName}`,
          params: {
            threadId,
            toolName,
            input,
            reason,
            blockedPath,
            suggestions
          }
        });
        return;
      }

      this._sendControlError(ctx.proc, requestId, `Unsupported control_request subtype: ${req.subtype || 'unknown'}`);
      return;
    }

    if (msg.type === 'stream_event') {
      const ev = msg.event || {};
      if (ev.type === 'content_block_delta' && ev.delta?.type === 'text_delta' && ev.delta.text) {
        ctx.streamedText += ev.delta.text;
        this.emit('event', {
          agent: 'claude',
          method: 'item/agentMessage/delta',
          params: { threadId, delta: ev.delta.text }
        });
      }
      return;
    }

    if (msg.type === 'assistant' && Array.isArray(msg.message?.content)) {
      for (const block of msg.message.content) {
        if (block.type === 'tool_use') {
          this.emit('event', {
            agent: 'claude',
            method: 'item/toolUse',
            params: { threadId, name: block.name, input: block.input }
          });
        } else if (block.type === 'text' && block.text && !ctx.streamedText) {
          ctx.finalText = block.text;
        }
      }
      return;
    }

    if (msg.type === 'result') {
      const text = typeof msg.result === 'string' ? msg.result : '';
      if (text) ctx.finalText = text;
      ctx.gotResult = true;
      if (thread && typeof msg.session_id === 'string' && SESSION_ID_RE.test(msg.session_id)) {
        this.store.setClaudeThread(threadId, { sessionId: msg.session_id });
      }
      if (ctx.useStdioControl && ctx.proc?.stdin && !ctx.proc.stdin.destroyed) {
        try { ctx.proc.stdin.end(); } catch {}
      }
    }
  }

  interrupt(id) {
    const ctx = this.running.get(id);
    if (!ctx) return { interrupted: false };

    ctx.interrupted = true;
    this._clearPendingApprovalsForThread(id, 'Execução interrompida pelo usuário.');

    if (ctx.useStdioControl) {
      this._writeStdinJson(ctx.proc, {
        type: 'control_request',
        request_id: crypto.randomUUID(),
        request: { subtype: 'interrupt' }
      });
      try { ctx.proc.stdin.end(); } catch {}
    }

    killProcessTree(ctx.proc, { signal: 'SIGTERM', forceAfterMs: 1500 });
    this.running.delete(id);
    if (this.store.claudeThreads[id]) {
      this.store.setClaudeThread(id, { status: 'idle', updatedAt: new Date().toISOString() });
    }
    this.emit('event', { agent: 'claude', method: 'turn/interrupted', params: { threadId: id } });
    return { interrupted: true };
  }

  shutdown() {
    for (const id of [...this.running.keys()]) {
      try { this.interrupt(id); } catch {}
    }
    for (const pending of this.pendingApprovals.values()) {
      clearTimeout(pending.timer);
    }
    this.pendingApprovals.clear();
  }
}

module.exports = {
  ClaudeCli,
  DEFAULT_MODELS,
  MODEL_ID_RE,
  SESSION_ID_RE,
  PERMISSION_MODES,
  APPROVAL_DECISIONS,
  SESSION_ALLOWABLE_TOOLS,
  sanitizeModel,
  isSafeSessionPermissionSuggestion,
  canAutoApproveToolInput
};
