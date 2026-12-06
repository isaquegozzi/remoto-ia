const fs = require('fs');
const os = require('os');
const path = require('path');

class WorkspaceError extends Error {
  constructor(message, status = 403, code = 'workspace_forbidden') {
    super(message);
    this.name = 'WorkspaceError';
    this.status = status;
    this.code = code;
  }
}

function expandHome(inputPath) {
  if (typeof inputPath !== 'string') return '';
  const trimmed = inputPath.trim();
  if (trimmed === '~') return os.homedir();
  if (trimmed.startsWith('~/') || trimmed.startsWith('~\\')) {
    return path.join(os.homedir(), trimmed.slice(2));
  }
  return trimmed;
}

function normalizeForComparison(resolvedPath, platform = process.platform) {
  const normalized = path.resolve(resolvedPath);
  if (platform === 'win32' || platform === 'darwin') {
    return normalized.toLowerCase();
  }
  return normalized;
}

function isPathWithinRoot(candidateReal, rootReal, platform = process.platform) {
  const c = normalizeForComparison(candidateReal, platform);
  const r = normalizeForComparison(rootReal, platform);
  if (c === r) return true;
  const sep = platform === 'win32' ? '\\' : path.sep;
  const prefix = r.endsWith(sep) ? r : `${r}${sep}`;
  return c.startsWith(prefix);
}

function parseAllowedRoots(rawValue, fallbackCwd = process.cwd()) {
  let rawEntries = [];
  if (Array.isArray(rawValue)) {
    rawEntries = rawValue;
  } else if (typeof rawValue === 'string' && rawValue.trim()) {
    const trimmed = rawValue.trim();
    if (trimmed.startsWith('[')) {
      try {
        const parsed = JSON.parse(trimmed);
        if (Array.isArray(parsed)) rawEntries = parsed;
      } catch {
        rawEntries = trimmed.split(path.delimiter);
      }
    } else {
      rawEntries = trimmed.split(path.delimiter);
    }
  }

  if (!rawEntries.length) {
    rawEntries = [fallbackCwd];
  }

  const seen = new Set();
  const roots = [];
  for (const entry of rawEntries) {
    if (typeof entry !== 'string' || !entry.trim()) continue;
    const expanded = expandHome(entry);
    const resolved = path.resolve(expanded);
    try {
      const real = fs.realpathSync(resolved);
      const stat = fs.statSync(real);
      if (!stat.isDirectory()) continue;
      const cmpKey = normalizeForComparison(real);
      if (seen.has(cmpKey)) continue;
      seen.add(cmpKey);
      roots.push(real);
    } catch {
      // Ignore non-existent configured roots rather than crashing startup.
    }
  }

  if (!roots.length) {
    const fallbackReal = fs.realpathSync(path.resolve(fallbackCwd));
    roots.push(fallbackReal);
  }
  return roots;
}

function hasGitMarker(dirPath) {
  try {
    return fs.existsSync(path.join(dirPath, '.git'));
  } catch {
    return false;
  }
}

class WorkspacePolicy {
  constructor({ allowedRoots, fallbackCwd = process.cwd(), maxEntries = 200, showHidden = false } = {}) {
    this.roots = parseAllowedRoots(allowedRoots, fallbackCwd);
    this.maxEntries = maxEntries;
    this.showHidden = showHidden;
  }

  get defaultCwd() {
    return this.roots[0];
  }

  getRoots() {
    return this.roots.map((rootPath) => ({
      path: rootPath,
      name: path.basename(rootPath) || rootPath,
      isGit: hasGitMarker(rootPath)
    }));
  }

  findContainingRoot(realDir) {
    for (const root of this.roots) {
      if (isPathWithinRoot(realDir, root)) return root;
    }
    return null;
  }

  isAllowed(requestedPath) {
    if (typeof requestedPath !== 'string' || !requestedPath.trim()) {
      return false;
    }
    try {
      this.assertAllowedDirectory(requestedPath);
      return true;
    } catch {
      return false;
    }
  }

  assertAllowedDirectory(requestedPath) {
    if (requestedPath === undefined || requestedPath === null || requestedPath === '') {
      return this.defaultCwd;
    }
    if (typeof requestedPath !== 'string') {
      throw new WorkspaceError('Caminho de projeto inválido.', 400, 'invalid_path');
    }
    if (requestedPath.includes('\0')) {
      throw new WorkspaceError('Caminho contém caractere inválido.', 400, 'invalid_path');
    }

    const expanded = expandHome(requestedPath);
    const candidate = path.isAbsolute(expanded)
      ? path.resolve(expanded)
      : path.resolve(this.defaultCwd, expanded);

    let real;
    try {
      real = fs.realpathSync(candidate);
    } catch {
      throw new WorkspaceError('Diretório do projeto não existe no host.', 400, 'directory_not_found');
    }

    let stat;
    try {
      stat = fs.statSync(real);
    } catch {
      throw new WorkspaceError('Não foi possível ler o diretório do projeto.', 400, 'directory_unreadable');
    }

    if (!stat.isDirectory()) {
      throw new WorkspaceError('O caminho informado não é um diretório.', 400, 'not_a_directory');
    }

    const root = this.findContainingRoot(real);
    if (!root) {
      throw new WorkspaceError(
        'Diretório fora da allowlist configurada no host (REMOTO_ALLOWED_ROOTS).',
        403,
        'outside_allowlist'
      );
    }

    return real;
  }

  listDirectory(requestedPath) {
    const current = requestedPath ? this.assertAllowedDirectory(requestedPath) : this.defaultCwd;
    const root = this.findContainingRoot(current);
    const parentCandidate = path.dirname(current);
    const parent = parentCandidate !== current && isPathWithinRoot(parentCandidate, root)
      ? parentCandidate
      : null;

    let entries = [];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      throw new WorkspaceError('Sem permissão para listar este diretório.', 403, 'directory_unreadable');
    }

    const directories = [];
    for (const entry of entries) {
      if (directories.length >= this.maxEntries) break;
      const name = entry.name;
      if (!this.showHidden && name.startsWith('.')) continue;
      if (name === 'node_modules') continue;

      const full = path.join(current, name);
      let real;
      try {
        real = fs.realpathSync(full);
        const st = fs.statSync(real);
        if (!st.isDirectory()) continue;
      } catch {
        continue;
      }

      // Reject symlinks that escape the configured allowlist roots.
      if (!this.findContainingRoot(real)) continue;

      directories.push({
        name,
        path: real,
        isGit: hasGitMarker(real)
      });
    }

    directories.sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));

    return {
      current,
      root,
      parent,
      isGit: hasGitMarker(current),
      directories,
      roots: this.getRoots()
    };
  }
}

module.exports = {
  WorkspacePolicy,
  WorkspaceError,
  parseAllowedRoots,
  isPathWithinRoot,
  expandHome
};
