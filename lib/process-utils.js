const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');

function extraLinuxSearchDirs() {
  if (process.platform === 'win32') return [];
  const home = os.homedir();
  return [
    path.join(home, '.local', 'bin'),
    path.join(home, '.local', 'share', 'mise', 'shims'),
    path.join(home, '.npm-global', 'bin'),
    path.join(home, '.volta', 'bin'),
    path.join(home, '.nvm', 'current', 'bin'),
    '/usr/local/bin',
    '/usr/bin'
  ];
}

function isExecutableFile(filePath) {
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) return false;
    if (process.platform === 'win32') return true;
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function resolveExecutable(name, overridePath = '') {
  if (overridePath && typeof overridePath === 'string') {
    const trimmed = overridePath.trim();
    if (trimmed) return trimmed;
  }

  if (path.isAbsolute(name) && isExecutableFile(name)) return name;

  const envPath = process.env.PATH || '';
  const searchDirs = [
    ...envPath.split(path.delimiter).filter(Boolean),
    ...extraLinuxSearchDirs()
  ];

  const extensions = process.platform === 'win32'
    ? (process.env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean)
    : [''];

  const seen = new Set();
  for (const dir of searchDirs) {
    if (seen.has(dir)) continue;
    seen.add(dir);
    for (const ext of extensions) {
      const candidate = path.join(dir, ext && !name.toLowerCase().endsWith(ext.toLowerCase()) ? `${name}${ext}` : name);
      if (isExecutableFile(candidate)) return candidate;
    }
  }

  return name;
}

function buildEnhancedEnv(baseEnv = process.env) {
  const env = { ...baseEnv };
  if (process.platform !== 'win32') {
    const existing = (env.PATH || '').split(path.delimiter).filter(Boolean);
    const additions = extraLinuxSearchDirs().filter((d) => !existing.includes(d) && fs.existsSync(d));
    if (additions.length) {
      env.PATH = [...existing, ...additions].join(path.delimiter);
    }
  }
  return env;
}

function spawnSafe(command, args = [], options = {}) {
  const isWin = process.platform === 'win32';
  const env = buildEnhancedEnv(options.env || process.env);
  const spawnOptions = {
    cwd: options.cwd || process.cwd(),
    stdio: options.stdio || ['pipe', 'pipe', 'pipe'],
    windowsHide: true,
    env
  };

  if (!isWin && options.detachedGroup) {
    spawnOptions.detached = true;
  }

  // On Windows, .cmd/.bat shims require cmd.exe, whereas .exe or node binaries run directly without shell interpolation.
  const needsWindowsShell = isWin && /\.(cmd|bat)$/i.test(command);
  if (needsWindowsShell) {
    return spawn(command, args, { ...spawnOptions, shell: true });
  }
  return spawn(command, args, { ...spawnOptions, shell: false });
}

function killProcessTree(proc, { signal = 'SIGTERM', forceAfterMs = 2500 } = {}) {
  if (!proc || proc.killed || !proc.pid) return;
  const pid = proc.pid;

  if (process.platform === 'win32') {
    try { proc.kill(signal); } catch {}
    if (forceAfterMs > 0) {
      const timer = setTimeout(() => {
        try {
          const killer = spawn('taskkill', ['/pid', String(pid), '/T', '/F'], {
            stdio: 'ignore',
            windowsHide: true
          });
          killer.unref?.();
        } catch {}
      }, forceAfterMs);
      timer.unref?.();
      proc.once('exit', () => clearTimeout(timer));
    }
    return;
  }

  // POSIX: try process-group kill first (when spawned detached), fallback to direct pid.
  try {
    process.kill(-pid, signal);
  } catch {
    try { proc.kill(signal); } catch {}
  }

  if (forceAfterMs > 0) {
    const timer = setTimeout(() => {
      try {
        process.kill(-pid, 'SIGKILL');
      } catch {
        try { proc.kill('SIGKILL'); } catch {}
      }
    }, forceAfterMs);
    timer.unref?.();
    proc.once('exit', () => clearTimeout(timer));
  }
}

module.exports = {
  resolveExecutable,
  buildEnhancedEnv,
  spawnSafe,
  killProcessTree
};
