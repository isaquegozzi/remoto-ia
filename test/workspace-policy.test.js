const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { WorkspacePolicy, WorkspaceError } = require('../lib/workspace-policy');

test('WorkspacePolicy enforces allowlist, blocks traversal and symlink escapes, and lists safe dirs', () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'remoto-ws-'));
  const allowedRoot = path.join(base, 'projects');
  const appA = path.join(allowedRoot, 'app-a');
  const appB = path.join(allowedRoot, 'app-b');
  const hiddenDir = path.join(allowedRoot, '.secret');
  const outsideDir = path.join(base, 'outside-secret');
  const filePath = path.join(appA, 'README.md');

  fs.mkdirSync(path.join(appA, '.git'), { recursive: true });
  fs.mkdirSync(appB, { recursive: true });
  fs.mkdirSync(hiddenDir, { recursive: true });
  fs.mkdirSync(outsideDir, { recursive: true });
  fs.writeFileSync(filePath, '# hi\n');

  let symlinkCreated = false;
  const escapeLink = path.join(allowedRoot, 'escape-link');
  try {
    fs.symlinkSync(outsideDir, escapeLink, 'dir');
    symlinkCreated = true;
  } catch {
    // Windows without developer mode may disallow directory symlinks; skip only symlink assertion if unsupported.
  }

  try {
    const policy = new WorkspacePolicy({ allowedRoots: allowedRoot });
    const realRoot = fs.realpathSync(allowedRoot);
    const realAppA = fs.realpathSync(appA);

    assert.equal(policy.assertAllowedDirectory(appA), realAppA);
    assert.equal(policy.assertAllowedDirectory(''), realRoot);
    assert.equal(policy.isAllowed(appA), true);
    assert.equal(policy.isAllowed(''), false);
    assert.equal(policy.isAllowed(null), false);
    assert.equal(policy.isAllowed(undefined), false);
    assert.equal(policy.isAllowed(outsideDir), false);

    // Path traversal blocked
    assert.throws(
      () => policy.assertAllowedDirectory(path.join(appA, '..', '..', 'outside-secret')),
      (err) => err instanceof WorkspaceError && err.status === 403 && err.code === 'outside_allowlist'
    );

    // Direct outside directory blocked
    assert.throws(
      () => policy.assertAllowedDirectory(outsideDir),
      (err) => err instanceof WorkspaceError && err.status === 403
    );

    // File instead of directory rejected
    assert.throws(
      () => policy.assertAllowedDirectory(filePath),
      (err) => err instanceof WorkspaceError && err.status === 400 && err.code === 'not_a_directory'
    );

    // Null byte rejected
    assert.throws(
      () => policy.assertAllowedDirectory(`${appA}\0evil`),
      (err) => err instanceof WorkspaceError && err.status === 400
    );

    // Listing root returns app-a (git) and app-b, hides .secret, omits symlink escape, caps parent to null
    const rootListing = policy.listDirectory(allowedRoot);
    assert.equal(rootListing.current, realRoot);
    assert.equal(rootListing.parent, null);
    assert.deepEqual(
      rootListing.directories.map((d) => ({ name: d.name, isGit: d.isGit })),
      [
        { name: 'app-a', isGit: true },
        { name: 'app-b', isGit: false }
      ]
    );

    // Listing child exposes parent up to root
    const childListing = policy.listDirectory(appA);
    assert.equal(childListing.parent, realRoot);
    assert.equal(childListing.isGit, true);

    if (symlinkCreated) {
      assert.throws(
        () => policy.assertAllowedDirectory(escapeLink),
        (err) => err instanceof WorkspaceError && err.status === 403 && err.code === 'outside_allowlist'
      );
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
