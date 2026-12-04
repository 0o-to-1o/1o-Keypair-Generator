import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const hookPath = join(root, '.githooks', 'pre-commit');
if (!existsSync(hookPath)) throw new Error('The repository pre-commit hook is missing.');

const gitRoot = resolve(execFileSync('git', ['rev-parse', '--show-toplevel'], { cwd: root, encoding: 'utf8' }).trim());
const rootsMatch = process.platform === 'win32' ? gitRoot.toLowerCase() === root.toLowerCase() : gitRoot === root;
if (!rootsMatch) throw new Error('The hook installer must run from the repository root.');

const configuredPath = spawnSync('git', ['config', '--get', 'core.hooksPath'], {
  cwd: root,
  encoding: 'utf8',
});
if (configuredPath.error) throw configuredPath.error;
if (configuredPath.status === 0 && configuredPath.stdout.trim() !== '.githooks') {
  throw new Error(`A different core.hooksPath is already configured: ${configuredPath.stdout.trim()}`);
}
if (configuredPath.status !== 0 && configuredPath.status !== 1) {
  throw new Error('Could not read the configured Git hooks path.');
}

execFileSync('git', ['config', '--local', 'core.hooksPath', '.githooks'], {
  cwd: root,
  stdio: 'inherit',
});
console.log('[hooks] Installed the repository pre-commit hook.');
