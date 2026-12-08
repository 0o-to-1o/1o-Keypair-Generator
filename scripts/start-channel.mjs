import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const branches = {
  dev: 'dev',
  test: 'test',
  stable: 'main',
  prod: 'main',
};
const channel = process.argv[2];
const branch = Object.hasOwn(branches, channel) ? branches[channel] : undefined;

if (!branch) {
  console.error('Usage: npm run keypair:<dev|test|stable|prod>');
  process.exit(2);
}

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { cwd: root, ...options });
  if (result.error) throw result.error;
  return result;
}

const status = run('git', ['status', '--porcelain', '--untracked-files=all'], {
  encoding: 'utf8',
});
if (status.status !== 0) {
  console.error('Could not inspect the Git working tree.');
  process.exit(status.status ?? 1);
}
if (status.stdout.trim()) {
  console.error(`Refusing to switch branches with local changes:\n${status.stdout.trim()}`);
  process.exit(1);
}

const localBranches = run('git', ['branch', '--format=%(refname:short)'], {
  encoding: 'utf8',
});
if (localBranches.status !== 0) {
  console.error('Could not list local Git branches.');
  process.exit(localBranches.status ?? 1);
}
if (!localBranches.stdout.split(/\r?\n/).includes(branch)) {
  console.error(`Branch "${branch}" is not available locally. Create or fetch it first.`);
  process.exit(1);
}

const switched = run('git', ['switch', branch], { stdio: 'inherit' });
if (switched.status !== 0) {
  process.exit(switched.status ?? 1);
}

const devServer = run('npm', ['run', 'dev'], {
  shell: process.platform === 'win32',
  stdio: 'inherit',
  // Der Wirt, den die App verlinkt (`siteOrigin()`), gehört zum Kanal: `dev` zeigt auf den
  // Entwicklungsstand der Website, `test` auf `test.`, `stable`/`prod` auf die Produktion.
  env: {
    ...process.env,
    VITE_SITE_ORIGIN:
      channel === 'dev'
        ? 'https://dev.0o-to-1o.pro'
        : channel === 'test'
          ? 'https://test.0o-to-1o.pro'
          : 'https://0o-to-1o.pro',
  },
});
process.exitCode = devServer.status ?? 1;
