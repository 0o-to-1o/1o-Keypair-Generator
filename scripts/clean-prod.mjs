import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const manifestPath = join(root, 'dev-only-files.json');
const exporterPath = join(root, 'dev-tools', 'export-public.mjs');
const hasManifest = existsSync(manifestPath);
const hasExporter = existsSync(exporterPath);

function verifyPublicTree(publicRoot, excludedPaths = []) {
  const packagePath = join(publicRoot, 'package.json');
  if (!existsSync(packagePath)) throw new Error('Public source is missing package.json.');

  const packageJson = JSON.parse(readFileSync(packagePath, 'utf8'));
  const scripts = Object.entries(packageJson.scripts ?? {});
  const missingScripts = [];

  for (const [name, command] of scripts) {
    if (command.includes('dev-tools/')) {
      throw new Error(`Public npm script "${name}" references private dev-tools.`);
    }

    for (const match of command.matchAll(/(?:^|&&\s*)node\s+([^\s]+)/g)) {
      if (!existsSync(join(publicRoot, match[1]))) missingScripts.push(`${name}: ${match[1]}`);
    }
  }

  if (missingScripts.length > 0) {
    throw new Error(`Public npm scripts reference missing files:\n${missingScripts.join('\n')}`);
  }

  const leakedPaths = excludedPaths
    .map(path => path.replace(/\/$/, ''))
    .filter(path => existsSync(join(publicRoot, path)));
  if (leakedPaths.length > 0) {
    throw new Error(`Private paths remain in public source:\n${leakedPaths.join('\n')}`);
  }

  return scripts.length;
}

if (hasManifest !== hasExporter) {
  throw new Error('Incomplete maintainer checkout: dev-only-files.json and the public exporter must exist together.');
}

if (!hasManifest) {
  if (existsSync(join(root, 'dev-tools'))) {
    throw new Error('Private dev-tools are present without the export manifest.');
  }

  const count = verifyPublicTree(root);
  console.log(`[clean:prod] Public source verified (${count} npm scripts).`);
} else {
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  if (!Array.isArray(manifest.excludeFromPublic) || manifest.excludeFromPublic.length === 0) {
    throw new Error('dev-only-files.json must define a non-empty excludeFromPublic list.');
  }

  const temporaryRoot = mkdtempSync(join(tmpdir(), '1o-keypair-clean-prod-'));
  const exportPath = join(temporaryRoot, 'public');

  try {
    const result = spawnSync(process.execPath, [exporterPath, '--out', exportPath], {
      cwd: root,
      stdio: 'inherit',
    });
    if (result.error) throw result.error;
    if (result.status !== 0) {
      throw new Error(`Public export failed with exit code ${result.status ?? 'unknown'}.`);
    }

    const count = verifyPublicTree(exportPath, manifest.excludeFromPublic);
    console.log(`[clean:prod] Clean public export verified (${count} npm scripts).`);
  } finally {
    rmSync(temporaryRoot, { recursive: true, force: true });
  }
}
