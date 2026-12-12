/**
 * `npm run desktop:portable` — builds the app and copies the single-file executable into
 * `dist-portable/`, with its SHA-256 next to it.
 *
 * `npm run desktop:portable:signed` — the same, then **Authenticode-signs** the copy before the
 * hash is taken (a signature changes the bytes, so the order matters).
 * Without a certificate the signed run fails closed instead of shipping an unsigned "signed" build;
 * see `scripts/sign-windows.mjs` for what a signature can and cannot prove.
 *
 * Why: a Tauri app already *is* one executable with the frontend compiled in. The installer
 * (NSIS/MSI/deb/AppImage) is a convenience for distribution; the raw binary is the portable
 * build someone can copy to a USB stick. On Windows the only requirement is the WebView2
 * runtime, which ships with Windows 10/11.
 */
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const isWindows = process.platform === 'win32';
const binaryName = isWindows ? 'keypair-generator.exe' : 'keypair-generator';
const outDir = join(root, 'dist-portable');
/** Only Windows binaries carry Authenticode; Linux/macOS are built and signed elsewhere. */
const signing = process.argv.includes('--sign') && isWindows;
console.log('[portable] building (no installer bundle)…');
// Call the CLI's own entry script instead of the `npx.cmd` shim: Node 26 refuses to spawn a `.cmd`
// without a shell (EINVAL), and a shell would split the arguments of a path containing spaces.
const tauriCli = join(root, 'node_modules', '@tauri-apps', 'cli', 'tauri.js');
execFileSync(process.execPath, [tauriCli, 'build', '--no-bundle'], {
  cwd: root,
  stdio: 'inherit',
});

// The workspace shares one target directory, so ask cargo where it is instead of guessing
// between `target/` and `src-tauri/target/`.
const metadata = JSON.parse(
  execFileSync('cargo', ['metadata', '--format-version', '1', '--no-deps'], {
    cwd: root,
    encoding: 'utf8',
  }),
);
const targetDir = join(metadata.target_directory, 'release');

const source = join(targetDir, binaryName);
// A Unix binary has no natural extension, and leaving it off is worse than it looks: a browser's
// save dialog reads the **last dot** of `…-0.6.22-darwin-arm64-portable-rust-test` as the type
// (`22-darwin-arm64-portable-rust-test`) and double-clicking it opens nothing. `.bin` is the
// honest label for "one executable file" without claiming to be a package.
const extension = isWindows ? '.exe' : '.bin';
// `-portable` marks this single-file build, distinguishing it from an installer bundle.
const name = `1o-keypair-generator-v${pkg.version}-${process.platform}-${process.arch}-portable${extension}`;
mkdirSync(outDir, { recursive: true });
const destination = join(outDir, name);
copyFileSync(source, destination);

// Sign the **copy**, then hash it: a signature changes the bytes, so hashing first would produce an
// incorrect checksum.
if (signing) {
  console.log('[portable] signing (Authenticode)…');
  execFileSync(process.execPath, [join(root, 'scripts', 'sign-windows.mjs'), destination], {
    cwd: root,
    stdio: 'inherit',
  });
} else if (process.argv.includes('--sign')) {
  console.log('[portable] --sign ignored: Authenticode is a Windows format and this is not Windows');
}

const bytes = readFileSync(destination);
const sha256 = createHash('sha256').update(bytes).digest('hex');
writeFileSync(join(outDir, `${name}.sha256`), `${sha256}  ${name}\n`);

const megabytes = (statSync(destination).size / 1024 / 1024).toFixed(1);
console.log(`[portable] ${destination} (${megabytes} MB)`);
console.log(`[portable] sha256 ${sha256}`);
