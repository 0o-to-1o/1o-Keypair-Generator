// Frontend build entry point for Tauri — deliberately **not** `npm run build`.
//
// `tauri.conf.json`'s `beforeBuildCommand` is executed by the Tauri CLI *and* by the Android
// Gradle plugin (`:app:rustBuild*`). On Windows the Gradle side resolves `npm` to `npm.bat`,
// which this Node installation does not ship (it has `npm`, `npm.cmd`, `npm.ps1`) — the APK build
// then dies with `A problem occurred starting process 'command npm.bat'`. `node` exists on every
// platform, and this file resolves its own root, so the command works regardless of the working
// directory the caller uses.

import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { build } from 'vite';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

await build({ root, logLevel: 'info' });
