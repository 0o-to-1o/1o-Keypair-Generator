import assert from 'node:assert/strict';
import test from 'node:test';

import { extensionOf, hasRealExtension } from '../scripts/lib/artifact-name.mjs';

test('a real extension comes after the last dot, lowercased', () => {
  assert.equal(extensionOf('1o-keypair-generator-0.6.22-win32-x64-portable-rust-test.exe'), 'exe');
  assert.equal(extensionOf('1o-keypair-generator-0.6.22-linux-x64-portable-rust-test.bin'), 'bin');
  assert.equal(extensionOf('1o-keypair-generator-0.6.22-linux-x64-rust-test.AppImage'), 'appimage');
});

test('the version dot is not a file type', () => {
  // The reported case: the save dialog offered `.22-darwin-arm64-portable-rust-test` as its type.
  const name = '1o-keypair-generator-0.6.22-darwin-arm64-portable-rust-test';
  assert.equal(extensionOf(name), '');
  assert.equal(hasRealExtension(name), false);
});

test('a trailing word that only looks like one is still no extension', () => {
  assert.equal(hasRealExtension('1o-keypair-generator-0.6.22-linux-x64-portable-rust'), false);
  // `x64` sits after the last dot and still is not a file type.
  assert.equal(hasRealExtension('1o-keypair-generator-0.6.22-linux-x64'), false);
});

test('known package formats pass, unknown ones do not', () => {
  for (const name of ['a.deb', 'a.rpm', 'a.dmg', 'a.apk', 'a.zip', 'a.xpi', 'a.pkg']) {
    assert.equal(hasRealExtension(name), true, name);
  }
  for (const name of ['a.sh', 'a.txt', 'a.json', 'a.sha256', 'a']) {
    assert.equal(hasRealExtension(name), false, name);
  }
});
