import assert from 'node:assert/strict';
import test from 'node:test';

import { isProductArtifact } from '../scripts/lib/product-artifact.mjs';

const identity = {
  packageName: '1o-keypair-generator',
  productName: '1o Keypair Generator',
};

test('accepts Keypair Generator desktop package names', () => {
  assert.equal(isProductArtifact('1o Keypair Generator_0.6.1_amd64.AppImage', identity), true);
  assert.equal(isProductArtifact('1o-keypair-generator_0.6.1_amd64.deb', identity), true);
  assert.equal(isProductArtifact('1o-keypair-generator-v0.6.1-win32-x64-portable.exe', identity), true);
});

test('rejects AppImage bundler helpers', () => {
  assert.equal(isProductArtifact('linuxdeploy-plugin-appimage.AppImage', identity), false);
});
