// Print the imports and exports declared by a WebAssembly module.
import { readFileSync } from 'node:fs';

const file = process.argv[2];
if (!file) {
  console.error('Usage: node wasm_inspect.mjs <module.wasm>');
  process.exit(2);
}

const module = new WebAssembly.Module(readFileSync(file));
const imports = WebAssembly.Module.imports(module);
const exports = WebAssembly.Module.exports(module);

console.log(`File: ${file}`);
console.log(`Imports: ${imports.length}`);
for (const item of imports) {
  console.log(`  ${item.module}.${item.name} (${item.kind})`);
}
console.log(`Exports: ${exports.length}`);
for (const item of exports) {
  console.log(`  ${item.name} (${item.kind})`);
}
