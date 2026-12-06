import { readFile } from 'node:fs/promises';
import assert from 'node:assert/strict';

const binary = await readFile(process.argv[2]);
const { instance } = await WebAssembly.instantiate(binary);
for (const name of ['ordinary_start', 'timed_start', 'terminal_start']) {
  assert.equal(instance.exports[name](), 1, name);
  console.log(name + ' passed');
}
