import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const file = process.argv[2];
if (file === undefined) {
  throw new Error("Provide the linked WebAssembly module path.");
}
const moduleBytes = readFileSync(file);
const digest = createHash("sha256").update(moduleBytes).digest("hex");
const { instance } = await WebAssembly.instantiate(moduleBytes);
const expected = [
  ["audit_buffers", 6],
  ["audit_input", 4],
  ["audit_fallbacks", 8],
];

console.log(`Node ${process.version}, V8 ${process.versions.v8}, SHA-256 ${digest}`);
for (const [name, count] of expected) {
  const actual = instance.exports[name]();
  if (actual !== count) {
    throw new Error(`${name} passed ${actual} of ${count}`);
  }
  console.log(`${name} passed ${actual} of ${count}`);
}
