import { readFileSync } from "node:fs";
const bytes = readFileSync(process.argv[2]);
for (const name of process.argv.slice(3)) {
  const { instance } = await WebAssembly.instantiate(bytes);
  try {
    console.log(name, "returned", instance.exports[name]());
  } catch (error) {
    console.log(name, "trapped:", error.constructor.name, error.message);
  }
}
