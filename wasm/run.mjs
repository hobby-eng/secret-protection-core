// Loads the module that wasm/src/lib.rs builds, calls each group of checks and fails unless every
// check of it passed. Prints the engine and the module's SHA-256 for the record.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const file = process.argv[2];
if (file === undefined) {
  throw new Error("give the path of the built .wasm module");
}
const bytes = readFileSync(file);
const digest = createHash("sha256").update(bytes).digest("hex");
const { instance } = await WebAssembly.instantiate(bytes);
const groups = [
  ["buffers", 9],
  ["fallible", 4],
  ["text", 7],
  ["input", 4],
  ["fallbacks", 13],
  ["files", 7],
  ["system", 7],
  ["stack", 3],
];

console.log(`Node ${process.version}, V8 ${process.versions.v8}, module SHA-256 ${digest}`);
for (const [name, expected] of groups) {
  const passed = instance.exports[name]();
  console.log(`${name}: ${passed} of ${expected} checks passed`);
  if (passed !== expected) {
    process.exitCode = 1;
  }
}

// What a clearing leaves below the caller: the stack is painted, cleared, and searched for any
// byte that is neither the paint nor zero, such as the address of a frame of the clearing itself,
// and for paint between the lowest zero and the caller, bytes neither pass wrote. Steps of each
// size, and work that `with_cleared_stack` clears, whose mark must be gone too. `marks` are the
// addresses of the words of the mark, anywhere below the caller.
const PAINT = 0xa5;
const PAINTED = 512 * 1024;
const CLEARED = 128 * 1024;
const MARK = 0x5ec2e7;
const exports = instance.exports;

// The addresses from `from` to `to` at which a word of the mark starts, at every byte, as the
// caller's address is no multiple of 4.
function marksIn(view, from, to) {
  const found = [];
  for (let at = from; at <= to; at += 1) {
    if (view.getUint32(at, true) === MARK) {
      found.push(at);
    }
  }
  return found;
}

// How many of the words at `marks` lie whole in the 64 words from `place` up.
function heldBy(place, marks) {
  return marks.filter((at) => at >= place && at + 4 <= place + 256).length;
}

// What the two tell apart: as many words, in the place and past it.
{
  const view = new DataView(new ArrayBuffer(1024));
  const put = (at) => {
    for (let word = 0; word < 64; word += 1) {
      view.setUint32(at + word * 4, MARK, true);
    }
    const marks = marksIn(view, 0, 1020);
    new Uint8Array(view.buffer).fill(0);
    return [marks.length, heldBy(101, marks)];
  };
  for (const [at, held] of [
    [101, 64],
    [105, 63],
    [97, 63],
    [600, 0],
  ]) {
    const [count, within] = put(at);
    if (count !== 64 || within !== held) {
      throw new Error(`64 words at ${at}: ${count} found, ${within} in their place`);
    }
  }
}

function leftovers(call) {
  const memory = new Uint8Array(exports.memory.buffer);
  const top = exports.stack_here();
  if (top < PAINTED || top > memory.length) {
    throw new Error("stack outside the paintable region");
  }
  memory.fill(PAINT, top - PAINTED, top);
  const result = call();
  const below = new Uint8Array(exports.memory.buffer).subarray(top - PAINTED, top);
  let left = 0;
  for (const byte of below) {
    if (byte !== PAINT && byte !== 0) {
      left += 1;
    }
  }
  let zeros = 0;
  for (let at = 0; at < below.length; at += 1) {
    if (below[at] === 0) {
      zeros = below.length - at;
      break;
    }
  }
  let skipped = 0;
  let gap = 0;
  for (let at = below.length - zeros; at < below.length; at += 1) {
    if (below[at] === PAINT) {
      skipped += 1;
      gap = Math.max(gap, below.length - at);
    }
  }
  const view = new DataView(below.buffer, below.byteOffset, below.byteLength);
  let depth = 0;
  for (let at = 0; at <= below.length - 64; at += 1) {
    let count = 0;
    while (count < 16 && view.getUint32(at + count * 4, true) === MARK) {
      count += 1;
    }
    if (count === 16) {
      depth = below.length - at;
      break;
    }
  }
  // Up to the end of the caller's 16 bytes.
  const marks = marksIn(new DataView(exports.memory.buffer), top - PAINTED, (top | 15) - 3);
  return { left, zeros, skipped, gap, depth, marks, result };
}

const raw = leftovers(() => exports.uncleared_work(MARK));
if (raw.result !== 11 || raw.depth <= 32 * 1024) {
  throw new Error("uncleared frames missing or too shallow");
}
console.log("uncleared work visible at depth", raw.depth);

const LEAST = exports.least_margin();
const clearings = [1, 2, 4, 8, 16].map((kib) => [
  `steps of ${kib} KiB`,
  () => exports.clear_in_steps(kib, CLEARED, LEAST),
  CLEARED,
]);
// Its own frame, 16 bytes above where the clearing starts, holds the wiped slots of the work and of
// its result, and what nothing writes after them.
clearings.push(["work cleared by with_cleared_stack", () => exports.cleared_work(MARK), 11, 16]);
let clean = 0;
for (const [name, call, expected, own = 0] of clearings) {
  const { left, zeros, skipped, gap, depth, result } = leftovers(call);
  const passed =
    result === expected && depth === 0 && left === 0 && gap <= own && zeros >= CLEARED;
  clean += passed ? 1 : 0;
  console.log(
    `  ${name}: zeros ${zeros} bytes down, ${left} other bytes left, ${skipped} painted among them` +
      (gap > 0 ? `, ${gap} bytes down at most` : ""),
  );
}
console.log(`leftovers: ${clean} of ${clearings.length} checks passed`);
if (clean !== clearings.length) {
  process.exitCode = 1;
}

// The result of cleared work, 64 words of the mark, lies where its caller holds it and nowhere else.
const { marks, result: given } = leftovers(() => exports.cleared_result(MARK));
const own = heldBy(exports.place(), marks);
console.log(`a cleared work's result: ${marks.length} words of it on the stack, ${own} its caller's`);
if (marks.length !== 64 || own !== 64 || given !== (MARK & 1)) {
  process.exitCode = 1;
}

// What cleared work captures by value, 64 words of the mark: once where its caller holds the array,
// and at most once more, in the closure made of it, whose place the caller does not know.
const { marks: captured, result: taken } = leftovers(() => exports.cleared_capture(MARK));
const array = heldBy(exports.place(), captured);
console.log(
  `a cleared work's captures: ${captured.length} words of them on the stack, ${array} its caller's array`,
);
if (array !== 64 || captured.length > 128 || taken !== (MARK & 1)) {
  process.exitCode = 1;
}

// A clearing as deep as the stack goes with the least margin, at every offset of its frames from
// the floor, for every step: it starts a step and 4 KiB more deep, in 16 bytes. Nothing lies below
// the stack's start, so a frame past it traps; a trap is counted and the instance made again.
// Steps of 3 KiB clear nothing, which leaves the zeros of the frames themselves to measure.
const frames = (levels) => leftovers(() => exports.clear_below(3, levels)).zeros;
if (frames(2) - frames(1) !== 16 || frames(100) - frames(1) !== 99 * 16) {
  throw new Error("a level of the floor walk is not 16 bytes deep");
}
let current = instance;
let walked = 0;
let failed = 0;
for (const kib of [1, 2, 4, 8, 16]) {
  for (let levels = 0; levels < (kib * 1024 + 4096) / 16; levels += 1) {
    walked += 1;
    try {
      if (current.exports.clear_below(kib, levels) === 0) {
        failed += 1;
      }
    } catch {
      failed += 1;
      current = (await WebAssembly.instantiate(bytes)).instance;
    }
  }
}
console.log(`floor walk: ${walked - failed} of ${walked} clearings stayed above the stack's start`);
if (failed !== 0) {
  process.exitCode = 1;
}
