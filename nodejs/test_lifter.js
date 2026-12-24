"use strict";

// Self-check for the goto-free structured lifter.
// Node.js mirror of python/test_lifter.py: builds tiny mock protos
// (already classified) and verifies structured if/while/for output
// with never a goto / ::label::.
//
// Run:  node test_lifter.js   (or: npm test)

const assert = require("node:assert/strict");
const { liftBytecodeToLua } = require("./lifter");

function makeProto(rows) {
  // rows: [kind, a, b, c, flags]; jump targets `b` are pcs (1-based
  // positions in the list), matching expanded bytecode layout.
  const handlers = new Map();
  const kindToId = new Map();
  const instructions = [];
  for (const [kind, a, b, c, flags] of rows) {
    if (!kindToId.has(kind)) {
      const opId = kindToId.size + 1;
      kindToId.set(kind, opId);
      handlers.set(opId, [kind, [kind], []]);
    }
    instructions.push([kindToId.get(kind), a, b, c, flags]);
  }
  const proto = { instructions, numParams: 0, protos: [], constants: [] };
  return [proto, handlers];
}

function run(name, rows, expect) {
  const [proto, handlers] = makeProto(rows);
  const out = liftBytecodeToLua(proto, handlers);
  assert.ok(!out.includes("goto"), `${name}: goto found!\n${out}`);
  assert.ok(!out.includes("::"), `${name}: ::label:: found!\n${out}`);
  for (const needle of expect) {
    assert.ok(out.includes(needle), `${name}: expected ${JSON.stringify(needle)} in:\n${out}`);
  }
  console.log(`=== ${name} [no-goto OK] ===`);
  console.log(out);
}

run(
  "sequence",
  [
    ["LOADK", 0, 5, null, 0],
    ["LOADK", 1, 10, null, 0],
    ["ADD_RR", 2, 0, 1, 0],
    ["RETURN1", 2, 0, 0, 0],
  ],
  ["return 5 + 10"]
);

run(
  "if_else",
  [
    ["LOADK", 0, 5, null, 0],
    ["LOADK", 1, 10, null, 0],
    ["EQ", 0, 5, 1, 0], // if r0 == r1 then pc5 else pc4
    ["JMP", 0, 7, null, 0], // else -> pc7
    ["LOADK", 2, 99, null, 0], // then
    ["JMP", 0, 8, null, 0], // -> merge
    ["LOADK", 2, 0, null, 0], // else
    ["RETURN1", 2, 0, 0, 0], // merge
  ],
  ["if r0 == r1 then", "r2 = 99", "r2 = 0", "return r2"]
);

run(
  "while_loop",
  [
    ["LOADK", 0, 0, null, 0],
    ["JMP", 0, 4, null, 0], // -> check pc4
    ["ADD_RK", 0, 0, 1, 0], // body: r0 = r0 + 1 (pc3)
    ["LT", 0, 3, 10, 4], // check: if r0 < 10 then pc3 else pc5
    ["JMP", 0, 7, null, 0], // else -> pc7 (end)
    ["JMP", 0, 3, null, 0], // loop-back trampoline
    ["RETURN1", 0, 0, 0, 0],
  ],
  ["while r0 < 10 do", "r0 = r0 + 1", "return r0"]
);

run(
  "for_loop",
  [
    ["LOADK", 0, 1, null, 0], // init
    ["LOADK", 1, 5, null, 0], // limit
    ["LOADK", 2, 1, null, 0], // step
    ["FORPREP", 0, 7, null, 0], // b = exit pc7
    ["ADD_RK", 4, 3, 1, 0], // body: r4 = r3 + 1
    ["FORLOOP", 0, 4, null, 0], // back to FORPREP (pc4)
    ["RETURN0", 0, 0, 0, 0], // exit
  ],
  ["for i_0 = r0, r1, r2 do", "return"]
);

run(
  "while_nested_if",
  [
    ["LOADK", 0, 0, null, 0],
    ["JMP", 0, 8, null, 0], // -> check pc8
    ["EQ", 0, 5, 5, 4], // body: if r0 == 5 then pc5 else pc4
    ["JMP", 0, 7, null, 0], // else -> pc7 (merge)
    ["LOADK", 1, 1, null, 0], // inner
    ["JMP", 0, 7, null, 0], // -> merge
    ["JMP", 0, 8, null, 0], // -> check
    ["LT", 0, 3, 10, 4], // check: if r0 < 10 then pc3 else pc9
    ["JMP", 0, 11, null, 0], // else -> pc11 (end)
    ["JMP", 0, 3, null, 0], // loop-back trampoline
    ["RETURN1", 0, 0, 0, 0],
  ],
  ["while r0 < 10 do", "if r0 == 5 then", "r1 = 1", "return r0"]
);

console.log("ALL OK");
