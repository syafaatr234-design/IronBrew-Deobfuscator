"use strict";

// Lifts IronBrew2 VM bytecode into readable, *goto-free* Lua source.
// Node.js port of python/lifter.py.  Control flow is reconstructed with
// proper if/else/while/for blocks (structured CFG) instead of goto labels.
// As a safety net, any region that cannot be cleanly structured falls back
// to a small `while true` dispatch loop, so the emitted code never contains
// a goto statement.

const LUA_KEYWORDS = new Set([
  "and", "break", "do", "else", "elseif", "end", "false", "for",
  "function", "if", "in", "local", "nil", "not", "or",
  "repeat", "return", "then", "true", "until", "while",
]);

const IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function isValidIdent(val) {
  return typeof val === "string" && IDENT_RE.test(val) && !LUA_KEYWORDS.has(val);
}

function isInt(val) {
  return typeof val === "number" && Number.isInteger(val);
}

function formatLiteral(val) {
  if (val === null || val === undefined) {
    return "nil";
  }
  if (typeof val === "boolean") {
    return val ? "true" : "false";
  }
  if (typeof val === "number") {
    if (Number.isNaN(val)) {
      return "(0/0)";
    }
    if (val === Infinity) {
      return "(1/0)";
    }
    if (val === -Infinity) {
      return "(-1/0)";
    }
    if (Number.isInteger(val) && Math.abs(val) < 1e15) {
      return String(val);
    }
    return String(val);
  }
  if (typeof val === "string") {
    const escaped = val
      .replace(/\\/g, "\\\\")
      .replace(/"/g, '\\"')
      .replace(/\n/g, "\\n")
      .replace(/\r/g, "\\r")
      .replace(/\t/g, "\\t")
      .replace(/\0/g, "\\0");
    return `"${escaped}"`;
  }
  return String(val);
}

function formatIndex(base, key) {
  if (isValidIdent(key)) {
    return `${base}.${key}`;
  }
  return `${base}[${formatLiteral(key)}]`;
}

function formatGlobal(name) {
  if (isValidIdent(name)) {
    return name;
  }
  return `_G[${formatLiteral(name)}]`;
}

class Expr {
  constructor(text, isAtom = false, isCall = false, isSelf = false, selfObj = null, selfKey = null) {
    this.text = text;
    this.isAtom = isAtom;
    this.isCall = isCall;
    this.isSelf = isSelf;
    this.selfObj = selfObj;
    this.selfKey = selfKey;
  }

  parenIfNeeded() {
    if (this.isAtom) {
      return this.text;
    }
    return `(${this.text})`;
  }
}

const CMP_MAP = { EQ: "==", NEQ: "~=", LT: "<", LE: "<=", GT: ">", GE: ">=" };
const ARITH_MAP = { ADD: "+", SUB: "-", MUL: "*", DIV: "/", MOD: "%", POW: "^" };

function setsEqual(a, b) {
  if (a.size !== b.size) {
    return false;
  }
  for (const x of a) {
    if (!b.has(x)) {
      return false;
    }
  }
  return true;
}

class LuaLifter {
  constructor(classifiedHandlers) {
    this.handlers = classifiedHandlers; // Map(opId -> [kind, subOps, parts])
    this.varCounter = 0;
    this.regs = new Map();
    this.topReg = -1;
    this.pendingSelf = new Map();
    this.proto = null;
    this.loopVarBlocks = new Map();
    this.curPad = "";
    this.activeHeaders = [];
    this.usedRegs = new Set();
  }

  handlerEntry(opId) {
    if (this.handlers instanceof Map) {
      return this.handlers.get(opId);
    }
    return this.handlers[opId];
  }

  // ------------------------------------------------------------------
  // Public API
  // ------------------------------------------------------------------
  liftProto(proto, indent = 0, name = null, isRoot = false) {
    // Nested (closure) protos re-enter here; save the parent's
    // structuring state so the child cannot corrupt it.
    const savedActive = this.activeHeaders;
    const savedLvb = this.loopVarBlocks;
    const savedUsed = this.usedRegs;
    this.activeHeaders = [];
    this.usedRegs = new Set();

    this.proto = proto;
    this.regs = new Map();
    this.topReg = -1;
    this.pendingSelf = new Map();
    this.loopVarBlocks = new Map();
    const pad = "    ".repeat(indent);
    const params = [];
    for (let i = 0; i < proto.numParams; i++) {
      params.push(`arg${i}`);
    }
    let paramsStr = params.join(", ");
    if (proto.numParams === 0) {
      paramsStr = "...";
    } else if (proto.instructions.some((ins) => this.usesVararg(ins))) {
      paramsStr = params.concat(["..."]).join(", ");
    }

    const lines = [];
    let bodyIndent;
    if (!isRoot) {
      if (name) {
        lines.push(`${pad}local function ${name}(${paramsStr})`);
      } else {
        lines.push(`${pad}function(${paramsStr})`);
      }
      bodyIndent = indent + 1;
    } else {
      bodyIndent = indent;
    }

    const bodyPad = "    ".repeat(bodyIndent);
    this.curPad = bodyPad;

    const expanded = this.expandInstructions(proto.instructions);
    // VM registers are materialised as plain `rN` locals.  Assignments
    // are flushed at block boundaries (see flushRegs) so values survive
    // jumps, branches and loop iterations.  Which registers are actually
    // used is only known after emission, so the `local` declaration is
    // inserted at the top of the finished body below.
    const bodyPrefix = [];
    for (let i = 0; i < proto.numParams; i++) {
      bodyPrefix.push(bodyPad + `r${i} = arg${i}`);
      this.usedRegs.add(i);
    }
    this.regs = new Map();
    for (let i = 0; i < proto.numParams; i++) {
      this.regs.set(i, new Expr(`r${i}`, true));
    }

    let body;
    if (expanded.length === 0) {
      body = [`${bodyPad}-- (empty)`];
    } else {
      try {
        const B = this.buildBlocks(expanded);
        this.loopVarBlocks = B.loopVarBlocks;
        body = bodyPrefix.concat(this.structure(B, B.entry, bodyPad, new Set(), null));
      } catch (e) {
        // Never emit goto: fall back to a dispatch loop.
        body = bodyPrefix.concat(this.dispatchLoop(expanded, bodyPad));
      }
      // Lua allows at most 200 active locals per function; for very
      // register-heavy protos skip the declaration (the `rN` assignments
      // then fall back to globals, as in the legacy goto-based lifter).
      if (this.usedRegs.size > 0 && this.usedRegs.size <= 180) {
        const decl = [...this.usedRegs].sort((a, b) => a - b).map((i) => `r${i}`).join(", ");
        body.unshift(bodyPad + `local ${decl}`);
      }
    }

    lines.push(...body);

    if (!isRoot) {
      lines.push(`${pad}end`);
    }

    this.activeHeaders = savedActive;
    this.loopVarBlocks = savedLvb;
    this.usedRegs = savedUsed;
    return lines;
  }

  // ------------------------------------------------------------------
  // Register / expression helpers
  // ------------------------------------------------------------------
  newVar(prefix = "v") {
    this.varCounter += 1;
    return `${prefix}_${this.varCounter}`;
  }

  getReg(idx) {
    if (this.regs.has(idx)) {
      return this.regs.get(idx);
    }
    if (isInt(idx)) {
      this.usedRegs.add(idx);
      return new Expr(`r${idx}`, true);
    }
    return new Expr(formatLiteral(idx), true);
  }

  resetRegs(blockId) {
    // Registers are materialised as plain `rN` locals (declared at the top
    // of every lifted function), so a fresh block starts with no inlined
    // expressions: getReg falls back to the `rN` name, which every
    // assignment flushed at a block boundary has populated.
    this.regs = new Map();
    this.pendingSelf = new Map();
    if (this.loopVarBlocks.has(blockId)) {
      const [reg, varName] = this.loopVarBlocks.get(blockId);
      this.regs.set(reg, new Expr(varName, true));
    }
  }

  flushRegs(pad) {
    // Materialise pending register expressions as `rN = ...` lines.
    // Called at every block boundary so values computed (but not yet
    // emitted) in one block are visible - by their `rN` name - in
    // successor blocks, loop bodies and code after a loop.
    const lines = [];
    const idxs = [...this.regs.keys()]
      .filter((k) => isInt(k))
      .sort((a, b) => a - b);
    for (const idx of idxs) {
      const txt = this.regs.get(idx).text;
      if (txt === `r${idx}`) {
        continue;
      }
      this.usedRegs.add(idx);
      lines.push(pad + `r${idx} = ${txt}`);
    }
    return lines;
  }

  usesVararg(ins) {
    const opId = ins[0];
    const entry = this.handlerEntry(opId);
    if (!entry) {
      return false;
    }
    const subOps = entry[1];
    return subOps.includes("VARARG");
  }

  // ------------------------------------------------------------------
  // Instruction expansion
  // ------------------------------------------------------------------
  expandInstructions(instrs) {
    const expanded = [];
    let i = 0;
    const total = instrs.length;
    while (i < total) {
      const pc = i + 1;
      const [opId, a, b, c, flags] = instrs[i];
      const entry = this.handlerEntry(opId);
      if (!entry) {
        expanded.push([pc, "UNKNOWN", a, b, c, flags, opId]);
        i += 1;
        continue;
      }
      const kind = entry[0];
      const subOps = entry[1];
      if (kind === "SUPEROP") {
        subOps.forEach((subOp, stepIdx) => {
          if (i + stepIdx < total) {
            const [sOpId, sA, sB, sC, sFlags] = instrs[i + stepIdx];
            expanded.push([i + stepIdx + 1, subOp, sA, sB, sC, sFlags, sOpId]);
          }
        });
        i += Math.max(1, subOps.length);
      } else {
        expanded.push([pc, kind, a, b, c, flags, opId]);
        i += 1;
      }
    }
    return expanded;
  }

  findForLoops(expanded) {
    const pairs = new Map();
    const n = expanded.length;
    for (let i = 0; i < n; i++) {
      if (expanded[i][1] !== "FORPREP") {
        continue;
      }
      const fpPc = expanded[i][0];
      for (let j = i + 1; j < n; j++) {
        if (expanded[j][1] === "FORLOOP" && expanded[j][3] === fpPc) {
          pairs.set(i, j);
          break;
        }
      }
    }
    return pairs;
  }

  // ------------------------------------------------------------------
  // Basic block + CFG construction
  // ------------------------------------------------------------------
  buildBlocks(expanded) {
    const n = expanded.length;
    const pcToIdx = new Map();
    for (let i = 0; i < n; i++) {
      pcToIdx.set(expanded[i][0], i);
    }
    const tidx = (pc) => (pcToIdx.has(pc) ? pcToIdx.get(pc) : n - 1);

    const forPairs = this.findForLoops(expanded);
    const forPairValues = new Set(forPairs.values());
    // Instructions skipped by a preceding LOADBOOL-with-C.
    const skipped = new Set();

    // First pass: classify each instruction's terminator (targets kept as
    // instruction indices; resolved to block ids afterwards).
    const raw = new Array(n).fill(null);
    for (let i = 0; i < n; i++) {
      const [pc, kind, a, b, c, flags] = expanded[i];
      if (kind === "JMP") {
        raw[i] = { type: "jmp", target: tidx(b) };
      } else if (kind in CMP_MAP) {
        raw[i] = {
          type: "if", kind, a, c, flags,
          then: tidx(b), else: i + 1, neg: false,
        };
      } else if (kind === "TEST_JMP" || kind === "TESTSET" || kind === "TESTSET_NOT") {
        const neg = kind === "TEST_NOT_JMP" || kind === "TESTSET_NOT";
        raw[i] = {
          type: "if", kind: "TEST", a, c: null, flags,
          then: tidx(b), else: i + 1, neg,
        };
      } else if (kind === "TEST") {
        const jb = i + 1 < n ? expanded[i + 1][3] : b;
        raw[i] = {
          type: "if", kind: "TEST", a, c: null, flags,
          then: tidx(jb), else: i + 2, neg: false,
        };
      } else if (kind === "TEST_NOT") {
        const jb = i + 1 < n ? expanded[i + 1][3] : b;
        raw[i] = {
          type: "if", kind: "TEST", a, c: null, flags,
          then: tidx(jb), else: i + 2, neg: true,
        };
      } else if (
        kind === "RETURN0" || kind === "RETURN1" || kind === "RETURN_FIXED" ||
        kind === "RETURN_TOP" || kind === "RETURN"
      ) {
        raw[i] = { type: "return" };
      } else if (kind === "FORPREP") {
        if (forPairs.has(i)) {
          raw[i] = {
            type: "forprep", fp: i, fl: forPairs.get(i),
            body: i + 1, exit: tidx(b),
          };
        } else {
          raw[i] = {
            type: "if", kind: "TEST", a, c: null, flags,
            then: i + 1, else: tidx(b), neg: false,
          };
        }
      } else if (kind === "FORLOOP") {
        if (forPairValues.has(i)) {
          raw[i] = { type: "loopback" };
        } else {
          raw[i] = { type: "jmp", target: tidx(b) };
        }
      } else if (kind === "LOADBOOL" && b !== 0 && b !== false && b !== null && b !== undefined && i + 1 < n) {
        // LOADBOOL with skip-next: the following instruction is dead.
        skipped.add(i + 1);
        raw[i] = { type: "seq_skip", next: i + 2 };
      } else {
        raw[i] = { type: "seq", next: i + 1 };
      }
    }

    // Basic blocks: a block runs from a leader instruction up to and
    // including the next real terminator (jmp / if / forprep / return /
    // loopback / seq_skip), or up to the instruction before the next
    // leader.  Ordinary ("seq") instructions stay inside the block.
    const TERMINATORS = new Set(["jmp", "if", "forprep", "return", "loopback", "seq_skip"]);
    const leaders = new Set([0]);
    for (let i = 0; i < n; i++) {
      if (skipped.has(i)) {
        continue;
      }
      const t = raw[i];
      if (t.type === "jmp") {
        leaders.add(t.target);
      } else if (t.type === "if") {
        leaders.add(t.then);
        leaders.add(t.else);
      } else if (t.type === "forprep") {
        leaders.add(t.body);
        leaders.add(t.exit);
      }
      if (TERMINATORS.has(t.type)) {
        let nxt = i + 1;
        while (nxt < n && skipped.has(nxt)) {
          nxt += 1;
        }
        if (nxt < n) {
          leaders.add(nxt);
        }
      }
      if (t.type === "seq_skip") {
        let nxt = i + 2;
        while (nxt < n && skipped.has(nxt)) {
          nxt += 1;
        }
        if (nxt < n) {
          leaders.add(nxt);
        }
      }
    }
    const leaderList = [...leaders]
      .filter((s) => s < n && !skipped.has(s))
      .sort((x, y) => x - y);
    const leaderSet = new Set(leaderList);

    const blocks = [];
    const instrToBlock = new Map();
    leaderList.forEach((s, bi) => {
      let e = s;
      while (true) {
        if (TERMINATORS.has(raw[e].type)) {
          break;
        }
        if (e + 1 >= n || leaderSet.has(e + 1) || skipped.has(e + 1)) {
          break;
        }
        e += 1;
      }
      while (e >= s && skipped.has(e)) {
        e -= 1;
      }
      for (let k = s; k <= e; k++) {
        if (!skipped.has(k)) {
          instrToBlock.set(k, bi);
        }
      }
      blocks.push({ id: bi, start: s, end: e, term: raw[e] });
    });

    // Resolve terminator targets to block ids.
    for (const blk of blocks) {
      const t = blk.term;
      if (t.type === "jmp") {
        t.target = instrToBlock.has(t.target) ? instrToBlock.get(t.target) : blk.id;
      } else if (t.type === "if") {
        t.then = instrToBlock.has(t.then) ? instrToBlock.get(t.then) : blk.id;
        t.else = instrToBlock.has(t.else) ? instrToBlock.get(t.else) : blk.id;
      } else if (t.type === "forprep") {
        t.body = instrToBlock.has(t.body) ? instrToBlock.get(t.body) : blk.id;
        t.exit = instrToBlock.has(t.exit) ? instrToBlock.get(t.exit) : blk.id;
      }
    }

    // CFG successors / predecessors.
    const succ = blocks.map(() => []);
    const pred = blocks.map(() => []);
    blocks.forEach((blk, bi) => {
      const t = blk.term;
      let tb = [];
      if (t.type === "jmp") {
        tb = [t.target];
      } else if (t.type === "if") {
        tb = [t.then, t.else];
      } else if (t.type === "forprep") {
        tb = [t.body, t.exit];
      } else if (t.type === "seq" || t.type === "seq_skip") {
        if (t.next < n) {
          tb = [instrToBlock.has(t.next) ? instrToBlock.get(t.next) : bi];
        }
      }
      for (const x of tb) {
        if (!succ[bi].includes(x)) {
          succ[bi].push(x);
          pred[x].push(bi);
        }
      }
    });

    const dom = this.computeDoms(blocks.length, succ, 0);
    const exits = [];
    blocks.forEach((blk, bi) => {
      if (
        (blk.term.type === "return" || blk.term.type === "seq") &&
        blk.end === n - 1
      ) {
        exits.push(bi);
      }
    });
    if (exits.length === 0) {
      exits.push(blocks.length - 1);
    }
    const postIdom = this.computePostDoms(blocks.length, succ, exits);

    const loopHeaders = new Set();
    for (let u = 0; u < blocks.length; u++) {
      if (dom[u] === null) {
        continue;
      }
      for (const v of succ[u]) {
        if (dom[u].has(v)) {
          loopHeaders.add(v);
        }
      }
    }
    // Numeric for-loops are handled separately.
    for (const blk of blocks) {
      if (blk.term.type === "forprep") {
        loopHeaders.delete(blk.id);
      }
    }

    // Loop body register mapping for numeric for-loops.
    const loopVarBlocks = new Map();
    for (const blk of blocks) {
      if (blk.term.type !== "forprep") {
        continue;
      }
      const fpIdx = blk.term.fp;
      const flIdx = blk.term.fl;
      const a = expanded[fpIdx][2];
      const varName = `i_${a}`;
      const bodyEntry = blk.term.body;
      const exitBlk = blk.term.exit;
      const visited = new Set();
      const stack = [bodyEntry];
      while (stack.length) {
        const cur = stack.pop();
        if (visited.has(cur) || cur === exitBlk) {
          continue;
        }
        visited.add(cur);
        loopVarBlocks.set(cur, [a + 3, varName]);
        for (const nxt of succ[cur]) {
          if (nxt !== exitBlk) {
            stack.push(nxt);
          }
        }
      }
      if (instrToBlock.has(flIdx)) {
        loopVarBlocks.set(instrToBlock.get(flIdx), [a + 3, varName]);
      }
    }

    const loopFollow = new Map();
    for (const h of loopHeaders) {
      loopFollow.set(h, postIdom[h] !== null && postIdom[h] !== undefined ? postIdom[h] : blocks.length);
    }

    this.loopVarBlocks = loopVarBlocks;
    return {
      blocks,
      succ,
      pred,
      dom,
      postIdom,
      entry: 0,
      loopHeaders,
      loopFollow,
      instrToBlock,
      expanded,
      loopVarBlocks,
    };
  }

  computeDoms(nb, succ, entry) {
    const dom = new Array(nb).fill(null);
    dom[entry] = new Set([entry]);
    let changed = true;
    while (changed) {
      changed = false;
      for (let i = 0; i < nb; i++) {
        if (i === entry) {
          continue;
        }
        const preds = [];
        for (let p = 0; p < nb; p++) {
          if (succ[p].includes(i)) {
            preds.push(p);
          }
        }
        if (preds.length === 0) {
          continue;
        }
        const pds = preds.map((p) => dom[p]).filter((d) => d !== null);
        if (pds.length === 0) {
          continue;
        }
        let inter = new Set(pds[0]);
        for (let k = 1; k < pds.length; k++) {
          inter = new Set([...inter].filter((x) => pds[k].has(x)));
        }
        inter.add(i);
        if (dom[i] === null || !setsEqual(dom[i], inter)) {
          dom[i] = inter;
          changed = true;
        }
      }
    }
    return dom;
  }

  computePostDoms(nb, succ, exits) {
    // Post-dominators are dominators in the reversed CFG whose entry is a
    // synthetic exit node (index `nb`).  For every original node:
    //   PD(n) = {n} union intersection of PD(s) over successors s of n
    // with PD(exit) = {exit}.  Terminal blocks (return / fall-off-end) get
    // the synthetic exit as their only successor.
    const exitSet = new Set(exits);
    const succExt = [];
    for (let u = 0; u < nb + 1; u++) {
      succExt.push([]);
    }
    for (let u = 0; u < nb; u++) {
      if (exitSet.has(u) || succ[u].length === 0) {
        succExt[u] = [nb];
      } else {
        succExt[u] = [...succ[u]];
      }
    }
    const post = new Array(nb + 1).fill(null);
    post[nb] = new Set([nb]);
    let changed = true;
    while (changed) {
      changed = false;
      for (let i = 0; i < nb; i++) {
        const known = succExt[i].map((s) => post[s]).filter((d) => d !== null);
        if (known.length === 0) {
          continue;
        }
        let inter = new Set(known[0]);
        for (let k = 1; k < known.length; k++) {
          inter = new Set([...inter].filter((x) => known[k].has(x)));
        }
        inter.add(i);
        if (post[i] === null || !setsEqual(post[i], inter)) {
          post[i] = inter;
          changed = true;
        }
      }
    }
    // Immediate post-dominator: the strict post-dominator that is itself
    // post-dominated by every other strict post-dominator.
    const ipdom = new Array(nb).fill(null);
    for (let v = 0; v < nb; v++) {
      if (post[v] === null) {
        continue;
      }
      const candidates = [...post[v]].filter((d) => d !== v);
      for (const d of candidates) {
        if (post[d] !== null && candidates.every((e) => post[d].has(e))) {
          ipdom[v] = d;
          break;
        }
      }
    }
    return ipdom;
  }

  // ------------------------------------------------------------------
  // Condition reconstruction
  // ------------------------------------------------------------------
  buildCond(term) {
    const kind = term.kind;
    const a = term.a;
    const c = term.c;
    const flags = term.flags;
    if (kind in CMP_MAP) {
      const sym = CMP_MAP[kind];
      const left = (flags & 1) === 0 ? this.getReg(a) : new Expr(formatLiteral(a), true);
      const right = (flags & 4) === 0 ? this.getReg(c) : new Expr(formatLiteral(c), true);
      return `${left.text} ${sym} ${right.text}`;
    }
    const val = this.getReg(a);
    return val.text;
  }

  // ------------------------------------------------------------------
  // Structured code generation
  // ------------------------------------------------------------------
  structure(B, entry, pad, follow, loopCtx) {
    if (follow.has(entry)) {
      return [];
    }
    if (this.activeHeaders.includes(entry)) {
      // Back-edge into a loop header that is already being emitted: the
      // enclosing loop construct accounts for this path.
      return [];
    }
    const blk = B.blocks[entry];
    this.curPad = pad;
    // A loop header we are entering (not re-entering via a back edge).
    if (B.loopHeaders.has(entry) && (loopCtx === null || loopCtx.header !== entry)) {
      return this.emitLoopHeader(B, entry, pad, follow);
    }
    this.resetRegs(entry);
    const out = [];
    const t = blk.term;

    // Normal (non-terminator) statements of this block.
    const endExcl = t.type === "seq_skip" ? blk.end + 1 : blk.end;
    for (let i = blk.start; i < endExcl; i++) {
      for (const ln of this.emitOne(B.expanded[i])) {
        out.push(pad + ln);
      }
    }

    if (t.type === "return") {
      for (const ln of this.emitOne(B.expanded[blk.end])) {
        out.push(pad + ln);
      }
      return out;
    }

    if (t.type === "loopback") {
      out.push(...this.flushRegs(pad));
      return out;
    }

    if (t.type === "seq") {
      // The terminator is an ordinary statement when this block ends only
      // because the next instruction starts a new block (or the function
      // falls off the end).
      for (const ln of this.emitOne(B.expanded[blk.end])) {
        out.push(pad + ln);
      }
      out.push(...this.flushRegs(pad));
      if (t.next < B.expanded.length) {
        const nxt = B.instrToBlock.has(t.next) ? B.instrToBlock.get(t.next) : entry;
        if (loopCtx !== null && nxt === loopCtx.header) {
          return out; // loop back-edge
        }
        out.push(...this.structure(B, nxt, pad, follow, loopCtx));
      }
      return out;
    }

    if (t.type === "seq_skip") {
      out.push(...this.flushRegs(pad));
      if (t.next < B.expanded.length) {
        const nxt = B.instrToBlock.has(t.next) ? B.instrToBlock.get(t.next) : entry;
        if (loopCtx !== null && nxt === loopCtx.header) {
          return out; // loop back-edge
        }
        out.push(...this.structure(B, nxt, pad, follow, loopCtx));
      }
      return out;
    }

    if (t.type === "jmp") {
      out.push(...this.flushRegs(pad));
      if (loopCtx !== null && t.target === loopCtx.header) {
        return out; // loop back-edge
      }
      out.push(...this.structure(B, t.target, pad, follow, loopCtx));
      return out;
    }

    if (t.type === "forprep") {
      out.push(...this.flushRegs(pad));
      this.resetRegs(entry);
      out.push(...this.emitForLoop(B, entry, pad, follow));
      return out;
    }

    if (t.type === "if") {
      const thenBlk = t.then;
      const elseBlk = t.else;
      // Loop-close conditional inside a loop: one branch returns to the
      // loop header (continue) and the other leaves the loop.
      if (
        loopCtx !== null &&
        ((thenBlk === loopCtx.header && elseBlk === loopCtx.follow) ||
          (elseBlk === loopCtx.header && thenBlk === loopCtx.follow))
      ) {
        out.push(...this.flushRegs(pad));
        this.resetRegs(entry);
        out.push(...this.emitLoopClose(B, t, pad, loopCtx));
        return out;
      }
      // Plain if / else with a common merge point.
      let merge = B.postIdom[entry];
      if (merge === null || merge === undefined || merge >= B.blocks.length) {
        merge = !B.loopHeaders.has(elseBlk) ? elseBlk : thenBlk;
      }
      // Flush this block's assignments, then build the condition from the
      // materialised `rN` names before entering either branch (branch
      // recursion resets the register environment).
      out.push(...this.flushRegs(pad));
      this.resetRegs(entry);
      let cond = this.buildCond(t);
      if (t.neg) {
        cond = `not (${cond})`;
      }
      const follow2 = new Set(follow);
      follow2.add(merge);
      const thenLines = this.structure(B, thenBlk, pad + "    ", follow2, loopCtx);
      const elseLines = this.structure(B, elseBlk, pad + "    ", follow2, loopCtx);
      out.push(pad + `if ${cond} then`);
      out.push(...thenLines);
      if (elseLines.length) {
        out.push(pad + "else");
        out.push(...elseLines);
      }
      out.push(pad + "end");
      if (!follow.has(merge)) {
        const followMerge = new Set(follow);
        followMerge.add(entry);
        out.push(...this.structure(B, merge, pad, followMerge, loopCtx));
      }
      return out;
    }

    // Unexpected terminator: fall back to a dispatch loop for safety.
    out.push(...this.dispatchLoop(B.expanded, pad));
    return out;
  }

  emitLoopClose(B, t, pad, loopCtx) {
    const thenBlk = t.then;
    const header = loopCtx.header;
    let cond = this.buildCond(t);
    if (t.neg) {
      cond = `not (${cond})`;
    }
    if (thenBlk === header) {
      // condition true -> continue (loop back); exit when false.
      return [pad + `if not (${cond}) then`, pad + "    break", pad + "end"];
    }
    return [pad + `if ${cond} then`, pad + "    break", pad + "end"];
  }

  emitLoopHeader(B, entry, pad, follow) {
    const blk = B.blocks[entry];
    const t = blk.term;
    this.activeHeaders.push(entry);
    this.resetRegs(entry);
    const followBlk = B.loopFollow.has(entry) ? B.loopFollow.get(entry) : B.blocks.length;
    const ctx = { header: entry, follow: followBlk };
    const bodyPad = pad + "    ";
    // Header block's own statements belong inside the loop body.
    const endExcl = t.type === "seq_skip" || t.type === "seq" ? blk.end + 1 : blk.end;
    const preLines = [];
    for (let i = blk.start; i < endExcl; i++) {
      for (const ln of this.emitOne(B.expanded[i])) {
        preLines.push(bodyPad + ln);
      }
    }
    const out = [];
    if (t.type === "if") {
      // Conditional loop header: the in-loop successor keeps control in
      // the loop, the other successor is the loop-follow (exit).  The
      // condition is snapshot before the body recursion resets regs.
      const thenBlk = t.then;
      const elseBlk = t.else;
      const inLoop = thenBlk !== followBlk ? thenBlk : elseBlk;
      let cond = this.buildCond(t);
      if (t.neg) {
        cond = `not (${cond})`;
      }
      if (inLoop === elseBlk) {
        cond = `not (${cond})`;
      }
      out.push(pad + `while ${cond} do`);
      out.push(...preLines);
      const bodyFollow = new Set(follow);
      bodyFollow.add(followBlk);
      out.push(...this.structure(B, inLoop, bodyPad, bodyFollow, ctx));
      out.push(pad + "end");
    } else {
      // Sequential / unconditional header: post-tested infinite loop.
      // The exit is taken via a break at a loop-close conditional (or a
      // return) inside the body.
      out.push(pad + "while true do");
      out.push(...preLines);
      let nxtBlock = null;
      if (t.type === "seq" || t.type === "seq_skip") {
        if ((t.next ?? 0) < B.expanded.length) {
          nxtBlock = B.instrToBlock.has(t.next) ? B.instrToBlock.get(t.next) : entry;
        }
      } else if (t.type === "jmp") {
        nxtBlock = t.target;
      }
      if (nxtBlock !== null && nxtBlock !== entry) {
        const bodyFollow = new Set(follow);
        bodyFollow.add(followBlk);
        out.push(...this.structure(B, nxtBlock, bodyPad, bodyFollow, ctx));
      }
      out.push(pad + "end");
    }
    if (!follow.has(followBlk) && followBlk < B.blocks.length) {
      this.resetRegs(followBlk);
      const followFollow = new Set(follow);
      followFollow.add(entry);
      out.push(...this.structure(B, followBlk, pad, followFollow, ctx));
    }
    this.activeHeaders.pop();
    return out;
  }

  emitForLoop(B, entry, pad, follow) {
    this.activeHeaders.push(entry);
    const blk = B.blocks[entry];
    const fpIdx = blk.term.fp;
    const a = B.expanded[fpIdx][2];
    const bodyEntry = blk.term.body;
    const exitBlk = blk.term.exit;
    const varName = `i_${a}`;
    const init = this.getReg(a).text;
    const limit = isInt(a) ? this.getReg(a + 1).text : "0";
    const step = isInt(a) ? this.getReg(a + 2).text : "1";
    const out = [pad + `for ${varName} = ${init}, ${limit}, ${step} do`];
    const savedRegs = this.regs;
    const savedTop = this.topReg;
    const savedPending = this.pendingSelf;
    const savedProto = this.proto;
    this.regs = new Map();
    if (isInt(a)) {
      this.regs.set(a + 3, new Expr(varName, true));
    }
    const bodyFollow = new Set(follow);
    bodyFollow.add(exitBlk);
    const body = this.structure(B, bodyEntry, pad + "    ", bodyFollow, null);
    out.push(...body);
    out.push(pad + "end");
    if (!follow.has(exitBlk)) {
      this.resetRegs(exitBlk);
      const exitFollow = new Set(follow);
      exitFollow.add(entry);
      out.push(...this.structure(B, exitBlk, pad, exitFollow, null));
    }
    this.regs = savedRegs;
    this.topReg = savedTop;
    this.pendingSelf = savedPending;
    this.proto = savedProto;
    this.activeHeaders.pop();
    return out;
  }

  // ------------------------------------------------------------------
  // Operand emission (control-flow free; returns raw statement lines)
  // ------------------------------------------------------------------
  emitOne(instr) {
    const [pc, opKind, a, b, c, flags, origOp] = instr;
    const lines = [];

    if (opKind === "MOVE") {
      const val = this.getReg(b);
      if (val.isCall || !val.isAtom) {
        const vname = this.newVar("v");
        lines.push(`local ${vname} = ${val.text}`);
        this.regs.set(a, new Expr(vname, true));
      } else {
        this.regs.set(a, val);
      }
    } else if (opKind === "LOADK") {
      this.regs.set(a, new Expr(formatLiteral(b), true));
    } else if (opKind === "LOADBOOL") {
      const lit = b !== 0 && b !== false && b !== null && b !== undefined ? "true" : "false";
      this.regs.set(a, new Expr(lit, true));
    } else if (opKind === "LOADNIL1") {
      this.regs.set(a, new Expr("nil", true));
    } else if (opKind === "LOADNIL") {
      const startR = isInt(a) ? a : 0;
      const endR = isInt(b) ? b : startR;
      for (let r = startR; r <= endR; r++) {
        this.regs.set(r, new Expr("nil", true));
      }
    } else if (opKind === "GETGLOBAL") {
      this.regs.set(a, new Expr(formatGlobal(b), true));
    } else if (opKind === "SETGLOBAL") {
      lines.push(`${formatGlobal(b)} = ${this.getReg(a).text}`);
    } else if (opKind === "GETUPVAL") {
      this.regs.set(a, new Expr(`upval_${b}`, true));
    } else if (opKind === "SETUPVAL") {
      lines.push(`upval_${b} = ${this.getReg(a).text}`);
    } else if (opKind === "NEWTABLE") {
      const vname = this.newVar("t");
      this.regs.set(a, new Expr(vname, true));
      lines.push(`local ${vname} = {}`);
    } else if (opKind === "GETTABLE_RK") {
      const base = this.getReg(b);
      const baseTxt = !base.isAtom ? base.parenIfNeeded() : base.text;
      this.regs.set(a, new Expr(formatIndex(baseTxt, c), true));
    } else if (opKind === "GETTABLE_RR") {
      const base = this.getReg(b);
      const key = this.getReg(c);
      const baseTxt = !base.isAtom ? base.parenIfNeeded() : base.text;
      this.regs.set(a, new Expr(`${baseTxt}[${key.text}]`, true));
    } else if (opKind === "SETTABLE_KR") {
      lines.push(`${formatIndex(this.getReg(a).text, b)} = ${this.getReg(c).text}`);
    } else if (opKind === "SETTABLE_KK") {
      lines.push(`${formatIndex(this.getReg(a).text, b)} = ${formatLiteral(c)}`);
    } else if (opKind === "SETTABLE_RR") {
      lines.push(`${this.getReg(a).text}[${this.getReg(b).text}] = ${this.getReg(c).text}`);
    } else if (opKind === "SETTABLE_RK") {
      lines.push(`${this.getReg(a).text}[${this.getReg(b).text}] = ${formatLiteral(c)}`);
    } else if (
      opKind.startsWith("ADD_") || opKind.startsWith("SUB_") || opKind.startsWith("MUL_") ||
      opKind.startsWith("DIV_") || opKind.startsWith("MOD_") || opKind.startsWith("POW_")
    ) {
      const us = opKind.indexOf("_");
      const baseOp = opKind.slice(0, us);
      const mode = opKind.slice(us + 1);
      const sym = ARITH_MAP[baseOp];
      const left = mode[0] === "R" ? this.getReg(b) : new Expr(formatLiteral(b), true);
      const right = mode[1] === "R" ? this.getReg(c) : new Expr(formatLiteral(c), true);
      this.regs.set(a, new Expr(`${left.isAtom ? left.text : left.parenIfNeeded()} ${sym} ${right.isAtom ? right.text : right.parenIfNeeded()}`, false));
    } else if (opKind === "UNM") {
      this.regs.set(a, new Expr(`-${this.getReg(b).parenIfNeeded()}`, false));
    } else if (opKind === "NOT") {
      this.regs.set(a, new Expr(`not ${this.getReg(b).parenIfNeeded()}`, false));
    } else if (opKind === "LEN") {
      this.regs.set(a, new Expr(`#${this.getReg(b).parenIfNeeded()}`, false));
    } else if (opKind === "CONCAT") {
      if (isInt(b) && isInt(c) && b <= c) {
        const parts = [];
        for (let r = b; r <= c; r++) {
          parts.push(this.getReg(r).parenIfNeeded());
        }
        this.regs.set(a, new Expr(parts.join(" .. "), false));
      } else {
        this.regs.set(a, new Expr(`r${b} .. r${c}`, false));
      }
    } else if (opKind === "SELF_K") {
      const obj = this.getReg(b);
      if (isInt(a)) {
        this.regs.set(a + 1, obj);
        const methodTxt = isValidIdent(c) ? `${obj.text}:${c}` : formatIndex(obj.text, c);
        this.regs.set(a, new Expr(methodTxt, true, false, true, obj, c));
        this.pendingSelf.set(a, isValidIdent(c));
      }
    } else if (opKind === "SELF_R") {
      const obj = this.getReg(b);
      const key = this.getReg(c);
      if (isInt(a)) {
        this.regs.set(a + 1, obj);
        this.regs.set(a, new Expr(`${obj.text}[${key.text}]`, true, false, false));
        this.pendingSelf.set(a, false);
      }
    } else if (
      [
        "CALL_0_0", "CALL_0_1", "CALL_0_MULTI",
        "CALL_1_0", "CALL_1_1", "CALL_1_MULTI",
        "CALL_FIXED_0", "CALL_FIXED_1", "CALL_FIXED_MULTI",
        "CALL_TOP_0", "CALL_TOP_1", "CALL_TOP_MULTI",
      ].includes(opKind)
    ) {
      const fnExpr = this.getReg(a);
      const pending = this.pendingSelf.has(a) ? this.pendingSelf.get(a) : null;
      this.pendingSelf.delete(a);
      const isMethod = pending === true || fnExpr.isSelf;
      let callTxt;
      if (!isInt(a)) {
        callTxt = `${fnExpr.text}()`;
      } else if (opKind.startsWith("CALL_0_")) {
        callTxt = `${fnExpr.text}()`;
      } else if (opKind.startsWith("CALL_1_")) {
        const argsList = isMethod ? [] : [this.getReg(a + 1).text];
        callTxt = `${fnExpr.text}(${argsList.join(", ")})`;
      } else if (opKind.startsWith("CALL_FIXED_")) {
        const startArg = isMethod ? a + 2 : a + 1;
        const endArg = typeof b === "number" ? Math.trunc(b) : startArg - 1;
        const argsList = [];
        for (let r = startArg; r <= endArg; r++) {
          argsList.push(this.getReg(r).text);
        }
        callTxt = `${fnExpr.text}(${argsList.join(", ")})`;
      } else {
        const startArg = isMethod ? a + 2 : a + 1;
        const endArg = this.topReg >= startArg ? this.topReg : startArg - 1;
        const argsList = [];
        for (let r = startArg; r <= endArg; r++) {
          argsList.push(this.getReg(r).text);
        }
        callTxt = `${fnExpr.text}(${argsList.join(", ")})`;
      }
      if (opKind.endsWith("_0")) {
        lines.push(callTxt);
      } else if (opKind.endsWith("_1")) {
        const vname = this.newVar("v");
        lines.push(`local ${vname} = ${callTxt}`);
        this.regs.set(a, new Expr(vname, true, true));
        this.topReg = a;
      } else {
        const vname = this.newVar("res");
        lines.push(`local ${vname} = ${callTxt}`);
        this.regs.set(a, new Expr(vname, true, true));
        this.topReg = a;
      }
    } else if (opKind === "TAILCALL") {
      const fnExpr = this.getReg(a);
      const pending = this.pendingSelf.has(a) ? this.pendingSelf.get(a) : null;
      this.pendingSelf.delete(a);
      const isMethod = pending === true || fnExpr.isSelf;
      const startArg = isMethod ? a + 2 : a + 1;
      const endArg = isInt(b) && b >= startArg ? b : startArg - 1;
      const argsList = [];
      for (let r = startArg; r <= endArg; r++) {
        argsList.push(this.getReg(r).text);
      }
      lines.push(`return ${fnExpr.text}(${argsList.join(", ")})`);
    } else if (opKind === "RETURN0") {
      lines.push("return");
    } else if (opKind === "RETURN1") {
      lines.push(`return ${this.getReg(a).text}`);
    } else if (opKind === "RETURN_FIXED") {
      const startR = isInt(a) ? a : 0;
      const endR = isInt(b) ? b : startR;
      const vals = [];
      for (let r = startR; r <= endR; r++) {
        vals.push(this.getReg(r).text);
      }
      lines.push(`return ${vals.join(", ")}`);
    } else if (opKind === "RETURN_TOP" || opKind === "RETURN") {
      if (isInt(a) && isInt(b) && b >= a) {
        const vals = [];
        for (let r = a; r <= b; r++) {
          vals.push(this.getReg(r).text);
        }
        lines.push(`return ${vals.join(", ")}`);
      } else if (isInt(a) && this.topReg >= a) {
        const vals = [];
        for (let r = a; r <= this.topReg; r++) {
          vals.push(this.getReg(r).text);
        }
        lines.push(`return ${vals.join(", ")}`);
      } else if (isInt(a)) {
        lines.push(`return ${this.getReg(a).text}`);
      } else {
        lines.push("return");
      }
    } else if (opKind === "SETLIST") {
      if (isInt(a) && isInt(b) && b >= 1) {
        const tbl = this.getReg(a);
        for (let offset = 1; offset <= b; offset++) {
          const item = this.getReg(a + offset);
          lines.push(`${tbl.text}[${offset}] = ${item.text}`);
        }
      }
    } else if (opKind === "VARARG") {
      this.regs.set(a, new Expr("...", true));
      this.topReg = isInt(a) ? a : this.topReg;
    } else if (opKind === "CLOSURE") {
      const savedRegs = this.regs;
      const savedTop = this.topReg;
      const savedPending = this.pendingSelf;
      const savedProto = this.proto;
      let fnExpr = null;
      if (isInt(b) && b >= 0 && b < this.proto.protos.length) {
        const child = this.proto.protos[b];
        const childLines = this.liftProto(child, Math.floor(this.curPad.length / 4) + 1, null, false);
        if (childLines.length) {
          const first = childLines[0].trimStart();
          const rest = childLines.slice(1);
          const fullFn = [first].concat(rest).join("\n");
          fnExpr = new Expr(fullFn, true);
        }
      }
      if (fnExpr === null) {
        fnExpr = new Expr("function() end", true);
      }
      this.regs = savedRegs;
      this.topReg = savedTop;
      this.pendingSelf = savedPending;
      this.proto = savedProto;
      this.regs.set(a, fnExpr);
    } else {
      lines.push(
        `_op_${origOp}(${formatLiteral(a)}, ${formatLiteral(b)}, ${formatLiteral(c)})`
      );
    }

    return lines;
  }

  // ------------------------------------------------------------------
  // Goto-free dispatch fallback (while true + pc switch)
  // ------------------------------------------------------------------
  dispatchLoop(expanded, pad) {
    const out = [pad + "local pc = 1"];
    out.push(pad + "while true do");
    const ip = pad + "    ";
    const n = expanded.length;
    expanded.forEach((instr, i) => {
      const [pc, opKind, a, b, c, flags] = instr;
      this.resetRegs(-1);
      let caseLines;
      if (
        opKind in CMP_MAP ||
        ["JMP", "TEST_JMP", "TESTSET", "TESTSET_NOT", "TEST", "TEST_NOT", "FORPREP", "FORLOOP"].includes(opKind)
      ) {
        caseLines = [];
      } else {
        caseLines = this.emitOne(instr);
      }
      const kw = i === 0 ? "if" : "elseif";
      out.push(ip + `${kw} pc == ${pc} then`);
      for (const s of caseLines) {
        out.push(ip + "    " + s);
      }
      if (opKind === "JMP") {
        out.push(ip + "    " + `pc = ${b}`);
      } else if (opKind in CMP_MAP) {
        const tgt = b;
        const nxt = i + 1 < n ? expanded[i + 1][0] : pc + 1;
        const left = (flags & 1) === 0 ? this.getReg(a) : new Expr(formatLiteral(a), true);
        const right = (flags & 4) === 0 ? this.getReg(c) : new Expr(formatLiteral(c), true);
        const cond = `${left.text} ${CMP_MAP[opKind]} ${right.text}`;
        out.push(ip + "    " + `if ${cond} then pc = ${tgt} else pc = ${nxt} end`);
      } else if (opKind === "TEST_JMP" || opKind === "TESTSET" || opKind === "TESTSET_NOT") {
        const tgt = b;
        const nxt = i + 1 < n ? expanded[i + 1][0] : pc + 1;
        const neg = opKind === "TEST_NOT_JMP" || opKind === "TESTSET_NOT";
        let cond = this.getReg(a).text;
        cond = neg ? `not ${cond}` : cond;
        out.push(ip + "    " + `if ${cond} then pc = ${tgt} else pc = ${nxt} end`);
      } else if (opKind === "TEST" || opKind === "TEST_NOT") {
        const jb = i + 1 < n ? expanded[i + 1][3] : b;
        const tgt = jb;
        const nxt = i + 2 < n ? expanded[i + 2][0] : pc + 1;
        const neg = opKind === "TEST_NOT";
        let cond = this.getReg(a).text;
        cond = neg ? `not ${cond}` : cond;
        out.push(ip + "    " + `if ${cond} then pc = ${tgt} else pc = ${nxt} end`);
      } else if (
        opKind === "RETURN0" || opKind === "RETURN1" || opKind === "RETURN_FIXED" ||
        opKind === "RETURN_TOP" || opKind === "RETURN"
      ) {
        // _emitOne already emitted the return statement.
      } else if (opKind === "FORPREP") {
        out.push(ip + "    " + `pc = ${b}`);
      } else if (opKind === "FORLOOP") {
        out.push(ip + "    " + `pc = ${b}`);
      } else {
        const nxtPc = i + 1 < n ? expanded[i + 1][0] : null;
        if (nxtPc !== null) {
          out.push(ip + "    " + `pc = ${nxtPc}`);
        } else {
          out.push(ip + "    " + "break");
        }
      }
    });
    out.push(ip + "else");
    out.push(ip + "    break");
    out.push(ip + "end");
    out.push(pad + "end");
    return out;
  }
}

function liftBytecodeToLua(proto, classifiedHandlers) {
  const lifter = new LuaLifter(classifiedHandlers);
  const lines = lifter.liftProto(proto, 0, null, true);
  return lines.join("\n") + "\n";
}

module.exports = {
  LuaLifter,
  Expr,
  formatLiteral,
  formatIndex,
  formatGlobal,
  isValidIdent,
  liftBytecodeToLua,
};
