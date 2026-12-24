"use strict";

// Superoperator splitting + VM handler classification.
// Node.js port of python/op_classifier.py (identical patterns/order).

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function splitSuperoperator(code, pcVar, instVar, instrsVar) {
  const sepRe = new RegExp(
    `;?\\s*${escapeRegExp(pcVar)}\\s*=\\s*${escapeRegExp(pcVar)}\\s*\\+\\s*1\\s*;\\s*` +
      `${escapeRegExp(instVar)}\\s*=\\s*${escapeRegExp(instrsVar)}\\s*\\[\\s*${escapeRegExp(
        pcVar
      )}\\s*\\]\\s*;?`
  );
  const parts = code
    .split(sepRe)
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  return parts.length ? parts : [code.trim()];
}

function stripLeadingLocals(s) {
  let m;
  const re = /^local\s+[A-Za-z_][A-Za-z0-9_,\s]*;\s*/;
  while ((m = re.exec(s)) !== null) {
    s = s.slice(m[0].length).trim();
  }
  return s;
}

function classifySingle(code, varsInfo) {
  const raw = code.replace(/\s+/g, " ").trim();
  let s = stripLeadingLocals(raw).replace(/;+$/, "").trim();
  const inst = escapeRegExp(varsInfo.inst);
  const pc = escapeRegExp(varsInfo.pc);
  const env = varsInfo.env ? escapeRegExp(varsInfo.env) : null;

  const rx = (pattern) => new RegExp(pattern);
  const match = (pattern) => rx(pattern).test(s);
  const search = (pattern) => rx(pattern).exec(s);

  if (match(`^${pc}\\s*=\\s*${inst}\\[3\\]$`)) return "JMP";
  if (/^do\s+return\s*end$/.test(s)) return "RETURN0";
  if (search(`do\\s+return\\s+\\w+\\[${inst}\\[2\\]\\]\\s*end$`)) return "RETURN1";
  if (search(`do\\s+return\\s+\\w+\\(\\w+\\s*,\\s*\\w+\\s*,\\s*\\w+\\)\\s*end$`)) return "RETURN_TOP";
  if (search(`do\\s+return\\s+\\w+\\(\\w+\\s*,\\s*${inst}\\[2\\]\\s*,\\s*${inst}\\[3\\]\\)\\s*end$`))
    return "RETURN_FIXED";
  if (/do\s+return\s+\w+\(/.test(s)) return "RETURN";
  if (/do\s+return\s+.*\s*end$/.test(s)) return "RETURN";

  if (env && match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*${env}\\[${inst}\\[3\\]\\]$`)) return "GETGLOBAL";
  if (env && match(`^${env}\\[${inst}\\[3\\]\\]\\s*=\\s*\\w+\\[${inst}\\[2\\]\\]$`)) return "SETGLOBAL";
  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*${inst}\\[3\\]$`)) return "LOADK";
  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\(${inst}\\[3\\]\\s*~=\\s*0\\)$`)) return "LOADBOOL";
  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\w+\\[${inst}\\[3\\]\\]$`)) return "MOVE";
  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\{\\}$`)) return "NEWTABLE";
  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*nil$`)) return "LOADNIL1";
  if (search(`for\\s+\\w+\\s*=\\s*${inst}\\[2\\]\\s*,\\s*${inst}\\[3\\]\\s*do\\s+\\w+\\[\\w+\\]\\s*=\\s*nil`))
    return "LOADNIL";

  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\w+\\[${inst}\\[3\\]\\]\\[\\w+\\[${inst}\\[4\\]\\]\\]$`))
    return "GETTABLE_RR";
  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\w+\\[${inst}\\[3\\]\\]\\[${inst}\\[4\\]\\]$`))
    return "GETTABLE_RK";
  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\[${inst}\\[3\\]\\]\\s*=\\s*\\w+\\[${inst}\\[4\\]\\]$`))
    return "SETTABLE_KR";
  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\[${inst}\\[3\\]\\]\\s*=\\s*${inst}\\[4\\]$`)) return "SETTABLE_KK";
  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\[\\w+\\[${inst}\\[3\\]\\]\\]\\s*=\\s*\\w+\\[${inst}\\[4\\]\\]$`))
    return "SETTABLE_RR";
  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\[\\w+\\[${inst}\\[3\\]\\]\\]\\s*=\\s*${inst}\\[4\\]$`))
    return "SETTABLE_RK";

  const arith = [
    ["+", "ADD"],
    ["-", "SUB"],
    ["*", "MUL"],
    ["/", "DIV"],
    ["%", "MOD"],
    ["^", "POW"],
  ];
  for (const [sym, name] of arith) {
    const esc = escapeRegExp(sym);
    if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\w+\\[${inst}\\[3\\]\\]\\s*${esc}\\s*\\w+\\[${inst}\\[4\\]\\]$`))
      return `${name}_RR`;
    if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\w+\\[${inst}\\[3\\]\\]\\s*${esc}\\s*${inst}\\[4\\]$`))
      return `${name}_RK`;
    if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*${inst}\\[3\\]\\s*${esc}\\s*\\w+\\[${inst}\\[4\\]\\]$`))
      return `${name}_KR`;
    if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*${inst}\\\[3\\]\\s*${esc}\\s*${inst}\\[4\\]$`))
      return `${name}_KK`;
  }

  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*-\\s*\\w+\\[${inst}\\[3\\]\\]$`)) return "UNM";
  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\(?\\s*not\\s+\\w+\\[${inst}\\[3\\]\\]\\s*\\)?$`)) return "NOT";
  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*#\\s*\\w+\\[${inst}\\[3\\]\\]$`)) return "LEN";
  if (s.includes("..") && s.includes("for ")) return "CONCAT";

  if (search(`\\[\\w+\\+1\\]\\s*=\\s*\\w+\\s*;\\s*\\w+\\[\\w+\\]\\s*=\\s*\\w+\\[${inst}\\[4\\]\\]$`))
    return "SELF_K";
  if (search(`\\[\\w+\\+1\\]\\s*=\\s*\\w+\\s*;\\s*\\w+\\[\\w+\\]\\s*=\\s*\\w+\\[\\w+\\[${inst}\\[4\\]\\]\\]$`))
    return "SELF_R";

  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\(\\)$`)) return "CALL_0_0";
  if (match(`^(?:local\\s+)?\\w+\\s*=\\s*${inst}\\[2\\]\\s*;?\\s*\\w+\\[\\w+\\]\\s*=\\s*\\w+\\[\\w+\\]\\(\\)$`))
    return "CALL_0_1";
  if (match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\w+\\[${inst}\\[2\\]\\]\\(\\)$`)) return "CALL_0_1";
  if (match(`^(?:local\\s+)?\\w+\\s*=\\s*${inst}\\[2\\]\\s*;?\\s*\\w+\\[\\w+\\]\\(\\w+\\[\\w+\\+1\\]\\)$`))
    return "CALL_1_0";
  if (
    match(
      `^(?:local\\s+)?\\w+\\s*=\\s*${inst}\\[2\\]\\s*;?\\s*\\w+\\[\\w+\\]\\s*=\\s*\\w+\\[\\w+\\]\\(\\w+\\[\\w+\\+1\\]\\)$`
    )
  )
    return "CALL_1_1";
  if (search(`\\w+\\[\\w+\\]\\s*=\\s*\\w+\\[\\w+\\]\\(\\w+\\(\\w+\\s*,\\s*\\w+\\+1\\s*,\\s*\\w+\\)\\)$`))
    return "CALL_TOP_1";
  if (search(`\\w+\\[\\w+\\]\\(\\w+\\(\\w+\\s*,\\s*\\w+\\+1\\s*,\\s*\\w+\\)\\)$`)) return "CALL_TOP_0";
  if (
    search(
      `\\w+\\[\\w+\\]\\s*=\\s*\\w+\\[\\w+\\]\\(\\w+\\(\\w+\\s*,\\s*\\w+\\+1\\s*,\\s*${inst}\\[3\\]\\)\\)$`
    )
  )
    return "CALL_FIXED_1";
  if (search(`\\w+\\[\\w+\\]\\(\\w+\\(\\w+\\s*,\\s*\\w+\\+1\\s*,\\s*${inst}\\[3\\]\\)\\)$`))
    return "CALL_FIXED_0";
  if (search(`for\\s+${inst}\\s*=\\s*\\w+\\s*,\\s*${inst}\\[4\\]\\s*do`)) return "CALL_TOP_MULTI";
  if (search(`\\(\\w+\\(\\w+\\s*,\\s*\\w+\\+1\\s*,\\s*${inst}\\[3\\]\\)\\)\\)`)) return "CALL_FIXED_MULTI";
  if (search(`\\(\\w+\\(\\w+\\s*,\\s*\\w+\\+1\\s*,\\s*\\w+\\)\\)\\)`)) return "CALL_TOP_MULTI";
  if (search(`\\w+\\[\\w+\\]\\(\\w+\\[\\w+\\+1\\]\\)\\)`)) return "CALL_1_MULTI";
  if (search(`\\w+\\[\\w+\\]\\(\\)\\)`)) return "CALL_0_MULTI";
  if (
    search(
      `\\w+\\[\\w+\\]\\s*\\(\\s*\\w+\\(\\s*\\w+\\s*,\\s*\\w+\\+1\\s*,\\s*${inst}\\[3\\]\\s*\\)\\s*\\)`
    )
  )
    return "CALL_FIXED_0";
  if (search(`do\\s+return\\s+\\w+\\[\\w+\\]\\(`)) return "TAILCALL";

  if (s.includes("setmetatable") || search(`\\w+\\[${inst}\\[3\\]\\]\\s*;\\s*\\w+\\s*=\\s*\\w+\\[\\w+\\]`))
    return "CLOSURE";
  if (search(`local\\s+\\w+\\s*=\\s*\\w+\\[${inst}\\[3\\]\\]\\s*;\\s*local\\s+\\w+`)) return "CLOSURE";
  if (
    env &&
    match(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\w+\\(\\s*\\w+\\[${inst}\\[3\\]\\]\\s*,\\s*nil\\s*,\\s*${env}\\s*\\)$`)
  )
    return "CLOSURE";

  if (
    match(
      `^(?:local\\s+)?(\\w+)\\s*=\\s*\\w+\\[${inst}\\[4\\]\\]\\s*;\\s*if\\s+not\\s+\\1\\s*then\\s+${pc}\\s*=\\s*${pc}\\s*\\+\\s*1\\s*;\\s*else\\s+\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\1\\s*;\\s*${pc}\\s*=\\s*${inst}\\[3\\]`
    )
  )
    return "TESTSET";
  if (
    match(
      `^(?:local\\s+)?(\\w+)\\s*=\\s*\\w+\\[${inst}\\[4\\]\\]\\s*;\\s*if\\s+\\1\\s*then\\s+${pc}\\s*=\\s*${pc}\\s*\\+\\s*1\\s*;\\s*else\\s+\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\1\\s*;\\s*${pc}\\s*=\\s*${inst}\\[3\\]`
    )
  )
    return "TESTSET_NOT";
  if (search(`if\\s+not\\s+\\w+\\[${inst}\\[2\\]\\]\\s*then\\s*${pc}\\s*=\\s*${pc}\\s*\\+\\s*1\\s*;\\s*else\\s+${pc}\\s*=\\s*${inst}\\[3\\]`))
    return "TEST_JMP";
  if (search(`if\\s+\\w+\\[${inst}\\[2\\]\\]\\s*then\\s*${pc}\\s*=\\s*${pc}\\s*\\+\\s*1\\s*;\\s*else\\s+${pc}\\s*=\\s*${inst}\\[3\\]`))
    return "TEST_NOT_JMP";
  if (search(`if\\s+not\\s+\\w+\\[${inst}\\[2\\]\\]\\s*then`)) return "TEST_NOT";
  if (search(`if\\s+\\w+\\[${inst}\\[2\\]\\]\\s*then`)) return "TEST";

  const invCmp = { "==": "NEQ", "~=": "EQ", "<=": "GT", "<": "GE", ">=": "LT", ">": "LE" };
  const dirCmp = { "==": "EQ", "~=": "NEQ", "<=": "LE", "<": "LT", ">=": "GE", ">": "GT" };
  const mCmpInv = search(
    `if\\s*\\(?\\s*.*\\s*(==|~=|<=|<|>=|>)\\s*.*\\s*\\)?\\s*then\\s*${pc}\\s*=\\s*${pc}\\s*\\+\\s*1\\s*;\\s*else\\s+${pc}\\s*=\\s*${inst}\\[3\\]`
  );
  if (mCmpInv) {
    return invCmp[mCmpInv[1]];
  }
  const mCmpDir = search(
    `if\\s*\\(?\\s*.*\\s*(==|~=|<=|<|>=|>)\\s*.*\\s*\\)?\\s*then\\s*${pc}\\s*=\\s*${inst}\\[3\\]`
  );
  if (mCmpDir) {
    return dirCmp[mCmpDir[1]];
  }
  if (search(`if\\s+.*\\s+then\\s+${pc}\\s*=\\s*${pc}\\s*\\+\\s*1\\s*;\\s*else\\s+${pc}\\s*=\\s*${inst}\\[3\\]`))
    return "COND_JMP";

  if (
    search(`local\\s+\\w+\\s*=\\s*\\w+\\[${inst}\\[2\\]\\+2\\]`) ||
    search(`\\w+\\s*=\\s*\\w+\\[\\w+\\+2\\]\\s*;\\s*if\\s*\\(?\\s*\\w+\\s*>\\s*0\\s*\\)?\\s*then`)
  )
    return "FORLOOP";
  if (search(`for\\s+\\w+\\s*=\\s*1\\s*,\\s*${inst}\\[3\\]\\s*do`)) return "SETLIST";
  if (search(`for\\s+\\w+\\s*=\\s*${inst}\\[2\\]\\s*,\\s*\\w+\\s*do`)) {
    if (s.includes("..")) {
      return "CONCAT";
    }
    return "VARARG";
  }
  if (search(`\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\w+\\[${inst}\\[3\\]\\]\\s*-\\s*\\w+\\[${inst}\\[2\\]\\+2\\]`))
    return "FORPREP";
  if (
    search(
      `local\\s+\\w+\\s*=\\s*\\w+\\[${inst}\\[2\\]\\]\\s*;\\s*\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\w+\\s*-\\s*\\w+\\[${inst}\\[2\\]\\+2\\]`
    )
  )
    return "FORPREP";

  if (search(`^\\w+\\[${inst}\\[2\\]\\]\\s*=\\s*\\w+\\[${inst}\\[3\\]\\]\\[`)) return "GETUPVAL";
  if (search(`^\\w+\\[${inst}\\[3\\]\\]\\s*=\\s*\\w+\\[${inst}\\[2\\]\\]$`)) return "SETUPVAL";
  if (search(`\\w+\\[\\w+\\+2\\]\\s*=`) && s.replace(/ /g, "").includes(`${varsInfo.pc}=${varsInfo.pc}+1`))
    return "TFORLOOP";

  return "UNKNOWN";
}

function classifyHandlers(vmInfo) {
  const varsInfo = vmInfo.vars;
  const handlers = vmInfo.handlers;
  const classified = new Map();
  const opIds = Object.keys(handlers).map(Number).sort((a, b) => a - b);
  for (const opId of opIds) {
    const code = handlers[opId];
    const parts = splitSuperoperator(code, varsInfo.pc, varsInfo.inst, varsInfo.instrs);
    if (parts.length > 1) {
      const subOps = parts.map((p) => classifySingle(p, varsInfo));
      classified.set(opId, ["SUPEROP", subOps, parts]);
    } else {
      const opName = classifySingle(parts[0], varsInfo);
      classified.set(opId, [opName, [opName], parts]);
    }
  }
  return classified;
}

module.exports = { splitSuperoperator, stripLeadingLocals, classifySingle, classifyHandlers };
