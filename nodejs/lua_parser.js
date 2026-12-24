"use strict";

// IronBrew2 wrapper parsing: XOR key, bytecode deserializer layout and
// VM dispatch handlers, extracted with regular expressions.
// Node.js port of python/lua_parser.py (identical patterns/logic).

function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function findMatchingEnd(tokens, startIdx, endIdx) {
  if (endIdx === undefined) {
    endIdx = tokens.length;
  }
  let depth = 0;
  let expectDo = 0;
  for (let idx = startIdx; idx < endIdx; idx++) {
    const tok = tokens[idx];
    if (tok === "for" || tok === "while") {
      depth += 1;
      expectDo += 1;
    } else if (tok === "do") {
      if (expectDo > 0) {
        expectDo -= 1;
      } else {
        depth += 1;
      }
    } else if (tok === "if" || tok === "function" || tok === "repeat") {
      depth += 1;
    } else if (tok === "end" || tok === "until") {
      depth -= 1;
      if (depth === 0) {
        return idx;
      }
    }
  }
  return -1;
}

function extractXorKey(src) {
  const patterns = [
    /local\s+function\s+\w+\(\)\s*local\s+\w+\s*=\s*\w+\(\s*\w+\(\s*\w+\s*,\s*\w+\s*,\s*\w+\s*\)\s*,\s*(\d+)\s*\)\s*;/,
    /local\s+\w+\s*,\s*\w+\s*,\s*\w+\s*,\s*\w+\s*=\s*\w+\(\s*\w+\s*,\s*\w+\s*,\s*\w+\+3\s*\)\s*;\s*\w+\s*=\s*\w+\(\s*\w+\s*,\s*(\d+)\s*\)/,
    /=\s*\w+\(\s*\w+\(\s*\w+\s*,\s*\w+\s*,\s*\w+\s*\)\s*,\s*(\d+)\s*\)/,
  ];
  for (const pat of patterns) {
    const m = pat.exec(src);
    if (m) {
      return parseInt(m[1], 10);
    }
  }
  throw new Error("Could not extract XOR key");
}

function extractReaderNames(src) {
  let floatFn = null;
  const mFloat = /local\s+function\s+(\w+)\(\)(?:(?!local\s+function).){0,500}?2047/.exec(src);
  if (mFloat) {
    floatFn = mFloat[1];
  }

  let strFn = null;
  const mStr =
    /local\s+function\s+(\w+)\(\w+\)(?:(?!local\s+function).){0,400}?return\s+\w+\(\w+\)\s*;\s*end\s*;/.exec(
      src
    );
  if (mStr) {
    strFn = mStr[1];
  } else {
    const re = /local\s+function\s+(\w+)\(\w+\)([^;]*(?:;[^;]*){0,15}?)end;/g;
    let m;
    while ((m = re.exec(src)) !== null) {
      const body = m[2];
      if (body.replace(/ /g, "").includes("return''")) {
        strFn = m[1];
        break;
      }
    }
  }

  if (!floatFn || !strFn) {
    throw new Error(`Could not identify reader functions: float=${floatFn}, str=${strFn}`);
  }

  return { float: floatFn, string: strFn };
}

function extractDeserializerInfo(src) {
  const readers = extractReaderNames(src);
  const floatFn = readers.float;
  const strFn = readers.string;

  const vmIdx = src.indexOf("while true do");
  if (vmIdx === -1) {
    throw new Error("Could not locate VM dispatch loop");
  }

  let wrapMarker = src.indexOf("return{...}");
  if (wrapMarker === -1 || wrapMarker >= vmIdx) {
    wrapMarker = -1;
  }
  const searchStart = wrapMarker !== -1 ? wrapMarker : Math.max(0, vmIdx - 3000);
  const deserRegion = src.slice(searchStart, vmIdx);

  const mFn = /local\s+function\s+(\w+)\(\)(.*?)return\s+\w+\s*;\s*end\s*;/.exec(deserRegion);
  if (!mFn) {
    throw new Error("Could not isolate deserializer function");
  }
  const deserBody = mFn[2];

  const constTags = {};
  const tagRe =
    /(?:if|elseif)\s*\(?\s*\w+\s*==\s*(\d+)\s*\)?\s*then\s*\w+\s*=\s*([^;]+?)(?=;|elseif|end)/g;
  let m;
  while ((m = tagRe.exec(deserBody)) !== null) {
    const tag = parseInt(m[1], 10);
    const expr = m[2].trim();
    if (expr.includes("~=0")) {
      constTags[tag] = "bool";
    } else if (expr.includes(`${floatFn}(`)) {
      constTags[tag] = "number";
    } else if (expr.includes(`${strFn}(`)) {
      constTags[tag] = "string";
    }
    if (Object.keys(constTags).length === 3) {
      break;
    }
  }

  if (Object.keys(constTags).length !== 3) {
    const tagRe2 =
      /(?:if|elseif)\s*\(?\s*(\w+)\s*==\s*(\d+)\s*\)?\s*then\s*\w+\s*=\s*\(?([^;]+?)\)?\s*(?:;|elseif|end)/g;
    while ((m = tagRe2.exec(deserBody)) !== null) {
      const tag = parseInt(m[2], 10);
      const expr = m[3].trim();
      if (expr.includes("~=0")) {
        constTags[tag] = "bool";
      } else if (expr.includes(`${floatFn}(`)) {
        constTags[tag] = "number";
      } else if (expr.includes(`${strFn}(`)) {
        constTags[tag] = "string";
      }
      if (Object.keys(constTags).length === 3) {
        break;
      }
    }
  }

  if (Object.keys(constTags).length !== 3) {
    throw new Error(`Could not parse all 3 constant tags: ${JSON.stringify(constTags)}`);
  }

  let mRetTbl =
    /local\s+\w+\s*=\s*\{\s*(\w+)\s*,\s*(\w+)\s*,\s*nil\s*,\s*(\w+)\s*\}/.exec(deserBody);
  if (!mRetTbl) {
    mRetTbl = /local\s+\w+\s*=\s*\{\s*(\w+)\s*,\s*(\w+)\s*,\s*(\w+)\s*,\s*(\w+)\s*\}/.exec(
      deserBody
    );
  }
  if (!mRetTbl) {
    throw new Error("Could not parse proto table definition");
  }
  const instrVar = mRetTbl[1];
  const protoVar = mRetTbl[2];

  const mConstPos = /for\s+\w+\s*=\s*1\s*,\s*\w+\s*do\s+local\s+\w+\s*=\s*\w+\(\)/.exec(deserBody);
  let mProtoPos = new RegExp(
    "for\\s+\\w+\\s*=\\s*1\\s*,\\s*\\w+\\(\\)\\s*do\\s+" + escapeRegExp(protoVar) + "\\["
  ).exec(deserBody);
  if (!mProtoPos) {
    mProtoPos = /for\s+\w+\s*=\s*1\s*,\s*\w+\(\)\s*do\s+\w+\[\w+-1\]=\w+\(\)/.exec(deserBody);
  }
  const mInstrPos =
    /if\s*\(?\s*\w+\s*\(\s*\w+\s*,\s*1\s*,\s*1\s*\)\s*==\s*0\s*\)?\s*then/.exec(deserBody);
  const mParamPos = /\w+\[3\]\s*=\s*\w+\(\)\s*;?\s*(?=end|for|local|return)/.exec(deserBody);

  const sections = [];
  if (mConstPos) {
    sections.push([mConstPos.index, "constants"]);
  }
  if (mProtoPos) {
    sections.push([mProtoPos.index, "protos"]);
  }
  if (mInstrPos) {
    sections.push([mInstrPos.index, "instructions"]);
  }
  if (mParamPos) {
    sections.push([mParamPos.index, "params"]);
  }
  sections.sort((a, b) => a[0] - b[0]);

  const sectionOrder = sections.map((s) => s[1]);
  if (sectionOrder.length < 3) {
    throw new Error(`Incomplete section order: ${sectionOrder}`);
  }
  if (!sectionOrder.includes("params")) {
    sectionOrder.push("params");
  }

  return {
    readers,
    constTags,
    sectionOrder,
    deserBody,
  };
}

function tokenizeCondAndBody(code) {
  const pattern =
    /'(?:\\.|[^'])*'|"(?:\\.|[^"])*"|==|~=|<=|>=|[<>=()\[\]{};,:.+\-*/%^#]|[A-Za-z_][A-Za-z0-9_]*|\d+/g;
  const tokens = [];
  const spans = [];
  let m;
  while ((m = pattern.exec(code)) !== null) {
    tokens.push(m[0]);
    spans.push([m.index, m.index + m[0].length]);
    if (m[0].length === 0) {
      pattern.lastIndex += 1;
    }
  }
  return [tokens, spans];
}

function extractVmDispatch(src) {
  const vmMatch =
    /while\s+true\s+do\s+(\w+)\s*=\s*(\w+)\[(\w+)\]\s*;\s*(\w+)\s*=\s*\1\[1\]\s*;/.exec(src);
  if (!vmMatch) {
    throw new Error("Could not locate VM dispatch loop");
  }

  const instVar = vmMatch[1];
  const instrsVar = vmMatch[2];
  const pcVar = vmMatch[3];
  const opVar = vmMatch[4];

  const bodyStart = vmMatch.index + vmMatch[0].length;
  const tailSrc = src.slice(vmMatch.index);
  const [tailTokens, tailSpans] = tokenizeCondAndBody(tailSrc);
  const loopEndTok = findMatchingEnd(tailTokens, 0);
  if (loopEndTok === -1) {
    throw new Error("Could not locate end of VM dispatch loop");
  }

  const loopBodyEndAbs = vmMatch.index + tailSpans[loopEndTok][0];
  let rawBody = src.slice(bodyStart, loopBodyEndAbs).trim();
  rawBody = rawBody
    .replace(
      new RegExp(
        `;?\\s*${escapeRegExp(pcVar)}\\s*=\\s*${escapeRegExp(pcVar)}\\s*\\+\\s*1\\s*;?\\s*$`
      ),
      ""
    )
    .trim();
  const dispatchSrc = rawBody;
  const [tokens, spans] = tokenizeCondAndBody(dispatchSrc);

  const srcBeforeVm = src.slice(0, vmMatch.index);
  const mEnv =
    /local\s+function\s+\w+\(\s*\w+\s*,\s*\w+\s*,\s*(\w+)\s*\)\s*local\s+\w+\s*=\s*\w+\[1\]/.exec(
      srcBeforeVm
    );
  let envVar;
  if (!mEnv) {
    const all3arg = [];
    const re3 = /local\s+function\s+\w+\(\s*\w+\s*,\s*\w+\s*,\s*(\w+)\s*\)/g;
    let mm;
    while ((mm = re3.exec(srcBeforeVm)) !== null) {
      all3arg.push(mm[1]);
    }
    envVar = all3arg.length ? all3arg[all3arg.length - 1] : null;
  } else {
    envVar = mEnv[1];
  }

  const wrapperVars = { inst: instVar, instrs: instrsVar, pc: pcVar, op: opVar, env: envVar };

  const handlers = {};

  function parseRange(startT0, endT, lo, hi) {
    let startT = startT0;
    while (startT < endT && tokens[startT] === ";") {
      startT += 1;
    }
    while (endT > startT && tokens[endT - 1] === ";") {
      endT -= 1;
    }
    if (startT >= endT) {
      return;
    }
    if (tokens[startT] !== "if") {
      const code = dispatchSrc.slice(spans[startT][0], spans[endT - 1][1]).trim();
      for (let opId = lo; opId <= hi; opId++) {
        handlers[opId] = code;
      }
      return;
    }

    const ifEnd = findMatchingEnd(tokens, startT, endT);
    if (ifEnd === -1 || ifEnd < endT - 1) {
      const code = dispatchSrc.slice(spans[startT][0], spans[endT - 1][1]).trim();
      for (let opId = lo; opId <= hi; opId++) {
        handlers[opId] = code;
      }
      return;
    }

    const branches = [];
    let depth = 0;
    let expectDo = 0;
    let curKw = "if";
    let curStart = startT;
    for (let j = startT; j <= ifEnd; j++) {
      const tok = tokens[j];
      if (j > startT && j < ifEnd) {
        if (tok === "for" || tok === "while") {
          depth += 1;
          expectDo += 1;
        } else if (tok === "do") {
          if (expectDo > 0) {
            expectDo -= 1;
          } else {
            depth += 1;
          }
        } else if (tok === "if" || tok === "function" || tok === "repeat") {
          depth += 1;
        } else if (tok === "end" || tok === "until") {
          depth -= 1;
        } else if (depth === 0 && (tok === "elseif" || tok === "else")) {
          branches.push([curKw, curStart, j]);
          curKw = tok;
          curStart = j;
        }
      }
    }
    branches.push([curKw, curStart, ifEnd]);

    let isOpDispatch = true;
    const parsedBranches = [];

    for (const [kw, bStart, bEnd] of branches) {
      if (kw === "if" || kw === "elseif") {
        let thenIdx = -1;
        for (let k = bStart + 1; k < bEnd; k++) {
          if (tokens[k] === "then") {
            thenIdx = k;
            break;
          }
        }
        if (thenIdx === -1) {
          isOpDispatch = false;
          break;
        }
        const condToks = tokens.slice(bStart + 1, thenIdx);
        if (
          condToks.length === 3 &&
          condToks[0] === opVar &&
          ["<=", "<", "==", ">", ">="].includes(condToks[1])
        ) {
          if (!/^\d+$/.test(condToks[2])) {
            isOpDispatch = false;
            break;
          }
          const val = parseInt(condToks[2], 10);
          parsedBranches.push([kw, condToks[1], val, thenIdx + 1, bEnd]);
        } else {
          isOpDispatch = false;
          break;
        }
      } else {
        parsedBranches.push([kw, null, null, bStart + 1, bEnd]);
      }
    }

    if (!isOpDispatch) {
      const code = dispatchSrc.slice(spans[startT][0], spans[endT - 1][1]).trim();
      for (let opId = lo; opId <= hi; opId++) {
        handlers[opId] = code;
      }
      return;
    }

    let remainingLo = lo;
    let remainingHi = hi;
    for (const [kw, cmpOp, val, bodyS, bodyE] of parsedBranches) {
      if (kw === "if" || kw === "elseif") {
        let bLo;
        let bHi;
        if (cmpOp === "<=") {
          bLo = remainingLo;
          bHi = Math.min(remainingHi, val);
          remainingLo = Math.max(remainingLo, val + 1);
        } else if (cmpOp === "<") {
          bLo = remainingLo;
          bHi = Math.min(remainingHi, val - 1);
          remainingLo = Math.max(remainingLo, val);
        } else if (cmpOp === "==") {
          bLo = val;
          bHi = val;
          if (remainingLo === val) {
            remainingLo += 1;
          } else if (remainingHi === val) {
            remainingHi -= 1;
          }
        } else if (cmpOp === ">") {
          bLo = Math.max(remainingLo, val + 1);
          bHi = remainingHi;
          remainingHi = Math.min(remainingHi, val);
        } else {
          // ">="
          bLo = Math.max(remainingLo, val);
          bHi = remainingHi;
          remainingHi = Math.min(remainingHi, val - 1);
        }
        parseRange(bodyS, bodyE, bLo, bHi);
      } else {
        parseRange(bodyS, bodyE, remainingLo, remainingHi);
      }
    }
  }

  parseRange(0, tokens.length, 0, 255);

  const trimmed = {};
  let maxOp = 0;
  const maxRe = new RegExp(`\\b${escapeRegExp(opVar)}\\s*(?:<=|>=|<|>|==)\\s*(\\d+)`, "g");
  let mx;
  while ((mx = maxRe.exec(dispatchSrc)) !== null) {
    maxOp = Math.max(maxOp, parseInt(mx[1], 10));
  }
  const upper = maxOp + 1;
  for (const [opIdStr, code] of Object.entries(handlers)) {
    const opId = Number(opIdStr);
    if (opId >= 0 && opId <= upper) {
      trimmed[opId] = code;
    }
  }

  return {
    vars: wrapperVars,
    handlers: trimmed,
    maxOp: upper,
    dispatchSrc,
  };
}

function parseWrapper(src) {
  return {
    xorKey: extractXorKey(src),
    deserializer: extractDeserializerInfo(src),
    vm: extractVmDispatch(src),
  };
}

module.exports = {
  escapeRegExp,
  findMatchingEnd,
  extractXorKey,
  extractReaderNames,
  extractDeserializerInfo,
  tokenizeCondAndBody,
  extractVmDispatch,
  parseWrapper,
};
