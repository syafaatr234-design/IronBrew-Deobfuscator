"use strict";

// Base36 LZW payload extraction / decoding.
// Node.js port of python/lzw_decoder.py (identical algorithm).

const PAYLOAD_RE = /local\s+\w+\s*=\s*\w+\s*\(\s*(['"])([0-9A-Za-z]+)\1\s*\)/;

function extractPayload(src) {
  const m = PAYLOAD_RE.exec(src);
  if (!m) {
    throw new Error("Could not locate base36 LZW payload");
  }
  return m[2];
}

function decodeLzwBase36(data) {
  const n = data.length;
  if (n === 0) {
    return Buffer.alloc(0);
  }
  const dictionary = new Map();
  for (let i = 0; i < 256; i++) {
    dictionary.set(i, Buffer.from([i]));
  }
  let nextCode = 256;
  let pos = 0;

  function readCode() {
    const length = parseInt(data[pos], 36);
    pos += 1;
    const code = parseInt(data.slice(pos, pos + length), 36);
    pos += length;
    return code;
  }

  const first = readCode();
  let prev = Buffer.from([first]);
  const out = [prev];

  while (pos < n) {
    const code = readCode();
    let entry;
    if (dictionary.has(code)) {
      entry = dictionary.get(code);
    } else {
      entry = Buffer.concat([prev, prev.subarray(0, 1)]);
    }
    dictionary.set(nextCode, Buffer.concat([prev, entry.subarray(0, 1)]));
    nextCode += 1;
    out.push(entry);
    prev = entry;
  }

  return Buffer.concat(out);
}

module.exports = { extractPayload, decodeLzwBase36 };
