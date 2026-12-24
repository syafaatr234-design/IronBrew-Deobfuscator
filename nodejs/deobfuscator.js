"use strict";

// Static IronBrew2 Lua deobfuscator — Node.js CLI.
// Node.js port of python/deobfuscator.py (identical pipeline); the
// emitted Lua is goto-free (see lifter.js).

const fs = require("fs");
const path = require("path");

const { decodeBytecode } = require("./bytecode_reader");
const { liftBytecodeToLua } = require("./lifter");
const { parseWrapper } = require("./lua_parser");
const { extractPayload, decodeLzwBase36 } = require("./lzw_decoder");
const { classifyHandlers } = require("./op_classifier");

function deobfuscateSource(src) {
  const payload = extractPayload(src);
  const rawBytes = decodeLzwBase36(payload);
  const wrapperInfo = parseWrapper(src);
  const { proto, remaining } = decodeBytecode(
    rawBytes,
    wrapperInfo.xorKey,
    wrapperInfo.deserializer
  );
  const classified = classifyHandlers(wrapperInfo.vm);
  const luaCode = liftBytecodeToLua(proto, classified);
  let unknownCount = 0;
  for (const [, subOps] of classified.values()) {
    if (subOps.includes("UNKNOWN")) {
      unknownCount += 1;
    }
  }
  return [
    luaCode,
    {
      xor_key: wrapperInfo.xorKey,
      remaining_bytes: remaining,
      op_handlers: classified.size,
      unknown_handlers: unknownCount,
      root_instructions: proto.instructions.length,
      root_constants: proto.constants.length,
      root_protos: proto.protos.length,
    },
  ];
}

function processFile(inputPath, outputPath) {
  const src = fs.readFileSync(inputPath, "utf8");
  const [luaCode, meta] = deobfuscateSource(src);
  fs.mkdirSync(path.dirname(path.resolve(outputPath)), { recursive: true });
  fs.writeFileSync(outputPath, luaCode, "utf8");
  return meta;
}

function printUsage() {
  console.log(
    "Usage: node deobfuscator.js <input> [-o output] [--report report.json]\n" +
      "\n" +
      "Static IronBrew2 Lua deobfuscator\n" +
      "  input            Input .lua file or directory of .lua files\n" +
      "  -o, --output     Output .lua file or directory\n" +
      "      --report     Optional JSON report path for batch mode"
  );
}

function main(argv) {
  const args = argv.slice(2);
  let input = null;
  let output = null;
  let report = null;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "-h" || arg === "--help") {
      printUsage();
      return;
    } else if (arg === "-o" || arg === "--output") {
      output = args[i + 1];
      i += 1;
    } else if (arg === "--report") {
      report = args[i + 1];
      i += 1;
    } else if (input === null) {
      input = arg;
    }
  }
  if (input === null) {
    printUsage();
    process.exit(1);
  }

  if (fs.existsSync(input) && fs.statSync(input).isFile()) {
    const ext = path.extname(input);
    const outPath = output || input.slice(0, input.length - ext.length) + ".deobf.lua";
    const meta = processFile(input, outPath);
    console.log(`Deobfuscated: ${outPath}`);
    console.log(JSON.stringify(meta, null, 2));
    return;
  }

  if (fs.existsSync(input) && fs.statSync(input).isDirectory()) {
    const outDir =
      output || path.join(path.dirname(path.resolve(input)), "deobfuscated");
    fs.mkdirSync(outDir, { recursive: true });
    const files = fs
      .readdirSync(input)
      .filter((f) => f.endsWith(".lua"))
      .sort();
    let ok = 0;
    let failed = 0;
    const results = {};
    const t0 = Date.now();
    for (const name of files) {
      const inPath = path.join(input, name);
      const outPath = path.join(outDir, name);
      try {
        const meta = processFile(inPath, outPath);
        results[name] = { status: "ok", ...meta };
        ok += 1;
      } catch (exc) {
        results[name] = { status: "error", error: String(exc && exc.message ? exc.message : exc) };
        failed += 1;
      }
    }
    const elapsed = Math.round(((Date.now() - t0) / 1000) * 100) / 100;
    const summary = { total: files.length, ok, failed, elapsed_seconds: elapsed };
    console.log(JSON.stringify(summary, null, 2));
    if (report) {
      fs.writeFileSync(report, JSON.stringify({ summary, files: results }, null, 2), "utf8");
    }
    return;
  }

  console.error(`Input not found: ${input}`);
  process.exit(1);
}

if (require.main === module) {
  main(process.argv);
}

module.exports = { deobfuscateSource, processFile, main };
