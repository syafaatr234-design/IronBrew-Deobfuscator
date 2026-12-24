<div align="center">

# ☕ IronBrew Static Deobfuscator

**Static deobfuscator for IronBrew 2 (and partial IronBrew 1) protected Lua / Luau scripts**

![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-success)
![License](https://img.shields.io/badge/license-Apache%202.0-blue)
![Execution](https://img.shields.io/badge/runs%20the%20script-never-success)
![Targets](https://img.shields.io/badge/targets-IronBrew%202%20%7C%20IronBrew%201%20(Partial)-blue)
![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey)

[Overview](#-overview) •
[IronBrew 1 Notice](#-ironbrew-1-notice) •
[Supported Versions](#-supported-versions) •
[How It Works](#-how-it-works) •
[Quick Start](#-quick-start) •
[Project Structure](#-project-structure)

</div>

---

## ✨ Overview

IronBrew Static Deobfuscator takes a script protected by **IronBrew 2** (or supported **IronBrew 1** builds) and lifts its custom VM bytecode back into readable Lua source code **without ever executing the protected script**.

- **Static Analysis**: No Lua or Luau runtime execution — safe to run on untrusted scripts.
- **Zero External Dependencies**: Pure Python using only the standard library.
- **Full Lifting, Not Just a Dump**: Reconstructs expressions, method calls (`obj:Method(...)`), table indexing, arithmetic/unary operations, control-flow labels/loops, and nested `function(...) ... end` closures.
- **Goto-Free Output (`python/` & `nodejs/`)**: The Python and Node.js implementations reconstruct control flow as structured `if`/`else`, `while`, `for` and `break` blocks instead of `goto`/`::label::` — both versions produce identical output.
- **Batch Mode & Reporting**: Supports both single-file deobfuscation and directory batch runs with JSON summary reports.

---

## ⚠️ IronBrew 1 Notice

> **Important:** Support for **IronBrew 1** was **not originally planned** to be included in this deobfuscator, but I decided to add it anyway as an experimental bonus.
>
> Because of that, the IronBrew 1 module is **far from working on all IronBrew 1 versions** — it handles standard IronBrew 1 Free builds and partial v3/CFF builds, while heavily customized or shuffled variants may fail or leave unclassified handlers.
>
> **⭐ If this repository reaches 10 stars, I will build a FULL static deobfuscator for IronBrew 1!**

---

## 🎯 Supported Versions

| Obfuscator | Status | Details |
| :--- | :---: | :--- |
| **IronBrew 2** | ✅ Full | Base-36 LZW + XOR key extraction, dynamic constant-tag & section-order parsing, superoperator splitting, full Lua lifter (**100/100** tested samples decoded). |
| **IronBrew 1** | ⚠️ Partial | Ascii85 + Canonical/Explicit/v3-Golomb Huffman + MTF/Context-1 MTF + BWT, inline CFF constant evaluator, variable-key VM & stack-call lifting. Does **not** work on all IB1 versions. |

---

## ⚙️ How It Works

### IronBrew 2 Pipeline (`ironbrew2/`)
1. **Payload Extraction & LZW**: Locates the base-36 LZW string and decompresses the raw byte stream.
2. **Wrapper Analysis**: Statically extracts the single-byte XOR key, reader functions, randomized constant tags (`bool`, `number`, `string`), deserializer section order, and the binary-search VM dispatch tree.
3. **Bytecode Deserialization**: Decodes prototypes, constants, and instructions (handling format flags and constant-mask bits).
4. **Superoperator Splitting & Classification**: Splits fused superoperators (`pc = pc + 1; inst = instrs[pc]`) and classifies handlers into canonical Lua VM ops.
5. **Lua Lifter**: Reconstructs readable Lua code with register expression propagation, method call recovery, and recursive closure lifting.

### IronBrew 1 Pipeline (`ironbrew1/`)
1. **Payload Decoding**: Extracts the long-bracket payload and decodes `Ascii85` -> `Huffman/RLE` (3 variants) -> `MTF` / `Context-1 MTF` -> `BWT`.
2. **CFF Un-flattening**: Evaluates inline `while true do` and `repeat ... until` control-flow-flattened state-machine lambdas back into constants.
3. **VM & Bytecode Parsing**: Extracts opcode/operand keys (literal or variable-indexed) and deserializes `IB1` Free or `v3` prototypes.
4. **Lifting**: Classifies register-based and stack-based (`PUSH_REG`, `PUSH_CONST`, `STACK_CALL_*`) handlers and emits Lua source code.

---

## 🚀 Quick Start

### IronBrew 2

Single file:
```bash
python ironbrew2/deobfuscator.py input.lua -o output.lua
```

Batch directory with JSON report:
```bash
python ironbrew2/deobfuscator.py samples/ -o deobfuscated/ --report report.json
```

### IronBrew 2 — Python & Node.js Versions (Goto-Free)

Two equivalent implementations of the IronBrew 2 pipeline whose lifter emits **structured Lua without any `goto` statements**. Control flow is rebuilt from the CFG (dominators / post-dominators) as `if`/`else`, `while`, numeric `for`, and `break`; regions that cannot be structured fall back to a `while true` dispatch loop — still goto-free.

Python version:
```bash
python python/deobfuscator.py input.lua -o output.lua
python python/test_lifter.py        # lifter self-check (no-goto assertions)
```

Node.js version (stdlib only, Node >= 18):
```bash
cd nodejs
node deobfuscator.js input.lua -o output.lua
npm test                             # lifter self-check (no-goto assertions)
```

Batch mode works the same in both versions (`input_dir/ -o out_dir/ --report report.json`).

### IronBrew 1 (Experimental)

Single file:
```bash
python ironbrew1/deobfuscator.py input.lua -o output.lua
```

Batch directory with JSON report:
```bash
python ironbrew1/deobfuscator.py samples/ -o deobfuscated/ --report report.json
```

---

## 📁 Project Structure

```text
ironbrew-deobfuscator/
├── .gitignore
├── LICENSE
├── README.md
├── ironbrew2/
│   ├── lzw_decoder.py
│   ├── lua_parser.py
│   ├── bytecode_reader.py
│   ├── op_classifier.py
│   ├── lifter.py
│   ├── deobfuscator.py
│   └── download_samples.py
├── python/                    # Python version — goto-free structured lifter
│   ├── lzw_decoder.py
│   ├── lua_parser.py
│   ├── bytecode_reader.py
│   ├── op_classifier.py
│   ├── lifter.py              # goto-free (if/while/for) lifter
│   ├── deobfuscator.py
│   └── test_lifter.py
├── nodejs/                    # Node.js version — goto-free structured lifter
│   ├── lzw_decoder.js
│   ├── lua_parser.js
│   ├── bytecode_reader.js
│   ├── op_classifier.js
│   ├── lifter.js              # goto-free (if/while/for) lifter
│   ├── deobfuscator.js
│   ├── package.json
│   └── test_lifter.js
└── ironbrew1/
    ├── payload_decoder.py
    ├── cff_unflattener.py
    ├── ib1_parser.py
    ├── ib1_bytecode.py
    ├── ib1_classifier.py
    ├── ib1_lifter.py
    ├── deobfuscator.py
    └── download_samples.py
```

---

<div align="center">

Created by **Melodieshusband**

</div>
