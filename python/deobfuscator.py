import argparse
import json
import os
import sys
import time

from bytecode_reader import decode_bytecode
from lifter import lift_bytecode_to_lua
from lua_parser import parse_wrapper
from lzw_decoder import decode_lzw_base36, extract_payload
from op_classifier import classify_handlers


def deobfuscate_source(src):
    payload = extract_payload(src)
    raw_bytes = decode_lzw_base36(payload)
    wrapper_info = parse_wrapper(src)
    proto, remaining = decode_bytecode(raw_bytes, wrapper_info["xor_key"], wrapper_info["deserializer"])
    classified = classify_handlers(wrapper_info["vm"])
    lua_code = lift_bytecode_to_lua(proto, classified)
    unknown_count = sum(1 for _, (kind, sub_ops, _) in classified.items() if "UNKNOWN" in sub_ops)
    return lua_code, {
        "xor_key": wrapper_info["xor_key"],
        "remaining_bytes": remaining,
        "op_handlers": len(classified),
        "unknown_handlers": unknown_count,
        "root_instructions": len(proto.instructions),
        "root_constants": len(proto.constants),
        "root_protos": len(proto.protos),
    }


def process_file(input_path, output_path):
    with open(input_path, "r", encoding="utf-8", errors="replace") as f:
        src = f.read()
    lua_code, meta = deobfuscate_source(src)
    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(lua_code)
    return meta


def main():
    parser = argparse.ArgumentParser(description="Static IronBrew2 Lua deobfuscator")
    parser.add_argument("input", help="Input .lua file or directory of .lua files")
    parser.add_argument("-o", "--output", help="Output .lua file or directory")
    parser.add_argument("--report", help="Optional JSON report path for batch mode")
    args = parser.parse_args()

    if os.path.isfile(args.input):
        out_path = args.output or (os.path.splitext(args.input)[0] + ".deobf.lua")
        meta = process_file(args.input, out_path)
        print(f"Deobfuscated: {out_path}")
        print(json.dumps(meta, indent=2))
        return

    if os.path.isdir(args.input):
        out_dir = args.output or os.path.join(os.path.dirname(os.path.abspath(args.input)), "deobfuscated")
        os.makedirs(out_dir, exist_ok=True)
        files = sorted(f for f in os.listdir(args.input) if f.endswith(".lua"))
        ok = 0
        failed = 0
        results = {}
        t0 = time.time()
        for name in files:
            in_path = os.path.join(args.input, name)
            out_path = os.path.join(out_dir, name)
            try:
                meta = process_file(in_path, out_path)
                results[name] = {"status": "ok", **meta}
                ok += 1
            except Exception as exc:
                results[name] = {"status": "error", "error": str(exc)}
                failed += 1
        elapsed = round(time.time() - t0, 2)
        summary = {"total": len(files), "ok": ok, "failed": failed, "elapsed_seconds": elapsed}
        print(json.dumps(summary, indent=2))
        if args.report:
            with open(args.report, "w", encoding="utf-8") as f:
                json.dump({"summary": summary, "files": results}, f, indent=2)
        return

    print(f"Input not found: {args.input}", file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main()
