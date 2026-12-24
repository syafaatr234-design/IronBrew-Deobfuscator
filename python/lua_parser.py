import re


def _find_matching_end(tokens, start_idx, end_idx=None):
    if end_idx is None:
        end_idx = len(tokens)
    depth = 0
    expect_do = 0
    for idx in range(start_idx, end_idx):
        tok = tokens[idx]
        if tok in ("for", "while"):
            depth += 1
            expect_do += 1
        elif tok == "do":
            if expect_do > 0:
                expect_do -= 1
            else:
                depth += 1
        elif tok in ("if", "function", "repeat"):
            depth += 1
        elif tok in ("end", "until"):
            depth -= 1
            if depth == 0:
                return idx
    return -1


def extract_xor_key(src):
    patterns = [
        r"local\s+function\s+\w+\(\)\s*local\s+\w+\s*=\s*\w+\(\s*\w+\(\s*\w+\s*,\s*\w+\s*,\s*\w+\s*\)\s*,\s*(\d+)\s*\)\s*;",
        r"local\s+\w+\s*,\s*\w+\s*,\s*\w+\s*,\s*\w+\s*=\s*\w+\(\s*\w+\s*,\s*\w+\s*,\s*\w+\+3\s*\)\s*;\s*\w+\s*=\s*\w+\(\s*\w+\s*,\s*(\d+)\s*\)",
        r"=\s*\w+\(\s*\w+\(\s*\w+\s*,\s*\w+\s*,\s*\w+\s*\)\s*,\s*(\d+)\s*\)",
    ]
    for pat in patterns:
        m = re.search(pat, src)
        if m:
            return int(m.group(1))
    raise ValueError("Could not extract XOR key")


def extract_reader_names(src):
    float_fn = None
    m_float = re.search(r"local\s+function\s+(\w+)\(\)(?:(?!local\s+function).){0,500}?2047", src)
    if m_float:
        float_fn = m_float.group(1)

    str_fn = None
    m_str = re.search(r"local\s+function\s+(\w+)\(\w+\)(?:(?!local\s+function).){0,400}?return\s+\w+\(\w+\)\s*;\s*end\s*;", src)
    if m_str:
        str_fn = m_str.group(1)
    else:
        for m in re.finditer(r"local\s+function\s+(\w+)\(\w+\)([^;]*(?:;[^;]*){0,15}?)end;", src):
            body = m.group(2)
            if "return''" in body.replace(" ", "") and "#":
                str_fn = m.group(1)
                break

    if not float_fn or not str_fn:
        raise ValueError(f"Could not identify reader functions: float={float_fn}, str={str_fn}")

    return {"float": float_fn, "string": str_fn}


def extract_deserializer_info(src):
    readers = extract_reader_names(src)
    float_fn = readers["float"]
    str_fn = readers["string"]

    vm_idx = src.find("while true do")
    if vm_idx == -1:
        raise ValueError("Could not locate VM dispatch loop")

    wrap_marker = src.find("return{...}", 0, vm_idx)
    search_start = wrap_marker if wrap_marker != -1 else max(0, vm_idx - 3000)
    deser_region = src[search_start:vm_idx]

    m_fn = re.search(r"local\s+function\s+(\w+)\(\)(.*?)return\s+\w+\s*;\s*end\s*;", deser_region)
    if not m_fn:
        raise ValueError("Could not isolate deserializer function")
    deser_body = m_fn.group(2)

    const_tags = {}
    tag_re = re.compile(r"(?:if|elseif)\s*\(?\s*\w+\s*==\s*(\d+)\s*\)?\s*then\s*\w+\s*=\s*([^;]+?)(?=;|elseif|end)")
    for m in tag_re.finditer(deser_body):
        tag = int(m.group(1))
        expr = m.group(2).strip()
        if "~=0" in expr:
            const_tags[tag] = "bool"
        elif f"{float_fn}(" in expr:
            const_tags[tag] = "number"
        elif f"{str_fn}(" in expr:
            const_tags[tag] = "string"
        if len(const_tags) == 3:
            break

    if len(const_tags) != 3:
        tag_re2 = re.compile(r"(?:if|elseif)\s*\(?\s*(\w+)\s*==\s*(\d+)\s*\)?\s*then\s*\w+\s*=\s*\(?([^;]+?)\)?\s*(?:;|elseif|end)")
        for m in tag_re2.finditer(deser_body):
            tag = int(m.group(2))
            expr = m.group(3).strip()
            if "~=0" in expr:
                const_tags[tag] = "bool"
            elif f"{float_fn}(" in expr:
                const_tags[tag] = "number"
            elif f"{str_fn}(" in expr:
                const_tags[tag] = "string"
            if len(const_tags) == 3:
                break

    if len(const_tags) != 3:
        raise ValueError(f"Could not parse all 3 constant tags: {const_tags}")

    m_ret_tbl = re.search(r"local\s+\w+\s*=\s*\{\s*(\w+)\s*,\s*(\w+)\s*,\s*nil\s*,\s*(\w+)\s*\}", deser_body)
    if not m_ret_tbl:
        m_ret_tbl = re.search(r"local\s+\w+\s*=\s*\{\s*(\w+)\s*,\s*(\w+)\s*,\s*(\w+)\s*,\s*(\w+)\s*\}", deser_body)
    if not m_ret_tbl:
        raise ValueError("Could not parse proto table definition")
    instr_var = m_ret_tbl.group(1)
    proto_var = m_ret_tbl.group(2)

    m_const_pos = re.search(r"for\s+\w+\s*=\s*1\s*,\s*\w+\s*do\s+local\s+\w+\s*=\s*\w+\(\)", deser_body)
    m_proto_pos = re.search(rf"for\s+\w+\s*=\s*1\s*,\s*\w+\(\)\s*do\s+{re.escape(proto_var)}\[", deser_body)
    if not m_proto_pos:
        m_proto_pos = re.search(r"for\s+\w+\s*=\s*1\s*,\s*\w+\(\)\s*do\s+\w+\[\w+-1\]=\w+\(\)", deser_body)
    m_instr_pos = re.search(r"if\s*\(?\s*\w+\s*\(\s*\w+\s*,\s*1\s*,\s*1\s*\)\s*==\s*0\s*\)?\s*then", deser_body)
    m_param_pos = re.search(r"\w+\[3\]\s*=\s*\w+\(\)\s*;?\s*(?=end|for|local|return)", deser_body)

    sections = []
    if m_const_pos:
        sections.append((m_const_pos.start(), "constants"))
    if m_proto_pos:
        sections.append((m_proto_pos.start(), "protos"))
    if m_instr_pos:
        sections.append((m_instr_pos.start(), "instructions"))
    if m_param_pos:
        sections.append((m_param_pos.start(), "params"))
    sections.sort()

    section_order = [s[1] for s in sections]
    if len(section_order) < 3:
        raise ValueError(f"Incomplete section order: {section_order}")
    if "params" not in section_order:
        section_order.append("params")

    return {
        "readers": readers,
        "const_tags": const_tags,
        "section_order": section_order,
        "deser_body": deser_body,
    }


def _tokenize_cond_and_body(code):
    pattern = re.compile(
        r"'(?:\\.|[^'])*'"
        r'|"(?:\\.|[^"])*"'
        r"|==|~=|"
        r"<=|>=|"
        r"[<>=\(\)\[\]\{\};,:\.\+\-\*/%^#]"
        r"|[A-Za-z_][A-Za-z0-9_]*"
        r"|\d+"
    )
    tokens = []
    spans = []
    for m in pattern.finditer(code):
        tokens.append(m.group(0))
        spans.append((m.start(), m.end()))
    return tokens, spans


def extract_vm_dispatch(src):
    vm_match = re.search(
        r"while\s+true\s+do\s+(\w+)\s*=\s*(\w+)\[(\w+)\]\s*;\s*(\w+)\s*=\s*\1\[1\]\s*;",
        src,
    )
    if not vm_match:
        raise ValueError("Could not locate VM dispatch loop")

    inst_var = vm_match.group(1)
    instrs_var = vm_match.group(2)
    pc_var = vm_match.group(3)
    op_var = vm_match.group(4)

    body_start = vm_match.end()
    tail_src = src[vm_match.start():]
    tail_tokens, tail_spans = _tokenize_cond_and_body(tail_src)
    loop_end_tok = _find_matching_end(tail_tokens, 0)
    if loop_end_tok == -1:
        raise ValueError("Could not locate end of VM dispatch loop")

    loop_body_end_abs = vm_match.start() + tail_spans[loop_end_tok][0]
    raw_body = src[body_start:loop_body_end_abs].strip()
    raw_body = re.sub(rf";?\s*{re.escape(pc_var)}\s*=\s*{re.escape(pc_var)}\s*\+\s*1\s*;?\s*$", "", raw_body).strip()
    dispatch_src = raw_body
    tokens, spans = _tokenize_cond_and_body(dispatch_src)

    m_env = re.search(
        r"local\s+function\s+\w+\(\s*\w+\s*,\s*\w+\s*,\s*(\w+)\s*\)\s*local\s+\w+\s*=\s*\w+\[1\]",
        src[:vm_match.start()],
    )
    if not m_env:
        all_3arg = re.findall(r"local\s+function\s+\w+\(\s*\w+\s*,\s*\w+\s*,\s*(\w+)\s*\)", src[:vm_match.start()])
        env_var = all_3arg[-1] if all_3arg else None
    else:
        env_var = m_env.group(1)

    wrapper_vars = {"inst": inst_var, "instrs": instrs_var, "pc": pc_var, "op": op_var, "env": env_var}

    handlers = {}

    def parse_range(start_t, end_t, lo, hi):
        while start_t < end_t and tokens[start_t] == ";":
            start_t += 1
        while end_t > start_t and tokens[end_t - 1] == ";":
            end_t -= 1
        if start_t >= end_t:
            return
        if tokens[start_t] != "if":
            code = dispatch_src[spans[start_t][0]:spans[end_t - 1][1]].strip()
            for op_id in range(lo, hi + 1):
                handlers[op_id] = code
            return

        if_end = _find_matching_end(tokens, start_t, end_t)
        if if_end == -1 or if_end < end_t - 1:
            code = dispatch_src[spans[start_t][0]:spans[end_t - 1][1]].strip()
            for op_id in range(lo, hi + 1):
                handlers[op_id] = code
            return

        i = start_t

        branches = []
        depth = 0
        expect_do = 0
        cur_kw = "if"
        cur_start = i
        j = i
        while j <= if_end:
            tok = tokens[j]
            if j > i and j < if_end:
                if tok in ("for", "while"):
                    depth += 1
                    expect_do += 1
                elif tok == "do":
                    if expect_do > 0:
                        expect_do -= 1
                    else:
                        depth += 1
                elif tok in ("if", "function", "repeat"):
                    depth += 1
                elif tok in ("end", "until"):
                    depth -= 1
                elif depth == 0 and tok in ("elseif", "else"):
                    branches.append((cur_kw, cur_start, j))
                    cur_kw = tok
                    cur_start = j
            j += 1
        branches.append((cur_kw, cur_start, if_end))

        cur_lo = lo
        cur_hi = hi
        is_op_dispatch = True
        parsed_branches = []

        for kw, b_start, b_end in branches:
            if kw in ("if", "elseif"):
                then_idx = -1
                for k in range(b_start + 1, b_end):
                    if tokens[k] == "then":
                        then_idx = k
                        break
                if then_idx == -1:
                    is_op_dispatch = False
                    break
                cond_toks = tokens[b_start + 1:then_idx]
                if len(cond_toks) == 3 and cond_toks[0] == op_var and cond_toks[1] in ("<=", "<", "==", ">", ">="):
                    try:
                        val = int(cond_toks[2])
                    except ValueError:
                        is_op_dispatch = False
                        break
                    parsed_branches.append((kw, cond_toks[1], val, then_idx + 1, b_end))
                else:
                    is_op_dispatch = False
                    break
            else:
                parsed_branches.append((kw, None, None, b_start + 1, b_end))

        if not is_op_dispatch:
            code = dispatch_src[spans[start_t][0]:spans[end_t - 1][1]].strip()
            for op_id in range(lo, hi + 1):
                handlers[op_id] = code
            return

        remaining_lo = lo
        remaining_hi = hi
        for kw, cmp_op, val, body_s, body_e in parsed_branches:
            if kw in ("if", "elseif"):
                if cmp_op == "<=":
                    b_lo, b_hi = remaining_lo, min(remaining_hi, val)
                    remaining_lo = max(remaining_lo, val + 1)
                elif cmp_op == "<":
                    b_lo, b_hi = remaining_lo, min(remaining_hi, val - 1)
                    remaining_lo = max(remaining_lo, val)
                elif cmp_op == "==":
                    b_lo, b_hi = val, val
                    if remaining_lo == val:
                        remaining_lo += 1
                    elif remaining_hi == val:
                        remaining_hi -= 1
                elif cmp_op == ">":
                    b_lo, b_hi = max(remaining_lo, val + 1), remaining_hi
                    remaining_hi = min(remaining_hi, val)
                elif cmp_op == ">=":
                    b_lo, b_hi = max(remaining_lo, val), remaining_hi
                    remaining_hi = min(remaining_hi, val - 1)
                parse_range(body_s, body_e, b_lo, b_hi)
            else:
                parse_range(body_s, body_e, remaining_lo, remaining_hi)

    parse_range(0, len(tokens), 0, 255)

    trimmed = {}
    max_op = max(
        (int(m.group(1)) for m in re.finditer(rf"\b{re.escape(op_var)}\s*(?:<=|>=|<|>|==)\s*(\d+)", dispatch_src)),
        default=0,
    )
    upper = max_op + 1
    for op_id, code in handlers.items():
        if 0 <= op_id <= upper:
            trimmed[op_id] = code

    return {
        "vars": wrapper_vars,
        "handlers": trimmed,
        "max_op": upper,
        "dispatch_src": dispatch_src,
    }


def parse_wrapper(src):
    return {
        "xor_key": extract_xor_key(src),
        "deserializer": extract_deserializer_info(src),
        "vm": extract_vm_dispatch(src),
    }
