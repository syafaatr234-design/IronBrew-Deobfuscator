import re


def split_superoperator(code, pc_var, inst_var, instrs_var):
    sep_re = re.compile(
        rf";?\s*{re.escape(pc_var)}\s*=\s*{re.escape(pc_var)}\s*\+\s*1\s*;\s*"
        rf"{re.escape(inst_var)}\s*=\s*{re.escape(instrs_var)}\s*\[\s*{re.escape(pc_var)}\s*\]\s*;?"
    )
    parts = [p.strip() for p in sep_re.split(code) if p.strip()]
    return parts if parts else [code.strip()]


def _strip_leading_locals(s):
    while True:
        m = re.match(r"^local\s+[A-Za-z_][A-Za-z0-9_,\s]*;\s*", s)
        if not m:
            break
        s = s[m.end():].strip()
    return s


def _classify_single(code, vars_info):
    raw = re.sub(r"\s+", " ", code).strip()
    s = _strip_leading_locals(raw).rstrip(";").strip()
    inst = re.escape(vars_info["inst"])
    pc = re.escape(vars_info["pc"])
    env = re.escape(vars_info["env"]) if vars_info.get("env") else None

    if re.match(rf"^{pc}\s*=\s*{inst}\[3\]$", s):
        return "JMP"
    if re.match(r"^do\s+return\s*end$", s):
        return "RETURN0"
    if re.search(rf"do\s+return\s+\w+\[{inst}\[2\]\]\s*end$", s):
        return "RETURN1"
    if re.search(rf"do\s+return\s+\w+\(\w+\s*,\s*\w+\s*,\s*\w+\)\s*end$", s):
        return "RETURN_TOP"
    if re.search(rf"do\s+return\s+\w+\(\w+\s*,\s*{inst}\[2\]\s*,\s*{inst}\[3\]\)\s*end$", s):
        return "RETURN_FIXED"
    if re.search(r"do\s+return\s+\w+\(", s):
        return "RETURN"
    if re.search(r"do\s+return\s+.*\s*end$", s):
        return "RETURN"

    if env and re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*{env}\[{inst}\[3\]\]$", s):
        return "GETGLOBAL"
    if env and re.match(rf"^{env}\[{inst}\[3\]\]\s*=\s*\w+\[{inst}\[2\]\]$", s):
        return "SETGLOBAL"
    if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*{inst}\[3\]$", s):
        return "LOADK"
    if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*\({inst}\[3\]\s*~=\s*0\)$", s):
        return "LOADBOOL"
    if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*\w+\[{inst}\[3\]\]$", s):
        return "MOVE"
    if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*\{{\}}$", s):
        return "NEWTABLE"
    if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*nil$", s):
        return "LOADNIL1"
    if re.search(rf"for\s+\w+\s*=\s*{inst}\[2\]\s*,\s*{inst}\[3\]\s*do\s+\w+\[\w+\]\s*=\s*nil", s):
        return "LOADNIL"

    if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*\w+\[{inst}\[3\]\]\[\w+\[{inst}\[4\]\]\]$", s):
        return "GETTABLE_RR"
    if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*\w+\[{inst}\[3\]\]\[{inst}\[4\]\]$", s):
        return "GETTABLE_RK"
    if re.match(rf"^\w+\[{inst}\[2\]\]\[{inst}\[3\]\]\s*=\s*\w+\[{inst}\[4\]\]$", s):
        return "SETTABLE_KR"
    if re.match(rf"^\w+\[{inst}\[2\]\]\[{inst}\[3\]\]\s*=\s*{inst}\[4\]$", s):
        return "SETTABLE_KK"
    if re.match(rf"^\w+\[{inst}\[2\]\]\[\w+\[{inst}\[3\]\]\]\s*=\s*\w+\[{inst}\[4\]\]$", s):
        return "SETTABLE_RR"
    if re.match(rf"^\w+\[{inst}\[2\]\]\[\w+\[{inst}\[3\]\]\]\s*=\s*{inst}\[4\]$", s):
        return "SETTABLE_RK"

    for sym, name in (("+", "ADD"), ("-", "SUB"), ("*", "MUL"), ("/", "DIV"), ("%", "MOD"), ("^", "POW")):
        esc = re.escape(sym)
        if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*\w+\[{inst}\[3\]\]\s*{esc}\s*\w+\[{inst}\[4\]\]$", s):
            return f"{name}_RR"
        if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*\w+\[{inst}\[3\]\]\s*{esc}\s*{inst}\[4\]$", s):
            return f"{name}_RK"
        if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*{inst}\[3\]\s*{esc}\s*\w+\[{inst}\[4\]\]$", s):
            return f"{name}_KR"
        if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*{inst}\[3\]\s*{esc}\s*{inst}\[4\]$", s):
            return f"{name}_KK"

    if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*-\s*\w+\[{inst}\[3\]\]$", s):
        return "UNM"
    if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*\(?\s*not\s+\w+\[{inst}\[3\]\]\s*\)?$", s):
        return "NOT"
    if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*#\s*\w+\[{inst}\[3\]\]$", s):
        return "LEN"
    if ".." in s and "for " in s:
        return "CONCAT"

    if re.search(rf"\[\w+\+1\]\s*=\s*\w+\s*;\s*\w+\[\w+\]\s*=\s*\w+\[{inst}\[4\]\]$", s):
        return "SELF_K"
    if re.search(rf"\[\w+\+1\]\s*=\s*\w+\s*;\s*\w+\[\w+\]\s*=\s*\w+\[\w+\[{inst}\[4\]\]\]$", s):
        return "SELF_R"

    if re.match(rf"^\w+\[{inst}\[2\]\]\(\)$", s):
        return "CALL_0_0"
    if re.match(rf"^(?:local\s+)?\w+\s*=\s*{inst}\[2\]\s*;?\s*\w+\[\w+\]\s*=\s*\w+\[\w+\]\(\)$", s):
        return "CALL_0_1"
    if re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*\w+\[{inst}\[2\]\]\(\)$", s):
        return "CALL_0_1"
    if re.match(rf"^(?:local\s+)?\w+\s*=\s*{inst}\[2\]\s*;?\s*\w+\[\w+\]\(\w+\[\w+\+1\]\)$", s):
        return "CALL_1_0"
    if re.match(rf"^(?:local\s+)?\w+\s*=\s*{inst}\[2\]\s*;?\s*\w+\[\w+\]\s*=\s*\w+\[\w+\]\(\w+\[\w+\+1\]\)$", s):
        return "CALL_1_1"
    if re.search(rf"\w+\[\w+\]\s*=\s*\w+\[\w+\]\(\w+\(\w+\s*,\s*\w+\+1\s*,\s*\w+\)\)$", s):
        return "CALL_TOP_1"
    if re.search(rf"\w+\[\w+\]\(\w+\(\w+\s*,\s*\w+\+1\s*,\s*\w+\)\)$", s):
        return "CALL_TOP_0"
    if re.search(rf"\w+\[\w+\]\s*=\s*\w+\[\w+\]\(\w+\(\w+\s*,\s*\w+\+1\s*,\s*{inst}\[3\]\)\)$", s):
        return "CALL_FIXED_1"
    if re.search(rf"\w+\[\w+\]\(\w+\(\w+\s*,\s*\w+\+1\s*,\s*{inst}\[3\]\)\)$", s):
        return "CALL_FIXED_0"
    if re.search(rf"for\s+{inst}\s*=\s*\w+\s*,\s*{inst}\[4\]\s*do", s):
        return "CALL_TOP_MULTI"
    if re.search(rf"\(\w+\(\w+\s*,\s*\w+\+1\s*,\s*{inst}\[3\]\)\)\)", s):
        return "CALL_FIXED_MULTI"
    if re.search(rf"\(\w+\(\w+\s*,\s*\w+\+1\s*,\s*\w+\)\)\)", s):
        return "CALL_TOP_MULTI"
    if re.search(rf"\w+\[\w+\]\(\w+\[\w+\+1\]\)\)", s):
        return "CALL_1_MULTI"
    if re.search(rf"\w+\[\w+\]\(\)\)", s):
        return "CALL_0_MULTI"
    if re.search(rf"\w+\[\w+\]\s*\(\s*\w+\(\s*\w+\s*,\s*\w+\+1\s*,\s*{inst}\[3\]\s*\)\s*\)", s):
        return "CALL_FIXED_0"
    if re.search(rf"do\s+return\s+\w+\[\w+\]\(", s):
        return "TAILCALL"

    if "setmetatable" in s or re.search(rf"\w+\[{inst}\[3\]\]\s*;\s*\w+\s*=\s*\w+\[\w+\]", s):
        return "CLOSURE"
    if re.search(rf"local\s+\w+\s*=\s*\w+\[{inst}\[3\]\]\s*;\s*local\s+\w+", s):
        return "CLOSURE"
    if env and re.match(rf"^\w+\[{inst}\[2\]\]\s*=\s*\w+\(\s*\w+\[{inst}\[3\]\]\s*,\s*nil\s*,\s*{env}\s*\)$", s):
        return "CLOSURE"

    if re.match(rf"^(?:local\s+)?(\w+)\s*=\s*\w+\[{inst}\[4\]\]\s*;\s*if\s+not\s+\1\s*then\s+{pc}\s*=\s*{pc}\s*\+\s*1\s*;\s*else\s+\w+\[{inst}\[2\]\]\s*=\s*\1\s*;\s*{pc}\s*=\s*{inst}\[3\]", s):
        return "TESTSET"
    if re.match(rf"^(?:local\s+)?(\w+)\s*=\s*\w+\[{inst}\[4\]\]\s*;\s*if\s+\1\s*then\s+{pc}\s*=\s*{pc}\s*\+\s*1\s*;\s*else\s+\w+\[{inst}\[2\]\]\s*=\s*\1\s*;\s*{pc}\s*=\s*{inst}\[3\]", s):
        return "TESTSET_NOT"
    if re.search(rf"if\s+not\s+\w+\[{inst}\[2\]\]\s*then\s*{pc}\s*=\s*{pc}\s*\+\s*1\s*;\s*else\s+{pc}\s*=\s*{inst}\[3\]", s):
        return "TEST_JMP"
    if re.search(rf"if\s+\w+\[{inst}\[2\]\]\s*then\s*{pc}\s*=\s*{pc}\s*\+\s*1\s*;\s*else\s+{pc}\s*=\s*{inst}\[3\]", s):
        return "TEST_NOT_JMP"
    if re.search(rf"if\s+not\s+\w+\[{inst}\[2\]\]\s*then", s):
        return "TEST_NOT"
    if re.search(rf"if\s+\w+\[{inst}\[2\]\]\s*then", s):
        return "TEST"

    inv_cmp = {"==": "NEQ", "~=": "EQ", "<=": "GT", "<": "GE", ">=": "LT", ">": "LE"}
    dir_cmp = {"==": "EQ", "~=": "NEQ", "<=": "LE", "<": "LT", ">=": "GE", ">": "GT"}
    m_cmp_inv = re.search(rf"if\s*\(?\s*.*\s*(==|~=|<=|<|>=|>)\s*.*\s*\)?\s*then\s*{pc}\s*=\s*{pc}\s*\+\s*1\s*;\s*else\s+{pc}\s*=\s*{inst}\[3\]", s)
    if m_cmp_inv:
        return inv_cmp[m_cmp_inv.group(1)]
    m_cmp_dir = re.search(rf"if\s*\(?\s*.*\s*(==|~=|<=|<|>=|>)\s*.*\s*\)?\s*then\s*{pc}\s*=\s*{inst}\[3\]", s)
    if m_cmp_dir:
        return dir_cmp[m_cmp_dir.group(1)]
    if re.search(rf"if\s+.*\s+then\s+{pc}\s*=\s*{pc}\s*\+\s*1\s*;\s*else\s+{pc}\s*=\s*{inst}\[3\]", s):
        return "COND_JMP"

    if re.search(rf"local\s+\w+\s*=\s*\w+\[{inst}\[2\]\+2\]", s) or re.search(rf"\w+\s*=\s*\w+\[\w+\+2\]\s*;\s*if\s*\(?\s*\w+\s*>\s*0\s*\)?\s*then", s):
        return "FORLOOP"
    if re.search(rf"for\s+\w+\s*=\s*1\s*,\s*{inst}\[3\]\s*do", s):
        return "SETLIST"
    if re.search(rf"for\s+\w+\s*=\s*{inst}\[2\]\s*,\s*\w+\s*do", s):
        if ".." in s:
            return "CONCAT"
        return "VARARG"
    if re.search(rf"\w+\[{inst}\[2\]\]\s*=\s*\w+\[{inst}\[3\]\]\s*-\s*\w+\[{inst}\[2\]\+2\]", s):
        return "FORPREP"
    if re.search(rf"local\s+\w+\s*=\s*\w+\[{inst}\[2\]\]\s*;\s*\w+\[{inst}\[2\]\]\s*=\s*\w+\s*-\s*\w+\[{inst}\[2\]\+2\]", s):
        return "FORPREP"

    if re.search(rf"^\w+\[{inst}\[2\]\]\s*=\s*\w+\[{inst}\[3\]\]\[", s):
        return "GETUPVAL"
    if re.search(rf"^\w+\[{inst}\[3\]\]\s*=\s*\w+\[{inst}\[2\]\]$", s):
        return "SETUPVAL"
    if re.search(rf"\w+\[\w+\+2\]\s*=", s) and f"{pc}={pc}+1" in s.replace(" ", ""):
        return "TFORLOOP"

    return "UNKNOWN"


def classify_handlers(vm_info):
    vars_info = vm_info["vars"]
    handlers = vm_info["handlers"]
    classified = {}
    for op_id, code in sorted(handlers.items()):
        parts = split_superoperator(code, vars_info["pc"], vars_info["inst"], vars_info["instrs"])
        if len(parts) > 1:
            sub_ops = [_classify_single(p, vars_info) for p in parts]
            classified[op_id] = ("SUPEROP", sub_ops, parts)
        else:
            op_name = _classify_single(parts[0], vars_info)
            classified[op_id] = (op_name, [op_name], parts)
    return classified
