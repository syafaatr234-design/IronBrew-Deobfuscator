import keyword
import re


LUA_KEYWORDS = {
    "and", "break", "do", "else", "elseif", "end", "false", "for",
    "function", "if", "in", "local", "nil", "not", "or",
    "repeat", "return", "then", "true", "until", "while",
}

IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def is_valid_ident(val):
    return isinstance(val, str) and bool(IDENT_RE.match(val)) and val not in LUA_KEYWORDS


def format_literal(val):
    if val is None:
        return "nil"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        if isinstance(val, float):
            if val != val:
                return "(0/0)"
            if val == float("inf"):
                return "(1/0)"
            if val == float("-inf"):
                return "(-1/0)"
            if val.is_integer() and abs(val) < 1e15:
                return str(int(val))
        return repr(val)
    if isinstance(val, str):
        escaped = (
            val.replace("\\", "\\\\")
            .replace('"', '\\"')
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t")
            .replace("\0", "\\0")
        )
        return f'"{escaped}"'
    return str(val)


def format_index(base, key):
    if is_valid_ident(key):
        return f"{base}.{key}"
    return f"{base}[{format_literal(key)}]"


def format_global(name):
    if is_valid_ident(name):
        return name
    return f"_G[{format_literal(name)}]"


class Expr:
    def __init__(self, text, is_atom=False, is_call=False, is_self=False, self_obj=None, self_key=None):
        self.text = text
        self.is_atom = is_atom
        self.is_call = is_call
        self.is_self = is_self
        self.self_obj = self_obj
        self.self_key = self_key

    def paren_if_needed(self):
        if self.is_atom:
            return self.text
        return f"({self.text})"


CMP_MAP = {"EQ": "==", "NEQ": "~=", "LT": "<", "LE": "<=", "GT": ">", "GE": ">="}
ARITH_MAP = {"ADD": "+", "SUB": "-", "MUL": "*", "DIV": "/", "MOD": "%", "POW": "^"}


class LuaLifter:
    """Lifts IronBrew2 VM bytecode into readable, *goto-free* Lua source.

    Control flow is reconstructed with proper ``if``/``else``/``while``/``for``
    blocks (a structured control-flow graph) instead of ``goto`` labels.  As a
    safety net, any region that cannot be cleanly structured falls back to a
    small ``while true`` dispatch loop, so the emitted code never contains a
    ``goto`` statement.
    """

    def __init__(self, classified_handlers):
        self.handlers = classified_handlers
        self.var_counter = 0
        self.regs = {}
        self.top_reg = -1
        self.pending_self = {}
        self.proto = None
        self.loop_var_blocks = {}
        self._cur_pad = ""
        self._active_headers = []
        self._used_regs = set()

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def lift_proto(self, proto, indent=0, name=None, is_root=False):
        # Nested (closure) protos re-enter here; save the parent's
        # structuring state so the child cannot corrupt it.
        saved_active = self._active_headers
        saved_lvb = self.loop_var_blocks
        saved_used = self._used_regs
        self._active_headers = []
        self._used_regs = set()
        self.proto = proto
        self.regs = {}
        self.top_reg = -1
        self.pending_self = {}
        self.loop_var_blocks = {}
        pad = "    " * indent
        params = [f"arg{i}" for i in range(proto.num_params)]
        params_str = ", ".join(params)
        if proto.num_params == 0:
            params_str = "..."
        elif any(self._uses_vararg(ins) for ins in proto.instructions):
            params_str = ", ".join(params + ["..."])

        lines = []
        if not is_root:
            if name:
                lines.append(f"{pad}local function {name}({params_str})")
            else:
                lines.append(f"{pad}function({params_str})")
            body_indent = indent + 1
        else:
            body_indent = indent

        body_pad = "    " * body_indent
        self._cur_pad = body_pad

        expanded = self._expand_instructions(proto.instructions)
        # VM registers are materialised as plain ``rN`` locals.  Assignments
        # are flushed at block boundaries (see ``_flush_regs``) so values
        # survive jumps, branches and loop iterations.  Which registers are
        # actually used is only known after emission, so the ``local``
        # declaration is inserted at the top of the finished body below.
        body_prefix = []
        for i in range(proto.num_params):
            body_prefix.append(body_pad + f"r{i} = arg{i}")
            self._used_regs.add(i)
        self.regs = {i: Expr(f"r{i}", is_atom=True) for i in range(proto.num_params)}

        if not expanded:
            body = [f"{body_pad}-- (empty)"]
        else:
            try:
                B = self._build_blocks(expanded)
                self.loop_var_blocks = B["loop_var_blocks"]
                body = body_prefix + self._structure(B, B["entry"], body_pad, set(), None)
            except Exception:
                # Never emit goto: fall back to a dispatch loop.
                body = body_prefix + self._dispatch_loop(expanded, body_pad)
            # Lua allows at most 200 active locals per function; for very
            # register-heavy protos skip the declaration (the ``rN``
            # assignments then fall back to globals, as in the legacy
            # goto-based lifter).
            if self._used_regs and len(self._used_regs) <= 180:
                decl = ", ".join(f"r{i}" for i in sorted(self._used_regs))
                body.insert(0, body_pad + f"local {decl}")

        lines.extend(body)

        if not is_root:
            lines.append(f"{pad}end")

        self._active_headers = saved_active
        self.loop_var_blocks = saved_lvb
        self._used_regs = saved_used
        return lines

    # ------------------------------------------------------------------ #
    # Register / expression helpers
    # ------------------------------------------------------------------ #
    def _new_var(self, prefix="v"):
        self.var_counter += 1
        return f"{prefix}_{self.var_counter}"

    def _get_reg(self, idx):
        if idx in self.regs:
            return self.regs[idx]
        if isinstance(idx, int) and not isinstance(idx, bool):
            self._used_regs.add(idx)
            return Expr(f"r{idx}", is_atom=True)
        return Expr(format_literal(idx), is_atom=True)

    def _reset_regs(self, block_id):
        # Registers are materialised as plain ``rN`` locals (declared at the
        # top of every lifted function), so a fresh block starts with no
        # inlined expressions: ``_get_reg`` falls back to the ``rN`` name,
        # which every assignment flushed at a block boundary has populated.
        self.regs = {}
        self.pending_self = {}
        if block_id in self.loop_var_blocks:
            reg, var = self.loop_var_blocks[block_id]
            self.regs[reg] = Expr(var, is_atom=True)

    def _flush_regs(self, pad):
        """Materialise pending register expressions as ``rN = ...`` lines.

        Called at every block boundary so values computed (but not yet
        emitted) in one block are visible - by their ``rN`` name - in
        successor blocks, loop bodies and code after a loop.
        """
        lines = []
        for idx in sorted(
            k for k in self.regs if isinstance(k, int) and not isinstance(k, bool)
        ):
            txt = self.regs[idx].text
            if txt == f"r{idx}":
                continue
            self._used_regs.add(idx)
            lines.append(pad + f"r{idx} = {txt}")
        return lines

    def _uses_vararg(self, ins):
        op_id = ins[0]
        entry = self.handlers.get(op_id)
        if not entry:
            return False
        _, sub_ops, _ = entry
        return "VARARG" in sub_ops

    # ------------------------------------------------------------------ #
    # Instruction expansion
    # ------------------------------------------------------------------ #
    def _expand_instructions(self, instrs):
        expanded = []
        i = 0
        total = len(instrs)
        while i < total:
            pc = i + 1
            op_id, a, b, c, flags = instrs[i]
            entry = self.handlers.get(op_id)
            if not entry:
                expanded.append((pc, "UNKNOWN", a, b, c, flags, op_id))
                i += 1
                continue
            kind, sub_ops, _ = entry
            if kind == "SUPEROP":
                for step_idx, sub_op in enumerate(sub_ops):
                    if i + step_idx < total:
                        s_op_id, s_a, s_b, s_c, s_flags = instrs[i + step_idx]
                        expanded.append((i + step_idx + 1, sub_op, s_a, s_b, s_c, s_flags, s_op_id))
                i += max(1, len(sub_ops))
            else:
                expanded.append((pc, kind, a, b, c, flags, op_id))
                i += 1
        return expanded

    # ------------------------------------------------------------------ #
    # Basic block + CFG construction
    # ------------------------------------------------------------------ #
    def _find_for_loops(self, expanded):
        n = len(expanded)
        pairs = {}
        for i in range(n):
            if expanded[i][1] != "FORPREP":
                continue
            fp_pc = expanded[i][0]
            for j in range(i + 1, n):
                if expanded[j][1] == "FORLOOP" and expanded[j][3] == fp_pc:
                    pairs[i] = j
                    break
        return pairs

    def _build_blocks(self, expanded):
        n = len(expanded)
        pc_to_idx = {expanded[i][0]: i for i in range(n)}

        def tidx(pc):
            return pc_to_idx.get(pc, n - 1)

        for_pairs = self._find_for_loops(expanded)
        # Instructions skipped by a preceding LOADBOOL-with-C.
        skipped = set()

        # First pass: classify each instruction's terminator (targets kept as
        # instruction indices; resolved to block ids afterwards).
        raw = [None] * n
        for i in range(n):
            pc, kind, a, b, c, flags, orig = expanded[i]
            if kind == "JMP":
                raw[i] = {"type": "jmp", "target": tidx(b)}
            elif kind in CMP_MAP:
                raw[i] = {"type": "if", "kind": kind, "a": a, "c": c, "flags": flags,
                          "then": tidx(b), "else": i + 1, "neg": False}
            elif kind in ("TEST_JMP", "TESTSET", "TESTSET_NOT"):
                neg = kind in ("TEST_NOT_JMP", "TESTSET_NOT")
                raw[i] = {"type": "if", "kind": "TEST", "a": a, "c": None, "flags": flags,
                          "then": tidx(b), "else": i + 1, "neg": neg}
            elif kind == "TEST":
                jb = expanded[i + 1][3] if i + 1 < n else b
                raw[i] = {"type": "if", "kind": "TEST", "a": a, "c": None, "flags": flags,
                          "then": tidx(jb), "else": i + 2, "neg": False}
            elif kind == "TEST_NOT":
                jb = expanded[i + 1][3] if i + 1 < n else b
                raw[i] = {"type": "if", "kind": "TEST", "a": a, "c": None, "flags": flags,
                          "then": tidx(jb), "else": i + 2, "neg": True}
            elif kind in ("RETURN0", "RETURN1", "RETURN_FIXED", "RETURN_TOP", "RETURN"):
                raw[i] = {"type": "return"}
            elif kind == "FORPREP":
                if i in for_pairs:
                    raw[i] = {"type": "forprep", "fp": i, "fl": for_pairs[i],
                              "body": i + 1, "exit": tidx(b)}
                else:
                    raw[i] = {"type": "if", "kind": "TEST", "a": a, "c": None, "flags": flags,
                              "then": i + 1, "else": tidx(b), "neg": False}
            elif kind == "FORLOOP":
                if i in for_pairs.values():
                    raw[i] = {"type": "loopback"}
                else:
                    raw[i] = {"type": "jmp", "target": tidx(b)}
            elif kind == "LOADBOOL" and b not in (0, None) and i + 1 < n:
                # LOADBOOL with skip-next: the following instruction is dead.
                skipped.add(i + 1)
                raw[i] = {"type": "seq_skip", "next": i + 2}
            else:
                raw[i] = {"type": "seq", "next": i + 1}

        # Basic blocks: a block runs from a leader instruction up to and
        # including the next real terminator (jmp / if / forprep / return /
        # loopback / seq_skip), or up to the instruction before the next
        # leader.  Ordinary ("seq") instructions stay inside the block.
        TERMINATORS = {"jmp", "if", "forprep", "return", "loopback", "seq_skip"}
        leaders = set([0])
        for i in range(n):
            if i in skipped:
                continue
            t = raw[i]
            if t["type"] == "jmp":
                leaders.add(t["target"])
            elif t["type"] == "if":
                leaders.add(t["then"])
                leaders.add(t["else"])
            elif t["type"] == "forprep":
                leaders.add(t["body"])
                leaders.add(t["exit"])
            if t["type"] in TERMINATORS:
                nxt = i + 1
                while nxt < n and nxt in skipped:
                    nxt += 1
                if nxt < n:
                    leaders.add(nxt)
            if t["type"] == "seq_skip":
                nxt = i + 2
                while nxt < n and nxt in skipped:
                    nxt += 1
                if nxt < n:
                    leaders.add(nxt)
        leaders = sorted(s for s in leaders if s < n and s not in skipped)
        leader_set = set(leaders)

        blocks = []
        instr_to_block = {}
        for bi, s in enumerate(leaders):
            e = s
            while True:
                if raw[e]["type"] in TERMINATORS:
                    break
                if e + 1 >= n or (e + 1) in leader_set or (e + 1) in skipped:
                    break
                e += 1
            while e >= s and e in skipped:
                e -= 1
            for k in range(s, e + 1):
                if k not in skipped:
                    instr_to_block[k] = bi
            blocks.append({"id": bi, "start": s, "end": e, "term": raw[e]})

        # Resolve terminator targets to block ids.
        for blk in blocks:
            t = blk["term"]
            if t["type"] == "jmp":
                t["target"] = instr_to_block.get(t["target"], blk["id"])
            elif t["type"] == "if":
                t["then"] = instr_to_block.get(t["then"], blk["id"])
                t["else"] = instr_to_block.get(t["else"], blk["id"])
            elif t["type"] == "forprep":
                t["body"] = instr_to_block.get(t["body"], blk["id"])
                t["exit"] = instr_to_block.get(t["exit"], blk["id"])

        # CFG successors / predecessors.
        succ = [[] for _ in blocks]
        pred = [[] for _ in blocks]
        for bi, blk in enumerate(blocks):
            t = blk["term"]
            tb = []
            if t["type"] == "jmp":
                tb = [t["target"]]
            elif t["type"] == "if":
                tb = [t["then"], t["else"]]
            elif t["type"] == "forprep":
                tb = [t["body"], t["exit"]]
            elif t["type"] in ("seq", "seq_skip"):
                if t["next"] < n:
                    tb = [instr_to_block.get(t["next"], bi)]
            for x in tb:
                if x not in succ[bi]:
                    succ[bi].append(x)
                    pred[x].append(bi)

        dom = self._compute_doms(len(blocks), succ, 0)
        exits = [bi for bi, blk in enumerate(blocks)
                 if blk["term"]["type"] in ("return", "seq") and blk["end"] == n - 1]
        if not exits:
            exits = [len(blocks) - 1]
        post_idom = self._compute_post_doms(len(blocks), succ, exits)

        loop_headers = set()
        for u in range(len(blocks)):
            if dom[u] is None:
                continue
            for v in succ[u]:
                if v in dom[u]:
                    loop_headers.add(v)
        # Numeric for-loops are handled separately.
        for bi, blk in enumerate(blocks):
            if blk["term"]["type"] == "forprep":
                loop_headers.discard(bi)

        # Loop body register mapping for numeric for-loops.
        loop_var_blocks = {}
        for bi, blk in enumerate(blocks):
            if blk["term"]["type"] != "forprep":
                continue
            fp_idx = blk["term"]["fp"]
            fl_idx = blk["term"]["fl"]
            a = expanded[fp_idx][2]
            var = f"i_{a}"
            body_entry = blk["term"]["body"]
            exit_blk = blk["term"]["exit"]
            visited = set()
            stack = [body_entry]
            while stack:
                cur = stack.pop()
                if cur in visited or cur == exit_blk:
                    continue
                visited.add(cur)
                loop_var_blocks[cur] = (a + 3, var)
                for nxt in succ[cur]:
                    if nxt != exit_blk:
                        stack.append(nxt)
            fl_blk = instr_to_block.get(fl_idx)
            if fl_blk is not None:
                loop_var_blocks[fl_blk] = (a + 3, var)

        loop_follow = {}
        for h in loop_headers:
            loop_follow[h] = post_idom[h] if post_idom[h] is not None else len(blocks)

        self.loop_var_blocks = loop_var_blocks
        return {
            "blocks": blocks, "succ": succ, "pred": pred, "dom": dom,
            "post_idom": post_idom, "entry": 0, "loop_headers": loop_headers,
            "loop_follow": loop_follow, "instr_to_block": instr_to_block,
            "expanded": expanded, "loop_var_blocks": loop_var_blocks,
        }

    def _compute_doms(self, nb, succ, entry):
        dom = [None] * nb
        dom[entry] = {entry}
        changed = True
        while changed:
            changed = False
            for i in range(nb):
                if i == entry:
                    continue
                preds = [p for p in range(nb) if i in succ[p]]
                if not preds:
                    continue
                pds = [dom[p] for p in preds if dom[p] is not None]
                if not pds:
                    continue
                new = set.intersection(*pds) | {i}
                if dom[i] != new:
                    dom[i] = new
                    changed = True
        return dom

    def _compute_post_doms(self, nb, succ, exits):
        # Post-dominators are dominators in the reversed CFG whose entry is
        # a synthetic exit node (index ``nb``).  For every original node:
        #   PD(n) = {n} union intersection of PD(s) over successors s of n
        # with PD(exit) = {exit}.  Terminal blocks (return / fall-off-end)
        # get the synthetic exit as their only successor.
        exit_set = set(exits)
        succ_ext = [[] for _ in range(nb + 1)]
        for u in range(nb):
            if u in exit_set or not succ[u]:
                succ_ext[u] = [nb]
            else:
                succ_ext[u] = list(succ[u])
        post = [None] * (nb + 1)
        post[nb] = {nb}
        changed = True
        while changed:
            changed = False
            for i in range(nb):
                known = [post[s] for s in succ_ext[i] if post[s] is not None]
                if not known:
                    continue
                new = set.intersection(*known) | {i}
                if post[i] != new:
                    post[i] = new
                    changed = True
        # Immediate post-dominator: the strict post-dominator that is itself
        # post-dominated by every other strict post-dominator.
        ipdom = [None] * nb
        for v in range(nb):
            if post[v] is None:
                continue
            candidates = post[v] - {v}
            for d in candidates:
                if post[d] is not None and all(e in post[d] for e in candidates):
                    ipdom[v] = d
                    break
        return ipdom

    # ------------------------------------------------------------------ #
    # Condition reconstruction
    # ------------------------------------------------------------------ #
    def _build_cond(self, term):
        kind = term["kind"]
        a = term["a"]
        c = term["c"]
        flags = term["flags"]
        if kind in CMP_MAP:
            sym = CMP_MAP[kind]
            left = self._get_reg(a) if (flags & 1) == 0 else Expr(format_literal(a), is_atom=True)
            right = self._get_reg(c) if (flags & 4) == 0 else Expr(format_literal(c), is_atom=True)
            return f"{left.text} {sym} {right.text}"
        val = self._get_reg(a)
        return val.text

    # ------------------------------------------------------------------ #
    # Structured code generation
    # ------------------------------------------------------------------ #
    def _structure(self, B, entry, pad, follow, loop_ctx):
        if entry in follow:
            return []
        if entry in self._active_headers:
            # Back-edge into a loop header that is already being emitted:
            # the enclosing loop construct accounts for this path.
            return []
        blk = B["blocks"][entry]
        self._cur_pad = pad
        # A loop header we are entering (not re-entering via a back edge).
        if entry in B["loop_headers"] and (loop_ctx is None or loop_ctx["header"] != entry):
            return self._emit_loop_header(B, entry, pad, follow)
        self._reset_regs(entry)
        out = []
        t = blk["term"]

        # Normal (non-terminator) statements of this block.
        end_excl = blk["end"] + 1 if t["type"] == "seq_skip" else blk["end"]
        for i in range(blk["start"], end_excl):
            out.extend(pad + s for s in self._emit_one(B["expanded"][i]))

        if t["type"] == "return":
            out.extend(pad + s for s in self._emit_one(B["expanded"][blk["end"]]))
            return out

        if t["type"] == "loopback":
            out.extend(self._flush_regs(pad))
            return out

        if t["type"] == "seq":
            # The terminator is an ordinary statement when this block ends
            # only because the next instruction starts a new block (or the
            # function falls off the end).
            out.extend(pad + s for s in self._emit_one(B["expanded"][blk["end"]]))
            out.extend(self._flush_regs(pad))
            if t["next"] < len(B["expanded"]):
                nxt = B["instr_to_block"].get(t["next"], entry)
                if loop_ctx is not None and nxt == loop_ctx["header"]:
                    return out  # loop back-edge
                out.extend(self._structure(B, nxt, pad, follow, loop_ctx))
            return out

        if t["type"] == "seq_skip":
            out.extend(self._flush_regs(pad))
            if t["next"] < len(B["expanded"]):
                nxt = B["instr_to_block"].get(t["next"], entry)
                if loop_ctx is not None and nxt == loop_ctx["header"]:
                    return out  # loop back-edge
                out.extend(self._structure(B, nxt, pad, follow, loop_ctx))
            return out

        if t["type"] == "jmp":
            out.extend(self._flush_regs(pad))
            if loop_ctx is not None and t["target"] == loop_ctx["header"]:
                return out  # loop back-edge
            out.extend(self._structure(B, t["target"], pad, follow, loop_ctx))
            return out

        if t["type"] == "forprep":
            out.extend(self._flush_regs(pad))
            self._reset_regs(entry)
            out.extend(self._emit_for_loop(B, entry, pad, follow))
            return out

        if t["type"] == "if":
            then_blk = t["then"]
            else_blk = t["else"]
            # Loop-close conditional inside a loop: one branch returns to the
            # loop header (continue) and the other leaves the loop.
            if loop_ctx is not None and (
                (then_blk == loop_ctx["header"] and else_blk == loop_ctx["follow"])
                or (else_blk == loop_ctx["header"] and then_blk == loop_ctx["follow"])
            ):
                out.extend(self._flush_regs(pad))
                self._reset_regs(entry)
                out.extend(self._emit_loop_close(B, t, pad, loop_ctx))
                return out
            # Plain if / else with a common merge point.
            merge = B["post_idom"][entry]
            if merge is None or merge >= len(B["blocks"]):
                merge = else_blk if else_blk not in B["loop_headers"] else then_blk
            # Flush this block's assignments, then build the condition from
            # the materialised ``rN`` names before entering either branch
            # (branch recursion resets the register environment).
            out.extend(self._flush_regs(pad))
            self._reset_regs(entry)
            cond = self._build_cond(t)
            if t["neg"]:
                cond = f"not ({cond})"
            follow2 = follow | {merge}
            then_lines = self._structure(B, then_blk, pad + "    ", follow2, loop_ctx)
            else_lines = self._structure(B, else_blk, pad + "    ", follow2, loop_ctx)
            out.append(pad + f"if {cond} then")
            out.extend(then_lines)
            if else_lines:
                out.append(pad + "else")
                out.extend(else_lines)
            out.append(pad + "end")
            if merge not in follow:
                out.extend(self._structure(B, merge, pad, follow | {entry}, loop_ctx))
            return out

        # Unexpected terminator: fall back to a dispatch loop for safety.
        out.extend(self._dispatch_loop(B["expanded"], pad))
        return out

    def _emit_loop_close(self, B, t, pad, loop_ctx):
        then_blk = t["then"]
        header = loop_ctx["header"]
        cond = self._build_cond(t)
        if t["neg"]:
            cond = f"not ({cond})"
        if then_blk == header:
            # condition true -> continue (loop back); exit when false.
            out = [pad + f"if not ({cond}) then", pad + "    break", pad + "end"]
        else:
            out = [pad + f"if {cond} then", pad + "    break", pad + "end"]
        return out

    def _emit_loop_header(self, B, entry, pad, follow):
        blk = B["blocks"][entry]
        t = blk["term"]
        self._active_headers.append(entry)
        self._reset_regs(entry)
        follow_blk = B["loop_follow"].get(entry, len(B["blocks"]))
        ctx = {"header": entry, "follow": follow_blk}
        body_pad = pad + "    "
        # Header block's own statements belong inside the loop body.
        end_excl = blk["end"] + 1 if t["type"] in ("seq_skip", "seq") else blk["end"]
        pre_lines = []
        for i in range(blk["start"], end_excl):
            pre_lines.extend(body_pad + s for s in self._emit_one(B["expanded"][i]))
        out = []
        if t["type"] == "if":
            # Conditional loop header: the in-loop successor keeps control in
            # the loop, the other successor is the loop-follow (exit).  The
            # condition is snapshot before the body recursion resets regs.
            then_blk = t["then"]
            else_blk = t["else"]
            in_loop = then_blk if then_blk != follow_blk else else_blk
            cond = self._build_cond(t)
            if t["neg"]:
                cond = f"not ({cond})"
            if in_loop == else_blk:
                cond = f"not ({cond})"
            out.append(pad + f"while {cond} do")
            out.extend(pre_lines)
            out.extend(self._structure(B, in_loop, body_pad, follow | {follow_blk}, ctx))
            out.append(pad + "end")
        else:
            # Sequential / unconditional header: post-tested infinite loop.
            # The exit is taken via a break at a loop-close conditional (or
            # a return) inside the body.
            out.append(pad + "while true do")
            out.extend(pre_lines)
            nxt_block = None
            if t["type"] in ("seq", "seq_skip"):
                if t.get("next", 0) < len(B["expanded"]):
                    nxt_block = B["instr_to_block"].get(t["next"], entry)
            elif t["type"] == "jmp":
                nxt_block = t["target"]
            if nxt_block is not None and nxt_block != entry:
                out.extend(self._structure(B, nxt_block, body_pad, follow | {follow_blk}, ctx))
            out.append(pad + "end")
        if follow_blk not in follow and follow_blk < len(B["blocks"]):
            self._reset_regs(follow_blk)
            out.extend(self._structure(B, follow_blk, pad, follow | {entry}, ctx))
        self._active_headers.pop()
        return out

    def _emit_for_loop(self, B, entry, pad, follow):
        self._active_headers.append(entry)
        blk = B["blocks"][entry]
        fp_idx = blk["term"]["fp"]
        a = B["expanded"][fp_idx][2]
        body_entry = blk["term"]["body"]
        exit_blk = blk["term"]["exit"]
        var = f"i_{a}"
        init = self._get_reg(a).text
        limit = self._get_reg(a + 1).text if isinstance(a, int) else "0"
        step = self._get_reg(a + 2).text if isinstance(a, int) else "1"
        out = [pad + f"for {var} = {init}, {limit}, {step} do"]
        saved = (self.regs, self.top_reg, self.pending_self, self.proto)
        self.regs = {}
        if isinstance(a, int):
            self.regs[a + 3] = Expr(var, is_atom=True)
        body = self._structure(B, body_entry, pad + "    ", follow | {exit_blk}, None)
        out.extend(body)
        out.append(pad + "end")
        if exit_blk not in follow:
            self._reset_regs(exit_blk)
            out.extend(self._structure(B, exit_blk, pad, follow | {entry}, None))
        self.regs, self.top_reg, self.pending_self, self.proto = saved
        self._active_headers.pop()
        return out

    # ------------------------------------------------------------------ #
    # Operand emission (control-flow free; returns raw statement lines)
    # ------------------------------------------------------------------ #
    def _emit_one(self, instr):
        pc, op_kind, a, b, c, flags, orig_op = instr
        lines = []

        if op_kind == "MOVE":
            val = self._get_reg(b)
            if val.is_call or not val.is_atom:
                vname = self._new_var("v")
                lines.append(f"local {vname} = {val.text}")
                self.regs[a] = Expr(vname, is_atom=True)
            else:
                self.regs[a] = val

        elif op_kind == "LOADK":
            self.regs[a] = Expr(format_literal(b), is_atom=True)

        elif op_kind == "LOADBOOL":
            lit = "true" if (b != 0 and b is not False and b is not None) else "false"
            self.regs[a] = Expr(lit, is_atom=True)

        elif op_kind == "LOADNIL1":
            self.regs[a] = Expr("nil", is_atom=True)

        elif op_kind == "LOADNIL":
            start_r = a if isinstance(a, int) else 0
            end_r = b if isinstance(b, int) else start_r
            for r in range(start_r, end_r + 1):
                self.regs[r] = Expr("nil", is_atom=True)

        elif op_kind == "GETGLOBAL":
            self.regs[a] = Expr(format_global(b), is_atom=True)

        elif op_kind == "SETGLOBAL":
            lines.append(f"{format_global(b)} = {self._get_reg(a).text}")

        elif op_kind == "GETUPVAL":
            self.regs[a] = Expr(f"upval_{b}", is_atom=True)

        elif op_kind == "SETUPVAL":
            lines.append(f"upval_{b} = {self._get_reg(a).text}")

        elif op_kind == "NEWTABLE":
            vname = self._new_var("t")
            self.regs[a] = Expr(vname, is_atom=True)
            lines.append(f"local {vname} = {{}}")

        elif op_kind == "GETTABLE_RK":
            base = self._get_reg(b)
            base_txt = base.paren_if_needed() if not base.is_atom else base.text
            self.regs[a] = Expr(format_index(base_txt, c), is_atom=True)

        elif op_kind == "GETTABLE_RR":
            base = self._get_reg(b)
            key = self._get_reg(c)
            base_txt = base.paren_if_needed() if not base.is_atom else base.text
            self.regs[a] = Expr(f"{base_txt}[{key.text}]", is_atom=True)

        elif op_kind == "SETTABLE_KR":
            lines.append(f"{format_index(self._get_reg(a).text, b)} = {self._get_reg(c).text}")

        elif op_kind == "SETTABLE_KK":
            lines.append(f"{format_index(self._get_reg(a).text, b)} = {format_literal(c)}")

        elif op_kind == "SETTABLE_RR":
            lines.append(f"{self._get_reg(a).text}[{self._get_reg(b).text}] = {self._get_reg(c).text}")

        elif op_kind == "SETTABLE_RK":
            lines.append(f"{self._get_reg(a).text}[{self._get_reg(b).text}] = {format_literal(c)}")

        elif op_kind.startswith(("ADD_", "SUB_", "MUL_", "DIV_", "MOD_", "POW_")):
            base_op, mode = op_kind.split("_", 1)
            sym = ARITH_MAP[base_op]
            left = self._get_reg(b) if mode[0] == "R" else Expr(format_literal(b), is_atom=True)
            right = self._get_reg(c) if mode[1] == "R" else Expr(format_literal(c), is_atom=True)
            self.regs[a] = Expr(f"{left.paren_if_needed()} {sym} {right.paren_if_needed()}", is_atom=False)

        elif op_kind == "UNM":
            self.regs[a] = Expr(f"-{self._get_reg(b).paren_if_needed()}", is_atom=False)

        elif op_kind == "NOT":
            self.regs[a] = Expr(f"not {self._get_reg(b).paren_if_needed()}", is_atom=False)

        elif op_kind == "LEN":
            self.regs[a] = Expr(f"#{self._get_reg(b).paren_if_needed()}", is_atom=False)

        elif op_kind == "CONCAT":
            if isinstance(b, int) and isinstance(c, int) and b <= c:
                parts = [self._get_reg(r).paren_if_needed() for r in range(b, c + 1)]
                self.regs[a] = Expr(" .. ".join(parts), is_atom=False)
            else:
                self.regs[a] = Expr(f"r{b} .. r{c}", is_atom=False)

        elif op_kind == "SELF_K":
            obj = self._get_reg(b)
            if isinstance(a, int):
                self.regs[a + 1] = obj
                method_txt = f"{obj.text}:{c}" if is_valid_ident(c) else format_index(obj.text, c)
                self.regs[a] = Expr(method_txt, is_atom=True, is_self=True, self_obj=obj, self_key=c)
                self.pending_self[a] = is_valid_ident(c)

        elif op_kind == "SELF_R":
            obj = self._get_reg(b)
            key = self._get_reg(c)
            if isinstance(a, int):
                self.regs[a + 1] = obj
                self.regs[a] = Expr(f"{obj.text}[{key.text}]", is_atom=True, is_self=False)
                self.pending_self[a] = False

        elif op_kind in (
            "CALL_0_0", "CALL_0_1", "CALL_0_MULTI",
            "CALL_1_0", "CALL_1_1", "CALL_1_MULTI",
            "CALL_FIXED_0", "CALL_FIXED_1", "CALL_FIXED_MULTI",
            "CALL_TOP_0", "CALL_TOP_1", "CALL_TOP_MULTI",
        ):
            fn_expr = self._get_reg(a)
            is_method = self.pending_self.pop(a, False) or fn_expr.is_self
            if not isinstance(a, int) or isinstance(a, bool):
                call_txt = f"{fn_expr.text}()"
            elif op_kind.startswith("CALL_0_"):
                call_txt = f"{fn_expr.text}()"
            elif op_kind.startswith("CALL_1_"):
                args_list = [] if is_method else [self._get_reg(a + 1).text]
                call_txt = f"{fn_expr.text}({', '.join(args_list)})"
            elif op_kind.startswith("CALL_FIXED_"):
                start_arg = a + 2 if is_method else a + 1
                end_arg = int(b) if isinstance(b, (int, float)) and not isinstance(b, bool) else start_arg - 1
                args_list = [self._get_reg(r).text for r in range(start_arg, end_arg + 1)]
                call_txt = f"{fn_expr.text}({', '.join(args_list)})"
            else:
                start_arg = a + 2 if is_method else a + 1
                end_arg = self.top_reg if self.top_reg >= start_arg else start_arg - 1
                args_list = [self._get_reg(r).text for r in range(start_arg, end_arg + 1)]
                call_txt = f"{fn_expr.text}({', '.join(args_list)})"
            if op_kind.endswith("_0"):
                lines.append(call_txt)
            elif op_kind.endswith("_1"):
                vname = self._new_var("v")
                lines.append(f"local {vname} = {call_txt}")
                self.regs[a] = Expr(vname, is_atom=True, is_call=True)
                self.top_reg = a
            else:
                vname = self._new_var("res")
                lines.append(f"local {vname} = {call_txt}")
                self.regs[a] = Expr(vname, is_atom=True, is_call=True)
                self.top_reg = a

        elif op_kind == "TAILCALL":
            fn_expr = self._get_reg(a)
            is_method = self.pending_self.pop(a, False) or fn_expr.is_self
            start_arg = a + 2 if is_method else a + 1
            end_arg = b if isinstance(b, int) and b >= start_arg else start_arg - 1
            args_list = [self._get_reg(r).text for r in range(start_arg, end_arg + 1)]
            lines.append(f"return {fn_expr.text}({', '.join(args_list)})")

        elif op_kind == "RETURN0":
            lines.append("return")

        elif op_kind == "RETURN1":
            lines.append(f"return {self._get_reg(a).text}")

        elif op_kind == "RETURN_FIXED":
            start_r = a if isinstance(a, int) else 0
            end_r = b if isinstance(b, int) else start_r
            vals = [self._get_reg(r).text for r in range(start_r, end_r + 1)]
            lines.append(f"return {', '.join(vals)}")

        elif op_kind in ("RETURN_TOP", "RETURN"):
            if isinstance(a, int) and isinstance(b, int) and b >= a:
                vals = [self._get_reg(r).text for r in range(a, b + 1)]
                lines.append(f"return {', '.join(vals)}")
            elif isinstance(a, int) and self.top_reg >= a:
                vals = [self._get_reg(r).text for r in range(a, self.top_reg + 1)]
                lines.append(f"return {', '.join(vals)}")
            elif isinstance(a, int):
                lines.append(f"return {self._get_reg(a).text}")
            else:
                lines.append("return")

        elif op_kind == "SETLIST":
            if isinstance(a, int) and isinstance(b, int) and b >= 1:
                tbl = self._get_reg(a)
                for offset in range(1, b + 1):
                    item = self._get_reg(a + offset)
                    lines.append(f"{tbl.text}[{offset}] = {item.text}")

        elif op_kind == "VARARG":
            self.regs[a] = Expr("...", is_atom=True)
            self.top_reg = a if isinstance(a, int) else self.top_reg

        elif op_kind == "CLOSURE":
            saved = (self.regs, self.top_reg, self.pending_self, self.proto)
            fn_expr = None
            if isinstance(b, int) and 0 <= b < len(self.proto.protos):
                child = self.proto.protos[b]
                child_lines = self.lift_proto(child, indent=len(self._cur_pad) // 4 + 1, is_root=False)
                if child_lines:
                    first = child_lines[0].lstrip()
                    rest = child_lines[1:]
                    full_fn = "\n".join([first] + rest)
                    fn_expr = Expr(full_fn, is_atom=True)
            if fn_expr is None:
                fn_expr = Expr("function() end", is_atom=True)
            self.regs, self.top_reg, self.pending_self, self.proto = saved
            self.regs[a] = fn_expr

        else:
            lines.append(f"_op_{orig_op}({format_literal(a)}, {format_literal(b)}, {format_literal(c)})")

        return lines

    # ------------------------------------------------------------------ #
    # Goto-free dispatch fallback (while true + pc switch)
    # ------------------------------------------------------------------ #
    def _dispatch_loop(self, expanded, pad):
        out = [pad + "local pc = 1"]
        out.append(pad + "while true do")
        ip = pad + "    "
        n = len(expanded)
        for i, instr in enumerate(expanded):
            pc, op_kind, a, b, c, flags, orig_op = instr
            self._reset_regs(-1)
            if op_kind in CMP_MAP or op_kind in (
                "JMP", "TEST_JMP", "TESTSET", "TESTSET_NOT",
                "TEST", "TEST_NOT", "FORPREP", "FORLOOP",
            ):
                case_lines = []
            else:
                case_lines = self._emit_one(instr)
            kw = "if" if i == 0 else "elseif"
            out.append(ip + f"{kw} pc == {pc} then")
            for s in case_lines:
                out.append(ip + "    " + s)
            if op_kind == "JMP":
                out.append(ip + "    " + f"pc = {b}")
            elif op_kind in CMP_MAP:
                tgt = b
                nxt = expanded[i + 1][0] if i + 1 < n else pc + 1
                left = self._get_reg(a) if (flags & 1) == 0 else Expr(format_literal(a), is_atom=True)
                right = self._get_reg(c) if (flags & 4) == 0 else Expr(format_literal(c), is_atom=True)
                cond = f"{left.text} {CMP_MAP[op_kind]} {right.text}"
                out.append(ip + "    " + f"if {cond} then pc = {tgt} else pc = {nxt} end")
            elif op_kind in ("TEST_JMP", "TESTSET", "TESTSET_NOT"):
                tgt = b
                nxt = expanded[i + 1][0] if i + 1 < n else pc + 1
                neg = op_kind in ("TEST_NOT_JMP", "TESTSET_NOT")
                cond = self._get_reg(a).text
                cond = f"not {cond}" if neg else cond
                out.append(ip + "    " + f"if {cond} then pc = {tgt} else pc = {nxt} end")
            elif op_kind in ("TEST", "TEST_NOT"):
                jb = expanded[i + 1][3] if i + 1 < n else b
                tgt = jb
                nxt = expanded[i + 2][0] if i + 2 < n else pc + 1
                neg = op_kind == "TEST_NOT"
                cond = self._get_reg(a).text
                cond = f"not {cond}" if neg else cond
                out.append(ip + "    " + f"if {cond} then pc = {tgt} else pc = {nxt} end")
            elif op_kind in ("RETURN0", "RETURN1", "RETURN_FIXED", "RETURN_TOP", "RETURN"):
                pass  # _emit_one already emitted the return statement
            elif op_kind == "FORPREP":
                out.append(ip + "    " + f"pc = {b}")
            elif op_kind == "FORLOOP":
                out.append(ip + "    " + f"pc = {b}")
            else:
                nxt_pc = expanded[i + 1][0] if i + 1 < n else None
                if nxt_pc is not None:
                    out.append(ip + "    " + f"pc = {nxt_pc}")
                else:
                    out.append(ip + "    " + "break")
        out.append(ip + "else")
        out.append(ip + "    break")
        out.append(ip + "end")
        out.append(pad + "end")
        return out


def lift_bytecode_to_lua(proto, classified_handlers):
    lifter = LuaLifter(classified_handlers)
    lines = lifter.lift_proto(proto, indent=0, is_root=True)
    return "\n".join(lines) + "\n"
