"""Self-check for the goto-free structured lifter.

Builds tiny mock protos (already classified) and verifies the lifted Lua:
structured if/while/for output and never a ``goto`` / ``::label::``.

Run:  python3 test_lifter.py
"""

from lifter import lift_bytecode_to_lua


class FakeProto:
    def __init__(self, instructions, num_params=0):
        self.instructions = instructions
        self.num_params = num_params
        self.protos = []
        self.constants = []


def make_proto(rows):
    """rows: list of (kind, a, b, c, flags). Jump targets ``b`` are pcs
    (1-based positions in the list), matching expanded bytecode layout."""
    handlers = {}
    kind_to_id = {}
    instructions = []
    for kind, a, b, c, flags in rows:
        if kind not in kind_to_id:
            op_id = len(kind_to_id) + 1
            kind_to_id[kind] = op_id
            handlers[op_id] = (kind, [kind], [])
        instructions.append((kind_to_id[kind], a, b, c, flags))
    return FakeProto(instructions), handlers


def run(name, rows, expect):
    proto, handlers = make_proto(rows)
    out = lift_bytecode_to_lua(proto, handlers)
    assert "goto" not in out, f"{name}: goto found!\n{out}"
    assert "::" not in out, f"{name}: ::label:: found!\n{out}"
    for needle in expect:
        assert needle in out, f"{name}: expected {needle!r} in:\n{out}"
    print(f"=== {name} [no-goto OK] ===")
    print(out)


run("sequence", [
    ("LOADK", 0, 5, None, 0),
    ("LOADK", 1, 10, None, 0),
    ("ADD_RR", 2, 0, 1, 0),
    ("RETURN1", 2, 0, 0, 0),
], ["return 5 + 10"])

run("if_else", [
    ("LOADK", 0, 5, None, 0),
    ("LOADK", 1, 10, None, 0),
    ("EQ", 0, 5, 1, 0),          # if r0 == r1 then pc5 else pc4
    ("JMP", 0, 7, None, 0),      # else -> pc7
    ("LOADK", 2, 99, None, 0),   # then
    ("JMP", 0, 8, None, 0),      # -> merge
    ("LOADK", 2, 0, None, 0),    # else
    ("RETURN1", 2, 0, 0, 0),     # merge
], ["if r0 == r1 then", "r2 = 99", "r2 = 0", "return r2"])

run("while_loop", [
    ("LOADK", 0, 0, None, 0),
    ("JMP", 0, 4, None, 0),      # -> check pc4
    ("ADD_RK", 0, 0, 1, 0),      # body: r0 = r0 + 1 (pc3)
    ("LT", 0, 3, 10, 4),         # check: if r0 < 10 then pc3 else pc5
    ("JMP", 0, 7, None, 0),      # else -> pc7 (end)
    ("JMP", 0, 3, None, 0),      # loop-back trampoline
    ("RETURN1", 0, 0, 0, 0),
], ["while r0 < 10 do", "r0 = r0 + 1", "return r0"])

run("for_loop", [
    ("LOADK", 0, 1, None, 0),    # init
    ("LOADK", 1, 5, None, 0),    # limit
    ("LOADK", 2, 1, None, 0),    # step
    ("FORPREP", 0, 7, None, 0),  # b = exit pc7
    ("ADD_RK", 4, 3, 1, 0),      # body: r4 = r3 + 1
    ("FORLOOP", 0, 4, None, 0),  # back to FORPREP (pc4)
    ("RETURN0", 0, 0, 0, 0),     # exit
], ["for i_0 = r0, r1, r2 do", "return"])

run("while_nested_if", [
    ("LOADK", 0, 0, None, 0),
    ("JMP", 0, 8, None, 0),      # -> check pc8
    ("EQ", 0, 5, 5, 4),          # body: if r0 == 5 then pc5 else pc4
    ("JMP", 0, 7, None, 0),      # else -> pc7 (merge)
    ("LOADK", 1, 1, None, 0),    # inner
    ("JMP", 0, 7, None, 0),      # -> merge
    ("JMP", 0, 8, None, 0),      # -> check
    ("LT", 0, 3, 10, 4),         # check: if r0 < 10 then pc3 else pc9
    ("JMP", 0, 11, None, 0),     # else -> pc11 (end)
    ("JMP", 0, 3, None, 0),      # loop-back trampoline
    ("RETURN1", 0, 0, 0, 0),
], ["while r0 < 10 do", "if r0 == 5 then", "r1 = 1", "return r0"])

print("ALL OK")
