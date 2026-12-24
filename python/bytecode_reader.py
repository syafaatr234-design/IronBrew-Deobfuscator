import struct


class BytecodeStream:
    def __init__(self, raw_bytes, xor_key):
        self.data = bytes(b ^ xor_key for b in raw_bytes)
        self.pos = 0
        self.length = len(self.data)

    def remaining(self):
        return self.length - self.pos

    def read_u8(self):
        val = self.data[self.pos]
        self.pos += 1
        return val

    def read_u16(self):
        val = struct.unpack_from("<H", self.data, self.pos)[0]
        self.pos += 2
        return val

    def read_u32(self):
        val = struct.unpack_from("<I", self.data, self.pos)[0]
        self.pos += 4
        return val

    def read_f64(self):
        val = struct.unpack_from("<d", self.data, self.pos)[0]
        self.pos += 8
        return val

    def read_string(self):
        size = self.read_u32()
        if size == 0:
            return ""
        raw = self.data[self.pos:self.pos + size]
        self.pos += size
        return raw.decode("utf-8", errors="replace")


class Proto:
    def __init__(self):
        self.instructions = []
        self.protos = []
        self.constants = []
        self.num_params = 0


def _read_bits(val, start, end):
    mask = (1 << (end - start + 1)) - 1
    return (val >> (start - 1)) & mask


def read_proto(stream, const_tags, section_order):
    proto = Proto()
    const_map = {}

    for section in section_order:
        if section == "constants":
            count = stream.read_u32()
            consts = []
            for i in range(1, count + 1):
                tag = stream.read_u8()
                kind = const_tags.get(tag)
                if kind == "bool":
                    val = stream.read_u8() != 0
                elif kind == "number":
                    val = stream.read_f64()
                elif kind == "string":
                    val = stream.read_string()
                else:
                    val = None
                const_map[i] = val
                consts.append(val)
            proto.constants = consts

        elif section == "protos":
            count = stream.read_u32()
            proto.protos = [read_proto(stream, const_tags, section_order) for _ in range(count)]

        elif section == "instructions":
            count = stream.read_u32()
            instrs = []
            for _ in range(count):
                desc = stream.read_u8()
                if _read_bits(desc, 1, 1) == 0:
                    op_type = _read_bits(desc, 2, 3)
                    mask = _read_bits(desc, 4, 6)
                    opcode = stream.read_u16()
                    a = stream.read_u16()
                    b = None
                    c = None
                    if op_type == 0:
                        b = stream.read_u16()
                        c = stream.read_u16()
                    elif op_type == 1:
                        b = stream.read_u32()
                    elif op_type == 2:
                        b = stream.read_u32() - 65536
                    elif op_type == 3:
                        b = stream.read_u32() - 65536
                        c = stream.read_u16()

                    flags = 0
                    if _read_bits(mask, 1, 1) == 1:
                        a = const_map.get(a, a)
                        flags |= 1
                    if _read_bits(mask, 2, 2) == 1:
                        b = const_map.get(b, b)
                        flags |= 2
                    if _read_bits(mask, 3, 3) == 1:
                        c = const_map.get(c, c)
                        flags |= 4

                    instrs.append((opcode, a, b, c, flags))
            proto.instructions = instrs

        elif section == "params":
            proto.num_params = stream.read_u8()

    return proto


def decode_bytecode(raw_bytes, xor_key, deser_info):
    stream = BytecodeStream(raw_bytes, xor_key)
    return read_proto(stream, deser_info["const_tags"], deser_info["section_order"]), stream.remaining()
