"use strict";

// IronBrew2 bytecode stream / proto deserialization.
// Node.js port of python/bytecode_reader.py (identical wire format).

class BytecodeStream {
  constructor(rawBytes, xorKey) {
    this.data = Buffer.from(rawBytes.map((b) => (b ^ xorKey) & 0xff));
    this.pos = 0;
    this.length = this.data.length;
  }

  remaining() {
    return this.length - this.pos;
  }

  readU8() {
    const val = this.data[this.pos];
    this.pos += 1;
    return val;
  }

  readU16() {
    const val = this.data.readUInt16LE(this.pos);
    this.pos += 2;
    return val;
  }

  readU32() {
    const val = this.data.readUInt32LE(this.pos);
    this.pos += 4;
    return val;
  }

  readF64() {
    const val = this.data.readDoubleLE(this.pos);
    this.pos += 8;
    return val;
  }

  readString() {
    const size = this.readU32();
    if (size === 0) {
      return "";
    }
    const raw = this.data.subarray(this.pos, this.pos + size);
    this.pos += size;
    return raw.toString("utf8");
  }
}

class Proto {
  constructor() {
    this.instructions = []; // each: [opcode, a, b, c, flags]
    this.protos = [];
    this.constants = [];
    this.numParams = 0;
  }
}

function readBits(val, start, end) {
  const mask = (1 << (end - start + 1)) - 1;
  return (val >> (start - 1)) & mask;
}

function readProto(stream, constTags, sectionOrder) {
  const proto = new Proto();
  const constMap = new Map();

  for (const section of sectionOrder) {
    if (section === "constants") {
      const count = stream.readU32();
      const consts = [];
      for (let i = 1; i <= count; i++) {
        const tag = stream.readU8();
        const kind = constTags[tag];
        let val;
        if (kind === "bool") {
          val = stream.readU8() !== 0;
        } else if (kind === "number") {
          val = stream.readF64();
        } else if (kind === "string") {
          val = stream.readString();
        } else {
          val = null;
        }
        constMap.set(i, val);
        consts.push(val);
      }
      proto.constants = consts;
    } else if (section === "protos") {
      const count = stream.readU32();
      proto.protos = [];
      for (let k = 0; k < count; k++) {
        proto.protos.push(readProto(stream, constTags, sectionOrder));
      }
    } else if (section === "instructions") {
      const count = stream.readU32();
      const instrs = [];
      for (let k = 0; k < count; k++) {
        const desc = stream.readU8();
        if (readBits(desc, 1, 1) === 0) {
          const opType = readBits(desc, 2, 3);
          const mask = readBits(desc, 4, 6);
          const opcode = stream.readU16();
          let a = stream.readU16();
          let b = null;
          let c = null;
          if (opType === 0) {
            b = stream.readU16();
            c = stream.readU16();
          } else if (opType === 1) {
            b = stream.readU32();
          } else if (opType === 2) {
            b = stream.readU32() - 65536;
          } else if (opType === 3) {
            b = stream.readU32() - 65536;
            c = stream.readU16();
          }

          let flags = 0;
          if (readBits(mask, 1, 1) === 1) {
            if (constMap.has(a)) a = constMap.get(a);
            flags |= 1;
          }
          if (readBits(mask, 2, 2) === 1) {
            if (constMap.has(b)) b = constMap.get(b);
            flags |= 2;
          }
          if (readBits(mask, 3, 3) === 1) {
            if (constMap.has(c)) c = constMap.get(c);
            flags |= 4;
          }

          instrs.push([opcode, a, b, c, flags]);
        }
      }
      proto.instructions = instrs;
    } else if (section === "params") {
      proto.numParams = stream.readU8();
    }
  }

  return proto;
}

function decodeBytecode(rawBytes, xorKey, deserInfo) {
  const stream = new BytecodeStream(rawBytes, xorKey);
  const constTags = deserInfo.constTags !== undefined ? deserInfo.constTags : deserInfo.const_tags;
  const sectionOrder =
    deserInfo.sectionOrder !== undefined ? deserInfo.sectionOrder : deserInfo.section_order;
  const proto = readProto(stream, constTags, sectionOrder);
  return { proto, remaining: stream.remaining() };
}

module.exports = { BytecodeStream, Proto, readBits, readProto, decodeBytecode };
