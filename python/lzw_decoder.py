import re


PAYLOAD_RE = re.compile(r"local\s+\w+\s*=\s*\w+\s*\(\s*(['\"])([0-9A-Za-z]+)\1\s*\)")


def extract_payload(src):
    m = PAYLOAD_RE.search(src)
    if not m:
        raise ValueError("Could not locate base36 LZW payload")
    return m.group(2)


def decode_lzw_base36(data):
    n = len(data)
    if n == 0:
        return b""
    dictionary = {i: bytes([i]) for i in range(256)}
    next_code = 256
    pos = 0

    def read_code():
        nonlocal pos
        length = int(data[pos], 36)
        pos += 1
        code = int(data[pos:pos + length], 36)
        pos += length
        return code

    first = read_code()
    prev = bytes([first])
    out = [prev]

    while pos < n:
        code = read_code()
        if code in dictionary:
            entry = dictionary[code]
        else:
            entry = prev + prev[:1]
        dictionary[next_code] = prev + entry[:1]
        next_code += 1
        out.append(entry)
        prev = entry

    return b"".join(out)
