"""The LZ compression of Seraph scripts.

A stream is the unpacked size (u32) and tokens.  A byte below 0x80 is followed
by that many literal bytes plus one.  Otherwise it starts a big-endian u16
holding a flag bit, a 10-bit distance and a 5-bit length, both minus one.
"""

import struct

WINDOW = 1024
MIN_MATCH = 2
MAX_MATCH = 32
MAX_LITERALS = 128


def decompress(data: bytes) -> bytes:
    """Decompress *data*, raising ValueError unless it is exactly one well-formed stream."""
    if len(data) < 4:
        raise ValueError("LZ stream is too short")
    (size,) = struct.unpack_from('<I', data)
    out = bytearray()
    pos = 4
    end = len(data)
    while len(out) < size:
        if pos >= end:
            raise ValueError(f"LZ stream ended after {len(out)} of {size} bytes")
        token = data[pos]
        pos += 1
        if token < 0x80:
            count = token + 1
            if pos + count > end:
                raise ValueError("LZ literal run is cut short")
            out += data[pos : pos + count]
            pos += count
            continue
        if pos >= end:
            raise ValueError("LZ reference is cut short")
        token = token << 8 | data[pos]
        pos += 1
        distance = (token >> 5 & 0x3FF) + 1
        count = (token & 0x1F) + 1
        start = len(out) - distance
        if start < 0:
            raise ValueError("LZ reference points before the start of the data")
        chunk = out[start : start + count]
        if distance < count:
            # The copy overlaps its own output, repeating the last bytes.
            chunk = (chunk * (count // distance + 1))[:count]
        out += chunk
    if len(out) != size or pos != end:
        raise ValueError("LZ stream does not match its declared size")
    return bytes(out)


def _longest_match(data: bytes, pos: int) -> tuple[int, int]:
    """Return the length and start of the longest match for *pos*: the farthest, if several tie."""
    limit = min(MAX_MATCH, len(data) - pos)
    best = 0
    best_start = 0
    start = max(0, pos - WINDOW)
    length = MIN_MATCH
    while length <= limit:
        # find() returns the farthest candidate.  Those before it don't even
        # match this many bytes, so the search for longer ones resumes there.
        start = data.find(data[pos : pos + length], start, pos + length - 1)
        if start < 0:
            break
        while length < limit and data[start + length] == data[pos + length]:
            length += 1
        best, best_start = length, start
        length += 1
        start += 1
    return best, best_start


def compress(data: bytes) -> bytes:
    """Compress *data*, making the same choices as the games' own compressor."""
    out = bytearray(struct.pack('<I', len(data)))
    pos = 0
    literals = 0  # start of the pending literal run

    def flush():
        for i in range(literals, pos, MAX_LITERALS):
            run = data[i : min(i + MAX_LITERALS, pos)]
            out.append(len(run) - 1)
            out.extend(run)

    while pos < len(data):
        length, start = _longest_match(data, pos)
        if length:
            flush()
            out += struct.pack('>H', 0x8000 | (pos - start - 1) << 5 | (length - 1))
            pos += length
            literals = pos
        else:
            pos += 1
    flush()
    return bytes(out)
