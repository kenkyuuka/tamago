"""Synthetic Seraph archives, built without the library so that tests check it independently."""

import struct
import zlib

# The worked example of the format notes.
EXAMPLE = b'Alice Alice Alice!'
EXAMPLE_LZ = bytes.fromhex('12000000 05416c69636520 80aa 0021')

TABLE = struct.pack('<6I', 0x800, 0x800, 640, 480, 0, 0)
HATTER = b'Why is a raven like a writing-desk?\0'
VOICES = [b'RIFF' + struct.pack('<I', 4 + len(t)) + b'WAVE' + t for t in (b'Off with her head!', b'Curiouser', b'')]


def literal_lz(data: bytes) -> bytes:
    """A valid LZ stream of literals only."""
    runs = (data[i : i + 128] for i in range(0, len(data), 128))
    return struct.pack('<I', len(data)) + b''.join(bytes([len(r) - 1]) + r for r in runs)


def offset_table(members: list[bytes], count_format: str) -> bytes:
    head = struct.pack(count_format, len(members))
    offset = len(head) + 4 * (len(members) + 1)
    offsets = [offset]
    for m in members:
        offset += len(m)
        offsets.append(offset)
    return head + struct.pack(f'<{len(offsets)}I', *offsets) + b''.join(members)


def build_scnpac(index_position: int = 0x11223344) -> tuple[bytes, list[bytes]]:
    """Return a ScnPac.Dat and its unpacked members: a table, two scripts, and an empty table."""
    boot = b'\xff\xff\x17\x05' + struct.pack('<I', index_position) + b'\xff'
    stored = [TABLE, EXAMPLE_LZ, literal_lz(boot), bytes(8)]
    return offset_table([zlib.compress(m) for m in stored], '<I'), [TABLE, EXAMPLE, boot, bytes(8)]


def build_voice() -> bytes:
    return offset_table(VOICES, '<H')


CF = b'CF' + bytes(6) + struct.pack('<HHI', 2, 1, 7) + b'\x05Alice!'
CX = b'CX' + bytes(6) + struct.pack('<HHI', 1, 1, 5) + b'\x03Hare'
BITMAP = struct.pack('<HH', 2, 1) + b'Rabbit'
PALETTE = bytes(range(256)) * 4
DECOY = b'CF' + bytes(6) + struct.pack('<HHI', 640, 480, 12) + b'\xab\xf8\xf9\xa0Cheshire'


def build_archpac(*, compressed: bool = True) -> tuple[bytes, int]:
    """Return an ArchPac.Dat with two directories and its index position, which is mid-file."""
    pack = zlib.compress if compressed else bytes
    dirs = [[DECOY, DECOY] if compressed else [CF], [pack(CF), b'', pack(CX), pack(BITMAP), pack(PALETTE)]]
    block0, block1 = b''.join(dirs[0]), b''.join(dirs[1])
    position = len(block1)
    count = sum(map(len, dirs))
    index_size = 8 + 8 * len(dirs) + 4 * (count + len(dirs))
    index = struct.pack('<II', len(dirs), count)
    index += struct.pack('<4I', position + index_size, len(dirs[0]), 0, len(dirs[1]))
    for members in reversed(dirs):
        offset = 0
        index += struct.pack('<I', 0)
        for m in members:
            offset += len(m)
            index += struct.pack('<I', offset)
    assert len(index) == index_size
    return block1 + index + block0, position
