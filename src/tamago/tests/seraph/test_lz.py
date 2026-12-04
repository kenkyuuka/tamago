"""Tests for the LZ layer of Seraph scripts."""

import random
import struct

import pytest

from tamago.formats.seraph import lz
from tamago.tests.seraph.samples import EXAMPLE, EXAMPLE_LZ


@pytest.mark.unit
class TestLZ:
    def test_worked_example(self):
        assert lz.decompress(EXAMPLE_LZ) == EXAMPLE
        assert lz.compress(EXAMPLE) == EXAMPLE_LZ

    @pytest.mark.parametrize('size', [0, 1, 2, 127, 128, 129, 300])
    def test_incompressible_lengths(self, size):
        # Bytes step by 1, then by 2, so no pair repeats and this is all literals.
        data = bytes((i if i < 256 else 2 * i) % 256 for i in range(size))
        packed = lz.compress(data)
        assert len(packed) == 4 + size + (size + 127) // 128
        assert lz.decompress(packed) == data

    def test_roundtrip_mixed(self):
        rng = random.Random(1865)  # noqa: S311
        words = [b'Alice', b'Dormouse', b'\0\0\0\0', b'\xff\x17\x05', b'tea']
        data = b''.join(rng.choice(words) + bytes([rng.randrange(256)]) for _ in range(3000))
        packed = lz.compress(data)
        assert len(packed) < len(data)
        assert lz.decompress(packed) == data

    def test_two_byte_matches_are_used(self):
        assert lz.compress(b'abXab') == struct.pack('<I', 5) + b'\x02abX' + b'\x80\x41'

    def test_farthest_of_equal_matches(self):
        # "ab" is at distances 6 and 3: the original compressor takes 6.
        assert lz.compress(b'abXabYab') == struct.pack('<I', 8) + b'\x02abX\x80\x41\x00Y\x80\xa1'

    def test_window_is_1024_bytes(self):
        filler = bytes(1022)
        assert lz.compress(b'ab' + filler + b'ab').endswith(b'\xff\xe1')
        assert lz.compress(b'ab' + filler + b'\0ab').endswith(b'\x01ab')

    @pytest.mark.parametrize(
        'data',
        [
            b'',
            b'\x05\0\0',
            EXAMPLE_LZ[:-1],  # literal run cut short
            EXAMPLE_LZ[:12],  # reference cut short
            EXAMPLE_LZ + b'\0',  # trailing data
            b'\x02\0\0\0\x80\x01',  # reference before the start
            b'\x01\0\0\0\x01ab',  # more output than declared
        ],
    )
    def test_malformed(self, data):
        with pytest.raises(ValueError, match='LZ'):
            lz.decompress(data)
