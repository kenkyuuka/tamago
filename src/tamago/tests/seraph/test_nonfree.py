"""Tests for real Seraph archives in nonfree/.

The nonfree directory is gitignored: populate it manually with one directory
per game, holding its ``ScnPac.Dat``, ``Voice0.dat`` and ``ArchPac.Dat`` (which
needs the ``ScnPac.Dat`` beside it).  Tests skip when no samples are present.
"""

import filecmp
import hashlib
import os

import pytest

from tamago.cli import detect_format
from tamago.formats.seraph import SeraphFile, archive_kind, create_archive
from tamago.tests.nonfree_sampling import split_by_size, spread

NONFREE = os.path.join(os.path.dirname(__file__), 'nonfree')

archives = sorted(
    os.path.relpath(os.path.join(root, f), NONFREE)
    for root, _dirs, files in os.walk(NONFREE, followlinks=True)
    for f in files
    if archive_kind(f)
)


# ArchPac.Dat can't be created, so it is only ever sampled.
whole, _large = split_by_size(
    [p for p in archives if archive_kind(p) != 'archpac'],
    lambda relpath: os.path.getsize(os.path.join(NONFREE, relpath)),
    archive_kind,
)
sampled = [p for p in archives if p not in whole]


def _contents(arc):
    return [(m.file_name, m.encoding, hashlib.sha256(arc.read(m)).digest()) for m in arc.files]


@pytest.mark.nonfree
@pytest.mark.integration
@pytest.mark.skipif(not whole, reason="no nonfree Seraph samples available")
@pytest.mark.parametrize('relpath', whole)
def test_extract_and_recreate_roundtrip(relpath, tmp_path):
    source = os.path.join(NONFREE, relpath)
    assert detect_format(source) == 'seraph'
    with SeraphFile(source) as arc:
        arc.extract_all(tmp_path / 'out')
        original = _contents(arc)
    rebuilt = tmp_path / os.path.basename(relpath)
    create_archive(tmp_path / 'out', rebuilt)
    with SeraphFile(rebuilt) as arc:
        assert _contents(arc) == original
    assert filecmp.cmp(source, rebuilt, shallow=False)


@pytest.mark.nonfree
@pytest.mark.integration
@pytest.mark.skipif(not sampled, reason="no large nonfree Seraph samples available")
@pytest.mark.parametrize('relpath', sampled)
def test_reads_sampled_members(relpath):
    source = os.path.join(NONFREE, relpath)
    assert detect_format(source) == 'seraph'
    with SeraphFile(source) as arc:
        assert arc.files
        for info in spread(arc.files, 40):
            data = arc.read(info)
            if arc.kind == 'voice':
                assert data[:4] == b'RIFF'
                assert int.from_bytes(data[4:8], 'little') + 8 == len(data)
            elif info.file_name.endswith(('.cf', '.cx')):
                assert int.from_bytes(data[12:16], 'little') + 16 == len(data)
