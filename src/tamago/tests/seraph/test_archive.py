"""Tests for reading and creating Seraph archives."""

import json

import pytest

from tamago.formats.seraph import MANIFEST_NAME, SeraphFile, create_archive, lz
from tamago.tests.seraph.samples import (
    BITMAP,
    CF,
    CX,
    DECOY,
    EXAMPLE,
    HATTER,
    PALETTE,
    VOICES,
    build_archpac,
    build_scnpac,
    build_voice,
)

IMAGES = {'01/00000.cf': CF, '01/00002.cx': CX, '01/00003.bgr': BITMAP, '01/00004.bin': PALETTE}


@pytest.fixture
def scnpac(tmp_path):
    path = tmp_path / 'ScnPac.Dat'
    path.write_bytes(build_scnpac()[0])
    return path


@pytest.fixture
def voice(tmp_path):
    path = tmp_path / 'Voice0.dat'
    path.write_bytes(build_voice())
    return path


@pytest.fixture
def archpac(tmp_path):
    data, position = build_archpac()
    (tmp_path / 'ArchPac.Dat').write_bytes(data)
    (tmp_path / 'scnpac.dat').write_bytes(build_scnpac(position)[0])
    return tmp_path / 'ArchPac.Dat'


def _extract(path, out, **kwargs):
    with SeraphFile(path) as arc:
        arc.extract_all(out, **kwargs)
    return out


@pytest.mark.integration
class TestScnPac:
    def test_read(self, scnpac):
        with SeraphFile(scnpac) as arc:
            assert arc.kind == 'scnpac'
            assert arc.namelist() == ['00000.scn', '00001.scn', '00002.scn', '00003.scn']
            assert [arc.read(m) for m in arc.files] == build_scnpac()[1]
            assert arc.read('00001.scn') == EXAMPLE

    def test_unmodified_rebuild_is_identical(self, scnpac, tmp_path):
        out = _extract(scnpac, tmp_path / 'out')
        create_archive(out, tmp_path / 'new.dat')
        assert (tmp_path / 'new.dat').read_bytes() == scnpac.read_bytes()

    def test_edited_members_keep_their_encoding(self, scnpac, tmp_path):
        out = _extract(scnpac, tmp_path / 'out')
        (out / '00000.scn').write_bytes(HATTER)
        (out / '00001.scn').write_bytes(HATTER * 40)
        create_archive(out, tmp_path / 'ScnPac2.Dat')
        with SeraphFile(tmp_path / 'ScnPac2.Dat') as arc:
            assert [m.encoding for m in arc.files] == ['zlib', 'zlib+lz', 'zlib+lz', 'zlib']
            assert arc.read('00000.scn') == HATTER
            assert arc.read('00001.scn') == HATTER * 40
            assert arc.read('00002.scn') == build_scnpac()[1][2]

    def test_glob_extract_cannot_be_rebuilt(self, scnpac, tmp_path):
        out = _extract(scnpac, tmp_path / 'out', glob='00001*')
        assert sorted(p.name for p in out.iterdir()) == ['00001.scn', MANIFEST_NAME]
        with pytest.raises(ValueError, match=r'00000\.scn.*missing'):
            create_archive(out, tmp_path / 'new.dat')
        assert not (tmp_path / 'new.dat').exists()

    def test_unlisted_files_are_reported(self, scnpac, tmp_path, caplog):
        out = _extract(scnpac, tmp_path / 'out')
        (out / '00001.scn.bak').write_bytes(b'Drink me')
        create_archive(out, tmp_path / 'new.dat')
        assert '00001.scn.bak' in caplog.text
        assert (tmp_path / 'new.dat').read_bytes() == scnpac.read_bytes()

    def test_create_needs_a_manifest(self, tmp_path):
        with pytest.raises(ValueError, match=MANIFEST_NAME):
            create_archive(tmp_path, tmp_path / 'new.dat')

    @pytest.mark.parametrize(
        'change',
        [
            {'format': 'pfs'},
            {'kind': 'archpac'},
            {'members': [{'name': '../queen.scn', 'encoding': 'zlib'}]},
            {'members': [{'name': '00000.scn', 'encoding': 'treacle'}]},
            {'members': [{'name': 7, 'encoding': 'zlib'}]},
            {'members': None},
        ],
    )
    def test_bad_manifest(self, scnpac, tmp_path, change):
        out = _extract(scnpac, tmp_path / 'out')
        manifest = json.loads((out / MANIFEST_NAME).read_text())
        (out / MANIFEST_NAME).write_text(json.dumps(manifest | change))
        with pytest.raises(ValueError):
            create_archive(out, tmp_path / 'new.dat')
        assert not (tmp_path / 'new.dat').exists()

    @pytest.mark.parametrize('size', [2, 10, -1])
    def test_truncated(self, scnpac, size):
        scnpac.write_bytes(scnpac.read_bytes()[:size])
        with pytest.raises(ValueError):
            SeraphFile(scnpac)

    def test_non_zlib_member_is_refused(self, scnpac):
        data = bytearray(scnpac.read_bytes())
        data[4 + 4 * 5] = 0
        scnpac.write_bytes(data)
        with pytest.raises(ValueError, match=r'00000\.scn'):
            SeraphFile(scnpac)


@pytest.mark.integration
class TestVoice:
    def test_read_and_rebuild(self, voice, tmp_path):
        out = _extract(voice, tmp_path / 'out')
        assert [(out / f'{i:05d}.wav').read_bytes() for i in range(3)] == VOICES
        create_archive(out, tmp_path / 'new.dat')
        assert (tmp_path / 'new.dat').read_bytes() == voice.read_bytes()

    def test_replaced_clip(self, voice, tmp_path):
        out = _extract(voice, tmp_path / 'out')
        (out / '00001.wav').write_bytes(VOICES[0] * 3)
        create_archive(out, tmp_path / 'Voice1.dat')
        with SeraphFile(tmp_path / 'Voice1.dat') as arc:
            assert [arc.read(m) for m in arc.files] == [VOICES[0], VOICES[0] * 3, VOICES[2]]


@pytest.mark.integration
class TestArchPac:
    def test_skips_decoys_and_empty_slots(self, archpac, tmp_path):
        with SeraphFile(archpac) as arc:
            assert arc.kind == 'archpac'
            assert {m.file_name: arc.read(m) for m in arc.files} == IMAGES
            assert arc.decoys == 2
        out = _extract(archpac, tmp_path / 'out')
        found = {p.relative_to(out).as_posix(): p.read_bytes() for p in out.rglob('*') if p.is_file()}
        assert found == IMAGES

    def test_include_decoys(self, archpac):
        with SeraphFile(archpac, include_decoys=True) as arc:
            assert arc.read('00/00001.cf') == DECOY
            assert len(arc.files) == 6

    def test_uncompressed_archive_has_no_decoys(self, tmp_path):
        data, position = build_archpac(compressed=False)
        (tmp_path / 'ArchPac.Dat').write_bytes(data)
        (tmp_path / 'ScnPac.Dat').write_bytes(build_scnpac(position)[0])
        with SeraphFile(tmp_path / 'ArchPac.Dat') as arc:
            assert {m.file_name: arc.read(m) for m in arc.files} == IMAGES | {'00/00000.cf': CF}
            assert arc.decoys == 0

    def test_needs_scnpac(self, archpac):
        (archpac.parent / 'scnpac.dat').unlink()
        with pytest.raises(ValueError, match=r'ScnPac\.Dat'):
            SeraphFile(archpac)

    def test_index_not_found(self, archpac):
        (archpac.parent / 'scnpac.dat').write_bytes(build_scnpac(5)[0])
        with pytest.raises(ValueError, match='index'):
            SeraphFile(archpac)
