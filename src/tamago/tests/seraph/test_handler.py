"""Tests for Seraph archive detection and the CLI handler."""

import sys

import pytest

from tamago.cli import detect_format, get_format_handlers, main
from tamago.formats.seraph.handler import SeraphHandler
from tamago.tests.seraph.samples import build_archpac, build_scnpac, build_voice


def _run(monkeypatch, *argv):
    monkeypatch.setattr(sys, 'argv', ['tamago', *map(str, argv)])
    main()


@pytest.fixture
def game(tmp_path):
    data, position = build_archpac()
    (tmp_path / 'ArchPac.Dat').write_bytes(data)
    (tmp_path / 'ScnPac.Dat').write_bytes(build_scnpac(position)[0])
    (tmp_path / 'Voice0.dat').write_bytes(build_voice())
    return tmp_path


@pytest.mark.unit
class TestDetection:
    def test_entry_point_registered(self):
        assert get_format_handlers()['seraph'].load() is SeraphHandler

    @pytest.mark.parametrize('name', ['ArchPac.Dat', 'ScnPac.Dat', 'Voice0.dat'])
    def test_detected(self, game, name):
        assert detect_format(game / name) == 'seraph'
        (game / name).rename(game / name.upper())
        assert detect_format(game / name.upper()) == 'seraph'

    @pytest.mark.parametrize('name', ['ScnPac.Dat', 'Voice0.dat'])
    def test_name_alone_is_not_enough(self, tmp_path, name):
        (tmp_path / name).write_bytes(b'The Mock Turtle sighed deeply, and began.')
        assert detect_format(tmp_path / name) is None

    def test_other_names_are_not_seraph(self, game):
        (game / 'ScnPac.Dat').rename(game / 'save.dat')
        assert detect_format(game / 'save.dat') != 'seraph'


@pytest.mark.integration
class TestCommands:
    @pytest.mark.parametrize('name', ['ScnPac.Dat', 'Voice0.dat'])
    def test_extract_and_create(self, game, monkeypatch, name):
        _run(monkeypatch, 'extract', game / name, game / 'out')
        _run(monkeypatch, 'create', '--format', 'seraph', game / 'out', game / 'new.dat')
        assert (game / 'new.dat').read_bytes() == (game / name).read_bytes()

    def test_decoys(self, game, monkeypatch, caplog):
        _run(monkeypatch, 'extract', game / 'ArchPac.Dat', game / 'out')
        assert not (game / 'out' / '00').exists()
        assert '2 ' in caplog.text
        _run(monkeypatch, 'seraph', 'extract', '--include-decoys', game / 'ArchPac.Dat', game / 'all')
        assert (game / 'all' / '00' / '00000.cf').is_file()

    def _fails(self, monkeypatch, capsys, *argv):
        with pytest.raises(SystemExit) as exc:
            _run(monkeypatch, *argv)
        assert exc.value.code == 1
        return capsys.readouterr().err

    def test_archpac_cannot_be_created(self, game, monkeypatch, capsys):
        _run(monkeypatch, 'extract', game / 'ArchPac.Dat', game / 'out')
        err = self._fails(monkeypatch, capsys, 'seraph', 'create', game / 'out', game / 'new.dat')
        assert 'ArchPac' in err
        assert not (game / 'new.dat').exists()

    @pytest.mark.parametrize('option', [['--compress'], ['--no-compress'], ['--glob', '*.scn']])
    def test_create_refuses_options(self, game, monkeypatch, capsys, option):
        _run(monkeypatch, 'extract', game / 'ScnPac.Dat', game / 'out')
        err = self._fails(monkeypatch, capsys, 'seraph', 'create', *option, game / 'out', game / 'new.dat')
        assert option[0] in err
