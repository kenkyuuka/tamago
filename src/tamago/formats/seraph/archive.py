"""Reader and writer for the archives of the Seraph engine (Assemblage).

The engine's archives have fixed names and no signatures, and their members
have numbers instead of names:

- ``ScnPac.Dat`` holds scripts: a u32 count, count + 1 absolute offsets (the
  last is the file size), and the members.  Each is a zlib stream, and most are
  LZ-compressed inside that (see :mod:`tamago.formats.seraph.lz`).  Nothing
  marks the few that are not, so extraction records it in a manifest.
- ``Voice0.dat`` is the same with a u16 count, and holds WAV files as they are.
- ``ArchPac.Dat`` holds images in numbered directories.  Its index may be
  anywhere in the file: a script in the ``ScnPac.Dat`` beside it passes the
  position to the engine.  It can only be read.
"""

import itertools
import json
import logging
import os
import pathlib
import re
import shutil
import struct
import zlib
from typing import BinaryIO

from construct import Array, Int16ul, Int32ul, StreamError, Struct

from tamago.formats.member_paths import member_path, plan_extraction
from tamago.formats.seraph import lz

logger = logging.getLogger(__name__)

MANIFEST_NAME = '_seraph_manifest.json'
MANIFEST_FORMAT = 'seraph'

STORED = 'stored'
ZLIB = 'zlib'
ZLIB_LZ = 'zlib+lz'

MAX_U32 = 0xFFFFFFFF
MAX_DIRS = 0x40

_KINDS = (
    (re.compile(r'scnpac\.dat', re.IGNORECASE), 'scnpac'),
    (re.compile(r'voice\d\.dat', re.IGNORECASE), 'voice'),
    (re.compile(r'archpac\.dat', re.IGNORECASE), 'archpac'),
)
COUNT_FIELDS = {'scnpac': Int32ul, 'voice': Int16ul}
EXTENSIONS = {'scnpac': '.scn', 'voice': '.wav'}
ENCODINGS = {'scnpac': (ZLIB, ZLIB_LZ), 'voice': (STORED,)}

ArchPacHead = Struct('dir_count' / Int32ul, 'file_count' / Int32ul)
ArchPacDir = Struct('base' / Int32ul, 'count' / Int32ul)

# The script instruction that passes the position of ArchPac.Dat's index.  Its
# opcode byte varies between games, so the index itself confirms a candidate.
_INDEX_POSITION = re.compile(rb'(?=\xff.\x05(.{4}))', re.DOTALL)

# First two bytes of the engine's compressed image types.
_IMAGE_MAGIC = {b'CF': '.cf', b'CX': '.cx', b'CT': '.ct', b'CB': '.cb'}


class SeraphInfo:
    """Metadata for one member of a Seraph archive.  *size* is its size as stored."""

    __slots__ = ('file_name', 'offset', 'size', 'encoding')

    def __init__(self, file_name: str, offset: int, size: int, encoding: str):
        self.file_name = file_name
        self.offset = offset
        self.size = size
        self.encoding = encoding

    def __repr__(self):
        return (
            f"SeraphInfo(file_name={self.file_name!r}, offset={self.offset:#x}, "
            f"size={self.size}, encoding={self.encoding!r})"
        )


def archive_kind(path: str | os.PathLike) -> str | None:
    """Return the kind of Seraph archive *path* is named as: ``'scnpac'``, ``'voice'``, ``'archpac'`` or ``None``."""
    name = os.path.basename(os.fspath(path))
    return next((kind for pattern, kind in _KINDS if pattern.fullmatch(name)), None)


def _read_offsets(fp: BinaryIO, kind: str) -> list[int]:
    """Read the offset table of a ``ScnPac.Dat`` or ``Voice0.dat``."""
    file_size = os.fstat(fp.fileno()).st_size
    count_field = COUNT_FIELDS[kind]
    fp.seek(0)
    try:
        count = count_field.parse_stream(fp)
    except StreamError:
        raise ValueError("File too small to be a Seraph archive") from None
    data_start = count_field.sizeof() + 4 * (count + 1)
    if not count or data_start > file_size:
        raise ValueError(f"Not a Seraph archive: a table of {count} members does not fit the file")
    offsets = list(struct.unpack(f'<{count + 1}I', fp.read(4 * (count + 1))))
    if offsets[0] != data_start or offsets[-1] != file_size or offsets != sorted(offsets):
        raise ValueError("Not a Seraph archive: the offset table does not describe the file")
    return offsets


def is_seraph(path: str | os.PathLike) -> bool:
    """Return True if *path* is named as a Seraph archive and, where it starts with an index, the index fits it."""
    kind = archive_kind(path)
    if kind is None:
        return False
    if kind == 'archpac':
        # Nothing in the file itself can confirm it.
        return True
    try:
        with open(path, 'rb') as fp:
            _read_offsets(fp, kind)
    except (OSError, ValueError):
        return False
    return True


def _inflate(data: bytes) -> bytes:
    """Decompress *data*, raising ValueError unless it is exactly one zlib stream."""
    inflater = zlib.decompressobj()
    try:
        result = inflater.decompress(data)
    except zlib.error as e:
        raise ValueError(f"not a zlib stream ({e})") from None
    if not inflater.eof or inflater.unused_data:
        raise ValueError("not exactly one zlib stream")
    return result


def _decode_script(data: bytes) -> tuple[bytes, str]:
    """Return the contents of a stored ``ScnPac.Dat`` member, and its encoding."""
    inflated = _inflate(data)
    try:
        return lz.decompress(inflated), ZLIB_LZ
    except ValueError:
        return inflated, ZLIB


def _read_archpac_index(fp: BinaryIO, position: int, file_size: int) -> list[tuple[int, int, int, int]] | None:
    """Parse the index at *position*: ``(dir, number, offset, size)`` entries, or None if it isn't one."""
    if position + ArchPacHead.sizeof() > file_size:
        return None
    fp.seek(position)
    head = ArchPacHead.parse_stream(fp)
    if not 0 < head.dir_count <= MAX_DIRS or not head.file_count:
        return None
    tables_size = ArchPacDir.sizeof() * head.dir_count + 4 * (head.file_count + head.dir_count)
    if fp.tell() + tables_size > file_size:
        return None
    dirs = Array(head.dir_count, ArchPacDir).parse_stream(fp)
    if sum(d.count for d in dirs) != head.file_count:
        return None
    entries = []
    # The directories' offset tables are stored last to first.
    for number in reversed(range(head.dir_count)):
        base, count = dirs[number].base, dirs[number].count
        offsets = struct.unpack(f'<{count + 1}I', fp.read(4 * (count + 1)))
        if list(offsets) != sorted(offsets) or base + offsets[-1] > file_size:
            return None
        entries += [(number, i, base + offsets[i], offsets[i + 1] - offsets[i]) for i in range(count)]
    return sorted(entries)


def _image_extension(data: bytes) -> str:
    if data[:2] in _IMAGE_MAGIC:
        return _IMAGE_MAGIC[data[:2]]
    if len(data) > 4:
        width, height = struct.unpack_from('<HH', data)
        # A bitmap's height may cover only the first of several frames.
        if width and height and (len(data) - 4) % (width * height * 3) == 0:
            return '.bgr'
    return '.bin'


class SeraphFile:
    """Read a Seraph archive, recognised by its file name unless *kind* is given.

    An ``ArchPac.Dat`` needs the game's ``ScnPac.Dat`` in the same directory.
    Most of one may be decoys: members with an image header and random contents,
    which the engine could not load.  They are left out of :attr:`files`, and
    counted in :attr:`decoys`, unless *include_decoys* is true.
    """

    def __init__(self, file: str | os.PathLike, kind: str | None = None, *, include_decoys: bool = False):
        self.fp: BinaryIO | None = None
        self.filename = os.fspath(file)
        self.files: list[SeraphInfo] = []
        self.decoys = 0
        detected = kind or archive_kind(file)
        if detected is None:
            # Offset-table archives can be told apart by their contents.
            detected = self._guess_kind()
        self.kind = detected
        fp = open(self.filename, 'rb')
        try:
            if self.kind == 'archpac':
                self._load_archpac(fp, include_decoys)
            else:
                self._load_table(fp)
        except Exception:
            fp.close()
            raise
        self.fp = fp

    def _guess_kind(self) -> str:
        with open(self.filename, 'rb') as fp:
            for kind in COUNT_FIELDS:
                try:
                    _read_offsets(fp, kind)
                except ValueError:
                    continue
                return kind
        raise ValueError(f"{self.filename} is not a Seraph archive")

    def _load_table(self, fp: BinaryIO):
        offsets = _read_offsets(fp, self.kind)
        for i, (start, end) in enumerate(itertools.pairwise(offsets)):
            name = f'{i:05d}{EXTENSIONS[self.kind]}'
            encoding = STORED
            if self.kind == 'scnpac':
                fp.seek(start)
                try:
                    _data, encoding = _decode_script(fp.read(end - start))
                except ValueError as e:
                    raise ValueError(f"Seraph script {name}: {e}") from None
            self.files.append(SeraphInfo(name, start, end - start, encoding))

    def _load_archpac(self, fp: BinaryIO, include_decoys: bool):
        decoys = []
        for number, i, offset, size in self._find_index(fp):
            if not size:
                continue
            fp.seek(offset)
            head = fp.read(min(size, 64))
            encoding = ZLIB
            try:
                start = zlib.decompressobj().decompress(head, 2)
            except zlib.error:
                encoding, start = STORED, head
            if start[:2] not in _IMAGE_MAGIC:
                # Only the size tells a bitmap from other data.
                fp.seek(offset)
                start = fp.read(size)
                if encoding == ZLIB:
                    start = _inflate(start)
            info = SeraphInfo(f'{number:02d}/{i:05d}{_image_extension(start)}', offset, size, encoding)
            self.files.append(info)
            if encoding == STORED:
                decoys.append(info)
        # The engine inflates every member, so where some are compressed the
        # others can't be real.  Games with no compressed members have no decoys.
        if len(decoys) < len(self.files) and not include_decoys:
            self.decoys = len(decoys)
            self.files = [info for info in self.files if info.encoding != STORED]

    def _find_index(self, fp: BinaryIO) -> list[tuple[int, int, int, int]]:
        directory = pathlib.Path(self.filename).absolute().parent
        scnpac = next((p for p in sorted(directory.iterdir()) if archive_kind(p) == 'scnpac'), None)
        if scnpac is None:
            raise ValueError("Reading ArchPac.Dat needs the game's ScnPac.Dat in the same directory, to find its index")
        file_size = os.fstat(fp.fileno()).st_size
        with SeraphFile(scnpac) as scripts:
            for info in scripts.files:
                for match in _INDEX_POSITION.finditer(scripts.read(info)):
                    entries = _read_archpac_index(fp, Int32ul.parse(match[1]), file_size)
                    if entries is not None:
                        return entries
        raise ValueError(f"No script in {scnpac.name} gives the position of an index in {self.filename}")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def __del__(self):
        self.close()

    def close(self):
        fp = getattr(self, 'fp', None)
        if fp is not None:
            self.fp = None
            fp.close()

    def namelist(self) -> list[str]:
        return [info.file_name for info in self.files]

    def getinfo(self, name: str) -> SeraphInfo:
        for info in self.files:
            if info.file_name == name:
                return info
        raise KeyError(f"No member named {name!r}")

    def read(self, member: 'SeraphInfo | str') -> bytes:
        """Return the contents of *member* (a :class:`SeraphInfo` or a name), decompressed."""
        if self.fp is None:
            raise ValueError("I/O operation on closed Seraph archive")
        info = member if isinstance(member, SeraphInfo) else self.getinfo(member)
        self.fp.seek(info.offset)
        data = self.fp.read(info.size)
        if info.encoding == STORED:
            return data
        try:
            data = _inflate(data)
            return lz.decompress(data) if info.encoding == ZLIB_LZ else data
        except ValueError as e:
            raise ValueError(f"Seraph member {info.file_name}: {e}") from None

    def extract_all(self, path: str | os.PathLike, glob: str | None = None):
        """Extract members to directory *path*, only those whose names match *glob* if it is given.

        Except for an ``ArchPac.Dat``, a manifest for :func:`create_archive`
        is written too.  It always lists every member.
        """
        plan = plan_extraction(self.files, path, glob)
        os.makedirs(path, exist_ok=True)
        for info, filepath in plan:
            os.makedirs(os.path.dirname(filepath), exist_ok=True)
            with open(filepath, 'xb') as f:
                f.write(self.read(info))
        if self.kind == 'archpac':
            return
        members = [{'name': info.file_name, 'encoding': info.encoding} for info in self.files]
        manifest = {'format': MANIFEST_FORMAT, 'kind': self.kind, 'members': members}
        with open(os.path.join(path, MANIFEST_NAME), 'x', encoding='utf-8') as f:
            json.dump(manifest, f, indent=1)
            f.write('\n')


def _read_manifest(root: pathlib.Path) -> tuple[str, list[tuple[str, str]]]:
    """Return the archive kind and the ``(name, encoding)`` members listed by the manifest in *root*."""
    path = root / MANIFEST_NAME
    if not path.is_file():
        raise ValueError(
            f"{root} has no {MANIFEST_NAME}. Creating a Seraph archive needs the one written when extracting "
            "a ScnPac.Dat or Voice0.dat; ArchPac.Dat cannot be created"
        )
    try:
        with open(path, encoding='utf-8') as f:
            manifest = json.load(f)
        if manifest['format'] != MANIFEST_FORMAT:
            raise ValueError(f"not a {MANIFEST_FORMAT} manifest")
        kind = manifest['kind']
        if kind not in COUNT_FIELDS:
            raise ValueError(f"unsupported archive kind {kind!r}")
        members = [(m['name'], m['encoding']) for m in manifest['members']]
        for name, encoding in members:
            if not isinstance(name, str) or encoding not in ENCODINGS[kind]:
                raise ValueError(f"bad member {name!r} with encoding {encoding!r}")
    except (OSError, KeyError, TypeError, ValueError) as e:
        raise ValueError(f"Invalid Seraph manifest {path}: {e}") from None
    return kind, members


def create_archive(path: str | os.PathLike, output: str | os.PathLike):
    """Create a ``ScnPac.Dat`` or ``Voice0.dat`` at *output* from an extracted directory.

    Members are the files listed in the directory's manifest, numbered in that
    order.  Unmodified ones are compressed to the same bytes as in the game.
    """
    root = pathlib.Path(path)
    kind, members = _read_manifest(root)
    sources = [member_path(root, name) for name, _encoding in members]
    for (name, _encoding), source in zip(members, sources, strict=True):
        if not os.path.isfile(source):
            raise ValueError(f"The manifest lists {name}, which is missing from {root}")
    known = {os.path.normcase(source) for source in sources}
    for extra in sorted(root.rglob('*')):
        if extra.is_file() and extra.name != MANIFEST_NAME and os.path.normcase(extra.absolute()) not in known:
            logger.warning("%s is not listed in the manifest and is left out", extra)

    count_field = COUNT_FIELDS[kind]
    if len(members) >= 1 << (8 * count_field.sizeof()):
        raise ValueError(f"Too many members for a Seraph {kind} archive: {len(members)}")

    packed: list[bytes] = []
    if kind == 'scnpac':
        for (_name, encoding), source in zip(members, sources, strict=True):
            data = pathlib.Path(source).read_bytes()
            packed.append(zlib.compress(lz.compress(data) if encoding == ZLIB_LZ else data))
        sizes = [len(data) for data in packed]
    else:
        sizes = [os.path.getsize(source) for source in sources]

    offsets = [count_field.sizeof() + 4 * (len(members) + 1)]
    for size in sizes:
        offsets.append(offsets[-1] + size)
    if offsets[-1] > MAX_U32:
        raise ValueError("Seraph archives cannot exceed 4 GiB")

    with open(output, 'wb') as out:
        out.write(count_field.build(len(members)))
        out.write(struct.pack(f'<{len(offsets)}I', *offsets))
        if kind == 'scnpac':
            out.writelines(packed)
            return
        for source, end in zip(sources, offsets[1:], strict=True):
            with open(source, 'rb') as f:
                shutil.copyfileobj(f, out)
            if out.tell() != end:
                raise ValueError(f"{source} changed while the archive was being written")
