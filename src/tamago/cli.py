import argparse
import importlib.metadata
import logging
import pathlib
import sys

from tamago.formats.advhd.arcfile import is_advhd_arc
from tamago.formats.ai6win.arcfile import is_ai6win_arc
from tamago.formats.anim.pckfile import is_pck
from tamago.formats.blackcyc.packfile import is_blackcyc_pack
from tamago.formats.blackrainbow.datfile import is_advdx_dat
from tamago.formats.dxa.dxafile import is_dxa
from tamago.formats.livemaker.vffile import VF_MAGIC as LIVEMAKER_MAGIC
from tamago.formats.med.medfile import is_med_header
from tamago.formats.pfs.pfsfile import is_pfs
from tamago.formats.psb.psbfile import MAGIC as PSB_MAGIC
from tamago.formats.rpa.rpafile import RPA_MAGIC
from tamago.formats.scumm.hefile import is_he_file
from tamago.formats.seraph.archive import is_seraph
from tamago.formats.silky.arcfile import is_silky_arc
from tamago.formats.xp3.models import XP3_MAGIC
from tamago.formats.yuris.ypf import YPF_MAGIC

# Magic bytes used to identify archive formats.
FORMAT_MAGIC = {
    'xp3': XP3_MAGIC,
    'livemaker': LIVEMAKER_MAGIC,
    'rpa': RPA_MAGIC,
    'yuris': YPF_MAGIC,
    'psb': PSB_MAGIC,
}

# Formats detected by file extension (no magic bytes).
EXTENSION_FORMATS = {
    '.det': 'det',
    '.gsp': 'gsp',
    # RPA-1.0 has no magic: an index in .rpi, and headerless data in .rpa.
    '.rpa': 'rpa',
    '.rpi': 'rpa',
}


def get_format_handlers():
    """Discover format handlers registered under the ``tamago.formats`` entry point group."""
    handlers = {}
    for ep in importlib.metadata.entry_points(group='tamago.formats'):
        handlers[ep.name] = ep
    return handlers


def _detect_by_extension(path):
    """Return the format name for *path* based on file extension, or ``None``."""
    ext = pathlib.Path(path).suffix.lower()
    return EXTENSION_FORMATS.get(ext)


def detect_format(path):
    """Return the format name for *path* based on magic bytes, or ``None``."""
    try:
        with open(path, 'rb') as f:
            header = f.read(16)
            # LiveMaker exe-embedded archives have a 'lv' trailer at EOF.
            f.seek(0, 2)
            size = f.tell()
            trailer = b''
            if size >= 6:
                f.seek(size - 6)
                trailer = f.read(6)
    except OSError:
        return None
    for name, magic in FORMAT_MAGIC.items():
        if header[: len(magic)] == magic:
            return name
    if trailer.endswith(b'lv') and header[:2] == b'MZ':
        return 'livemaker'
    if is_med_header(header):
        return 'med'
    if header[:2] == b'pf' and is_pfs(path):
        # Artemis archives start with "pf" and a version digit; the index
        # must parse too, since two letters are a weak signature.
        return 'pfs'
    if is_seraph(path):
        # Seraph archives have fixed names and no signature; the index must fit
        # the file too, where it has one at the start.
        return 'seraph'
    if is_he_file(path):
        # SCUMM files start with a block tag, often XORed with 0x69.
        return 'scumm'
    if is_blackcyc_pack(path):
        # Black Cyc packs have no signature: an index (.gtb, .vtb) that
        # describes the data file (.gpk, .vpk) beside it identifies either one.
        return 'blackcyc'
    if pathlib.Path(path).suffix.lower() == '.arc':
        # Several engines use .arc without a signature: each is recognised by
        # an index that describes the file.
        if is_advhd_arc(path):
            return 'advhd'
        if is_ai6win_arc(path):
            return 'ai6win'
        if is_silky_arc(path):
            return 'silky'
    fmt = _detect_by_extension(path)
    if fmt is None and is_pck(path):
        # ANIM packs have no signature either: recognised by an index that
        # describes the file exactly.
        return 'anim'
    if fmt is None and is_dxa(path):
        # A DXA signature is encrypted with the archive's key, so it can only be
        # recognised by recovering the key and parsing the index.
        return 'dxa'
    if fmt is None and is_advdx_dat(path):
        # BlackRainbow ADVDX archives have no signature: recognised by a slot
        # table that starts right after the header and points inside the file.
        return 'blackrainbow'
    return fmt


def _resolve_handler(fmt, handler_instances):
    """Look up the handler for *fmt*, or exit with an error."""
    if fmt not in handler_instances:
        print(f"Error: no handler installed for format {fmt!r}", file=sys.stderr)
        raise SystemExit(1)
    return handler_instances[fmt]


def cmd_identify(args):
    for path in args.files:
        fmt = detect_format(path)
        if fmt is None:
            print(f"{path}: unknown format")
        else:
            print(f"{path}: {fmt}")


def cmd_extract(args, handler_instances):
    fmt = detect_format(args.input)
    if fmt is None:
        print(f"Error: cannot detect format of {args.input}", file=sys.stderr)
        raise SystemExit(1)
    handler = _resolve_handler(fmt, handler_instances)
    handler.cmd_extract(args)


def cmd_create(args, handler_instances):
    fmt = args.format
    if fmt is None:
        print("Error: --format is required for create", file=sys.stderr)
        raise SystemExit(1)
    handler = _resolve_handler(fmt, handler_instances)
    handler.cmd_create(args)


def main():
    # Show warnings and errors from format handlers on stderr; the library
    # itself never configures a handler, so without this the CLI would drop
    # messages like "falling back to raw .gal" silently.
    logging.basicConfig(level=logging.WARNING, format='%(levelname)s: %(message)s')

    # Discover and instantiate format handlers.
    handler_entries = get_format_handlers()
    handler_instances = {}
    for name, ep in handler_entries.items():
        handler_cls = ep.load()
        handler_instances[name] = handler_cls()

    parser = argparse.ArgumentParser(prog='tamago', description='Multi-format game archive tool.')
    subparsers = parser.add_subparsers(dest='command')

    # identify
    p_identify = subparsers.add_parser('identify', help='Identify archive format by magic bytes')
    p_identify.add_argument('files', nargs='+', type=pathlib.Path, help='Files to identify')
    p_identify.set_defaults(func=cmd_identify)

    # top-level extract (auto-detect format, common flags only)
    p_extract = subparsers.add_parser('extract', help='Extract an archive (auto-detect format)')
    p_extract.add_argument('input', type=pathlib.Path, help='Archive file to extract')
    p_extract.add_argument('output', type=pathlib.Path, help='Output directory')
    p_extract.add_argument('--glob', metavar='PATTERN', help='extract only files matching PATTERN')
    p_extract.set_defaults(func=lambda args: cmd_extract(args, handler_instances))

    # top-level create (requires --format, common flags only)
    p_create = subparsers.add_parser('create', help='Create an archive (requires --format)')
    p_create.add_argument('--format', required=True, help='Archive format (e.g. xp3, det)')
    p_create.add_argument('input', type=pathlib.Path, help='Source directory')
    p_create.add_argument('output', type=pathlib.Path, help='Output archive path')
    p_create.add_argument('--glob', metavar='PATTERN', help='only include files matching PATTERN')
    p_create_compress = p_create.add_mutually_exclusive_group()
    p_create_compress.add_argument('--compress', action='store_true', default=None, help='compress file data')
    p_create_compress.add_argument(
        '--no-compress', action='store_false', dest='compress', help='store file data uncompressed'
    )
    p_create.set_defaults(func=lambda args: cmd_create(args, handler_instances))

    # Format subcommands (e.g. tamago xp3 extract, tamago det create)
    for name, handler in handler_instances.items():
        fmt_parser = subparsers.add_parser(name, help=f'{name} format operations')
        fmt_sub = fmt_parser.add_subparsers(dest='action')

        ext_p = fmt_sub.add_parser('extract', help=f'Extract a {name} archive')
        ext_p.add_argument('input', type=pathlib.Path, help='Archive file to extract')
        ext_p.add_argument('output', type=pathlib.Path, help='Output directory')
        ext_p.add_argument('--glob', metavar='PATTERN', help='extract only files matching PATTERN')
        handler.add_extract_args(ext_p)
        ext_p.set_defaults(func=handler.cmd_extract)

        crt_p = fmt_sub.add_parser('create', help=f'Create a {name} archive')
        crt_p.add_argument('input', type=pathlib.Path, help='Source directory')
        crt_p.add_argument('output', type=pathlib.Path, help='Output archive path')
        crt_p.add_argument('--glob', metavar='PATTERN', help='only include files matching PATTERN')
        crt_compress = crt_p.add_mutually_exclusive_group()
        crt_compress.add_argument('--compress', action='store_true', default=None, help='compress file data')
        crt_compress.add_argument(
            '--no-compress', action='store_false', dest='compress', help='store file data uncompressed'
        )
        handler.add_create_args(crt_p)
        crt_p.set_defaults(func=handler.cmd_create)

        # Optional format-specific actions beyond extract and create.
        if hasattr(handler, 'add_commands'):
            handler.add_commands(fmt_sub)

    args, remaining = parser.parse_known_args()

    if not hasattr(args, 'func'):
        if remaining:
            # Re-parse to produce proper error messages for unknown args.
            parser.parse_args()
        if args.command and args.command in handler_instances:
            # Format subcommand with no action — show its help.
            subparsers.choices[args.command].print_help()
        else:
            parser.print_help()
        raise SystemExit(0)

    # For top-level create, add format-specific args and re-parse.
    if args.command == 'create' and remaining:
        fmt = args.format
        if fmt and fmt in handler_instances:
            handler_instances[fmt].add_create_args(p_create)
            args = parser.parse_args()
        else:
            # Re-parse to produce proper error messages for unknown args.
            parser.parse_args()
    elif remaining:
        # Re-parse to produce proper error messages for unknown args.
        parser.parse_args()

    args.func(args)
