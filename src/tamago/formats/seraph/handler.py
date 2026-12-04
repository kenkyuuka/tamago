import logging
import sys

from tamago.formats.seraph.archive import SeraphFile, create_archive

logger = logging.getLogger(__name__)


def _fail(message):
    print(f"Error: {message}", file=sys.stderr)
    raise SystemExit(1)


class SeraphHandler:
    """Format handler for Seraph engine archives: ScnPac.Dat, Voice0.dat and ArchPac.Dat.

    ``create`` rebuilds a ScnPac.Dat or Voice0.dat from an extracted directory
    and its manifest.  ArchPac.Dat can only be extracted.
    """

    def add_extract_args(self, parser):
        parser.add_argument(
            '--include-decoys',
            action='store_true',
            help='also extract the members of ArchPac.Dat that only look like images (random data)',
        )

    def add_create_args(self, parser):
        pass

    def cmd_extract(self, args):
        try:
            with SeraphFile(args.input, include_decoys=getattr(args, 'include_decoys', False)) as arc:
                if arc.decoys:
                    logger.warning("skipping %d decoy members (--include-decoys extracts them)", arc.decoys)
                arc.extract_all(args.output, glob=getattr(args, 'glob', None))
        except (OSError, ValueError) as e:
            _fail(e)

    def cmd_create(self, args):
        if getattr(args, 'compress', None) is not None:
            _fail("--compress and --no-compress do not apply: the engine fixes how Seraph members are stored")
        if getattr(args, 'glob', None):
            _fail("--glob does not apply: Seraph members are numbered, so none can be left out")
        try:
            create_archive(args.input, args.output)
        except (OSError, ValueError) as e:
            _fail(e)
