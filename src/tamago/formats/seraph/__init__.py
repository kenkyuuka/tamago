import logging

from tamago.formats.seraph.archive import (
    MANIFEST_NAME,
    SeraphFile,
    SeraphInfo,
    archive_kind,
    create_archive,
    is_seraph,
)

# Configure library logger with a NullHandler (let the application control output).
logging.getLogger(__name__).addHandler(logging.NullHandler())

__all__ = [
    'MANIFEST_NAME',
    'SeraphFile',
    'SeraphInfo',
    'archive_kind',
    'create_archive',
    'is_seraph',
]
