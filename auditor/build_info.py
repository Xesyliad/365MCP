"""Read the source revision stamped into the running image at build time."""

import re
from pathlib import Path


def build_revision():
    try:
        revision = Path("/app/BUILD_REVISION").read_text().strip()
    except OSError:
        return None
    return revision if re.fullmatch(r"[0-9a-f]{40}", revision) else None
