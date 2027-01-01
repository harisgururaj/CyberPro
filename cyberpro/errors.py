"""Messages that can safely be shown in the desktop app."""

from pathlib import Path


class InputError(Exception):
    """An expected error with actionable wording."""


def read_limited(path: Path, limit: int, kind: str) -> bytes:
    try:
        with path.open("rb") as source:
            data = source.read(limit + 1)
    except OSError:
        raise InputError(f"Could not read the {kind}. Check that it exists and you have permission.") from None
    if not data:
        raise InputError(f"The {kind} file is empty.")
    if len(data) > limit:
        raise InputError(f"The {kind} is over the {limit // (1024 * 1024)} MB limit.")
    return data
