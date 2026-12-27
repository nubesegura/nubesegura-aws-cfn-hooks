"""Evidence made of several entries."""

from collections.abc import Sequence

_LIMIT = 128


def whole_entries(entries: Sequence[str], separator: str) -> str:
    """Join the entries that fit in the printable limit and count the others."""
    shown = len(entries)
    while True:
        rest = len(entries) - shown
        text = separator.join(entries[:shown]) + (f" and {rest} more" if rest else "")
        if len(text) <= _LIMIT or shown == 1:
            return text
        shown -= 1
