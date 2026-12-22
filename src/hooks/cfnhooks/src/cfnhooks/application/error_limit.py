"""At most one error email per reason and hour in each function instance."""

from collections import Counter
from collections.abc import Collection
from datetime import datetime, timedelta

from cfnhooks.application.ports.ports import Clock
from cfnhooks.domain.result import Reason

_WINDOW = timedelta(hours=1)


class ErrorEmailLimiter:
    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._sent: dict[Reason, datetime] = {}
        # Suppressed emails, counted by the set of reasons each one carried.
        self._suppressed: Counter[frozenset[Reason]] = Counter()

    def allows(self, reasons: Collection[Reason]) -> bool:
        now = self._clock.now()
        return any(r not in self._sent or now - self._sent[r] >= _WINDOW for r in reasons)

    def suppressed(self, reasons: Collection[Reason]) -> int:
        return sum(n for key, n in self._suppressed.items() if not key.isdisjoint(reasons))

    def suppress(self, reasons: Collection[Reason]) -> None:
        self._suppressed[frozenset(reasons)] += 1

    def sent(self, reasons: Collection[Reason]) -> None:
        now = self._clock.now()
        for reason in reasons:
            self._sent[reason] = now
        for key in [k for k in self._suppressed if not k.isdisjoint(reasons)]:
            del self._suppressed[key]
