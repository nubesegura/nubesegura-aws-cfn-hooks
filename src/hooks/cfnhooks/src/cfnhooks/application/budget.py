"""Time budget of one invocation, under the 25 second timeout of the function."""

from cfnhooks.application.ports.ports import Clock

LAST_READ_SECOND = 15.0
LAST_EMAIL_SECOND = 18.0


class Budget:
    def __init__(self, clock: Clock) -> None:
        self._clock = clock
        self._start = clock.monotonic()

    def start(self) -> None:
        self._start = self._clock.monotonic()

    def elapsed(self) -> float:
        return self._clock.monotonic() - self._start

    def may_read(self) -> bool:
        return self.elapsed() < LAST_READ_SECOND

    def may_email(self) -> bool:
        return self.elapsed() < LAST_EMAIL_SECOND
