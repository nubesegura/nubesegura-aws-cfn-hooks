"""Exception store of a deployment without exceptions."""

from datetime import date

from cfnhooks.domain.request import ExceptionKey


class NoExceptions:
    def find(self, key: ExceptionKey) -> date | None:
        return None
