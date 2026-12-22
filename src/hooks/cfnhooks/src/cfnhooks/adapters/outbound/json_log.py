"""The only logger: one JSON line per typed entry, on standard output."""

import json
import sys
from dataclasses import asdict

from cfnhooks.domain.result import LogEntry


class JsonLog:
    def write(self, entry: LogEntry) -> None:
        values = asdict(entry)
        record = {**values.pop("subject"), **{k: v for k, v in values.items() if v}}
        sys.stdout.write(json.dumps(record, default=str) + "\n")
        sys.stdout.flush()
