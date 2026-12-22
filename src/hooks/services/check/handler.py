"""Lambda entry point: handler.handler."""

import os

from cfnhooks.config.container import build_handler

handler = build_handler(os.environ)
