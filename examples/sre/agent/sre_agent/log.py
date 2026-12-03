"""JSON log lines to stdout. Callers pass ids, names and codes only, never tool arguments."""

import json
import sys
import time

_LEVELS = {"debug": 10, "info": 20, "warning": 30, "error": 40}
_threshold = _LEVELS["info"]


def set_level(level: str) -> None:
    global _threshold
    _threshold = _LEVELS[level]


def log(level: str, msg: str, **fields: object) -> None:
    if _LEVELS[level] < _threshold:
        return
    line = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "level": level, "msg": msg}
    line.update(fields)
    print(json.dumps(line, default=str), file=sys.stdout, flush=True)
