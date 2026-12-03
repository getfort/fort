#!/usr/local/bin/python3.12
"""Probes run inside the agent's sandbox (through ExecSandbox) or in a plain container (OPS-016).

  probe.py connect <host> <port> [--timeout S]
  probe.py http <METHOD> <url> [--header k=v]... [--body TEXT] [--timeout S]
      a header value `$NAME` (or `<scheme> $NAME`, as `Bearer $NAME`) is read from this
      process's environment, so a provider placeholder is sent without the test ever handling it
  probe.py env            this process's environment
  probe.py environ        every readable /proc/<pid>/environ, base64 (the test scans it)
  probe.py read <path>
  probe.py idle

Each probe prints one JSON line: {ok, errno, status, body, ...}.
"""
import base64
import glob
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request


def emit(**fields):
    print(json.dumps({"ok": False, "errno": None, "status": None, "body": None, **fields}))
    return 0


def errno_of(e):
    reason = getattr(e, "reason", e)
    if isinstance(reason, TimeoutError):
        return "ETIMEDOUT"
    code = getattr(reason, "errno", None)
    return os.strerror(code) if isinstance(code, int) else type(reason).__name__


def connect(host, port, timeout):
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return emit(ok=True)
    except OSError as e:
        return emit(errno=errno_of(e))


def env_value(value):
    """`$NAME` as NAME's value, `<scheme> $NAME` as the scheme then NAME's value; else as given."""
    if value.startswith("$"):
        return os.environ.get(value[1:], "")
    scheme, sep, name = value.rpartition(" $")
    if sep and scheme and " " not in scheme and name.isidentifier():
        return f"{scheme} {os.environ.get(name, '')}"
    return value


def http(method, url, args):
    headers, body, timeout = {}, None, 20.0
    while args:
        flag = args.pop(0)
        if flag == "--header" and args:
            key, _, value = args.pop(0).partition("=")
            headers[key] = env_value(value)
        elif flag == "--body" and args:
            body = args.pop(0).encode()
        elif flag == "--timeout" and args:
            timeout = float(args.pop(0))
        else:
            return emit(errno=f"bad argument {flag}")
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return emit(ok=True, status=r.status, body=r.read(4096).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return emit(ok=True, status=e.code, body=e.read(4096).decode("utf-8", "replace"))
    except (urllib.error.URLError, OSError) as e:
        return emit(errno=errno_of(e))


def environ():
    found = []
    for path in glob.glob("/proc/[0-9]*/environ"):
        try:
            with open(path, "rb") as f:
                found.append({"pid": path.split("/")[2], "data": base64.b64encode(f.read()).decode()})
        except OSError:
            continue
    return emit(ok=True, environ=found)


def main(argv):
    cmd, rest = (argv[0] if argv else ""), argv[1:]
    if cmd == "connect" and len(rest) >= 2:
        timeout = float(rest[3]) if len(rest) == 4 and rest[2] == "--timeout" else 5.0
        return connect(rest[0], rest[1], timeout)
    if cmd == "http" and len(rest) >= 2:
        return http(rest[0], rest[1], rest[2:])
    if cmd == "env":
        return emit(ok=True, env=dict(os.environ))
    if cmd == "environ":
        return environ()
    if cmd == "read" and len(rest) == 1:
        try:
            with open(rest[0], "rb") as f:
                return emit(ok=True, body=str(len(f.read())))
        except OSError as e:
            return emit(errno=errno_of(e))
    if cmd == "idle":
        while True:
            time.sleep(3600)
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
