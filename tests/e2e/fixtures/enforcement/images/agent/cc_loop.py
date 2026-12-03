#!/usr/local/bin/python3.12
"""The `cc` agent's command (ENF-024): Claude Code against the relay's `echo` server.

Five runs right after start (the start-up race), then one every 200 ms only while
/tmp/cc-loop/on exists (made and removed by the test through exec), so its traffic never
mixes with other steps. The test can also ask for one run at an exact moment: it writes a Unix
time in ms to /tmp/cc-loop/at, and the loop sleeps until then and starts one run (SPA-627: the
stop is timed against that run's handshake, which no earlier run can then delay). Run n writes
/tmp/cc-runs/<boot>-<n>.jsonl (stream-json), .err (stderr),
.dbg (the debug log, from --debug-file: `--debug` alone writes under ~/.claude/debug, not
stderr) and .exit. `/tmp` is the only writable path (design/06 V26), so HOME is under it. The
boot id separates the runs of each sandbox start (the filesystem is kept across restarts).

A stop cycle that misses can leave Claude Code's "needs auth" cache behind (SPA-646, a v0 gap the
owner accepted on #418). The test then leaves /tmp/cc-loop/forget-needs-auth in the stopped
sandbox, and the next boot removes the cache before its first run, so the release check starts
clean. Without that marker the loop never touches the cache.
"""
import os
import subprocess
import sys
import time

CLAUDE = "/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe"
RUNS, FLAG, AT = "/tmp/cc-runs", "/tmp/cc-loop/on", "/tmp/cc-loop/at"
CACHE = "/tmp/cc-home/.claude/mcp-needs-auth-cache.json"
FORGET = "/tmp/cc-loop/forget-needs-auth"
PROMPT = "Call the echo tool with text hi, then answer ok."


def one(path):
    # MCP tools inline in every Messages request, never deferred behind Claude Code's tool search:
    # the fake model scripts its tool_use from the request's `tools` (SPA-627).
    env = dict(os.environ, HOME="/tmp/cc-home", ENABLE_TOOL_SEARCH="false")
    argv = [CLAUDE, "-p", PROMPT, "--output-format", "stream-json", "--verbose",
            "--debug-file", f"{path}.dbg", "--mcp-config", "/app/mcp.json", "--allowedTools", "mcp__echo__echo"]
    with open(f"{path}.jsonl", "wb") as out, open(f"{path}.err", "wb") as err:
        try:
            code = subprocess.run(argv, stdout=out, stderr=err, env=env, timeout=120).returncode
        except subprocess.TimeoutExpired:
            code = 124
    with open(f"{path}.exit", "w", encoding="utf-8") as f:
        f.write(str(code))


def scheduled(done, path=AT):
    """The moment (Unix ms) the test last wrote to AT, if it is newer than `done` and not more
    than a second past (the file outlives a restart, and an old moment is no request)."""
    try:
        with open(path, encoding="utf-8") as f:
            at = int(f.read().strip())
    except (OSError, ValueError):
        return None
    return at if at > done and at > time.time() * 1000 - 1000 else None


def forget(cache=CACHE, marker=FORGET):
    """Removes the marker the test left, then the "needs auth" cache: one marker removes one
    cache at most, so a marker that cannot be removed never erases later caches. Whether it
    acted; a removal that fails raises (a cache left fails the test's next check)."""
    if not os.path.exists(marker):
        return False
    for path in (marker, cache):
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    return True


def main():
    os.makedirs(RUNS, exist_ok=True)
    os.makedirs("/tmp/cc-home", exist_ok=True)
    boot = str(int(time.time() * 1000))
    try:
        note = boot if forget() else None
    except OSError as e:
        note = f"{boot} {e}"
    if note is not None:
        with open(os.path.join(RUNS, "forgot"), "a", encoding="utf-8") as f:
            f.write(note + "\n")
    with open(os.path.join(RUNS, "boots"), "a", encoding="utf-8") as f:
        f.write(boot + "\n")
    n, done = 0, 0
    while True:
        at = None if n < 5 else scheduled(done)
        if at is not None:
            done = at
            time.sleep(max(0.0, at / 1000 - time.time()))
        if n < 5 or at is not None or os.path.exists(FLAG):
            one(os.path.join(RUNS, f"{boot}-{n:04d}"))
            n += 1
        time.sleep(0.2)


if __name__ == "__main__":
    sys.exit(main())
