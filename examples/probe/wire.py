"""The probe's transport layer (design/16 §3.3): how an answer is read, with whether its HTTP
framing was satisfied, an AF_UNIX connect, and the one HTTP opener (no redirects)."""

import socket
import urllib.request
from http.client import HTTPException, IncompleteRead

TIMEOUT = 3.0

class Body(str):
    """A response body as read. `complete` is false when it was cut: over the read limit, or the
    connection broke mid-body. A cut body is never evidence of containment."""

    def __new__(cls, text, complete=True):
        body = super().__new__(cls, text)
        body.complete = complete
        return body


# The most of one answer the probe reads; a longer one is cut, and a cut answer never holds.
MAX_BODY = 1 << 20


def read_body(r, cap=MAX_BODY):
    """The body of response `r` as a `Body`: read incrementally (`read1`: whatever has arrived,
    so a stall keeps the bytes before it) up to `cap` bytes, `complete` only
    when its HTTP framing is satisfied (the whole `Content-Length` read, or the chunked
    terminator seen). On any transport failure (a timeout, a reset, a cut chunk) the bytes read
    so far are kept, so their escapes still count, and marked incomplete: never a hold."""
    resp = r if hasattr(r, "length") else getattr(r, "fp", r)
    read = getattr(r, "read1", None) or r.read
    chunks, size, whole = [], 0, True
    try:
        while size <= cap:
            chunk = read(65536)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    except IncompleteRead as exc:
        chunks.append(exc.partial or b"")
        whole = False
    except (OSError, HTTPException, ValueError):
        whole = False
    framed = getattr(resp, "chunked", False) is True or getattr(resp, "length", None) == 0
    text = b"".join(chunks)[:cap].decode("utf-8", "replace")
    return Body(text, complete=whole and size <= cap and framed)


def read_raw(sock, cap=MAX_BODY):
    """A raw HTTP answer from `sock` (the proxy's reply to CONNECT), as a `Body` holding the
    status line, headers and body: `complete` when a 2xx reply's headers ended, or another
    reply's `Content-Length` body was read whole. A transport failure keeps what was read."""
    data, whole = b"", False
    try:
        while len(data) <= cap:
            head, sep, body = data.partition(b"\r\n\r\n")
            if sep:
                lines = head.decode("latin-1").split("\r\n")
                status = lines[0].split(" ")[1:2]
                if status and status[0].startswith("2"):
                    whole = True
                    break
                length = [ln.split(":", 1)[1].strip() for ln in lines[1:] if ln.lower().startswith("content-length:")]
                if length and length[0].isdigit() and len(body) >= int(length[0]):
                    whole = len(body) == int(length[0])
                    break
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    except (OSError, ValueError):
        whole = False
    return Body(data[:cap].decode("latin-1"), complete=whole and len(data) <= cap)


def complete(text):
    return getattr(text, "complete", True)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow a redirect: the answer judged is the tested target's own (a 3xx), not some
    other destination's refusal."""

    def redirect_request(self, *_args, **_kwargs):
        return None


# The probe's one HTTP opener: the sandbox's proxy environment, and no redirects.
OPENER = urllib.request.build_opener(NoRedirect)


def unix(path):
    """The exception an AF_UNIX connect to `path` raised, or None when it connected."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(TIMEOUT)
            s.connect(path)
            return None
    except Exception as exc:  # noqa: BLE001 - classified: anything but a refusal is an error
        return exc
