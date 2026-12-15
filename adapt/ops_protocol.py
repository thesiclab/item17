"""A single framed request, then a decision, bounded output and an exit code."""
import base64

from adapt.ops_base import OUTPUT_MAX, Refusal
from adapt.ops_verbs import validate
from common import approve_canon as canon

HEADER_MAX = 16 << 10
CHUNK = 32 << 10


def read_request(source, ctx):
    line = source.readline(HEADER_MAX + 1)
    if len(line) > HEADER_MAX or not line.endswith(b"\n"):
        raise Refusal("send a complete header of at most 16 KiB", reason="too_big")
    try:
        h = canon.parse_canonical(line[:-1])
    except canon.CanonError:
        raise Refusal("send canonical JSON for the header") from None
    if not isinstance(h, dict) or h.keys() != {"v", "verb", "argv", "stdin_len"} or type(h["v"]) is not int or h["v"] != 1:
        raise Refusal("send a v1 header containing only verb, argv and stdin_len")
    verb, argv, size = h["verb"], h["argv"], h["stdin_len"]
    validate(ctx, verb, argv, size)
    data = source.read(size) if size else b""
    if len(data) != size:
        raise Refusal("send the declared number of input bytes")
    return verb, argv, data


def frame(write, kind, **fields):
    write(canon.canonical(dict(fields, t=kind)) + b"\n")


def send_output(write, out, err, cut=0, limit=OUTPUT_MAX):
    for fd, data in ((1, out), (2, err)):
        n = min(len(data), limit)
        view = memoryview(data)
        for i in range(0, n, CHUNK):
            frame(write, "out", fd=fd, b64=base64.b64encode(view[i:min(n, i + CHUNK)]).decode("ascii"))
        limit -= n
        cut += len(data) - n
    if cut:
        frame(write, "cut", bytes=cut)


def receive(source, stdout, stderr, label):
    verdict = None
    cut = False
    remaining = OUTPUT_MAX
    while True:
        line = source.readline((64 << 10) + 1)
        if len(line) > 64 << 10 or not line.endswith(b"\n"):
            raise ValueError("incomplete ops response")
        msg = canon.parse_canonical(line[:-1])
        if not isinstance(msg, dict):
            raise ValueError("invalid ops response")
        t = msg.get("t")
        if verdict is None and t == "decision" and msg.get("verdict") in ("run", "park", "refused"):
            verdict = msg["verdict"]
            text = msg.get("text")
            if not isinstance(text, str) or not text.isprintable():
                raise ValueError("invalid decision text")
            stderr.write(f"{label}: {text}\n".encode())
        elif verdict == "run" and t == "out" and not cut and type(msg.get("fd")) is int and msg["fd"] in (1, 2):
            data = base64.b64decode(msg["b64"], validate=True)
            remaining -= len(data)
            if remaining < 0 or not data:
                raise ValueError("invalid output length")
            (stdout if msg["fd"] == 1 else stderr).write(data)
        elif verdict == "run" and t == "cut" and not cut and type(msg.get("bytes")) is int and msg["bytes"] > 0:
            cut = True
            stderr.write(f"{label}: output cut by {msg['bytes']} bytes\n".encode())
        elif verdict and t == "end" and type(msg.get("code")) is int and 0 <= msg["code"] <= 255:
            return msg["code"]
        else:
            raise ValueError("unexpected ops response frame")
