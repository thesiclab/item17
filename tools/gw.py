"""Call an installed door from a job class."""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "client")]
from common import doors
from item17_client import gw


def main(argv=None):
    parser = argparse.ArgumentParser(prog="gw", description=__doc__)
    parser.add_argument("door")
    parser.add_argument("method")
    parser.add_argument("path")
    parser.add_argument("--content-type", default="application/json")
    parser.add_argument("--header", action="append", default=[], metavar="'NAME: VALUE'",
                        help="send this header too (repeatable)")
    args = parser.parse_args(argv)
    body = None if sys.stdin.isatty() or args.method in ("GET", "HEAD") else sys.stdin.buffer.read(gw.MAX_BODY + 1)
    timeout = 30
    if body and len(body) > gw.MAX_BODY:
        limit, timeout = doors.body_limit(args.door, gw.MAX_BODY), doors.LARGE_TIMEOUT
        body += sys.stdin.buffer.read(limit + 1 - len(body))
        if len(body) > limit:
            parser.error("request body exceeds the client limit")
    try:
        headers = gw.parse_headers(args.header)
        if body and "content-type" not in headers:
            headers["Content-Type"] = args.content_type
        status, _, payload = gw.request(args.door, args.method, args.path, body=body or None,
                                        headers=headers, timeout=timeout)
    except (gw.Refused, OSError, ValueError) as exc:
        print(f"gw: {exc}", file=sys.stderr)
        return 1
    print(f"HTTP {status}", file=sys.stderr)
    sys.stdout.buffer.write(payload)
    return 0 if 200 <= status < 300 else 1


if __name__ == "__main__":
    sys.exit(main())
