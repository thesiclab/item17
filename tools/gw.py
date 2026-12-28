"""Call an installed door from a job class."""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "client")]
from common import config, doors, paths
from item17_client import gw

LARGE_TIMEOUT = 600  # as long as the gate waits: the answer comes only after the whole upload reached the service


def body_limit(name):
    """The client limit, or the higher one the installed door file sets."""
    try:
        door = doors.load(Path(paths.DOORS_DIR, f"{name}.json"), installed=True)
    except (OSError, ValueError, config.SiteError):
        return gw.MAX_BODY
    return door.max_body if door.max_body > doors.MAX_BODY else gw.MAX_BODY


def main(argv=None):
    parser = argparse.ArgumentParser(prog="gw", description=__doc__)
    parser.add_argument("door")
    parser.add_argument("method")
    parser.add_argument("path")
    parser.add_argument("--content-type", default="application/json")
    args = parser.parse_args(argv)
    body = None if sys.stdin.isatty() or args.method in ("GET", "HEAD") else sys.stdin.buffer.read(gw.MAX_BODY + 1)
    timeout = 30
    if body and len(body) > gw.MAX_BODY:
        limit, timeout = body_limit(args.door), LARGE_TIMEOUT
        body += sys.stdin.buffer.read(limit + 1 - len(body))
        if len(body) > limit:
            parser.error("request body exceeds the client limit")
    try:
        status, _, payload = gw.request(args.door, args.method, args.path, body=body or None,
                                        headers={"Content-Type": args.content_type} if body else None,
                                        timeout=timeout)
    except (gw.Refused, OSError, ValueError) as exc:
        print(f"gw: {exc}", file=sys.stderr)
        return 1
    print(f"HTTP {status}", file=sys.stderr)
    sys.stdout.buffer.write(payload)
    return 0 if 200 <= status < 300 else 1


if __name__ == "__main__":
    sys.exit(main())
