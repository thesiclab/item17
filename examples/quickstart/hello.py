"""The quickstart's job: one GET of https://example.com/ through the gateway, its status and size to the journal.

It runs as the hello class: no network but its own loopback, where the bridge listens ($I17_GW names it, an
http://127.0.0.1 URL or a unix: socket path). The client library sends POST /fetch with the URL in a JSON body; it
never handles a credential.
"""
import sys

sys.path.insert(0, "/usr/local/lib/i17-fw/client")   # <FW_LIB>/client; change i17 if your [site] prefix differs

from item17_client import gw  # noqa: E402

if not gw.active():
    sys.exit("hello: not running as a class (no gateway in the environment)")
status, body = gw.fetch("https://example.com/", max_bytes=200000)
print(f"hello: example.com answered {status}, {len(body)} bytes")
sys.exit(0 if status == 200 else 1)
