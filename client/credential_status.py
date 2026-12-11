"""Receive-only credential indicator. systemd owns the listening socket (fd 3)."""
import json
import os
import runpy
import signal
import socket
import sys
import time


MAX_VALID_MS = 1200
MAX_SECONDS = 86400
ENDPOINT = '/run/trailcam-credential-status/status.sock'


def observation(read):
    """A provider returns a fresh observation or None. Never retain its previous result."""
    start = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    try:
        result = read()
        if result is None:
            return None
        mode, seconds, valid = result['mode'], result['seconds_left'], result['valid_for_ms']
    except Exception:
        # Provider/import failures, including a missing authority, are not evidence of lock.
        return None
    if type(valid) is not int or valid <= 0:
        return None
    elapsed = (time.clock_gettime_ns(time.CLOCK_BOOTTIME) - start + 999999) // 1000000
    valid = min(MAX_VALID_MS, valid) - elapsed
    if valid <= 0:
        return None
    if mode == 'active' and type(seconds) is int and 0 < seconds <= MAX_SECONDS:
        valid = min(valid, seconds * 1000 - elapsed)
    elif mode != 'locked' or seconds is not None:
        return None
    if valid > 0:
        return {'mode': mode, 'seconds_left': seconds, 'valid_for_ms': valid}
    return None


def serve(listener, read):
    # Providers are synchronous, trusted site adapters. A stalled observation must
    # not monopolize the only reader or be mistaken for a locked authority.
    def timed_out(*_):
        raise TimeoutError("status provider did not respond")
    signal.signal(signal.SIGALRM, timed_out)
    def bounded_read():
        signal.setitimer(signal.ITIMER_REAL, 0.1)
        try:
            return read()
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    while True:
        conn, _ = listener.accept()
        with conn:
            sample = observation(bounded_read)
            if sample is not None:
                try:
                    conn.setblocking(False)
                    conn.sendall(json.dumps(sample, separators=(',', ':')).encode('ascii'))
                except OSError:
                    pass  # A disconnected or stalled client is done. No retries or buffering.


def provider(path):
    try:
        return runpy.run_path(path)['read_observation']
    except FileNotFoundError as exc:
        if exc.filename != path:
            raise
        # A fresh native installation has no site mode authority.
        return lambda: None


if __name__ == '__main__':
    if os.environ.get('LISTEN_PID') != str(os.getpid()) or os.environ.get('LISTEN_FDS') != '1':
        sys.exit('expected one systemd listening socket')
    with socket.socket(fileno=3) as listener:
        serve(listener, provider(sys.argv[1]))
