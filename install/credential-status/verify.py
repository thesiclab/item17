"""Run as the client user. Compare a receive-only sample to the live authority."""
import json
import os
from pathlib import Path
import runpy
import socket
import stat
import sys
import time


def check(reader, expected):
    api = runpy.run_path(reader)
    path = Path(api['ENDPOINT'])
    for parent in path.parents:
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError('untrusted socket directory')
    st = path.lstat()
    if (os.getgid() == 0 or st.st_uid != 0 or st.st_gid != os.getgid()
            or not stat.S_ISSOCK(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o660):
        raise ValueError('untrusted socket')
    start = time.monotonic()
    data = bytearray()
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(0.25)
        client.connect(str(path))
        while True:
            block = client.recv(257 - len(data))
            if not block:
                break
            data.extend(block)
            if len(data) > 256:
                raise ValueError('oversized reply')
    elapsed = (time.monotonic() - start) * 1000
    if expected in ('unconfigured', 'null'):
        if data or elapsed >= 250:
            raise ValueError('expected a prompt empty response without an authority observation')
        print('TEST: status unavailable (no fresh authority observation)')
        return
    expected = json.loads(expected)
    sample = json.loads(data)
    if (not expected or elapsed >= 250 or not elapsed < sample['valid_for_ms'] <= api['MAX_VALID_MS']
            or sample['mode'] != expected['mode'] or set(sample) != set(expected)):
        raise ValueError('unverified or late reply')
    seconds = sample['seconds_left']
    if expected['mode'] == 'locked':
        if seconds is not None:
            raise ValueError('unexpected lock countdown')
    elif type(seconds) is not int or not 0 < seconds <= expected['seconds_left'] <= seconds + 1:
        raise ValueError('countdown disagrees with authority')
    print(f'TEST: {sample} ({elapsed:.1f} ms)')


if __name__ == '__main__':
    if sys.argv[1] == '--observe':
        api = runpy.run_path(sys.argv[2])
        print(json.dumps(api['observation'](api['provider'](sys.argv[3]))))
    else:
        check(*sys.argv[1:])
