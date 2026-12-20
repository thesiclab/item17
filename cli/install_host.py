"""Stage the pinned public runtime for the existing native installer."""

import json
import os
from pathlib import Path
import shutil
import socket
import stat
import struct
import subprocess
import tempfile
import urllib.request
import uuid

from cli import layout, preflight

REPO = Path(__file__).resolve().parents[1]
GATEWAY_URL = "https://github.com/agentgateway/agentgateway/releases/download/v1.7.0/agentgateway-linux-amd64"
GATEWAY_LIMIT = 128 << 20
STAGE = f"NATIVE_PROFILES = {layout.NATIVE_PROFILES!r}\nLIB_ROOT = {layout.LIB_ROOT!r}\n" + r'''
import hashlib, os, pwd, re, socket, stat, struct, subprocess, sys, tempfile
from pathlib import Path

os.chdir('/')
os.umask(0o077)
mode, uid, profile, *args = sys.argv[1:]
if os.geteuid() != 0 or not int(uid) or os.environ.get('SUDO_UID') != uid or profile not in NATIVE_PROFILES:
    sys.exit('Run through sudo from the Item 17 operating account.')
operator = pwd.getpwuid(int(uid)).pw_name
env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'HOME': '/root', 'LC_ALL': 'C'}
inst = Path(LIB_ROOT) / (profile + '-fw')
entry = 'tools/item17-native'

def trusted(path, directory=False):
    for parent in path.parents:
        st = parent.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o022:
            raise ValueError('Untrusted installed Item 17 directory')
    st = path.lstat()
    if not (stat.S_ISDIR if directory else stat.S_ISREG)(st.st_mode) or st.st_uid or st.st_mode & 0o022:
        raise ValueError('Untrusted installed Item 17 file')

def run_tool(base, tool, argv, fds=()):
    with open('/dev/tty', 'rb', buffering=0) as reader, open('/dev/tty', 'wb', buffering=0) as writer:
        return subprocess.run([str(base / tool), *argv], cwd=base, env=env, stdin=reader,
                              stdout=writer, stderr=writer, pass_fds=fds, umask=0o022).returncode

def run(base, argv, fds=()):
    return run_tool(base, entry, [*argv, '--operator', operator, '--prefix', profile, '--decline-code', '3'], fds)

def receive(source, dst, limit, expect=None):
    size = int.from_bytes(source.read(8), 'big')
    if not 0 < size <= limit:
        raise ValueError('Invalid Item 17 input size')
    h = hashlib.sha256() if expect else None
    while size:
        block = source.read(min(size, 1 << 20))
        if not block:
            raise ValueError('Incomplete Item 17 input')
        if h: h.update(block)
        dst.write(block)
        size -= len(block)
    if h and h.hexdigest() != expect:
        raise ValueError('Item 17 release did not match its pinned SHA-256')

def check_id(value):
    if not re.fullmatch(r'[a-f0-9]{32}', value):
        raise ValueError('Invalid Item 17 undo ID')
    return value

try:
    if mode == 'install':
        version, framework_sha, gateway_sha = args
        with tempfile.TemporaryDirectory(prefix='item17-', dir='/var/lib') as temp:
            base = Path(temp)
            with (base / 'source.tar').open('xb') as tar:
                receive(sys.stdin.buffer, tar, 32 << 20, framework_sha)
            with (base / 'gateway').open('xb') as gateway:
                receive(sys.stdin.buffer, gateway, 128 << 20, gateway_sha)
            subprocess.run(['/usr/bin/tar', '--no-same-owner', '--no-same-permissions', '-xf',
                            str(base / 'source.tar'), '-C', temp], env=env, check=True, umask=0o022)
            sys.exit(run(base / 'framework', ['install', '--gateway', str(base / 'gateway'),
                                             '--release-version', version]))
    trusted(inst / entry)
    owner = Path('/etc') / profile / 'native-owner'
    trusted(owner)
    if owner.read_text().strip() != operator:
        raise ValueError('This host profile belongs to another operating account')
    if mode == 'phone':
        sys.exit(run(inst, ['approve-page', 'setup', *args]))
    if mode == 'door-list':
        sys.exit(subprocess.run([str(inst / entry), 'door', 'list', '--operator', operator, '--prefix', profile],
                                cwd=inst, env=env, stdin=subprocess.DEVNULL).returncode)
    if mode == 'door-remove':
        if not re.fullmatch(r'[a-z][a-z0-9-]{0,30}', args[0]):
            raise ValueError('Invalid door name')
        sys.exit(run(inst, ['door', 'remove', args[0]]))
    if mode == 'door-add':
        with tempfile.TemporaryDirectory(prefix='item17-door-', dir='/run') as temp:
            proposal = Path(temp) / 'door.json'
            with proposal.open('xb') as out:
                receive(sys.stdin.buffer, out, 64 << 10)
            sys.exit(run(inst, ['door', 'add', str(proposal), '--template', args[0]]))
    if mode == 'enroll':
        label, = args
        if not re.fullmatch(r'[a-z0-9-]{1,32}', label):
            raise ValueError('Invalid passkey label')
        tool = 'tools/approve-enroll'
        trusted(inst / tool)
        sys.exit(run_tool(inst, tool, ['--', label]))
    journal = Path(LIB_ROOT) / (profile + '-native-install')
    trusted(journal, directory=True)
    tag, address = args
    check_id(tag)
    check_id(address)
    with socket.socket(socket.AF_UNIX) as peer:
        peer.connect('\0item17-' + address)
        _, peer_uid, _ = struct.unpack('3i', peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if peer_uid != int(uid):
            raise ValueError('Unexpected Item 17 transfer peer')
        if mode == 'undo-read':
            backup = journal / ('secure-' + tag + '.cred')
            trusted(backup)
            subprocess.run(['/usr/bin/systemd-creds', '--quiet', f'--name=item17-undo-{tag}',
                            'decrypt', str(backup), '-'], env=env, check=True,
                           stderr=subprocess.DEVNULL, stdout=peer.fileno())
        elif mode == 'secure':
            # Root never resolves a user path. Sudo never transports the secret bytes.
            with tempfile.TemporaryDirectory(prefix='item17-', dir='/run') as temp, \
                    os.fdopen(os.memfd_create('item17-source-undo'), 'w+b') as original, \
                    os.fdopen(os.memfd_create('item17-migration'), 'w+b') as secret:
                proposal = Path(temp) / 'door.json'
                with peer.makefile('rb') as source, proposal.open('xb') as out:
                    receive(source, out, 64 << 10)
                    receive(source, original, 128 << 10)
                    receive(source, secret, 64 << 10)
                original.seek(0)
                secret.seek(0)
                sys.exit(run(inst, ['door', 'add', str(proposal), '--new-seal', '--secret-fd', str(secret.fileno()),
                                    '--source-undo-fd', str(original.fileno()), '--source-undo-id', tag],
                             (secret.fileno(), original.fileno())))
        else:
            raise ValueError('Unknown Item 17 host operation')
except (OSError, ValueError, subprocess.SubprocessError):
    sys.exit('Item 17 host operation failed; no credential value was displayed.')
'''


def sudo_command(action, args, profile):
    return ["/usr/bin/sudo", "--", "/usr/bin/python3", "-ISB", "-c", STAGE, action, str(os.getuid()), profile, *args]


def stage(action, args, *, profile, payload=()):
    cmd = sudo_command(action, args, profile)
    with subprocess.Popen(cmd, cwd="/", stdin=subprocess.PIPE if payload else subprocess.DEVNULL) as proc:
        try:
            if payload:
                with proc.stdin:
                    for source in payload:
                        if isinstance(source, bytes):
                            proc.stdin.write(len(source).to_bytes(8, "big"))
                            proc.stdin.write(source)
                        else:
                            proc.stdin.write(os.fstat(source.fileno()).st_size.to_bytes(8, "big"))
                            shutil.copyfileobj(source, proc.stdin, 1 << 20)
        except BrokenPipeError:
            pass  # the installer exit is authoritative
        return proc.wait()


def secret_stage(action, tag, *, profile, payload=(), capture=False):
    """Move credential bytes over a UID-checked local socket, outside sudo I/O recording."""
    address = uuid.uuid4().hex
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind("\0item17-" + address)
        listener.listen(1)
        listener.settimeout(0.25)
        with subprocess.Popen(sudo_command(action, [tag, address], profile), cwd="/", stdin=subprocess.DEVNULL) as proc:
            while True:
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    if proc.poll() is not None:
                        return proc.returncode, None
                    continue
                with connection:
                    _, uid, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    if uid != 0:
                        continue
                    if payload:
                        try:
                            for data in payload:
                                connection.sendall(len(data).to_bytes(8, "big"))
                                connection.sendall(data)
                            connection.shutdown(socket.SHUT_WR)
                        except BrokenPipeError:
                            pass  # the installer exit is authoritative
                    output = None
                    if capture:
                        with connection.makefile("rb") as reader:
                            output = reader.read((128 << 10) + 1)
                    return proc.wait(), output


def _download(target, url, limit):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=30) as src:
        if not src.geturl().startswith("https://"):
            raise ValueError("Insecure Item 17 release redirect")
        while block := src.read(min(limit + 1, 1 << 20)):
            limit -= len(block)
            if limit < 0:
                raise ValueError("Item 17 release asset exceeds the size limit")
            target.write(block)
    target.seek(0)


def install(profile):
    path = REPO.parent / "release.json"
    if not path.is_file():
        raise ValueError("Install the CLI from the pinned Item 17 release bootstrap first")
    release = json.loads(path.read_text())
    print("Preparing the pinned Item 17 gateway release.", flush=True)
    fd = os.open(REPO.parent / "item17.tar", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as framework, tempfile.TemporaryFile() as gateway:
        if not stat.S_ISREG(os.fstat(framework.fileno()).st_mode):
            raise ValueError("Item 17 release archive is not a regular file")
        _download(gateway, GATEWAY_URL, GATEWAY_LIMIT)
        return stage("install", [release["version"], release["sha256"], preflight.AGW_SHA256],
                     profile=profile, payload=(framework, gateway))
