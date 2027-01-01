"""Stage the pinned public runtime for the existing native installer."""

import json
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import tempfile
import threading
import urllib.request
import uuid

from cli import layout, preflight

REPO = Path(__file__).resolve().parents[1]
GATEWAY_URL = "https://github.com/agentgateway/agentgateway/releases/download/v1.7.0/agentgateway-linux-amd64"
GATEWAY_LIMIT = 128 << 20
STAGE = f"NATIVE_PROFILES = {layout.NATIVE_PROFILES!r}\nNAME = {layout.NAME!r}\nLIB_ROOT = {layout.LIB_ROOT!r}\n" + r'''
import hashlib, os, pwd, re, signal, socket, stat, struct, subprocess, sys, tempfile
from pathlib import Path

os.chdir('/')
os.umask(0o077)
mode, uid, profile, io, *args = sys.argv[1:]
caller = os.environ.get('SUDO_UID', os.environ.get('PKEXEC_UID'))
if os.geteuid() != 0 or not int(uid) or caller != uid or io not in ('tty', 'pipe'):
    sys.exit('Run through sudo or pkexec from the Item 17 operating account.')
# An own name is only for an install that exists: every mode below but install proves that from root-owned files.
if not re.fullmatch(NAME, profile) or (mode == 'install' and profile not in NATIVE_PROFILES):
    sys.exit('This is not the name of an Item 17 install.')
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

def relay(argv, **kw):
    # The setup page already showed the plan; the system password window was the confirmation. The tool runs in its
    # own session and root relays its lines, so a closed page or terminal never interrupts an install or its rollback.
    proc = subprocess.Popen(argv, env={**env, 'ITEM17_CONFIRMED': '1'}, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True, umask=0o022, **kw)
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    reader = True
    for line in proc.stdout:
        if reader:
            try:
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
            except OSError:
                reader = False  # nobody is reading any more; finish the job anyway
    return proc.wait()

def run_tool(base, tool, argv, fds=()):
    if io == 'pipe':
        return relay([str(base / tool), *argv], cwd=base, pass_fds=fds)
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

def connect(address):
    check_id(address)
    peer = socket.socket(socket.AF_UNIX)
    peer.connect('\0item17-' + address)
    _, peer_uid, _ = struct.unpack('3i', peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if peer_uid != int(uid):
        raise ValueError('Unexpected Item 17 transfer peer')
    return peer

try:
    if mode == 'install':
        version, framework_sha, gateway_sha, address = args
        # The release arrives over the socket so stdin stays the terminal for the install plan prompt.
        with tempfile.TemporaryDirectory(prefix='item17-', dir='/var/lib') as temp, connect(address) as peer, \
                peer.makefile('rb') as source:
            base = Path(temp)
            with (base / 'source.tar').open('xb') as tar:
                receive(source, tar, 32 << 20, framework_sha)
            with (base / 'gateway').open('xb') as gateway:
                receive(source, gateway, 128 << 20, gateway_sha)
            subprocess.run(['/usr/bin/tar', '--no-same-owner', '--no-same-permissions', '-xf',
                            str(base / 'source.tar'), '-C', temp], env=env, check=True, umask=0o022)
            sys.exit(run(base / 'framework', ['install', '--gateway', str(base / 'gateway'),
                                             '--release-version', version]))
    if mode == 'rollback':
        # Undo a host install that stopped partway, with the undo it saved before changing anything.
        journal = Path(LIB_ROOT) / (profile + '-native-install')
        trusted(journal, directory=True)
        trusted(journal / 'current')
        owner, name = (journal / 'current').read_text().splitlines()[:2]
        if owner != operator or not re.fullmatch(r'undo-native-install-[0-9T]+\.sh', name):
            raise ValueError('Invalid Item 17 install record')
        trusted(journal / name)
        env['ITEM17_ROLLBACK'] = '1'
        sys.exit(relay(['/usr/bin/bash', str(journal / name), '--yes'], cwd='/'))
    trusted(inst / entry)
    owner = Path('/etc') / profile / 'native-owner'
    trusted(owner)
    if owner.read_text().strip() != operator:
        raise ValueError('This host profile belongs to another operating account')
    if mode == 'phone':
        sys.exit(run(inst, ['approve-page', 'setup', *args]))
    if mode == 'refresh':
        version, framework_sha, address = args
        with tempfile.TemporaryDirectory(prefix='item17-', dir='/var/lib') as temp, connect(address) as peer, \
                peer.makefile('rb') as source:
            base = Path(temp)
            with (base / 'source.tar').open('xb') as tar:
                receive(source, tar, 32 << 20, framework_sha)
            subprocess.run(['/usr/bin/tar', '--no-same-owner', '--no-same-permissions', '-xf',
                            str(base / 'source.tar'), '-C', temp], env=env, check=True, umask=0o022)
            sys.exit(run(base / 'framework', ['refresh', '--release-version', version]))
    if mode == 'door-list':
        sys.exit(subprocess.run([str(inst / entry), 'door', 'list', '--operator', operator, '--prefix', profile],
                                cwd=inst, env=env, stdin=subprocess.DEVNULL).returncode)
    if mode == 'door-remove':
        if not re.fullmatch(r'[a-z][a-z0-9-]{0,30}', args[0]):
            raise ValueError('Invalid door name')
        sys.exit(run(inst, ['door', 'remove', args[0]]))
    if mode == 'door-add':
        template, address = args
        with tempfile.TemporaryDirectory(prefix='item17-door-', dir='/run') as temp, connect(address) as peer, \
                peer.makefile('rb') as source:
            proposal = Path(temp) / 'door.json'
            with proposal.open('xb') as out:
                receive(source, out, 64 << 10)
            sys.exit(run(inst, ['door', 'add', str(proposal), '--template', template]))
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
    with connect(address) as peer:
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


PKEXEC = "/usr/bin/pkexec"


def root_command(action, args, profile, page=False, window=()):
    # The setup page asks for admin rights in the system password window (`window` is its pkexec command) and sends
    # the stage on stdin, so that window shows a short command. The terminal keeps sudo.
    if page and window:
        return [*window, "/usr/bin/python3", "-ISB", "-", action, str(os.getuid()), profile, "pipe", *args]
    return ["/usr/bin/sudo", "--", "/usr/bin/python3", "-ISB", "-c", STAGE, action, str(os.getuid()), profile,
            "pipe" if page else "tty", *args]


def _start(action, args, profile, output, admin):
    """Start the root stage. With `output`, root's lines go to that callable instead of the terminal.

    `admin` is called right before the password is asked and returns the password window's command, or ()."""
    if output is None:
        # stdin stays the terminal: with sudo's default use_pty, any other stdin makes root-side /dev/tty prompts fail.
        return subprocess.Popen(root_command(action, args, profile), cwd="/"), None
    window = admin() if admin else ()
    output("Waiting for the system password window." if window else "Waiting for your password in the terminal.")
    command = root_command(action, args, profile, page=True, window=window)
    piped = "-" in command
    proc = subprocess.Popen(command, cwd="/", stdin=subprocess.PIPE if piped else subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if piped:
        with proc.stdin:
            try:
                proc.stdin.write(STAGE.encode())
            except BrokenPipeError:
                pass  # the password window was closed; the exit status says so
    relay = threading.Thread(target=lambda: [output(line.decode(errors="replace").rstrip()) for line in proc.stdout],
                             daemon=True)
    relay.start()
    return proc, relay


def _finish(proc, relay):
    rc = proc.wait()
    if relay:
        relay.join()
    return rc


def stage(action, args, *, profile, output=None, admin=None):
    proc, relay = _start(action, args, profile, output, admin)
    with proc:
        return _finish(proc, relay)


def secret_stage(action, args, *, profile, payload=(), capture=False, output=None, admin=None):
    """Move bytes (or whole files) over a UID-checked local socket, outside sudo I/O and the terminal."""
    address = uuid.uuid4().hex
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind("\0item17-" + address)
        listener.listen(1)
        listener.settimeout(0.25)
        proc, relay = _start(action, [*args, address], profile, output, admin)
        with proc:
            while True:
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    if proc.poll() is not None:
                        return _finish(proc, relay), None
                    continue
                with connection:
                    _, uid, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    if uid != 0:
                        continue
                    if payload:
                        try:
                            for data in payload:
                                if isinstance(data, bytes):
                                    connection.sendall(len(data).to_bytes(8, "big"))
                                    connection.sendall(data)
                                else:
                                    connection.sendall(os.fstat(data.fileno()).st_size.to_bytes(8, "big"))
                                    connection.sendfile(data)
                            connection.shutdown(socket.SHUT_WR)
                        except BrokenPipeError:
                            pass  # the installer exit is authoritative
                    output_bytes = None
                    if capture:
                        with connection.makefile("rb") as reader:
                            output_bytes = reader.read((128 << 10) + 1)
                    return _finish(proc, relay), output_bytes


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


def release():
    path = REPO.parent / "release.json"
    if not path.is_file():
        raise ValueError("Install the CLI from the pinned Item 17 release bootstrap first")
    return json.loads(path.read_text())


def refresh(profile, output=None, admin=None):
    """Replace the installed host software with this CLI's release; doors and keys stay."""
    info = release()
    fd = os.open(REPO.parent / "item17.tar", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as framework:
        if not stat.S_ISREG(os.fstat(framework.fileno()).st_mode):
            raise ValueError("Item 17 release archive is not a regular file")
        rc, _ = secret_stage("refresh", [info["version"], info["sha256"]], profile=profile, payload=(framework,),
                             output=output, admin=admin)
        return rc


def install(profile, output=None, admin=None):
    release_info = release()
    (output or (lambda text: print(text, flush=True)))("Preparing the pinned Item 17 gateway release.")
    fd = os.open(REPO.parent / "item17.tar", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as framework, tempfile.TemporaryFile() as gateway:
        if not stat.S_ISREG(os.fstat(framework.fileno()).st_mode):
            raise ValueError("Item 17 release archive is not a regular file")
        _download(gateway, GATEWAY_URL, GATEWAY_LIMIT)
        rc, _ = secret_stage("install", [release_info["version"], release_info["sha256"], preflight.AGW_SHA256],
                             profile=profile, payload=(framework, gateway), output=output, admin=admin)
        return rc
