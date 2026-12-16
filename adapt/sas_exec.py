# SPDX-License-Identifier: Apache-2.0
"""Sas Mode: a vault value goes only into a command, never to stdout, the conversation or a file.

    item17 vault get --exec NAME <reason> <item> [field] [vault] [--exec NAME <item> [field] [vault] ...] -- <command> [args]

Each further --exec group reads one more value for the same command (a login needs a user and a password);
the reason of the first group covers them all.

During Sas Mode a plain read to stdout is refused (adapt/vault_front.py). With --exec the command runs in
a transient scope of the operator's user manager, <prefix>-sas-run-<uuid>.scope, placed directly under the manager
(systemd-run --user --scope --slice=-.slice) beside the session's own scopes, so it has the session's egress
(app.slice, where a plain --scope lands, is refused by the operator egress lock, install/egress); when the lease
ends, teardown (sasmode/service.py) kills every such scope, so no process started with a value outlives Sas Mode.
Each value reaches the command only as its environment variable NAME, through a pipe to this runner (never on a
command line). The command's stdout and stderr pass through the runner (pipes, or one pty when the runner's own
stdout and stderr are a terminal, so the command sees a terminal as it would without Sas Mode), which writes MASK
wherever any of the values appears, so an echo, a verbose HTTP client or an error message cannot carry one into the
conversation. The runner checks the scope and the granting lease before launching the command.

Not covered, by design of a uid boundary: a command that writes the value to a file (the end-of-lease sweep,
sasmode/sweep.py, looks for it there) or hands it to a process outside its scope (systemd-run, tmux).
"""
import errno
import fcntl
import os
import pty
import re
import selectors
import signal
import subprocess
import sys
import termios
import uuid

if __name__ == '__main__':  # the runner starts as a script under python3 -I: find the framework, not adapt/
    sys.path[0] = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from common.nodump import no_core_dumps  # noqa: E402
from sasmode import runscope, status  # noqa: E402

SYSTEMD_RUN = '/usr/bin/systemd-run'
MASK = b'[Sas value hidden]'
NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,63}\Z')
VALUE_LIMIT = 65536
_F_SETPIPE_SZ = 1031


def refusal(tool):
    return (f'{tool}: in Sas Mode a value goes only into a command, never to stdout: '
            f'{tool} --exec NAME <reason> <item> [field] [vault] [--exec NAME2 <item> [field] [vault] ...] '
            '-- <command> [args] '
            '(the command gets each as $NAME; its output shows them masked)')


def split(argv):
    """-> (first read's arguments, [NAME, ...] or None, [[item, field?, vault?], ...] of the further groups,
    command or None). Raises ValueError for a malformed --exec."""
    if '--exec' not in argv:
        return argv, None, [], None
    at = argv.index('--exec')
    try:
        end = argv.index('--', at + 1)
    except ValueError:
        raise ValueError('--exec needs -- <command>') from None
    command = argv[end + 1:]
    groups = []
    for word in argv[at:end]:
        if word == '--exec':
            groups.append([])
        else:
            groups[-1].append(word)
    names = [group.pop(0) if group else '' for group in groups]
    if not command or len(set(names)) != len(names) or any(NAME.fullmatch(n) is None for n in names):
        raise ValueError('invalid --exec')
    return argv[:at] + groups[0], names, groups[1:], command


def launch(pairs, command, *, lease, systemd_run=SYSTEMD_RUN, runner=None):
    """pairs: [(NAME, value), ...]. Replace this process with the command in a new Sas run scope; never returns."""
    values = [value.rstrip(b'\n') for _, value in pairs]
    payload = b'\0'.join(values)
    if not all(values) or payload.count(b'\0') != len(values) - 1 or len(payload) > VALUE_LIMIT:
        raise ValueError('a value cannot go into an environment variable')
    unit = f'{runscope.scope_prefix()}{uuid.uuid4()}.scope'
    read, write = os.pipe()
    try:
        try:
            fcntl.fcntl(write, _F_SETPIPE_SZ, 2 * VALUE_LIMIT)
        except OSError:
            pass  # the default 64 KiB pipe still holds VALUE_LIMIT
        view = memoryview(payload)
        while view:
            view = view[os.write(write, view):]
    finally:
        os.close(write)
    os.set_inheritable(read, True)
    os.execv(systemd_run, [systemd_run, '--user', '--scope', '--quiet', '--collect', '--slice=-.slice',
                           f'--unit={unit}', '--',
                           sys.executable, '-IB', runner or os.path.abspath(__file__),
                           str(read), ','.join(name for name, _ in pairs), unit, '--',
                           str(lease.generation), lease.boot_id, *command])


def scrub(buffer, values, hidden=b'', final=False):
    """-> (bytes safe to write now, bytes held back because they may start a value, which held bytes are part of
    a value already). Every byte inside any occurrence of any value is masked, so overlapping values
    (a password that contains the user name) show nothing of either."""
    marks = bytearray(hidden.ljust(len(buffer), b'\0'))
    for value in values:
        at = buffer.find(value)
        while at >= 0:
            marks[at:at + len(value)] = b'\1' * len(value)
            at = buffer.find(value, at + 1)
    keep = 0 if final else next((k for k in range(min(max(map(len, values)) - 1, len(buffer)), 0, -1)
                                 if any(v.startswith(buffer[-k:]) for v in values)), 0)
    cut = len(buffer) - keep
    out, pos = [], 0
    for run in re.finditer(rb'\x01+', bytes(marks[:cut])):
        out += (buffer[pos:run.start()], MASK)
        pos = run.end()
    out.append(buffer[pos:cut])
    return b''.join(out), buffer[cut:], bytes(marks[cut:])


def _write(fd, data, broken):
    if fd in broken:
        return
    view = memoryview(data)
    try:
        while view:
            view = view[os.write(fd, view):]
    except BrokenPipeError:
        broken.add(fd)


def relay(sources, values):
    """sources: {pipe fd: destination fd}. Copy until every pipe ends, masking the values."""
    held = {fd: (b'', b'') for fd in sources}
    broken = set()
    with selectors.DefaultSelector() as selector:
        for fd in sources:
            selector.register(fd, selectors.EVENT_READ)
        while selector.get_map():
            for key, _ in selector.select():
                try:
                    chunk = os.read(key.fd, 65536)
                except OSError as exc:  # a pty master reads EIO once every slave end is closed: its end
                    if exc.errno != errno.EIO:
                        raise
                    chunk = b''
                buffer, hidden = held.pop(key.fd)
                if not chunk:
                    selector.unregister(key.fd)
                    _write(sources[key.fd], scrub(buffer, values, hidden, final=True)[0], broken)
                    continue
                out, *held[key.fd] = scrub(buffer + chunk, values, hidden)
                _write(sources[key.fd], out, broken)


def in_scope(unit, cgroup_file='/proc/self/cgroup'):
    with open(cgroup_file, encoding='ascii') as f:
        lines = [line[3:].rstrip('\n') for line in f if line.startswith('0::')]
    return len(lines) == 1 and lines[0].rsplit('/', 1)[-1] == unit


def _on_terminal(command, env, values):
    """Run from a terminal, the command sees one: stdout and stderr share a new pty (stdin stays the terminal),
    and the runner relays the pty through the same filter to its own stdout. Output processing is off on the pty
    so a value passes as its own bytes; a command that turns it back on gets its CR LF form masked too."""
    master, slave = pty.openpty()
    try:
        attrs = termios.tcgetattr(slave)
        attrs[1] &= ~termios.OPOST
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, fcntl.ioctl(1, termios.TIOCGWINSZ, b'\0' * 8))
        except OSError:
            pass  # no size to copy: the pty keeps its default
        child = subprocess.Popen(command, env=env, stdout=slave, stderr=slave)
    except OSError:
        os.close(master)
        raise
    finally:
        os.close(slave)
    return child, {master: 1}, values + [v.replace(b'\n', b'\r\n') for v in values if b'\n' in v]


def run(argv):
    """Run inside the registered scope, with the generation and boot ID of the granting lease."""
    fd, names, unit, dash, *command = argv
    fd = int(fd)
    names = names.split(',')
    if (dash != '--' or len(command) < 3 or len(set(names)) != len(names)
            or any(NAME.fullmatch(n) is None for n in names) or not runscope.scope_name(unit)
            or not in_scope(unit)):
        os.close(fd)
        print('sas-exec: not inside its Sas run scope; nothing was run', file=sys.stderr)
        return 125
    no_core_dumps()
    with os.fdopen(fd, 'rb') as pipe:
        payload = pipe.read(VALUE_LIMIT + 1)
    values = payload.split(b'\0')
    if len(payload) > VALUE_LIMIT or len(values) != len(names) or not all(values):
        print('sas-exec: no usable value; nothing was run', file=sys.stderr)
        return 125
    # Off clears status before walking scopes. Checking after registration means teardown either sees
    # this scope, or the runner sees the cleared lease. A new lease cannot authorize an old value.
    generation, boot_id, *command = command
    lease = status.read_status()
    if (lease is None or lease.mode != 'sas' or (str(lease.generation), lease.boot_id) != (generation, boot_id)):
        print('sas-exec: granting Sas lease ended; nothing was run', file=sys.stderr)
        return 125
    env = dict(os.environb)
    env.update((name.encode('ascii'), value) for name, value in zip(names, values))
    try:
        if os.isatty(1) and os.isatty(2):
            child, sources, values = _on_terminal(command, env, values)
        else:
            child = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            sources = {child.stdout.fileno(): 1, child.stderr.fileno(): 2}
    except OSError as exc:
        print(f'sas-exec: cannot run {command[0]}: {exc.strerror}', file=sys.stderr)
        return 127
    del env
    # Ctrl-C reaches the whole foreground group; keep relaying until the command ends.
    signal.signal(signal.SIGINT, lambda *_: None)
    signal.signal(signal.SIGTERM, lambda *_: child.send_signal(signal.SIGTERM))
    relay(sources, values)
    code = child.wait()
    return 128 - code if code < 0 else code


if __name__ == '__main__':
    raise SystemExit(run(sys.argv[1:]))
