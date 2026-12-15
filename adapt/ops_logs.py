"""Read journal records as the peer, never as the service."""
from datetime import datetime
import re

from adapt.ops_base import Plan, Refusal
from adapt.ops_data import caller_argv

_UNIT = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,200}\.(service|socket|timer|path|mount|target)')
_DATE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}(?:[ T][0-9]{2}:[0-9]{2}(?::[0-9]{2})?(?:Z|[+-][0-9]{2}:[0-9]{2})?)?')


def _time(text):
    if text in ('today', 'yesterday') or re.fullmatch(r'-[1-9][0-9]{0,5}[hm]', text):
        return True
    if _DATE.fullmatch(text):
        try:
            datetime.fromisoformat(text)
            return True
        except ValueError:
            pass
    return False


_OPTIONS = {
    '--since': _time, '--until': _time,
    '-n': lambda v: re.fullmatch(r'[0-9]{1,6}', v) and 1 <= int(v) <= 100000,
    '--priority': lambda v: len(v) == 1 and v in '01234567',
    '--output': lambda v: v in ('cat', 'short-iso'),
    '--grep': lambda v: 0 < len(v) <= 200 and v.isprintable(),
}


def prepare(ctx, verb, argv, payload):
    kernel = argv[:1] == ['--kernel']
    units, filters = [], {}
    index = int(kernel)
    while index < len(argv) and not argv[index].startswith('-'):
        unit = argv[index]
        if not _UNIT.fullmatch(unit) or unit.startswith(('user@', 'user-', 'session-')):
            raise Refusal('logs accepts system units, not user or session units')
        units.append(unit)
        index += 1
    if payload or (kernel and units) or (not kernel and not 1 <= len(units) <= 8):
        raise Refusal('logs takes one to eight system units, or --kernel')
    while index < len(argv):
        flag = argv[index]
        validate = _OPTIONS.get(flag)
        if (validate is None or flag in filters or index + 1 == len(argv)
                or (kernel and flag in ('--grep', '--output')) or not validate(argv[index + 1])):
            raise Refusal('invalid or repeated journal option; kernel logs report only counts')
        filters[flag] = argv[index + 1]
        index += 2
    options = [f"{'--lines' if key == '-n' else key}={value}" for key, value in filters.items()]

    def execute():
        cmd = [*caller_argv(ctx), '/usr/bin/journalctl', '--quiet', '--no-pager', *options]
        if kernel:
            cmd += ['--output=json', '--output-fields=PRIORITY', '_TRANSPORT=kernel']
        else:
            cmd += [f'_UID={ctx.uid}', *('_SYSTEMD_UNIT=' + unit for unit in units)]
        code, out, _ = ctx.run(cmd, timeout=20)
        if code:
            return code, b'', b'journal unavailable as caller\n'
        if kernel:
            if ctx.cut:
                return 1, b'', b'kernel journal result too large; narrow the time or line limit\n'
            count = out.count(b'\n')
            return 0, f'visible kernel records: {count}\n'.encode(), b''
        return 0, out, b''

    return Plan(['root-reads'], {'units': units, 'kernel': kernel, 'filters': filters},
                ['Read caller-visible journal records'], execute)
