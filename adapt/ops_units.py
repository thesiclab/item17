"""Control installed class units and explicit framework unit/operation pairs."""
import os
import re
import stat

from adapt.ops_base import Plan, Refusal
from adapt.ops_credentials import class_units, load_manifest
from common import config, paths
from manifest import schema

_FRAMEWORK_SERVICES = ('adapt', 'agw', 'fetch', 'gate', 'mint')
_JOB_OPS = ('start', 'stop', 'restart', 'reset-failed')
_FW_OPS = ('restart', 'reset-failed', 'stop', 'disable')
_SYSTEM = '/etc/systemd/system/'


def _manifest_units(ctx, unit):
    base = ctx.site.prefix + '-job-'
    if (not unit.startswith(base) or not re.fullmatch(r'[a-z][a-z0-9-]{1,80}\.(service|timer|path)', unit[len(base):])
            or unit.endswith('-shell.service')):
        raise Refusal('use a unit generated from an installed class, not a shell unit')
    try:
        directory = ctx.open(paths.table(ctx.site)['MANIFEST_DIR'], os.O_RDONLY | os.O_DIRECTORY, trusted_parents=True)
    except FileNotFoundError:
        raise Refusal('no installed class manifests', 77) from None
    ds = os.fstat(directory)
    if ds.st_uid != ctx.owner or ds.st_mode & 0o022:
        raise Refusal('use a trusted manifest directory', 77)
    stem = unit[len(base):].rsplit('.', 1)[0]
    found = []
    candidates = {name.removesuffix('.toml') for name in os.listdir(directory)}
    for cls in sorted(candidates):
        if not (schema.CLASS_RE.fullmatch(cls) and (stem == cls or stem.startswith(cls + '-'))):
            continue
        manifest = load_manifest(ctx, cls)
        with config.using(ctx.site):
            if unit in class_units(manifest):
                found.append(manifest)
    if len(found) != 1 or not found[0].enabled:
        raise Refusal('use a unit from exactly one enabled installed class manifest', 77)
    return found[0]


def _unit_file(ctx, unit):
    path = _SYSTEM + unit
    try:
        fd = ctx.open(path, os.O_PATH, trusted_parents=True)
    except FileNotFoundError:
        raise Refusal('the requested unit is not installed', 77) from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != ctx.owner or st.st_mode & 0o022 or st.st_nlink != 1:
        raise Refusal('use the trusted installed unit file', 77)
    return {'path': path, 'device': st.st_dev, 'inode': st.st_ino, 'ctime_ns': st.st_ctime_ns}


def prepare(ctx, verb, argv, payload):
    if payload or len(argv) != 2:
        raise Refusal(f'{verb} takes an operation and an exact unit name')
    operation, unit = argv
    if verb == 'job' and operation in _JOB_OPS:
        def recheck():
            m = _manifest_units(ctx, unit)
            if m.user in ctx.protected_users:
                raise Refusal('units for protected accounts are operator-only', 77)
            return {'class': m.job_class, 'uid': m.uid, 'oversight': m.read_everything, **_unit_file(ctx, unit)}

        identity = recheck()
        rows = ['root-job-unit-control']
        if operation == 'stop' and identity['oversight']:
            rows.append('root-oversight-change')
    elif verb == 'fw-service' and operation in _FW_OPS:
        unit_suffix = unit.removeprefix(f'{ctx.site.prefix}-').removesuffix('.service')
        if unit_suffix not in _FRAMEWORK_SERVICES or unit != f'{ctx.site.prefix}-{unit_suffix}.service':
            raise Refusal('not a controllable framework service; submit a reviewed bundle', 77)

        def recheck():
            return _unit_file(ctx, unit)

        identity = recheck()
        rows = ['root-fw-service-stop' if operation in ('stop', 'disable') else 'root-fw-service-restart']
    elif verb == 'unit-enable':
        if (unit, operation) != (f'{ctx.site.prefix}-approve-touch.service', 'restart'):
            raise Refusal('not a reviewed unit and operation pair; submit a reviewed bundle', 77)

        def recheck():
            return _unit_file(ctx, unit)

        identity = recheck()
        rows = ['root-unit-enable', 'root-oversight-change']
    else:
        raise Refusal('operation not allowed for this unit class')

    def execute():
        if recheck() != identity:
            return 1, b'', b'unit changed; ask again\n'
        if verb == 'unit-enable':
            code, _, _ = ctx.run(['/usr/bin/systemctl', 'daemon-reload'], timeout=30)
            if code:
                return code, b'', b'could not reload system units\n'
            code, out, _ = ctx.run(['/usr/bin/systemctl', 'show', '--all', '--property=FragmentPath,DropInPaths', unit],
                                   timeout=15)
            expected = {f"FragmentPath={identity['path']}".encode(), b'DropInPaths='}
            if code or ctx.cut or set(out.splitlines()) != expected or recheck() != identity:
                return 1, b'', b'unit fragment or drop-ins differ from the reviewed pair\n'
        else:
            code, out, _ = ctx.run(['/usr/bin/systemctl', 'show', '--value', '--property=FragmentPath', unit],
                                   timeout=15)
            if code or ctx.cut or out.rstrip(b'\n') != identity['path'].encode():
                return 1, b'', b'unit fragment differs from the installed unit\n'
        code, _, _ = ctx.run(['/usr/bin/systemctl', operation, unit], timeout=60)
        return (code, b'', b'unit operation failed\n') if code else (0, b'ok\n', b'')

    return Plan(rows, {'unit': unit, 'operation': operation, **identity},
                [f'{operation} {unit}'], execute, house_lock=True)
