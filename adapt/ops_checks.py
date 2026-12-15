"""Run named read-only framework diagnostics without disclosing their output."""
from adapt.ops_base import Plan, Refusal
from common import paths

# Preserve the nightly check's exit status without delivering any alert.
_NIGHTLY = ('-c', 'import sys; sys.path.insert(0, sys.argv[1]); '
            'from install.nightly_check import run; '
            'raise SystemExit(run(send=lambda _: {"delivered": False}))')
CHECKS = {
    'newjob': ('manifest/newjob.py', '--check'),
    'backup-coverage': ('backup/coverage.py', '--root', '/'),
    'operator-units': ('install/operator_units.py', 'check'),
    'nightly-dry': _NIGHTLY,
    'item16': ('install/item16_check.py',),
}


def prepare(ctx, verb, argv, payload):
    if payload or len(argv) != 1 or argv[0] not in CHECKS:
        raise Refusal('fw-check: choose one installed check: ' + ', '.join(CHECKS))
    name = argv[0]
    target, *args = CHECKS[name]
    site_paths = paths.table(ctx.site)
    lib = site_paths['FW_LIB']
    cmd = [site_paths['PY'], '-I', '-B']
    cmd += [target, *args, lib] if target == '-c' else [f'{lib}/{target}', *args]

    def execute():
        code, _, _ = ctx.run(cmd, timeout=120)
        return code, f"{name}: {'findings or unavailable' if code else 'clean'}\n".encode(), b''

    return Plan(['root-framework-tools'], {'check': name}, [f'Run framework check: {name}'], execute)
