"""Fixed checks run as an identified non-root job account."""
from adapt.ops_base import Plan, Refusal
from adapt.ops_credentials import load_manifest
from adapt.ops_settings import target


def demote(uid, gid, *, groups=False):
    return ['/usr/bin/setpriv', f'--reuid={uid}', f'--regid={gid}',
            '--init-groups' if groups else '--clear-groups', '--no-new-privs', '--']


def prepare(ctx, verb, argv, payload):
    if verb == 'access-probe':
        from adapt.ops_access import prepare as access_probe
        return access_probe(ctx, verb, argv, payload)
    if payload or verb != 'job-exec' or len(argv) != 2 or argv[1] != 'identity':
        raise Refusal('job-exec <installed class> identity')
    cls = argv[0]
    manifest = load_manifest(ctx, cls)
    name = manifest.user
    uid, gid = target(ctx, name)
    if uid != manifest.uid or gid != manifest.uid:
        raise Refusal('the job account must match its installed manifest', 77)

    def execute():
        if load_manifest(ctx, cls).uid != uid or target(ctx, name) != (uid, gid):
            return 1, b'', b'job identity changed; ask again\n'
        code, out, _ = ctx.run([*demote(uid, gid), '/usr/bin/id', '-u'], timeout=10)
        if code or out != f'{uid}\n'.encode():
            return code or 1, b'', b'job identity check failed\n'
        return 0, out, b''

    return Plan(['root-act-as-other-users'], {'class': cls, 'check': 'identity', 'uid': uid, 'gid': gid},
                [f'Check identity of {name} (uid {uid})'], execute)
