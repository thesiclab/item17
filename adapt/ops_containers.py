"""Read three fixed Docker metadata endpoints and return only selected fields."""
import http.client
import json
import re
import socket

from adapt.ops_access import normalized, private_roots, under
from adapt.ops_base import Plan, Refusal

MAX_RESPONSE = 4 << 20
_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}')
_ID = re.compile(r'(?:sha256:)?[0-9a-f]{12,64}')
_ENV = re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,127}')


def fetch(socket_path, endpoint):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(10)
        sock.connect(socket_path)
        conn = http.client.HTTPConnection('localhost')
        conn.sock = sock
        try:
            conn.request('GET', endpoint, headers={'Connection': 'close'})
            response = conn.getresponse()
            if response.status != 200:
                raise ValueError('Docker read failed')
            blob = response.read(MAX_RESPONSE + 1)
            if len(blob) > MAX_RESPONSE:
                raise ValueError('Docker response too large')
            return json.loads(blob)
        finally:
            conn.close()


def _name(value):
    value = value.removeprefix('/')
    return value if _NAME.fullmatch(value) else None


def _id(value):
    if not _ID.fullmatch(value):
        raise ValueError('invalid identifier')
    return value


def _binds(values, hidden):
    for value in values:
        if not isinstance(value, str) or len(value) > 512 or not value.isprintable():
            continue
        source, _, rest = value.partition(':')
        destination, _, mode = rest.partition(':')
        if (not normalized(source) or not normalized(destination)
                or any(under(source, root) for root in hidden)
                or any(under(destination, root) for root in hidden)):
            continue
        yield f'{source}:{destination}' + (f':{mode}' if mode in ('ro', 'rw') else '')


def _inspect(data, hidden):
    env = []
    for assignment in data['Config'].get('Env') or ():
        key, eq, _ = assignment.partition('=')
        if eq and _ENV.fullmatch(key):
            env.append(key)
    return {
        'id': _id(data['Id']), 'image': _id(data['Image']), 'name': _name(data['Name']),
        'running': data['State'].get('Running') is True, 'env_names': env,
        'binds': list(_binds(data['HostConfig'].get('Binds') or (), hidden)),
    }


def prepare(ctx, verb, argv, payload):
    if not payload and argv == ['images']:
        endpoint = '/images/json'
    elif not payload and argv in (['ps'], ['ps', '--all']):
        endpoint = '/containers/json' + ('?all=1' if len(argv) == 2 else '')
    elif not payload and len(argv) == 2 and argv[0] == 'inspect' and _NAME.fullmatch(argv[1]):
        endpoint = f'/containers/{argv[1]}/json'
    else:
        raise Refusal('containers ps [--all], images, or inspect <name|id>')
    operation = argv[0]

    def execute():
        try:
            data = fetch(ctx.path('/run/docker.sock'), endpoint)
            if operation == 'inspect':
                result = _inspect(data, private_roots(ctx))
            elif operation == 'images':
                result = [{'id': _id(item['Id']), 'size': item['Size']} for item in data
                          if type(item['Size']) is int and item['Size'] >= 0]
            else:
                result = [{'id': _id(item['Id']), 'names': [_name(n) for n in item['Names']],
                           'running': item['State'] == 'running'} for item in data]
            return 0, json.dumps(result, sort_keys=True).encode() + b'\n', b''
        except (OSError, http.client.HTTPException, KeyError, TypeError, ValueError, AttributeError, RecursionError):
            return 1, b'', b'container metadata unavailable\n'

    return Plan(['root-docker-read'], {'endpoint': endpoint}, ['Read structured container metadata'], execute)
