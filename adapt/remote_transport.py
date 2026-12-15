"""Configuration and fixed transports for the remote and upgrade services."""
from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

from common import approve_canon as canon, approve_verify

HOST = re.compile(r'[a-z0-9][a-z0-9-]{0,30}')
NAME = re.compile(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?')
NS = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
USER = re.compile(r'[a-z_][a-z0-9_-]{0,31}')
SHA256 = re.compile(r'[a-f0-9]{64}')
SYSTEMCTL = ('start', 'stop', 'restart', 'reload')
DOCKER = ('start', 'stop', 'restart', 'pause', 'unpause', 'kill', 'pull')
COMPOSE = ('up', 'restart', 'stop', 'start', 'pull')
HOST_OPS = ('systemctl', 'docker', 'compose', 'reboot')


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def word(value, pattern):
    return isinstance(value, str) and not value.startswith('-') and '..' not in value and bool(pattern.fullmatch(value))


def keys(obj, expected, reason):
    require(isinstance(obj, dict) and obj.keys() == set(expected.split()), reason)


def strings(values, test, reason, limit=64):
    require(isinstance(values, list) and len(values) <= limit and all(test(v) for v in values)
            and len(values) == len(set(values)), reason)


def absolute(value):
    return (isinstance(value, str) and re.fullmatch(r'/[A-Za-z0-9_./-]{1,250}', value) is not None
            and all(p not in ('', '.', '..') for p in value.split('/')[1:]))


def endpoint(obj):
    address = obj['address']
    require(isinstance(address, str) and '%' not in address, 'address')
    ip = ipaddress.ip_address(address)
    require(not (ip.is_unspecified or ip.is_multicast or ip.is_link_local), 'address')
    require(type(obj['port']) is int and 1 <= obj['port'] <= 65535, 'port')
    require(word(obj['user'], USER), 'user')
    return ip, obj['port']


def trusted(path, owner=0, *, directory=False):
    """Check immutable installation paths, including their parents. Never follow a symlink."""
    require(absolute(path), 'install_path')
    path = Path(path)
    for item in (path, *path.parents):
        st = item.lstat()
        is_dir = directory or item != path
        require(st.st_uid == owner and not st.st_mode & 0o022
                and (stat.S_ISDIR(st.st_mode) if is_dir else stat.S_ISREG(st.st_mode)), 'untrusted_install_path')
    return path


def read_config(path, *, owner=0, canonical=False):
    data = approve_verify.read_checked(str(path), owner, 64 * 1024)
    return (canon.parse_canonical if canonical else canon.parse)(data)


def validate_config(c):
    keys(c, 'v hosts known_hosts kubernetes', 'config_keys')
    require(type(c['v']) is int and c['v'] == 1, 'config_version')
    require(absolute(c['known_hosts']), 'known_hosts')
    hosts = c['hosts']
    require(isinstance(hosts, dict) and len(hosts) <= 32, 'hosts')
    endpoints = set()
    for name, h in hosts.items():
        require(word(name, HOST), 'host')
        keys(h, 'address port user allow protected_containers stacks node control_plane', 'host_keys')
        ep = endpoint(h)
        require(ep not in endpoints, 'duplicate_endpoint')
        endpoints.add(ep)
        strings(h['allow'], lambda v: v in HOST_OPS, 'host_allow')
        strings(h['protected_containers'], lambda v: word(v, NAME), 'protected_containers')
        require(h['node'] is None or word(h['node'], NAME), 'node')
        require(type(h['control_plane']) is bool and (not h['control_plane'] or h['node']), 'control_plane')
        stacks = h['stacks']
        require(isinstance(stacks, dict) and len(stacks) <= 64, 'stacks')
        for name, stack in stacks.items():
            require(word(name, HOST), 'stack')
            keys(stack, 'project file ops', 'stack_keys')
            require(word(stack['project'], NAME) and absolute(stack['file']), 'stack_location')
            strings(stack['ops'], lambda v: v in COMPOSE, 'stack_ops')
    k = c['kubernetes']
    require(k is not None or all(h['node'] is None for h in hosts.values()), 'node_without_cluster')
    if k is None:
        return c
    keys(k, 'server ca_path kubectl pod_restart_namespaces scale_namespaces apply_namespaces '
            'protected_namespaces protected_workloads scale_max apply_repository', 'kube_keys')
    require(isinstance(k['server'], str) and k['server'].isascii(), 'kube_server')
    server = urlsplit(k['server'])
    require(server.scheme == 'https' and server.hostname is not None and server.username is None
            and not (server.path or server.query or server.fragment) and server.port != 0, 'kube_server')
    # A literal address avoids adding a resolver exception to the service's egress fence.
    require('%' not in server.hostname, 'kube_server')
    ip = ipaddress.ip_address(server.hostname)
    require(not (ip.is_unspecified or ip.is_multicast or ip.is_link_local), 'kube_server')
    require(absolute(k['ca_path']), 'ca_path')
    keys(k['kubectl'], 'path sha256', 'kubectl_keys')
    require(absolute(k['kubectl']['path']) and word(k['kubectl']['sha256'], SHA256), 'kubectl_pin')
    for field in ('protected_namespaces', 'pod_restart_namespaces', 'scale_namespaces', 'apply_namespaces'):
        strings(k[field], lambda v: word(v, NS), field)
        if field != 'protected_namespaces':
            require(not set(k[field]).intersection(k['protected_namespaces']), 'protected_namespace')
    strings(k['protected_workloads'], lambda v: word(v, NAME), 'protected_workloads')
    require(type(k['scale_max']) is int and 0 <= k['scale_max'] <= 10, 'scale_max')
    repo = k['apply_repository']
    if not k['apply_namespaces']:
        require(repo is None, 'apply_repository')
    else:
        keys(repo, 'url branch manifests_dir mirror deploy_key', 'apply_repository')
        require(word(repo['url'], re.compile(r'(?:https|ssh)://[A-Za-z0-9@._:/-]{1,220}')), 'repository_url')
        require(word(repo['branch'], re.compile(r'[A-Za-z0-9][A-Za-z0-9._/-]{0,127}'))
                and all(word(p, re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]*')) and not p.endswith(('.', '.lock'))
                        for p in repo['branch'].split('/')), 'repository_branch')
        require(relative(repo['manifests_dir']), 'manifests_dir')
        require(absolute(repo['mirror']), 'mirror')
        require(word(repo['deploy_key'], re.compile(r'[a-z0-9][a-z0-9_.-]{0,62}')), 'deploy_key')
    return c


def relative(path):
    return word(path, re.compile(r'[A-Za-z0-9][A-Za-z0-9_./-]{0,250}')) and all(
        word(p, re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]*')) for p in path.split('/'))


def load_config(path, *, owner=0):
    return validate_config(read_config(path, owner=owner, canonical=True))


def save(path, obj):
    """Persist a private record and its rename before any dispatch can happen."""
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        try:
            f.write(canon.canonical(obj))
            f.flush()
            os.fsync(f.fileno())
            os.replace(f.name, path)
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            Path(f.name).unlink(missing_ok=True)


def receive(conn, limit, timeout):
    deadline = time.monotonic() + timeout
    data = bytearray()
    while len(data) < limit:
        remain = deadline - time.monotonic()
        require(remain > 0, 'timeout')
        conn.settimeout(remain)
        chunk = conn.recv(min(16384, limit - len(data)))
        if not chunk:
            break
        data.extend(chunk)
        if b'\n' in chunk:
            require(data.endswith(b'\n') and data.count(b'\n') == 1, 'bad_frame')
            return canon.parse_canonical(bytes(data[:-1]))
    raise ValueError('bad_frame')


def ssh_args(host, known_hosts, identity, command):
    return ['/usr/bin/ssh', '-F', '/dev/null', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
            '-o', 'IdentityAgent=none', '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', f'UserKnownHostsFile={known_hosts}', '-o', 'ConnectTimeout=10', '-o', 'ConnectionAttempts=1',
            '-o', 'ForwardAgent=no', '-o', 'ClearAllForwardings=yes', '-T', '-i', str(identity),
            '-p', str(host['port']), '-l', host['user'], '--', host['address'], command]


class Context:
    now = staticmethod(time.time)
    monotonic = staticmethod(time.monotonic)
    sleep = staticmethod(time.sleep)

    def __init__(self, cfg, cred, state, runtime, prefix):
        self.cfg = cfg
        self.cred, self.state, self.runtime = map(Path, (cred, state, runtime))
        self.prefix = prefix

    def cmd(self, argv, *, input=None, timeout=30, binary=False):
        return subprocess.run(argv, input=input, stdin=subprocess.DEVNULL if input is None else None,
                              capture_output=True, timeout=timeout,
                              env={'LANG': 'C.UTF-8', 'PATH': '/usr/bin:/bin', 'HOME': str(self.runtime),
                                   'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': '/dev/null',
                                   'GIT_TERMINAL_PROMPT': '0', 'GIT_NO_REPLACE_OBJECTS': '1'},
                              **({} if binary else {'encoding': 'utf-8', 'errors': 'replace'}))

    def ssh(self, role, host, words, timeout=60):
        key = self.cred / ('ssh-' + role)
        require(key.is_file(), 'identity_missing')
        return self.cmd(ssh_args(self.cfg['hosts'][host], self.cfg['known_hosts'], key, ' '.join(words)), timeout=timeout)

    def kube(self, role, *args, input=None):
        from adapt import remote_kube_client
        return remote_kube_client.run(self, role, args, input)
