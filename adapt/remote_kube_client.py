"""Run fixed kubectl calls with separate, tokenFile-only kubeconfigs."""
from __future__ import annotations

import hashlib
import json
import os

from adapt.remote_transport import require, save, trusted

ROLES = ('read', 'pod-restart', 'scale', 'apply')


def api_group(name):
    # These are Kubernetes protocol identifiers, not site domains.
    return name + '.k8s' + '.io'


def kubeconfig(ctx, role):
    k = ctx.cfg['kubernetes']
    require(k is not None and role in ROLES, 'kube_disabled')
    token_file = ctx.cred / ('k8s-' + role)
    require(token_file.is_file(), 'identity_missing')
    path = ctx.runtime / ('kube-' + role + '.json')
    if not path.exists():
        trusted(k['ca_path'])
        save(path, {'apiVersion': 'v1', 'kind': 'Config', 'current-context': 'door',
                    'clusters': [{'name': 'door', 'cluster': {'server': k['server'],
                                  'certificate-authority': k['ca_path']}}],
                    'contexts': [{'name': 'door', 'context': {'cluster': 'door', 'user': role}}],
                    'users': [{'name': role, 'user': {'tokenFile': str(token_file)}}]})
    return path


def run(ctx, role, args, text):
    cfg = kubeconfig(ctx, role)
    pin = ctx.cfg['kubernetes']['kubectl']
    path = trusted(pin['path'])
    st = path.stat()
    stamp = (st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns)
    if getattr(ctx, 'kubectl_stamp', None) != stamp:
        digest = hashlib.sha256()
        with path.open('rb') as f:
            while chunk := f.read(128 * 1024):
                digest.update(chunk)
        require(digest.hexdigest() == pin['sha256'] and os.access(path, os.X_OK), 'kubectl_pin')
        ctx.kubectl_stamp = stamp
    return ctx.cmd([str(path), '--kubeconfig', str(cfg), '--cache-dir', str(ctx.runtime / 'kubectl-cache'),
                    '--request-timeout=25s', *args], input=text, timeout=45)


def get(ctx, *args):
    res = ctx.kube('read', 'get', *args, '-o', 'json')
    require(res.returncode == 0, 'kube_read')
    return object_reply(res.stdout)


def object_reply(text):
    obj = json.loads(text)
    require(isinstance(obj, dict), 'kube_facts')
    return obj


def items(obj):
    rows = obj.get('items')
    require(isinstance(rows, list) and all(isinstance(p, dict) for p in rows), 'kube_facts')
    return rows


def protected_nodes(ctx):
    nodes = set()
    for ns in ctx.cfg['kubernetes']['protected_namespaces']:
        for pod in items(get(ctx, 'pods', '-n', ns)):
            node = pod['spec'].get('nodeName', '')
            require(isinstance(node, str), 'kube_facts')
            if node:
                nodes.add(node)
    return nodes


def access(ctx, role, verb, resource, namespace, group='', subresource=''):
    version = api_group('authorization') + '/v1'
    req = {'apiVersion': version, 'kind': 'SelfSubjectAccessReview',
           'spec': {'resourceAttributes': {'verb': verb, 'resource': resource, 'namespace': namespace,
                                            'group': group, 'subresource': subresource}}}
    res = ctx.kube(role, 'create', f'--raw=/apis/{version}/selfsubjectaccessreviews',
                   '-f', '-', input=json.dumps(req))
    require(res.returncode == 0, 'access_check_failed')
    status = object_reply(res.stdout)['status']
    require(not status.get('evaluationError') and type(status.get('allowed')) is bool, 'access_check_failed')
    return status['allowed']


def check_all(ctx):
    k = ctx.cfg['kubernetes']
    if k is None:
        return {}
    probes = [('read', 'list', 'pods', '', '', sorted(set(k['pod_restart_namespaces'] + k['scale_namespaces']
                                                          + k['apply_namespaces'] + k['protected_namespaces']))),
              ('pod-restart', 'delete', 'pods', '', '', k['pod_restart_namespaces']),
              ('scale', 'patch', 'deployments', 'apps', 'scale', k['scale_namespaces']),
              ('apply', 'patch', 'deployments', 'apps', '', k['apply_namespaces'])]
    checks = {}
    for role, verb, resource, group, subresource, allowed in probes:
        if not allowed:
            continue
        for ns in set(allowed + k['protected_namespaces']):
            checks[f'{role}:{ns}'] = access(ctx, role, verb, resource, ns, group, subresource) == (ns in allowed)
    return checks
