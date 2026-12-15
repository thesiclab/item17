"""Kubernetes pod replacement and scale with server-enforced preconditions."""
from __future__ import annotations

from datetime import datetime
import json
import re

from adapt import remote_kube_client as kube
from adapt.remote_transport import NAME, require, word

VERBS = {'pod-restart': 'k8s-delete-pod', 'k8s-scale': 'k8s-scale'}


def validate(verb, args, cfg):
    require(verb in VERBS and len(args) == (2 if verb == 'pod-restart' else 4), 'usage')
    k = cfg['kubernetes']
    require(k is not None, 'kube_disabled')
    restart = verb == 'pod-restart'
    require(args[0] in k['pod_restart_namespaces' if restart else 'scale_namespaces'], 'namespace')
    require(word(args[1] if restart else args[2], NAME), 'resource_name')
    if not restart:
        require(args[1] in ('deployment', 'statefulset'), 'kind')
        require(re.fullmatch(r'0|[1-9][0-9]?', args[3]) and int(args[3]) <= k['scale_max'], 'replicas')
    return 'cluster'


def protected(meta, cfg):
    names = cfg['kubernetes']['protected_workloads']
    require(meta.get('name') not in names and all(label not in names for label in meta.get('labels', {}).values()),
            'protected_workload')


def metadata(obj, ctx, ns, name):
    m = obj['metadata']
    protected(m, ctx.cfg)
    require(m['name'] == name and m['namespace'] == ns and isinstance(m['uid'], str) and m['uid'], 'kube_facts')
    require(not m.get('deletionTimestamp'), 'terminating')
    return m


def controller(obj):
    refs = [r for r in obj['metadata'].get('ownerReferences', []) if r.get('controller') is True]
    require(len(refs) == 1, 'not_managed')
    owner = refs[0]
    require(owner['apiVersion'] == 'apps/v1' and word(owner['name'], NAME) and isinstance(owner['uid'], str)
            and owner['uid'], 'controller')
    return owner


def workload(ctx, ns, kind, name):
    w = kube.get(ctx, kind, name, '-n', ns)
    m = metadata(w, ctx, ns, name)
    protected(w['spec'].get('template', {}).get('metadata', {}), ctx.cfg)
    return w, m


def pod_facts(ctx, ns, name):
    p = kube.get(ctx, 'pod', name, '-n', ns)
    m = metadata(p, ctx, ns, name)
    owner = controller(p)
    immediate = owner['uid']
    obj = None
    for _ in range(2):
        kind = owner['kind']
        require(kind in ('ReplicaSet', 'Deployment', 'StatefulSet', 'DaemonSet'), 'controller')
        obj, om = workload(ctx, ns, kind.lower(), owner['name'])
        require(om['uid'] == owner['uid'], 'target_changed')
        if kind != 'ReplicaSet' or not om.get('ownerReferences'):
            break
        owner = controller(obj)
        require(owner['kind'] == 'Deployment', 'controller')
    age = int(ctx.now() - datetime.fromisoformat(m['creationTimestamp'].replace('Z', '+00:00')).timestamp())
    phase = p['status']['phase']
    require(age >= 0 and (age >= 120 or phase not in ('Pending', 'Unknown')), 'not_running')
    single = obj['spec'].get('replicas', 1) == 1 and (kind == 'StatefulSet' or (
        kind == 'Deployment' and obj['spec'].get('strategy', {}).get('type') == 'Recreate'))
    target = {'uid': m['uid'], 'controller': immediate, 'owner': owner['uid']}
    node = p['spec'].get('nodeName', 'unassigned')
    before = {'phase': phase, 'age_s': age, 'node': node, 'single': single,
              'restarts': sum(c['restartCount'] for c in p['status'].get('containerStatuses', []))}
    lines = [f'Restart pod {ns}/{name}', f'{kind}/{owner["name"]} on {node}; {before["restarts"]} restarts']
    if single:
        lines.append('Single replica: downtime until the replacement is ready')
    return target, lines, before


def facts(verb, args, ctx):
    validate(verb, args, ctx.cfg)
    if verb == 'pod-restart':
        return pod_facts(ctx, *args)
    ns, kind, name, count = args
    w, meta = workload(ctx, ns, kind, name)
    current = w['spec']['replicas']
    require(type(current) is int and current >= 0, 'replica_facts')
    require(current != int(count), 'no_change')
    lines = [f'Scale {ns}/{kind}/{name}: {current} to {count}']
    if count == '0':
        lines.append('Zero replicas: the workload goes down')
    return {'uid': meta['uid'], 'replicas': current}, lines, {'ready': w.get('status', {}).get('readyReplicas', 0)}


def siblings(ctx, ns, owner):
    pods = kube.items(kube.get(ctx, 'pods', '-n', ns))
    return [p for p in pods if any(r.get('controller') is True and r.get('uid') == owner
                                 for r in p['metadata'].get('ownerReferences', []))]


def prepare(verb, args, ctx, target, run_id, before):
    if verb == 'k8s-scale':
        return lambda: scale(ctx, args, target)
    ns, name = args
    owner = target['controller']
    old = {p['metadata']['uid'] for p in siblings(ctx, ns, owner)} | {target['uid']}
    return lambda: restart(ctx, ns, name, target['uid'], owner, old)


def scale(ctx, args, target):
    ns, kind, name, count = args
    patch = [{'op': 'test', 'path': '/metadata/uid', 'value': target['uid']},
             {'op': 'test', 'path': '/spec/replicas', 'value': target['replicas']},
             {'op': 'replace', 'path': '/spec/replicas', 'value': int(count)}]
    result = ctx.kube('scale', 'patch', kind, name, '-n', ns, '--subresource=scale', '--type=json',
                      '-p', json.dumps(patch), '-o', 'json')
    if result.returncode:
        return result.returncode, 'scale refused or failed', {}
    after = kube.object_reply(result.stdout)
    return 0, 'scaled', {'replicas': after['spec']['replicas'], 'observed_replicas': after.get('status', {}).get('replicas')}


def restart(ctx, ns, name, uid, owner, old):
    options = {'apiVersion': 'v1', 'kind': 'DeleteOptions', 'preconditions': {'uid': uid}}
    result = ctx.kube('pod-restart', 'delete', f'--raw=/api/v1/namespaces/{ns}/pods/{name}', '-f', '-',
                      input=json.dumps(options))
    if result.returncode:
        return result.returncode, 'pod deletion refused or failed', {}
    deadline = ctx.monotonic() + 180
    while True:
        for pod in siblings(ctx, ns, owner):
            m = pod['metadata']
            if m['uid'] not in old and not m.get('deletionTimestamp') and any(
                    c.get('type') == 'Ready' and c.get('status') == 'True'
                    for c in pod.get('status', {}).get('conditions', [])):
                return 0, 'replacement Ready', {'ready': True, 'name': m['name'], 'uid': m['uid']}
        left = deadline - ctx.monotonic()
        if left <= 0:
            return 0, 'replacement not ready after 180 s', {'ready': False}
        ctx.sleep(min(5, left))
