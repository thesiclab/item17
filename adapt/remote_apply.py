"""Apply a checked immutable manifest from the site's local bare mirror."""
from __future__ import annotations

import hashlib
import json
import re

from adapt import remote_kube_client as kube, remote_pods
from adapt.remote_transport import NAME, relative, require, trusted, word

VERBS = {'k8s-apply-main': 'k8s-apply-edit'}
OBJECT_ID = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})')
MAX_MANIFEST = 1 << 20
POD_WORKLOADS = {'Deployment', 'StatefulSet', 'DaemonSet'}
KINDS = {'apps/v1': POD_WORKLOADS, 'v1': {'ConfigMap', 'Service', 'PersistentVolumeClaim'},
         kube.api_group('networking') + '/v1': {'Ingress', 'NetworkPolicy'},
         'autoscaling/v2': {'HorizontalPodAutoscaler'}, 'policy/v1': {'PodDisruptionBudget'}}


def validate(verb, args, cfg):
    require(verb in VERBS and len(args) == 1, 'usage')
    k = cfg['kubernetes']
    require(k is not None and k['apply_repository'] is not None, 'apply_disabled')
    path = args[0]
    require(relative(path) and path.startswith(k['apply_repository']['manifests_dir'] + '/')
            and path.endswith(('.yaml', '.yml')), 'manifest_path')
    return 'cluster'


def git(ctx, mirror, *args, binary=False):
    return ctx.cmd(['/usr/bin/git', '--git-dir', str(mirror), *args], binary=binary)


def branch_blob(ctx, mirror, branch, path):
    rev = git(ctx, mirror, 'rev-parse', '--verify', f'refs/heads/{branch}^{{commit}}')
    commit = rev.stdout.strip()
    require(not rev.returncode and OBJECT_ID.fullmatch(commit), 'branch_missing')
    tree = git(ctx, mirror, 'ls-tree', '-z', commit, '--', path)
    match = re.fullmatch(r'100(?:644|755) blob ([0-9a-f]+)\t' + re.escape(path) + '\0', tree.stdout)
    require(not tree.returncode and match and OBJECT_ID.fullmatch(match[1]), 'manifest_missing')
    return commit, match[1]


def blob_text(ctx, mirror, blob):
    require(OBJECT_ID.fullmatch(blob), 'blob_id')
    length = git(ctx, mirror, 'cat-file', '-s', blob)
    value = length.stdout.strip()
    require(not length.returncode and value.isascii() and value.isdecimal() and len(value) <= 7
            and 0 < int(value) <= MAX_MANIFEST, 'manifest_size')
    result = git(ctx, mirror, 'cat-file', 'blob', blob, binary=True)
    data = result.stdout
    require(not result.returncode and len(data) == int(value), 'blob_changed')
    digest = hashlib.sha1() if len(blob) == 40 else hashlib.sha256()
    digest.update(f'blob {len(data)}\0'.encode('ascii'))
    digest.update(data)
    require(digest.hexdigest() == blob, 'blob_changed')
    return data.decode('utf-8')


def pod_policy(spec, protected_nodes):
    require(not any(spec.get(key) for key in ('hostNetwork', 'hostPID', 'hostIPC', 'hostUsers', 'nodeName',
                                               'runtimeClassName', 'shareProcessNamespace'))
            and not any(key in protected_nodes for key in spec.get('nodeSelector', {}).values())
            and not spec.get('affinity'), 'pod_host_access')
    for volume in spec.get('volumes', []):
        require(not {'hostPath', 'csi'}.intersection(volume), 'pod_host_access')
    for field in ('containers', 'initContainers', 'ephemeralContainers'):
        for container in spec.get(field, []):
            security = container.get('securityContext', {})
            require(not security.get('privileged') and not security.get('allowPrivilegeEscalation')
                    and not security.get('capabilities', {}).get('add')
                    and not any(p.get('hostPort') or p.get('hostIP') for p in container.get('ports', [])),
                    'pod_host_access')


def project(obj, ctx, nodes):
    version, kind = obj['apiVersion'], obj['kind']
    require(kind in KINDS.get(version, ()), 'manifest_kind')
    m = obj['metadata']
    ns, name = m.get('namespace'), m.get('name')
    require(ns in ctx.cfg['kubernetes']['apply_namespaces'] and word(name, NAME), 'manifest_target')
    require(not m.get('ownerReferences') and not m.get('generateName'), 'manifest_owner')
    remote_pods.protected(m, ctx.cfg)
    spec = obj.get('spec', {})
    if kind in POD_WORKLOADS:
        template = spec['template']
        remote_pods.protected(template.get('metadata', {}), ctx.cfg)
        pod_policy(template['spec'], nodes)
    elif kind == 'PersistentVolumeClaim':
        require(not spec.get('volumeName'), 'prebound_claim')
    elif kind == 'HorizontalPodAutoscaler':
        require(spec['scaleTargetRef']['name'] not in ctx.cfg['kubernetes']['protected_workloads'], 'protected_workload')
    return [version, kind, ns, name]


def projection(text, ctx, nodes):
    require(len(text) <= 16 << 20, 'projection_size')
    decoder = json.JSONDecoder()
    pos = 0
    docs = []
    while pos < len(text):
        while pos < len(text) and text[pos] in ' \t\r\n':
            pos += 1
        if pos == len(text):
            break
        obj, pos = decoder.raw_decode(text, pos)
        require(isinstance(obj, dict), 'manifest_shape')
        if obj.get('apiVersion') == 'v1' and obj.get('kind') == 'List':
            docs.extend(project(x, ctx, nodes) for x in kube.items(obj))
        else:
            docs.append(project(obj, ctx, nodes))
        require(len(docs) <= 50, 'manifest_count')
    require(docs and len(docs) == len({tuple(d) for d in docs}), 'manifest_targets')
    return sorted(docs)


def apply_args(ctx, dry=False):
    base = ('apply', '--server-side', f'--field-manager={ctx.prefix}-remote', '--validate=strict', '-f', '-')
    return base + (('--dry-run=server', '-o', 'json') if dry else ('-o', 'name'))


def checked(ctx, text):
    nodes = kube.protected_nodes(ctx)
    local = ctx.kube('read', 'create', '--dry-run=client', '--validate=false', '-f', '-', '-o', 'json', input=text)
    require(not local.returncode, 'manifest_shape')
    docs = projection(local.stdout, ctx, nodes)
    remote = ctx.kube('apply', *apply_args(ctx, dry=True), input=text)
    require(not remote.returncode, 'dry_run_refused')
    require(projection(remote.stdout, ctx, nodes) == docs, 'projection_changed')
    return docs


def facts(verb, args, ctx):
    validate(verb, args, ctx.cfg)
    repo = ctx.cfg['kubernetes']['apply_repository']
    mirror = trusted(repo['mirror'], directory=True)
    path = args[0]
    commit, blob = branch_blob(ctx, mirror, repo['branch'], path)
    docs = checked(ctx, blob_text(ctx, mirror, blob))
    summary = [f'Apply {path} from {repo["branch"]} @ {commit[:12]}']
    summary.extend(f'{kind} {ns}/{name}' for _, kind, ns, name in docs[:9])
    if len(docs) > 9:
        summary.append(f'and {len(docs) - 9} more objects')
    return {'blob': blob, 'objects': docs}, summary, {'commit': commit}


def prepare(verb, args, ctx, target, run_id, before):
    repo = ctx.cfg['kubernetes']['apply_repository']
    mirror = trusted(repo['mirror'], directory=True)
    text = blob_text(ctx, mirror, target['blob'])
    # facts() just performed both dry runs. Hash verification above pins those exact bytes.

    def apply():
        result = ctx.kube('apply', *apply_args(ctx), input=text)
        return result.returncode, 'apply failed; some objects may have changed' if result.returncode else 'applied', {}

    return apply
