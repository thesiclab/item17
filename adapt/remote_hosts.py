"""Read-only checks and one forced-command SSH call for host changes."""
from __future__ import annotations

import re
import subprocess

from adapt import remote_kube_client as kube
from adapt.remote_transport import DOCKER, NAME, SYSTEMCTL, require, word
from gate.verbs import secret_shaped

VERBS = {f'remote-{role}': f'remote-{role}' for role in ('systemctl', 'docker', 'compose', 'reboot')}
UNIT = re.compile(r'[A-Za-z0-9@._-]{1,100}\.(?:service|timer|socket)')
IMAGE = re.compile(r'[a-z0-9./_-]{1,200}(?::[A-Za-z0-9._-]{1,128})?(?:@sha256:[0-9a-f]{64})?')
RUNTIME_UNITS = {'containerd', 'kubelet', 'cri-docker'}


def validate(verb, args, cfg):
    role = verb.removeprefix('remote-')
    require(verb in VERBS and len(args) == (1 if role == 'reboot' else 3), 'usage')
    host = args[0]
    require(host in cfg['hosts'], 'host')
    h = cfg['hosts'][host]
    require(role in h['allow'], 'host_verb')
    if role == 'systemctl':
        op, name = args[1:]
        require(op in SYSTEMCTL, 'operation')
        require(word(name, UNIT), 'unit')
    elif role == 'docker':
        op, name = args[1:]
        require(op in DOCKER, 'operation')
        require(word(name, IMAGE if op == 'pull' else NAME), 'image' if op == 'pull' else 'container')
        require(op == 'pull' or name not in h['protected_containers'], 'protected_container')
    elif role == 'compose':
        stack, op = args[1:]
        require(stack in h['stacks'], 'stack')
        require(op in h['stacks'][stack]['ops'], 'operation')
    return host


def gate_verdict(result):
    first = result.stdout.partition('\n')[0]
    if result.returncode == 0 and first == 'ALLOWED':
        return 'allowed'
    if result.returncode not in (0, 255) and first.partition(' ')[0] == 'REFUSED':
        return 'refused'
    return None


def gate_check(ctx, role, host, words):
    result = ctx.ssh(role, host, ('check', *words))
    verdict = gate_verdict(result)
    if verdict == 'allowed':
        detail = []
        for line in result.stdout.splitlines()[1:5]:
            clean = ''.join(c if c.isprintable() else ' ' for c in line).strip()
            if clean and not secret_shaped(line) and not secret_shaped(clean):
                detail.append(clean[:100])
        return detail
    if verdict == 'refused':
        reason = result.stdout.partition('\n')[0].partition(' ')[2].strip()
        raise ValueError(reason if re.fullmatch(r'[a-z][a-z0-9_]{0,39}', reason) and not secret_shaped(reason)
                         else 'refused_by_host')
    raise ValueError('host_gate_error')


def ready(node):
    return any(c['type'] == 'Ready' and c.get('status') == 'True'
               for c in node['status'].get('conditions', []))


def facts(verb, args, ctx):
    host = validate(verb, args, ctx.cfg)
    role = verb.removeprefix('remote-')
    h = ctx.cfg['hosts'][host]
    node = h['node']
    target = {'host': host}
    before = {}
    if role == 'reboot':
        summary = [f'Reboot {host} (scheduled in one minute)']
        if node:
            require(node not in kube.protected_nodes(ctx), 'protected_node')
            nodes = {obj['metadata']['name']: ready(obj) for obj in kube.items(kube.get(ctx, 'nodes'))}
            require(node in nodes, 'node_notready')
            if h['control_plane']:
                expected = {entry['node'] for entry in ctx.cfg['hosts'].values() if entry['node']}
                require(expected <= nodes.keys() and all(ok for n, ok in nodes.items() if n != node), 'node_notready')
            pods = kube.items(kube.get(ctx, 'pods', '-A', '--field-selector', 'spec.nodeName=' + node))
            before['pods_on_node'] = len(pods)
            summary.append(f'{len(pods)} pods on {node}')
        before['check'] = gate_check(ctx, role, host, ('reboot', '0000000000000000'))
    else:
        first, second = args[1:]
        if role == 'systemctl':
            if node and first in ('stop', 'restart') and second.split('.', 1)[0] in RUNTIME_UNITS:
                require(node not in kube.protected_nodes(ctx), 'protected_node')
            target['unit'] = second
            summary = [f'{first} {second} on {host}']
        elif role == 'docker':
            target['name'] = second
            summary = [f'Docker {first} {second} on {host}']
        else:
            stack = h['stacks'][first]
            target.update(stack=first, project=stack['project'], file=stack['file'])
            summary = [f'Compose {second} {first} on {host} ({stack["project"]})']
        detail = gate_check(ctx, role, host, args[1:])
        before['check'] = detail
        summary.extend(detail[:3])
    return target, summary, before


def observe_reboot(ctx, host, run_id):
    node = ctx.cfg['hosts'][host]['node']
    start = ctx.monotonic()
    ctx.sleep(90)
    back, is_ready = False, None
    while True:
        try:
            if not back:
                reply = ctx.ssh('reboot', host, ('check', 'reboot', run_id), timeout=15)
                back = gate_verdict(reply) is not None
            if back and node:
                is_ready = ready(kube.get(ctx, 'node', node))
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            pass  # the API or SSH may still be down; do not send another reboot
        elapsed = int(ctx.monotonic() - start)
        if (back and (not node or is_ready)) or elapsed >= 900:
            return {'back': back, 'ready': is_ready, 'waited_s': elapsed}
        ctx.sleep(10)


def run(verb, args, ctx, target, run_id):
    host = args[0]
    role = verb.removeprefix('remote-')
    if role == 'reboot':
        require(re.fullmatch(r'[0-9a-f]{16}', run_id), 'run_id')
        result = ctx.ssh(role, host, ('reboot', run_id), timeout=60)
        after = observe_reboot(ctx, host, run_id) if result.returncode == 0 else {}
    else:
        result = ctx.ssh(role, host, args[1:], timeout=300 if role == 'systemctl' else 900)
        after = {}
    return result.returncode, result.stdout, after


def check_all(ctx):
    checks = {}
    for host, h in ctx.cfg['hosts'].items():
        for role in h['allow']:
            # A bare check is a harmless malformed request. Require an explicit refusal, not an SSH error.
            try:
                ok = gate_verdict(ctx.ssh(role, host, ('check',))) == 'refused'
            except (OSError, ValueError, subprocess.SubprocessError):
                ok = False
            checks[f'{host}:{role}'] = ok
    return checks
