"""Reject dpkg actions outside the approved APT simulation, using APT hook protocol 3."""
from __future__ import annotations

import json
import os
import re
import sys

from common import config

NAME = r'[a-z0-9][a-z0-9.+-]+'
VERSION = r'[0-9][A-Za-z0-9.+~:-]*'
ARCH = r'[a-z0-9][a-z0-9-]*'
ACTION_LINE = re.compile(
    rf'(Inst|Conf) ({NAME})(?::({ARCH}))?(?: \[[^\]]+\])? \(({VERSION})(?: [^\n]*)? \[({ARCH})\]\)'
)
REMOVE_LINE = re.compile(rf'(Remv|Purg) ({NAME})(?::({ARCH}))? \[({VERSION})\]')


def plan_from_transaction(lines, installed_arch):
    """Bind unpack/configure triples and the installed version and architecture of removals."""
    plan = {'inst': set(), 'conf': set(), 'remv': set()}
    for line in lines:
        match = ACTION_LINE.fullmatch(line)
        if match:
            action, name, qual, version, arch = match.groups()
            if qual and qual != arch and arch != 'all':
                raise ValueError('inconsistent simulation architecture')
            plan[action.lower()].add((name, version, arch))
            continue
        match = REMOVE_LINE.fullmatch(line)
        if match:
            _, name, qual, version = match.groups()
            arch = installed_arch(name, qual, version)
            if not re.fullmatch(ARCH, arch) or (qual and qual != arch and arch != 'all'):
                raise ValueError('unreadable installed architecture')
            plan['remv'].add((name, version, arch))
            continue
        raise ValueError('unreadable simulation action')
    return {action: sorted(values) for action, values in plan.items()}


def _matches(entry):
    return (isinstance(entry, (tuple, list)) and len(entry) == 3
            and all(isinstance(v, str) and re.fullmatch(rx, v)
                    for v, rx in zip(entry, (NAME, VERSION, ARCH))))


def check(stream, plan):
    """Return a diagnostic for the first malformed or unapproved action, if any."""
    if (not isinstance(plan, dict) or set(plan) != {'inst', 'conf', 'remv'}
            or any(not isinstance(v, list) or not all(map(_matches, v)) for v in plan.values())):
        return 'invalid approved plan'
    if stream.readline().rstrip('\r\n') != 'VERSION 3':
        return 'expected APT hook protocol version 3'
    for line in stream:
        if line in ('\n', '\r\n'):
            break
        if '=' not in line:
            return 'unreadable hook configuration'
    else:
        return 'incomplete hook configuration'

    install, configure, remove = (set(map(tuple, plan[key])) for key in ('inst', 'conf', 'remv'))
    configure.update(install)
    for line in stream:
        fields = line.split(maxsplit=8)
        if len(fields) != 9 or fields[4] not in {'<', '>', '='}:
            return 'unreadable hook action'
        name, old, old_arch, _, _, new, new_arch, _, action = fields
        action = action.rstrip('\r\n')
        if action == '**REMOVE**':
            if (name, old, old_arch) not in remove or new != '-' or new_arch != '-':
                return f'unapproved removal of {name}'
        elif action == '**CONFIGURE**':
            if (name, new, new_arch) not in configure:
                return f'unapproved configuration of {name}'
        elif not (action.startswith('/') and action.endswith('.deb') and (name, new, new_arch) in install):
            return f'unapproved unpack of {name}'
    return None


def main():
    try:
        plan = json.loads(os.environ[f'{config.site().env_prefix}_OPS_APT_PLAN'])
    except (KeyError, ValueError, OSError, config.SiteError):
        plan = None
    problem = check(sys.stdin, plan)
    if problem:
        print(f'ops APT hook: {problem}; aborting before dpkg', file=sys.stderr)
        return 1
    return 0

