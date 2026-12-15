"""Check a generated rule in a private network namespace, never apply it."""
from ipaddress import IPv4Network
import re

from adapt.ops_base import Plan, Refusal


def prepare(ctx, verb, argv, payload):
    if payload or len(argv) != 5:
        raise Refusal('nft-try <in|out> <tcp|udp> <IPv4/CIDR> <port> <accept|drop>; no stdin')
    direction, protocol, address, port, verdict = argv
    if direction not in ('in', 'out') or protocol not in ('tcp', 'udp') or verdict not in ('accept', 'drop'):
        raise Refusal('choose in or out, tcp or udp, and accept or drop')
    try:
        network = IPv4Network(address)
    except ValueError:
        raise Refusal('use a numeric IPv4 host or aligned IPv4 prefix') from None
    if not re.fullmatch(r'[1-9][0-9]{0,4}', port) or int(port) > 65535:
        raise Refusal('destination port must be 1..65535')
    hook, field = ('input', 'saddr') if direction == 'in' else ('output', 'daddr')
    rule = (f'table ip {ctx.site.prefix}_ops_check {{\n chain rule_check {{\n type filter hook {hook} priority 0;\n'
            f' ip {field} {network} {protocol} dport {port} {verdict}\n }}\n}}\n').encode('ascii')
    settings = ('PrivateNetwork=yes', 'PrivateDevices=yes', 'ProtectHome=yes', 'ProtectSystem=strict',
                'NoNewPrivileges=yes', 'CapabilityBoundingSet=CAP_NET_ADMIN', 'RuntimeMaxSec=15')
    cmd = ['/usr/bin/systemd-run', '--quiet', '--pipe', '--wait', '--collect', '--service-type=exec']
    cmd += [f'--property={setting}' for setting in settings]
    cmd += ['--', '/usr/sbin/nft', '--check', '--file', '-']

    def execute():
        code, _, _ = ctx.run(cmd, stdin=rule, timeout=20)
        return (code, b'', b'rule check failed\n') if code else (0, b'rule check passed\n', b'')

    facts = dict(network=str(network), port=int(port), direction=direction, protocol=protocol, verdict=verdict)
    return Plan(['root-nft-try'], facts, ['Check one IPv4 filter rule'], execute)
