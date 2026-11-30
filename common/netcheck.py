"""Public-address checks shared by the gate (early refusal) and the fetch shim (authoritative, at
connect time)."""

from __future__ import annotations

import ipaddress
import socket

CGNAT = ipaddress.ip_network("100.64.0.0/10")
# NAT64 prefixes (RFC 6052 well-known, RFC 8215 local use): with DNS64 a name could map to an embedded private IPv4
NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))


def ip_public(ip: str) -> bool:
    """False for private, loopback, link-local, multicast, reserved, unspecified, CGNAT (VPN),
    including IPv4-mapped IPv6 forms of those. Unparseable input is not public."""
    try:
        a = ipaddress.ip_address(ip.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(a, ipaddress.IPv6Address):
        if a.ipv4_mapped:
            a = a.ipv4_mapped
        elif a.sixtofour or a.teredo or any(a in n for n in NAT64):
            return False
    bad = (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved
           or a.is_unspecified)
    if isinstance(a, ipaddress.IPv6Address):
        bad = bad or a.is_site_local
    else:
        bad = bad or a in CGNAT
    return not bad

def system_resolver(host: str) -> list[str]:
    return sorted({ai[4][0] for ai in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)})
