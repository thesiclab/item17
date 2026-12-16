"""Test a pinned systemd credential without returning its contents or tool output."""
import os
import re

# systemd IDs are file names. Exclude leading dots and option-like IDs.
NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}', re.ASCII)


def decrypts(ctx, name: str, fd: int) -> bool:
    if not NAME.fullmatch(name):
        raise ValueError('invalid credential name')
    code, _, _ = ctx.run([
        '/usr/bin/systemd-run', '--quiet', '--wait', '--collect', '--service-type=exec',
        '-p', f'LoadCredentialEncrypted={name}:/proc/{os.getpid()}/fd/{fd}',
        '-p', 'DynamicUser=yes', '-p', 'PrivateNetwork=yes', '-p', 'PrivateDevices=yes',
        '-p', 'ProtectHome=yes', '-p', 'ProtectSystem=strict', '-p', 'NoNewPrivileges=yes',
        '-p', 'RuntimeMaxSec=120', '-p', 'StandardOutput=null', '-p', 'StandardError=null',
        '/usr/bin/test', '-s', '${CREDENTIALS_DIRECTORY}/' + name,
    ], timeout=130)
    return code == 0
