"""Load a standalone nft table from the same checked grants the gate uses."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import config, github_identities, paths  # noqa: E402


def rules(template: str, users, uid_of=pwd.getpwnam) -> str:
    uids = set()
    for user in users:
        try:
            uid = uid_of(user).pw_uid
        except KeyError:
            raise ValueError(f"GitHub Git account does not exist: {user}") from None
        if not uid:
            raise ValueError("root cannot have a GitHub Git lane")
        uids.add(uid)
    match = "meta skuid != { " + ", ".join(map(str, sorted(uids))) + " } " if uids else ""
    return template.replace("%git-uids% ", match)


def read_trusted(path: str, *, root: str = "/", owner: int = 0) -> str:
    """Read through pinned, non-symlink, administrator-owned directory descriptors."""
    parts = Path(path).parts
    if not os.path.isabs(path) or ".." in parts:
        raise ValueError("expected an absolute trusted rules path")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for index, part in enumerate(parts[1:], 1):
            st = os.fstat(fd)
            if st.st_uid != owner or st.st_mode & 0o022:
                raise ValueError("rules directory must be administrator-owned and not group or world writable")
            next_fd = os.open(part, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                              dir_fd=fd)
            os.close(fd)
            fd = next_fd
            if index < len(parts) - 1 and not stat.S_ISDIR(os.fstat(fd).st_mode):
                raise ValueError("expected a rules directory")
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022:
            raise ValueError("rules must be a regular administrator-owned file, not group or world writable")
        with open(fd, encoding="utf-8", closefd=False) as stream:
            return stream.read()
    finally:
        os.close(fd)


def load() -> int:
    grants = github_identities.load()
    text = rules(read_trusted(paths.GITHUB_NFT_CONFIG), grants.git_users if grants else ())
    return subprocess.run(["/usr/sbin/nft", "-f", "-"], input=text, text=True, check=False).returncode


def reload_host(load_git=None) -> int:
    """Quiesce before a flushing host reload; failure never reopens a listener."""
    p = paths.PREFIX
    listeners = [f"{p}-adapt.socket", f"{p}-adapt.service", f"{p}-fetch.service", f"{p}-agw.service"]
    if paths.GITHUB_IDENTITIES or load_git is not None:
        listeners.append(f"{p}-gate.service")
    ctl = "/usr/bin/systemctl"
    active = [unit for unit in listeners if subprocess.run(
        [ctl, "is-active", "--quiet", unit], check=False).returncode == 0]
    rc = subprocess.run([ctl, "stop", *listeners], check=False).returncode
    if rc:
        return rc
    for filename in ("/etc/nftables.conf", f"{config.site().etc}/nft/{p}_agw.nft"):
        rc = subprocess.run(["/usr/sbin/nft", "-f", filename], check=False).returncode
        if rc:
            return rc
    if paths.GITHUB_IDENTITIES or load_git is not None:
        rc = (load_git or load)()
        if rc:
            return rc
    # A blocking start would wait for nftables.service's current reload to finish.
    return subprocess.run([ctl, "--no-block", "start", *active], check=False).returncode if active else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("load", "reload-host"))
    args = parser.parse_args()
    try:
        return reload_host() if args.action == "reload-host" else load()
    except (OSError, ValueError, UnicodeError) as e:
        print(f"{paths.PREFIX}: cannot load Git listener rules: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
