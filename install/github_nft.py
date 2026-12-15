"""Load a standalone nft table from the same checked grants the gate uses."""

from __future__ import annotations

import argparse
from pathlib import Path
import pwd
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import github_identities, paths  # noqa: E402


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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("load",))
    parser.parse_args()
    try:
        grants = github_identities.load()
        text = rules(Path(paths.GITHUB_NFT_CONFIG).read_text(encoding="utf-8"), grants.git_users if grants else ())
        return subprocess.run(["/usr/sbin/nft", "-f", "-"], input=text, text=True, check=False).returncode
    except (OSError, ValueError) as e:
        print(f"{paths.PREFIX}: cannot load Git listener rules: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
