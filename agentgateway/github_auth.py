"""Derive GitHub smart-HTTP auth files before agentgateway validates its config."""

from __future__ import annotations

import base64
import json
import os
import re
import stat
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentgateway import gen  # noqa: E402
from agentgateway.github_routes import GIT_CREDENTIALS  # noqa: E402
from common import paths  # noqa: E402


def _derive(credential: str, target: str) -> None:
    directory = os.path.dirname(target)
    st = os.stat(directory, follow_symlinks=False)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise ValueError("GitHub auth directory must be owned by the gateway and mode 0700")

    with open(credential, "rb") as f:
        token = f.read(1025)
    if not re.fullmatch(rb"[A-Za-z0-9_]{1,1024}", token):
        raise ValueError("GitHub credential must contain only the token, with no newline")

    # backendAuth supplies the 'Basic ' prefix; neither the token nor its encoding leaves this directory as a file.
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as f:
        temporary = f.name
        try:
            f.write(base64.b64encode(paths.PREFIX.encode("ascii") + b":" + token))
            f.close()
            os.replace(temporary, target)
        finally:
            if os.path.lexists(temporary):
                os.unlink(temporary)


def prepare(config: str, credentials: str, *, basic: str | None = None, machine_basic: str | None = None) -> None:
    """Write the mode-0600 Basic value for each Git lane present in the generated config."""
    with open(config, encoding="utf-8") as f:
        if f.readline().rstrip("\n") != gen.generated_header():
            return
        names = {route["name"] for route in json.load(f)["routes"]}

    targets = {
        "github-git": paths.GITHUB_BASIC if basic is None else basic,
        "github-machine-git": paths.GITHUB_MACHINE_BASIC if machine_basic is None else machine_basic,
    }
    for route, credential in GIT_CREDENTIALS.items():
        if route in names:
            _derive(os.path.join(credentials, credential), targets[route])


def main() -> int:
    try:
        prepare(paths.AGW_CONFIG, os.environ.get("CREDENTIALS_DIRECTORY", gen.agw_creds_dir()))
    except (OSError, ValueError, KeyError, TypeError):
        print("GitHub auth preparation failed: check the generated config, token format and file permissions",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
