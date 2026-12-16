"""Entry points for the GitHub CLI wrapper and Git credential helper."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import github_client, paths  # noqa: E402


def main() -> int:
    if len(sys.argv) < 2:
        return 2
    mode, *args = sys.argv[1:]
    if not paths.GITHUB_IDENTITIES:
        print(f"{paths.PREFIX}: GitHub identity lanes are disabled", file=sys.stderr)
        return 1
    if mode == "credential":
        return github_client.git_credential(args, sys.stdin, sys.stdout)
    if mode != "gh":
        return 2
    try:
        github_client.gh(args)
    except github_client.ClientError as err:
        print(f"{paths.PREFIX}-gh: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
