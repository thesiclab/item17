"""The short beta notice the installers print before their plan and first question."""

import sys

TEXT = """\
Beta software. Bugs or unexpected behavior may interrupt work or cause data
loss. Test in an isolated environment, keep backups, and don’t rely on it for
critical workloads. Provided “as is” under the included open-source license.
This notice does not change your license rights or rights that cannot be waived
by law.
License: https://github.com/thesiclab/item17/blob/main/LICENSE
Full notice: https://github.com/thesiclab/item17#beta-software
"""


def show():
    # On stderr, so stdout stays the same for scripts that read it.
    print(TEXT, end="", file=sys.stderr, flush=True)
