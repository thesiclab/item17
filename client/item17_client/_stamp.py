# The site values the job-side client needs. `item17 install-core` (and `upgrade`) overwrite this file in the
# installed tree with the site's own values (install/client_stamp.py); the values below are an unstamped tree's
# defaults (prefix i17, no adapters, no gateway route values, no site secret shapes). Jobs never read the site config: they cannot (it is root's), and
# a job class must not depend on anything outside its sandbox.
PREFIX = "i17"
BRIDGE_PORT = 8088
FW_LIB = f"/usr/local/lib/{PREFIX}-fw"
CLAUDE_BIN = f"/usr/local/lib/{PREFIX}-claude/current/claude"
ADAPTER_ROUTES = ()
SECRET_SHAPES = ()
