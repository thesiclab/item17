"""agw-negtest.sh with PATH stubs (Finding A): `periodic` STOPS agentgateway and the shims when the
join is open or the rules are missing; `post` fails without stopping (systemd stops the unit)."""

import json
import os
import subprocess
import unittest

from tests.helpers import ROOT as REPO, TmpDir

SCRIPT = os.path.join(REPO, "install", "agw-negtest.sh")
def rule(chain, ports, owner, lo=True, handle=0, extra=()):
    """One rule as `nft -j` prints it: [oifname "lo"] tcp dport <port|set> meta skuid != <owner> counter drop."""
    right = ports[0] if len(ports) == 1 else {"set": list(ports)}
    expr = [{"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "lo"}}] if lo else []
    expr += [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": right}},
             {"match": {"op": "!=", "left": {"meta": {"key": "skuid"}}, "right": owner}},
             *extra, {"counter": {"packets": 0, "bytes": 0}}, {"drop": None}]
    return {"rule": {"family": "inet", "table": "tbx_agw", "chain": chain, "handle": handle, "expr": expr}}


def table(shim_ports=(15110, 15120, 15130), gate_owner="tbx-gate", agw_owner="tbx-agw", chain="output", hooked=True,
          rules=None):
    c = {"family": "inet", "table": "tbx_agw", "name": chain, "handle": 1}
    if hooked:
        c.update(type="filter", hook="output", prio=0, policy="accept")
    rs = rules if rules is not None else [rule(chain, [15100], gate_owner, handle=2),
                                          rule(chain, list(shim_ports), agw_owner, handle=3)]
    return json.dumps({"nftables": [{"metainfo": {"json_schema_version": 1}},
                                    {"table": {"family": "inet", "name": "tbx_agw", "handle": 9}}, {"chain": c}, *rs]})


GOOD_TABLE = table()
# What nftables 1.0.9 (Ubuntu 24.04) really prints: the owner as a numeric uid (stub id: gate 992, agw 990).
NUMERIC_TABLE = table(gate_owner=992, agw_owner=990)


AGW_LINE = "LISTEN 0 1024 127.0.0.1:15100 0.0.0.0:* uid:990 ino:1 sk:1 cgroup:/system.slice/tbx-agw.service <->"
SHIM_LINES = {
    # held by systemd for tbx-adapt.service (tbx-adapt.socket): root's socket, in the socket unit's own cgroup (what
    # systemd 255 on Ubuntu 24.04 really shows; issue #11)
    15110: "LISTEN 0 4096 127.0.0.1:15110 0.0.0.0:* ino:2 sk:2 cgroup:/system.slice/tbx-adapt.socket <->",
    15130: "LISTEN 0 5 127.0.0.1:15130 0.0.0.0:* uid:991 ino:3 sk:3 cgroup:/system.slice/tbx-fetch.service <->",
    15120: "LISTEN 0 5 127.0.0.1:15120 0.0.0.0:* uid:993 ino:4 sk:4 cgroup:/system.slice/tbx-login.service <->",
}


ROUTE_TABLE = table((15110, 15120, 15130, 15140))
RELAY_TABLE = table((15110, 15120, 15130, 15140, 15150))
MAILMCP_TABLE = table((15110, 15120, 15130, 15140, 15150, 15160))
MAILMCP_LINE = "LISTEN 0 5 127.0.0.1:15160 0.0.0.0:* uid:996 ino:7 sk:7 cgroup:/system.slice/tbx-mailmcp.service <->"
RELAY_LINE = "LISTEN 0 5 127.0.0.1:15150 0.0.0.0:* uid:995 ino:6 sk:6 cgroup:/system.slice/tbx-relay.service <->"
ROUTE_LINE = "LISTEN 0 5 127.0.0.1:15140 0.0.0.0:* uid:994 ino:5 sk:5 cgroup:/system.slice/tbx-route.service <->"


def run(d, mode, table=GOOD_TABLE, nobody="closed", gate="open", listening=True, listeners=None, login_user=True,
        route_user=False, relay_user=False, mailmcp_user=False):
    stubs = os.path.join(d, "stubs")
    os.makedirs(stubs, exist_ok=True)
    log = os.path.join(d, "calls.log")
    with open(os.path.join(d, "table"), "w") as f:
        f.write(table or "")

    def stub(name, body):
        with open(os.path.join(stubs, name), "w") as f:
            f.write("#!/bin/bash\n" + f'echo "{name} $*" >> "{log}"\n' + body + "\n")
        os.chmod(os.path.join(stubs, name), 0o755)

    stub("nft", f'[[ "$1" == -j ]] || exit 3; [[ -s "{d}/table" ]] || exit 1; cat "{d}/table"')
    lst = dict({15100: AGW_LINE, **SHIM_LINES} if listening else {})
    lst.update(listeners or {})
    for port, line in lst.items():
        with open(os.path.join(d, f"ss_{port}"), "w") as f:
            f.write(line + "\n" if line else "")
    # ss ... "sport = :PORT": print the scripted listeners for that port
    stub("ss", f'port="${{!#}}"; port="${{port##*:}}"; [[ -s "{d}/ss_$port" ]] && cat "{d}/ss_$port"; exit 0')
    login = '"-u tbx-login") echo 993;;' if login_user else '"-u tbx-login") exit 1;;'
    route = '"-u tbx-route") echo 994;;' if route_user else '"-u tbx-route") exit 1;;'
    route += ' "-u tbx-relay") echo 995;;' if relay_user else ' "-u tbx-relay") exit 1;;'
    route += ' "-u tbx-mailmcp") echo 996;;' if mailmcp_user else ' "-u tbx-mailmcp") exit 1;;'
    stub("id", 'case "$1 $2" in "-u tbx-agw") echo 990;;  "-u root") echo 0;; "-u tbx-adapt") echo 991;; "-u tbx-gate") echo 992;; '
               + login + ' ' + route + ' *) echo 65534;; esac')
    stub("sleep", "exit 0")
    stub("systemctl", "exit 0")
    # setpriv --reuid=<user> ... timeout 3 ...: exit 0 = the connect got through, 124 = timed out (a drop), anything else
    # = the probe itself failed (setpriv could not switch, a refusal, ...)
    code = {"open": 0, "closed": 124, "refused": 1, "setpriv-failed": 127}
    stub("setpriv", f'case "$1" in --reuid=nobody) exit {code[nobody]};; --reuid=tbx-gate) exit {code[gate]};; *) exit 1;; esac')
    r = subprocess.run(["bash", SCRIPT, mode], env={"PATH": f"{stubs}:/usr/bin:/bin", "ITEM17_SITE": os.environ["ITEM17_SITE"]}, capture_output=True, text=True,
                       timeout=30)
    calls = ""
    if os.path.exists(log):
        with open(log) as f:
            calls = f.read()
    return r, calls


STOP = "systemctl stop tbx-agw.service\nsystemctl stop tbx-adapt.socket\nsystemctl stop tbx-adapt.service\nsystemctl stop tbx-fetch.service\n" \
       "systemctl stop tbx-login.service\nsystemctl stop tbx-route.service\nsystemctl stop tbx-relay.service\n" \
       "systemctl stop tbx-mailmcp.service"


class TestNegtest(unittest.TestCase):
    def test_periodic_ok(self):
        with TmpDir() as d:
            r, calls = run(d, "periodic")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertNotIn("systemctl stop", calls)

    def test_periodic_join_open_stops_agw(self):
        with TmpDir() as d:
            r, calls = run(d, "periodic", nobody="open")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(STOP, calls)
            self.assertIn("the join is open", r.stdout)

    def test_periodic_table_flushed_stops_agw(self):
        with TmpDir() as d:
            r, calls = run(d, "periodic", table="")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(STOP, calls)

    def test_periodic_fetch_port_missing_stops_agw(self):
        with TmpDir() as d:
            r, calls = run(d, "periodic", table=table((15110, 15120)))
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(STOP, calls)

    def test_periodic_gate_blocked_stops_agw(self):
        with TmpDir() as d:
            r, calls = run(d, "periodic", gate="closed")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(STOP, calls)

    def test_periodic_agw_port_squatted_stops_agw(self):
        """agentgateway down, a job (uid 20010) listening on 15100: fails and stops the units."""
        with TmpDir() as d:
            squat = "LISTEN 0 5 127.0.0.1:15100 0.0.0.0:* uid:20010 ino:9 sk:9 cgroup:/system.slice/tbx-job-scores.service <->"
            r, calls = run(d, "periodic", listeners={15100: squat})
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("held by uid 20010", r.stdout)
            self.assertIn(STOP, calls)

    def test_periodic_right_uid_wrong_unit_refused(self):
        with TmpDir() as d:
            line = AGW_LINE.replace("tbx-agw.service", "tbx-other.service")
            r, calls = run(d, "periodic", listeners={15100: line})
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(STOP, calls)

    def test_periodic_root_squatter_refused(self):
        """ss -e omits uid for root: a root listener counts as uid 0, not tbx-agw."""
        with TmpDir() as d:
            line = "LISTEN 0 5 127.0.0.1:15100 0.0.0.0:* ino:9 sk:9 cgroup:/system.slice/tbx-agw.service <->"
            r, calls = run(d, "periodic", listeners={15100: line})
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("held by uid 0", r.stdout)

    def test_periodic_shim_port_squatted_stops_agw(self):
        """The telegram shim is down and a job listens on 15110 (it would receive the bot token header)."""
        with TmpDir() as d:
            squat = "LISTEN 0 5 127.0.0.1:15110 0.0.0.0:* uid:20010 ino:9 sk:9 cgroup:/system.slice/tbx-job-scores.service <->"
            r, calls = run(d, "periodic", listeners={15110: squat})
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(STOP, calls)

    def test_periodic_shim_down_only_warns(self):
        with TmpDir() as d:
            r, calls = run(d, "periodic", listeners={15130: ""})
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("warn: nothing listening on 15130", r.stdout)
            self.assertNotIn("systemctl stop", calls)

    def test_probe_failure_is_not_a_drop(self):
        """Only a timed-out connect proves the drop. setpriv failing for nobody, or a refusal, fails the sign-off (C21)."""
        for how in ("setpriv-failed", "refused"):
            with self.subTest(how=how), TmpDir() as d:
                r, calls = run(d, "post", nobody=how)
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertIn("did not run to a timeout", r.stdout)
                self.assertNotIn("ok: nobody", r.stdout)
            with self.subTest(how=how, mode="periodic"), TmpDir() as d:
                r, calls = run(d, "periodic", nobody=how)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(STOP, calls)
        with TmpDir() as d:
            r, _ = run(d, "post")
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("ok: nobody is dropped", r.stdout)

    def test_rule_in_unhooked_chain_does_not_count(self):
        """The same rule text in a chain nothing hooks or jumps to protects nothing (C22)."""
        with TmpDir() as d:
            r, calls = run(d, "periodic", table=table(chain="spare", hooked=False))
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("no filter chain is hooked on output", r.stdout)
            self.assertIn(STOP, calls)
        with TmpDir() as d:   # the gate rule hooked, the shim rule in a separate unhooked chain
            doc = json.loads(GOOD_TABLE)
            doc["nftables"][-1]["rule"]["chain"] = "spare"
            doc["nftables"].insert(3, {"chain": {"family": "inet", "table": "tbx_agw", "name": "spare", "handle": 5}})
            r, _ = run(d, "pre", table=json.dumps(doc), listening=False)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("port 15110 not in an agw-only drop rule", r.stdout)

    def test_port_prefix_does_not_count(self):
        """A drop on 151100 or 1511 is not a drop on 15110: ports are compared as numbers (C22)."""
        with TmpDir() as d:
            r, _ = run(d, "pre", table=table((151100, 15120, 15130)), listening=False)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("port 15110 not in an agw-only drop rule", r.stdout)

    def test_accept_before_the_drops_fails(self):
        """An accept (or any rule of another shape) in the hooked chain could let traffic past the drops."""
        accept = {"rule": {"family": "inet", "table": "tbx_agw", "chain": "output", "handle": 1, "expr": [
            {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 15110}},
            {"accept": None}]}}
        doc = json.loads(GOOD_TABLE)
        doc["nftables"].insert(3, accept)
        narrow = table(rules=[rule("output", [15100], "tbx-gate"), rule("output", [15110, 15120, 15130], "tbx-agw",
                              extra=[{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                                                "right": "192.0.2.9"}}])])
        for t in (json.dumps(doc), narrow):
            with TmpDir() as d:
                r, _ = run(d, "pre", table=t, listening=False)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("unexpected rule in hooked chain output", r.stdout)

    def test_telegram_shim_port_must_be_held_by_systemd(self):
        """The shim's port is held by tbx-adapt.socket; the shim binding it itself (the old way) or a job fails (C7)."""
        with TmpDir() as d:
            own = "LISTEN 0 5 127.0.0.1:15110 0.0.0.0:* uid:991 ino:2 sk:2 cgroup:/system.slice/tbx-adapt.service <->"
            r, calls = run(d, "periodic", listeners={15110: own})
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(STOP, calls)
        with TmpDir() as d:
            r, _ = run(d, "periodic")
            self.assertIn("ok: 15110 owned by root (/system.slice/tbx-adapt.socket)", r.stdout)

    def test_telegram_shim_port_only_the_frameworks_socket_unit(self):
        """Issue #11: root's listener in tbx-adapt.socket passes; root in init.scope, in another socket unit, in a
        look-alike unit name, or a non-root uid in tbx-adapt.socket's cgroup all fail and stop the gateway."""
        bad = [
            "LISTEN 0 4096 127.0.0.1:15110 0.0.0.0:* ino:2 sk:2 cgroup:/init.scope <->",
            "LISTEN 0 4096 127.0.0.1:15110 0.0.0.0:* ino:2 sk:2 cgroup:/system.slice/other.socket <->",
            "LISTEN 0 4096 127.0.0.1:15110 0.0.0.0:* ino:2 sk:2 cgroup:/system.slice/xtbx-adapt.socket <->",
            "LISTEN 0 4096 127.0.0.1:15110 0.0.0.0:* ino:2 sk:2 cgroup:/system.slice/tbx-adapt.socket.d <->",
            "LISTEN 0 4096 127.0.0.1:15110 0.0.0.0:* uid:991 ino:2 sk:2 cgroup:/system.slice/tbx-adapt.socket <->",
            "LISTEN 0 4096 127.0.0.1:15110 0.0.0.0:* ino:2 sk:2 <->",
            # the right unit name under another parent: root's user manager, a delegated subtree
            "LISTEN 0 4096 127.0.0.1:15110 0.0.0.0:* ino:2 sk:2 cgroup:/user.slice/user-0.slice/user@0.service/"
            "app.slice/tbx-adapt.socket <->",
            "LISTEN 0 4096 127.0.0.1:15110 0.0.0.0:* ino:2 sk:2 cgroup:/system.slice/x.service/tbx-adapt.socket <->",
        ]
        for line in bad:
            with self.subTest(line=line), TmpDir() as d:
                r, calls = run(d, "periodic", listeners={15110: line})
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("FAIL: port 15110 is held by", r.stdout)
                self.assertIn(STOP, calls)
        # a second listener beside the right one fails: a squatter on another address, and even a second listener
        # with the right owner and cgroup (a drop-in adding a ListenStream); exactly one may hold the port
        for second in (bad[0].replace("127.0.0.1", "127.0.0.2"), SHIM_LINES[15110].replace("127.0.0.1", "127.0.0.2")):
            with self.subTest(second=second), TmpDir() as d:
                r, calls = run(d, "periodic", listeners={15110: SHIM_LINES[15110] + "\n" + second})
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("FAIL: port 15110", r.stdout)
                self.assertIn(STOP, calls)
        with TmpDir() as d:
            r, calls = run(d, "post", listeners={15110: SHIM_LINES[15110]})
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertNotIn("FAIL", r.stdout)

    def test_post_fails_without_stopping(self):
        with TmpDir() as d:
            r, calls = run(d, "post", nobody="open")
            self.assertNotEqual(r.returncode, 0)
            self.assertNotIn("systemctl stop", calls)

    def test_pre_checks_rules_only(self):
        with TmpDir() as d:
            self.assertEqual(run(d, "pre", listening=False)[0].returncode, 0)
            self.assertNotEqual(run(d, "pre", table="")[0].returncode, 0)

    def test_pre_accepts_numeric_uid_form(self):
        with TmpDir() as d:
            r = run(d, "pre", table=NUMERIC_TABLE, listening=False)[0]
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_periodic_ok_numeric_uid_form(self):
        with TmpDir() as d:
            r, calls = run(d, "periodic", table=NUMERIC_TABLE)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertNotIn("systemctl stop", calls)

    def test_numeric_wrong_gate_uid_refused(self):
        # a drop rule that exempts some other uid (here the agw uid) is not the gate-only rule
        with TmpDir() as d:
            bad = table(gate_owner=990, agw_owner=990)
            self.assertNotEqual(run(d, "pre", table=bad, listening=False)[0].returncode, 0)

    def test_numeric_uid_prefix_not_accepted(self):
        # 9920 must not match the gate uid 992
        with TmpDir() as d:
            bad = table(gate_owner=9920, agw_owner=990)
            self.assertNotEqual(run(d, "pre", table=bad, listening=False)[0].returncode, 0)

    def test_login_adapter_port_owner(self):
        """15120 belongs to tbx-login in tbx-login.service; the old owner tbx-adapt fails."""
        with TmpDir() as d:
            old = "LISTEN 0 5 127.0.0.1:15120 0.0.0.0:* uid:991 ino:4 sk:4 cgroup:/system.slice/tbx-adapt.service <->"
            r, calls = run(d, "periodic", listeners={15120: old})
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(STOP, calls)
        with TmpDir() as d:
            r, calls = run(d, "periodic")
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("ok: 15120 owned by tbx-login (tbx-login.service)", r.stdout)

    def test_login_user_not_created_yet(self):
        """Before the adapters the user does not exist: an empty 15120 only warns; a listener there fails."""
        with TmpDir() as d:
            r, calls = run(d, "periodic", listeners={15120: ""}, login_user=False)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("user tbx-login not created yet", r.stdout)
        with TmpDir() as d:
            r, calls = run(d, "periodic", login_user=False)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(STOP, calls)


    def test_route_adapter_port(self):
        """once user tbx-route exists, 15140 must be in the drop rule and owned by tbx-route."""
        with TmpDir() as d:   # the old table with the new user: refused, everything stopped
            r, calls = run(d, "periodic", route_user=True, listeners={15140: ROUTE_LINE})
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("port 15140 not in an agw-only drop rule", r.stdout)
            self.assertIn(STOP, calls)
        with TmpDir() as d:
            r, calls = run(d, "periodic", table=ROUTE_TABLE, route_user=True, listeners={15140: ROUTE_LINE})
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("ok: 15140 owned by tbx-route (tbx-route.service)", r.stdout)
        with TmpDir() as d:   # a login-adapter process squatting 15140
            squat = ROUTE_LINE.replace("uid:994", "uid:993").replace("tbx-route.service", "tbx-login.service")
            r, calls = run(d, "periodic", table=ROUTE_TABLE, route_user=True, listeners={15140: squat})
            self.assertNotEqual(r.returncode, 0)
        with TmpDir() as d:   # before the Claude classes: no user, old table, nothing on 15140 -> only a warning
            r, calls = run(d, "periodic")
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("user tbx-route not created yet", r.stdout)

    def test_mailmcp_port(self):
        """once user tbx-mailmcp exists, 15160 must be in the drop rule and owned by tbx-mailmcp."""
        lst = {15140: ROUTE_LINE, 15150: RELAY_LINE, 15160: MAILMCP_LINE}
        with TmpDir() as d:   # user exists, old table without 15160 -> fail and stop
            r, calls = run(d, "periodic", table=RELAY_TABLE, route_user=True, relay_user=True, mailmcp_user=True,
                           listeners=lst)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("port 15160 not in an agw-only drop rule", r.stdout)
            self.assertIn("systemctl stop tbx-mailmcp.service", calls)
        with TmpDir() as d:
            r, calls = run(d, "periodic", table=MAILMCP_TABLE, route_user=True, relay_user=True, mailmcp_user=True,
                           listeners=lst)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("ok: 15160 owned by tbx-mailmcp (tbx-mailmcp.service)", r.stdout)
        with TmpDir() as d:   # a shim squatting 15160
            squat = MAILMCP_LINE.replace("uid:996", "uid:991").replace("tbx-mailmcp.service", "tbx-fetch.service")
            r, calls = run(d, "periodic", table=MAILMCP_TABLE, route_user=True, relay_user=True, mailmcp_user=True,
                           listeners={15140: ROUTE_LINE, 15150: RELAY_LINE, 15160: squat})
            self.assertNotEqual(r.returncode, 0)

    def test_relay_port(self):
        """once user tbx-relay exists, 15150 must be in the drop rule and owned by tbx-relay."""
        lst = {15140: ROUTE_LINE, 15150: RELAY_LINE}
        with TmpDir() as d:   # the Claude classes table with the new user: refused, everything stopped
            r, calls = run(d, "periodic", table=ROUTE_TABLE, route_user=True, relay_user=True, listeners=lst)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("port 15150 not in an agw-only drop rule", r.stdout)
            self.assertIn(STOP, calls)
        with TmpDir() as d:
            r, calls = run(d, "periodic", table=RELAY_TABLE, route_user=True, relay_user=True, listeners=lst)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("ok: 15150 owned by tbx-relay (tbx-relay.service)", r.stdout)
        with TmpDir() as d:   # another service squatting 15150
            squat = RELAY_LINE.replace("uid:995", "uid:991").replace("tbx-relay.service", "tbx-fetch.service")
            r, calls = run(d, "periodic", table=RELAY_TABLE, route_user=True, relay_user=True,
                           listeners={15140: ROUTE_LINE, 15150: squat})
            self.assertNotEqual(r.returncode, 0)
        with TmpDir() as d:   # before long-running services: no user, nothing on 15150 -> only a warning
            r, calls = run(d, "periodic", table=ROUTE_TABLE, route_user=True, listeners={15140: ROUTE_LINE})
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertIn("user tbx-relay not created yet", r.stdout)


class TestRenderedUnits(unittest.TestCase):
    """The rendered nft table and units for the test site."""

    def test_drop_rules_match_loopback_only(self):
        # a host program talking to a remote server on one of these port numbers is not dropped (C45)
        from tests.helpers import rendered
        nft = rendered("install/nft/tbx_agw.nft")
        drops = [ln.strip() for ln in nft.splitlines() if ln.strip().endswith('"') and " drop " in ln]
        self.assertEqual(len(drops), 2, nft)
        for ln in drops:
            self.assertTrue(ln.startswith('oifname "lo" tcp dport '), ln)

    def test_nft_unit_follows_nftables_reloads(self):
        # Host reloads stop listeners before a flush; stops/restarts still take the table unit with them.
        from tests.helpers import rendered
        u = rendered("install/units/tbx-nft.service")
        for line in ("After=nftables.service\n", "PartOf=nftables.service\n",
                     "ExecReload=/usr/sbin/nft -f /etc/tbx/nft/tbx_agw.nft\n"):
            self.assertIn(line, u)
        self.assertNotIn("ReloadPropagatedFrom=", u)
        override = rendered("install/units/nftables.service.d/50-tbx.conf")
        self.assertIn("ExecReload=\n", override)
        self.assertIn("/install/github_nft.py reload-host\n", override)

    def test_telegram_shim_port_is_held_by_a_socket_unit(self):
        # the port agentgateway sends the bot token to is never free while the shim restarts (C7)
        from cli import core
        from common import config
        from tests.helpers import rendered
        sock = rendered("install/units/tbx-adapt.socket")
        self.assertIn("ListenStream=127.0.0.1:15110\n", sock)
        self.assertIn("Service=tbx-adapt.service\n", sock)
        svc = rendered("install/units/tbx-adapt.service")
        self.assertIn("Requires=tbx-nft.service tbx-adapt.socket\n", svc)
        units = core.core_units(config.site())
        self.assertLess(units.index("tbx-adapt.socket"), units.index("tbx-adapt.service"))


if __name__ == "__main__":
    unittest.main()
