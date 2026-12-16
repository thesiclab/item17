"""Offline read-back, startup and fallback checks for the operator's Docker egress lock."""
import json
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import mock

from common import config
from install.egress import operator_egress as eg

UID = 1001
MANAGER = f"user.slice/user-{UID}.slice/user@{UID}.service"
GOLDEN = f"""#!/usr/sbin/nft -f
# item17 egress-lock (install/egress/operator_egress.py render): uid 1001 (operator) may not open network
# sockets from its user manager's unit cgroups; the interactive session (session scopes, login scopes) is not matched.
# Own table, replaced in one transaction; no other table is touched.
table inet host1_operator_egress
delete table inet host1_operator_egress
table inet host1_operator_egress {{
\tchain output {{
\t\ttype filter hook output priority filter - 5; policy accept;
\t\tmeta skuid != 1001 accept
\t\tsocket cgroupv2 level 3 "{MANAGER}" jump operator_manager
\t}}

\tchain operator_manager {{
\t\tsocket cgroupv2 level 4 "{MANAGER}/app.slice" goto refuse
\t\tsocket cgroupv2 level 4 "{MANAGER}/session.slice" goto refuse
\t\tsocket cgroupv2 level 4 "{MANAGER}/background.slice" goto refuse
\t\tsocket cgroupv2 level 4 "{MANAGER}/init.scope" goto refuse
\t}}

\tchain refuse {{
\t\tlimit rate 6/minute log prefix "host1-operator-egress refused: " level info
\t\tmeta l4proto tcp counter reject with tcp reset
\t\tcounter reject
\t}}
}}
"""


def match(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def meta(key, right, op="=="):
    return match({"meta": {"key": key}}, right, op)


def payload(protocol, field, right):
    return match({"payload": {"protocol": protocol, "field": field}}, right)


def cgroup(level, path):
    return match({"socket": {"key": "cgroupv2", "level": level}}, path)


def listing(*, docker=True, ranges=True, dns=False, proxy="127.0.0.1", dns_address="127.0.0.53"):
    """An nft JSON fixture with manager rules listed before output; rule order within each chain is unchanged."""
    tab = {"family": "inet", "table": "host1_operator_egress"}

    def chain(name, **fields):
        return {"chain": {**tab, "name": name, **fields}}

    def rule(name, *expr):
        return {"rule": {**tab, "chain": name, "expr": list(expr)}}

    def refuse(name, suffix):
        counter = {"counter": {"packets": 12, "bytes": 840}}
        return [rule(name, {"limit": {"rate": 6, "per": "minute", "burst": 5}},
                     {"log": {"prefix": "host1-operator-egress refused: " + suffix, "level": "info"}}),
                rule(name, meta("l4proto", 6), counter, {"reject": {"type": "tcp reset"}}),
                rule(name, counter, {"reject": {"type": "icmpx", "expr": "port-unreachable"}})]

    items = [{"table": {"family": "inet", "name": tab["table"]}}, chain("operator_manager")]
    for child in ("app.slice", "session.slice", "background.slice", "init.scope"):
        items.append(rule("operator_manager", cgroup(4, f"{MANAGER}/{child}"), {"goto": {"target": "refuse"}}))
    items.extend([chain("refuse"), *refuse("refuse", ""),
                  chain("output", type="filter", hook="output", prio=-5, policy="accept")])
    if docker:
        items.append(rule("output", cgroup(1, "host1docker.slice"), {"jump": {"target": "operator_docker"}}))
    skuid = {"set": [{"range": [200000, 265535]}, "operator"]} if ranges else UID
    items.extend([rule("output", meta("skuid", skuid, "!="), {"accept": None}),
                  rule("output", cgroup(3, MANAGER), {"jump": {"target": "operator_manager"}})])
    if docker:
        lo = meta("oif", "lo")
        items.extend([chain("operator_docker"),
                      rule("operator_docker", lo, match({"ct": {"key": "direction"}}, "reply"), {"accept": None}),
                      rule("operator_docker", lo, payload("ip", "daddr", proxy),
                           payload("tcp", "dport", 8765), {"accept": None})])
        if dns:
            items.append(rule("operator_docker", lo, payload("ip", "daddr", dns_address),
                              meta("l4proto", {"set": [17, "tcp"]}), payload("th", "dport", 53), {"accept": None}))
        items.extend([rule("operator_docker", {"goto": {"target": "refuse_docker"}}),
                      chain("refuse_docker"), *refuse("refuse_docker", "docker: ")])
        if proxy != "127.0.0.1":
            items.extend([chain("docker_proxy_output", type="nat", hook="output", prio=-100, policy="accept"),
                          rule("docker_proxy_output", cgroup(1, "host1docker.slice"), lo,
                               payload("ip", "daddr", "127.0.0.1"), payload("tcp", "dport", 8765),
                               {"dnat": {"addr": proxy, "family": "ip"}})])
    return {"nftables": items}


def rules(data, name):
    return [item["rule"]["expr"] for item in data["nftables"] if item.get("rule", {}).get("chain") == name]


class FakeHost:
    def __init__(self, events, initial=None):
        self.events = events
        self.calls = []
        self.loaded = []
        self.current = initial
        self.responses = []
        self.stop_rc = 0
        self.drains = True
        self.start_rc = 0
        self.start_error = None
        self.slice_on_start = True
        self.enabled = "enabled"
        self.queue_rc = 0
        self.race = False

    def __call__(self, cmd, **kwargs):
        self.calls.append(cmd)
        if cmd[0] == eg.SETPRIV:
            return SimpleNamespace(returncode=0)
        if cmd[0] == eg.SYSTEMCTL:
            assert kwargs == {"env": {}}
            action, unit = cmd[1], cmd[-1]
            if action == "start" and unit.endswith(".slice"):
                if self.start_error:
                    raise self.start_error
                if self.slice_on_start and self.start_rc == 0 and not self.events.exists():
                    self.events.parent.mkdir(parents=True, exist_ok=True)
                    self.events.write_text("populated 0\n")
                return SimpleNamespace(returncode=self.start_rc)
            if action == "stop":
                if not self.stop_rc and self.drains:
                    self.events.write_text("populated 0\n")
                return SimpleNamespace(returncode=self.stop_rc)
            if action == "is-enabled":
                return SimpleNamespace(returncode=int(self.enabled == "disabled"), stdout=self.enabled)
            if cmd[1:3] == ["start", "--no-block"]:
                return SimpleNamespace(returncode=self.queue_rc)
        if cmd[:3] == [eg.NFT, "-j", "list"]:
            return SimpleNamespace(returncode=int(self.current is None), stdout=json.dumps(self.current))
        if cmd[:2] == [eg.NFT, "-f"]:
            self.loaded.append(Path(cmd[2]).read_text())
            result = self.responses.pop(0)
            if result is None:
                return SimpleNamespace(returncode=1, stderr="transaction rejected")
            self.current = result
            if self.race:
                self.events.write_text("populated 1\n")
            return SimpleNamespace(returncode=0)
        if cmd[:2] == [eg.NFT, "delete"]:
            self.current = None
            return SimpleNamespace(returncode=0)
        raise AssertionError(cmd)


class RootlessEgress(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.cg = self.root / "cgroups"
        self.events = self.cg / "host1docker.slice/cgroup.events"
        self.status = self.root / "run/status.json"
        self.table_input = self.root / "run/table.nft"
        for name in ("app.slice", "session.slice", "background.slice", "init.scope"):
            (self.cg / MANAGER / name).mkdir(parents=True, exist_ok=True)
        self.put("/etc/subuid", "operator:200000:65536\n")
        self.put("/etc/passwd", "operator:x:1001:1001::/home/operator:/bin/sh\n")
        # File metadata and contents are covered by the dedicated audit tests. Exercise real file-presence
        # detection, real range parsing and an independently controlled audit result without needing root.
        audit = mock.patch.object(eg.operator_docker, "docker_files_findings", return_value=[])
        quiet = mock.patch("builtins.print")
        self.audit = audit.start()
        self.addCleanup(audit.stop)
        quiet.start()
        self.addCleanup(quiet.stop)

    def put(self, path, text):
        file = self.root / path.lstrip("/")
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text)

    def setup_install(self):
        self.put("/etc/systemd/system/host1-rootless-docker.service", "")
        self.put("/etc/systemd/system/host1docker.slice", "")

    def populate_slice(self, value="populated 1\n"):
        self.events.parent.mkdir(parents=True, exist_ok=True)
        self.events.write_text(value)

    def egress(self, *, docker=True, dns=False, proxy="127.0.0.1", dns_address="127.0.0.53"):
        document = {"schema": 1, "site": {"name": "host1", "prefix": "host1"}, "operator": {"user": "operator"},
                    "egress": {"docker": docker, "proxy": f"{proxy}:8765", "allow_dns": dns, "dns_address": dns_address}}
        return eg.Egress(s=config.parse(document), uid=UID, root=self.root)

    def load(self, host, *, e=None, **kwargs):
        return eg.load(e or self.egress(), host, self.cg, str(self.table_input), self.status, **kwargs)

    def verify(self, host, sent, *, e=None):
        return eg.verify(e or self.egress(), host, self.cg, str(self.table_input), self.status, send=sent.append)

    def test_verify_reloads_when_subordinate_uid_ranges_change(self):
        self.setup_install()
        self.populate_slice("populated 0\n")
        self.put("/etc/subuid", "operator:300000:65536\n")
        host = FakeHost(self.events, listing())
        updated = listing()
        rules(updated, "output")[1][0]["match"]["right"]["set"][0]["range"] = [300000, 365535]
        host.responses = [updated]
        sent = []
        self.assertEqual(self.verify(host, sent), 0)
        self.assertIn("meta skuid != { 1001, 300000-365535 }", host.loaded[0])
        self.assertEqual(sent[0]["counts"], {"egress_reloaded": 1, "egress_reload_failed": 0})

    def test_verify_without_the_manager_does_not_leave_the_daemon_running(self):
        self.setup_install()
        self.populate_slice()
        for child in (self.cg / MANAGER).iterdir():
            child.rmdir()
        (self.cg / MANAGER).rmdir()
        host = FakeHost(self.events, listing())
        self.assertEqual(self.verify(host, []), 0)
        self.assertEqual(self.events.read_text(), "populated 0\n")
        self.assertEqual(host.loaded, [])
        self.assertFalse(eg.read_status(self.status)["docker"]["match"])
        self.assertTrue(eg.status_findings(self.status))

    def test_docker_off_render_is_the_exact_base_table(self):
        self.assertEqual(self.egress(docker=False, dns=True).render(), GOLDEN)
        self.assertEqual(eg.Egress("host1", "operator", UID, root=self.root).render(), GOLDEN)

    def test_docker_jump_precedes_uid_exemption_and_dns_is_opt_in(self):
        text = self.egress().render()
        self.assertLess(text.index('level 1 "host1docker.slice" jump operator_docker'),
                        text.index("meta skuid != { 1001, 200000-265535 } accept"))
        self.assertIn('oif "lo" ct direction reply accept\n\t\toif "lo" ip daddr 127.0.0.1 tcp dport 8765 accept', text)
        dns = 'oif "lo" ip daddr 127.0.0.53 meta l4proto { tcp, udp } th dport 53 accept'
        self.assertNotIn(dns, text)
        self.assertIn(dns, self.egress(dns=True).render())
        self.assertNotIn("host1docker.slice", self.egress().base().render())

    def test_nft_readback_requires_the_configured_dns_address(self):
        address = "127.0.0.54"
        e = self.egress(dns=True, dns_address=address)
        self.assertIn(f'oif "lo" ip daddr {address} meta l4proto {{ tcp, udp }} th dport 53 accept', e.render())
        self.assertEqual(eg.table_diffs(e, json.dumps(listing(dns=True, dns_address=address))), [])
        self.assertTrue(eg.table_diffs(e, json.dumps(listing(dns=True))))
        self.assertNotIn(address, self.egress(dns_address=address).render())

    def test_proxy_alias_translation_is_confined_to_the_same_slice_address_and_port(self):
        proxy = "127.0.0.2"
        e = self.egress(proxy=proxy)
        self.assertIn('level 1 "host1docker.slice" oif "lo" ip daddr 127.0.0.1 tcp dport 8765 dnat ip to 127.0.0.2',
                      e.render())
        self.assertNotIn("docker_proxy_output", self.egress().render())
        self.assertEqual(eg.table_diffs(e, json.dumps(listing(proxy=proxy))), [])
        for statement in range(5):
            with self.subTest(statement=statement):
                data = listing(proxy=proxy)
                del rules(data, "docker_proxy_output")[0][statement]
                self.assertTrue(eg.table_diffs(e, json.dumps(data)))
        data = listing(proxy=proxy)
        rules(data, "docker_proxy_output")[0][-1]["dnat"]["addr"] = "127.0.0.3"
        self.assertTrue(eg.table_diffs(e, json.dumps(data)))

    def test_readback_accepts_unordered_chains_and_sets(self):
        for dns in (False, True):
            with self.subTest(dns=dns):
                data = listing(dns=dns)
                rules(data, "output")[1][0]["match"]["right"] = ["operator", {"range": [200000, 265535]}]
                self.assertEqual(eg.table_diffs(self.egress(dns=dns), json.dumps(data)), [])

    def test_readback_rejects_widening_and_bad_types(self):
        def change(data, chain, rule_no, statement, right):
            rules(data, chain)[rule_no][statement]["match"]["right"] = right

        def move_uid_exemption_first(data):
            jump, exemption, _ = [item for item in data["nftables"] if item.get("rule", {}).get("chain") == "output"]
            items = data["nftables"]
            items.remove(exemption)
            items.insert(items.index(jump), exemption)

        changes = {
            "numeric cgroup id": lambda d: change(d, "output", 0, 0, 12345),
            "float cgroup level": lambda d: rules(d, "output")[0][0]["match"]["left"]["socket"].update(level=1.0),
            "scalar skuid": lambda d: change(d, "output", 1, 0, UID),
            "malformed range": lambda d: change(d, "output", 1, 0, [UID, {"range": [200000.0, 265535]}]),
            "floating proxy port": lambda d: change(d, "operator_docker", 1, 2, 8765.0),
            "other loopback endpoint": lambda d: change(d, "operator_docker", 1, 1, "127.0.0.2"),
            "any proxy interface": lambda d: rules(d, "operator_docker")[1].pop(0),
            "any reply interface": lambda d: rules(d, "operator_docker")[0].pop(0),
            "malformed dns set": lambda d: change(d, "operator_docker", 2, 2, {"set": [{"range": [6, 17]}]}),
            "early uid exemption": move_uid_exemption_first,
            "dormant table": lambda d: d["nftables"][0]["table"].update(flags=["dormant"]),
            "floating chain priority": lambda d: next(item["chain"] for item in d["nftables"]
                                                      if item.get("chain", {}).get("name") == "output").update(prio=-5.0),
            "float log rate": lambda d: rules(d, "refuse_docker")[0][0]["limit"].update(rate=6.0),
            "wrong log prefix": lambda d: rules(d, "refuse_docker")[0][1]["log"].update(prefix="unrelated: "),
            "missing log level": lambda d: rules(d, "refuse_docker")[0][1]["log"].pop("level"),
            "missing reject counter": lambda d: rules(d, "refuse_docker")[2].pop(0),
            "UDP no longer refused": lambda d: rules(d, "refuse_docker")[2][-1].update(reject={"type": "tcp reset"}),
            "manager UDP no longer refused": lambda d: rules(d, "refuse")[2].insert(0, meta("l4proto", "tcp")),
            "malformed expression": lambda d: rules(d, "output")[0].insert(0, ["unknown"]),
            "accept instead of refuse": lambda d: rules(d, "operator_docker")[-1].__setitem__(0, {"accept": None}),
        }
        for name, mutate in changes.items():
            with self.subTest(name=name):
                data = listing(dns=True)
                mutate(data)
                self.assertTrue(eg.table_diffs(self.egress(dns=True), json.dumps(data)))
        for value in ("not json", "[]", '{"nftables":null}'):
            self.assertTrue(eg.table_diffs(self.egress(), value))

    def test_enabled_but_not_installed_loads_base_and_retains_ranges(self):
        host = FakeHost(self.events)
        host.responses = [listing(docker=False)]
        self.assertEqual(self.load(host), 0)
        self.assertIn("meta skuid != { 1001, 200000-265535 }", host.loaded[0])
        self.assertFalse(eg.read_status(self.status)["docker"]["installed"])
        self.assertEqual(eg.require_docker(self.egress(), host, self.cg), 1)

    def test_load_starts_root_slice_before_loading_and_gate_only_lists(self):
        self.setup_install()
        host = FakeHost(self.events)
        host.responses = [listing()]
        self.assertEqual(self.load(host), 0)
        self.assertLess(host.calls.index([eg.SYSTEMCTL, "start", "host1docker.slice"]),
                        host.calls.index([eg.NFT, "-f", str(self.table_input)]))
        self.assertFalse(any("is-enabled" in cmd for cmd in host.calls))
        self.assertTrue(eg.read_status(self.status)["docker"]["match"])
        host.calls.clear()
        self.assertEqual(eg.require_docker(self.egress(), host, self.cg), 0)
        self.assertEqual(host.calls, [[eg.NFT, "-j", "list", "table", "inet", "host1_operator_egress"]])

    def test_gate_refuses_missing_table_base_stale_or_bad_policy(self):
        self.setup_install()
        self.populate_slice("populated 0\n")
        e = self.egress()
        stale = listing()
        rules(stale, "output")[0][0]["match"]["right"] = 23456
        for initial in (None, listing(docker=False), stale):
            host = FakeHost(self.events, initial)
            self.assertEqual(eg.require_docker(e, host, self.cg), 1)
            self.assertTrue(all(cmd[:3] == [eg.NFT, "-j", "list"] for cmd in host.calls))
        host = FakeHost(self.events, listing())
        self.audit.return_value = ["unit has an override"]
        self.assertEqual(eg.require_docker(e, host, self.cg), 1)
        self.audit.return_value = []
        self.events.unlink()
        self.events.parent.rmdir()
        self.assertEqual(eg.require_docker(e, host, self.cg), 1)
        self.populate_slice("populated 0\n")
        self.put("/etc/subuid", "operator:200000:65536\nbad row\n")
        self.assertEqual(eg.require_docker(e, host, self.cg), 1)
        self.assertEqual(eg.require_docker(self.egress(docker=False), host, self.cg), 1)
        with mock.patch.object(eg, "Egress", return_value=e), mock.patch.object(eg.os, "geteuid", return_value=UID):
            self.assertEqual(eg.main(["require-docker"]), 2)

    def test_bad_policy_drains_before_base_load_and_keeps_good_ranges(self):
        self.setup_install()
        self.populate_slice()
        self.put("/etc/subuid", "operator:200000:65536\nnot a range\n")
        self.audit.return_value = ["the slice has unexpected directives"]
        host = FakeHost(self.events, listing())
        host.responses = [listing(docker=False)]
        self.assertEqual(self.load(host), 1)
        stop = host.calls.index([eg.SYSTEMCTL, "stop", "host1-rootless-docker.service"])
        self.assertLess(stop, host.calls.index([eg.NFT, "-f", str(self.table_input)]))
        self.assertEqual(host.loaded, [self.egress().base().render()])
        state = eg.read_status(self.status)
        self.assertTrue(state["match"])
        self.assertFalse(state["docker"]["match"])
        self.assertTrue(eg.status_findings(self.status))

    def test_unit_only_half_install_never_passes_for_not_installed(self):
        self.put("/etc/systemd/system/host1-rootless-docker.service", "")
        self.audit.return_value = ["half a Docker install"]
        host = FakeHost(self.events)
        host.responses = [listing(docker=False)]
        self.assertEqual(self.load(host), 1)
        self.assertEqual(host.loaded, [self.egress().base().render()])
        self.assertTrue(eg.read_status(self.status)["docker"]["installed"])
        self.assertEqual(eg.require_docker(self.egress(), host, self.cg), 1)

    def test_root_slice_start_refused_missing_or_unavailable_falls_back(self):
        self.setup_install()
        for error in ("missing", "refused", OSError(), subprocess.TimeoutExpired("systemctl", 60)):
            with self.subTest(error=error):
                host = FakeHost(self.events)
                host.responses = [listing(docker=False)]
                host.slice_on_start = False
                host.start_rc = int(error == "refused")
                host.start_error = error if isinstance(error, Exception) else None
                self.assertEqual(self.load(host), 1)
                self.assertEqual(host.loaded, [self.egress().base().render()])

    def test_full_transaction_or_readback_failure_falls_back(self):
        self.setup_install()
        for broken in (None, {"nftables": []}):
            with self.subTest(broken=broken):
                host = FakeHost(self.events)
                host.responses = [broken, listing(docker=False)]
                self.assertEqual(self.load(host, recover_docker=True), 1)
                self.assertIn('level 1 "host1docker.slice"', host.loaded[0])
                self.assertEqual(host.loaded[1], self.egress().base().render())
                self.assertNotIn([eg.SYSTEMCTL, "start", "--no-block", "host1-rootless-docker.service"], host.calls)

    def test_stop_failure_or_unconfirmed_empty_never_replaces_prior_table(self):
        self.setup_install()
        self.audit.return_value = ["bad unit"]
        for rc, drains, state in ((1, True, "populated 1\n"), (0, False, "populated 1\n"),
                                  (0, False, "frozen 0\n"), (0, False, "populated 1\npopulated 0\n")):
            with self.subTest(rc=rc, drains=drains, state=state):
                self.populate_slice(state)
                prior = listing()
                host = FakeHost(self.events, prior)
                host.stop_rc, host.drains = rc, drains
                self.assertEqual(self.load(host), 1)
                self.assertIs(host.current, prior)
                self.assertEqual(host.loaded, [])
                self.assertFalse(eg.read_status(self.status)["docker"]["match"])

    def test_base_swap_rechecks_for_a_concurrent_daemon_start(self):
        self.setup_install()
        self.audit.return_value = ["bad unit"]
        self.populate_slice("populated 0\n")
        host = FakeHost(self.events, listing())
        host.responses = [listing(docker=False)]
        host.race = True
        self.assertEqual(self.load(host), 1)
        stop = host.calls.index([eg.SYSTEMCTL, "stop", "host1-rootless-docker.service"])
        self.assertGreater(stop, host.calls.index([eg.NFT, "-f", str(self.table_input)]))
        self.assertEqual(self.events.read_text(), "populated 0\n")

    def test_removed_install_or_disabled_config_does_not_release_live_daemon(self):
        self.populate_slice()
        host = FakeHost(self.events, listing())
        host.responses = [listing(docker=False)]
        self.assertEqual(self.load(host), 0)
        self.assertIn([eg.SYSTEMCTL, "stop", "host1-rootless-docker.service"], host.calls)
        self.setup_install()
        self.populate_slice()
        host = FakeHost(self.events, listing())
        host.responses = [listing(docker=False, ranges=False)]
        self.assertEqual(self.load(host, e=self.egress(docker=False)), 1)
        self.assertEqual(host.loaded, [GOLDEN])
        self.assertIn([eg.SYSTEMCTL, "stop", "host1-rootless-docker.service"], host.calls)

    def test_delete_requires_uninstall_and_drained_slice(self):
        self.setup_install()
        host = FakeHost(self.events, listing())
        e = self.egress()
        self.assertEqual(eg.delete(e, host, self.cg), 1)
        for file in (self.root / "etc/systemd/system").iterdir():
            file.unlink()
        self.populate_slice()
        self.assertEqual(eg.delete(e, host, self.cg), 1)
        self.assertEqual(host.calls, [])
        self.populate_slice("populated 0\n")
        self.assertEqual(eg.delete(e, host, self.cg), 0)
        self.assertIsNone(host.current)

    def test_verify_recovers_a_stale_table_and_only_queues_enabled_docker(self):
        self.setup_install()
        sent = []
        for state in ("enabled", "disabled"):
            with self.subTest(state=state):
                stale = listing()
                rules(stale, "output")[0][0]["match"]["right"] = 56789
                host = FakeHost(self.events, stale)
                host.enabled = state
                host.responses = [listing()]
                self.assertEqual(self.verify(host, sent), 0)
                self.assertEqual(len(host.loaded), 1)
                queue = [eg.SYSTEMCTL, "start", "--no-block", "host1-rootless-docker.service"]
                if state == "enabled":
                    self.assertEqual(host.calls[-1], queue)
                else:
                    self.assertNotIn(queue, host.calls)
                self.assertEqual(sent[-1]["counts"], {"egress_reloaded": 1, "egress_reload_failed": 0})
                self.assertEqual(self.verify(host, sent), 0)
                self.assertEqual(len(host.loaded), 1)
        self.assertEqual(len(sent), 2)

    def test_recovery_failure_keeps_full_table_and_verify_retries_without_reload(self):
        self.setup_install()
        host = FakeHost(self.events)
        host.responses = [listing()]
        host.queue_rc = 1
        self.assertEqual(self.load(host, recover_docker=True), 1)
        self.assertTrue(eg.read_status(self.status)["docker"]["match"])
        self.assertTrue(eg.status_findings(self.status))
        host.queue_rc = 0
        sent = []
        self.assertEqual(self.verify(host, sent), 0)
        self.assertEqual(len(host.loaded), 1)
        self.assertEqual(sent, [])
        self.assertFalse(eg.status_findings(self.status))

    def test_verify_does_not_accept_matching_rules_when_unit_policy_is_bad(self):
        self.setup_install()
        self.populate_slice()
        self.audit.return_value = ["the unit has an override"]
        host = FakeHost(self.events, listing())
        host.responses = [listing(docker=False)]
        sent = []
        self.assertEqual(self.verify(host, sent), 1)
        self.assertEqual(host.loaded, [self.egress().base().render()])
        self.assertEqual(sent[0]["counts"], {"egress_reloaded": 1, "egress_reload_failed": 1})
