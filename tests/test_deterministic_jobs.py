"""Agent-job manifests exercise the normal native installer and sandbox, not a second runner."""
from pathlib import Path
import tempfile
import unittest

from cli import klass
from common import config
from manifest import generate, schema


SITE = '''schema = 1
[site]
name = "example"
[network]
lan_cidrs = ["192.0.2.20/32"]
[classes]
privileged_code_dir = "/usr/local/lib/site-code"
read_everything = ["archive-reader"]
[classes.backup_network]
archive-reader = ["192.0.2.7/32"]
archive-copy = ["127.0.0.53", "198.51.100.0/24"]
'''
COMMAND = ["/usr/bin/python3", "-I", "/usr/local/lib/site-code/run.py"]
FORWARD = {"forward": {"peer": {"to": "192.0.2.20:443", "allow": ["192.0.2.20"]}}}
SERVICE = {"heartbeat_sec": 60, "ingress": {"web": "127.0.0.1:8090"}}


def job(**options):
    return {"schema": 1, "class": "report-writer", "uid": 20321, "agent": {"engine": "deterministic"},
            "command": COMMAND + ["run"], "helpers": {"test": COMMAND + ["--test"]}, **options}


def backup():
    return job(**{"class": "archive-copy"}, schedule={"on_calendar": ["daily"]},
               sandbox={"private_network": False, "ip_address_allow": ["127.0.0.53", "198.51.100.0/24"]})


class DeterministicJobs(unittest.TestCase):
    def setUp(self):
        self.enterContext(config.using(config.loads(SITE)))

    def test_service_runs_behind_only_its_declared_relay(self):
        m = schema.parse(job(service=SERVICE, sandbox=FORWARD))
        files = klass.class_files(m, config.site())
        base = "i17-job-report-writer-fwd-peer"
        self.assertEqual(klass.activators(files), [base + ".socket", "i17-job-report-writer-in-web.socket", m.unit])
        unit = files[klass.SYSTEM_UNIT_DIR + m.unit]
        for line in ("PrivateNetwork=yes", "IPAddressDeny=any", "Restart=always", f"After={base}.socket",
                     "Environment=I17_FORWARD_PEER=/run/i17-fwd/report-writer-peer.sock"):
            self.assertIn(line, unit.splitlines())
        socket = files[klass.SYSTEM_UNIT_DIR + base + ".socket"]
        self.assertIn("SocketUser=job-report-writer\n", socket)
        self.assertIn("SocketMode=0600\n", socket)
        relay = files[klass.SYSTEM_UNIT_DIR + base + ".service"]
        self.assertIn("--exit-idle-time=10min 192.0.2.20:443\n", relay)
        self.assertIn("IPAddressDeny=any\nIPAddressAllow=192.0.2.20\n", relay)
        test = files[klass.SYSTEM_UNIT_DIR + m.test_unit]
        self.assertNotIn("Restart=always", test)
        self.assertNotIn("BindPaths=/run/i17-job-report-writer", test)  # not created until the service starts
        self.assertIn("PrivateNetwork=yes", test)
        for address in ("192.0.2.21", "192.0.2.20/32"):
            with self.subTest(address=address), self.assertRaisesRegex(schema.ManifestError, "exactly"):
                schema.parse(job(service=SERVICE, sandbox={"forward": {
                    "peer": {"to": "192.0.2.20:443", "allow": [address]}}}))

    def test_job_and_helper_cannot_replace_a_relay(self):
        m = schema.parse(job(service=SERVICE, sandbox=FORWARD))
        other = schema.parse(job(**{"class": "report-writer-fwd-peer", "uid": 20322}))
        with self.assertRaisesRegex(schema.ManifestError, "fwd-peer.service"):
            schema.check_units({m.job_class: m, other.job_class: other})
        data = job(service=SERVICE, sandbox=FORWARD)
        data["helpers"]["in-web"] = COMMAND + ["serve"]
        with self.assertRaisesRegex(schema.ManifestError, "in-web.service"):
            schema.check_units({m.job_class: schema.parse(data)})

    def test_model_engine_limits_are_unchanged(self):
        for engine in ("claude", "codex", "hermes"):
            agent = {"engine": engine}
            if engine != "hermes":
                agent.update(brief="/usr/local/lib/brief.txt", time_limit_sec=300)
            data = job(agent=agent, io={"publishes": True, "consumes_queue": True})
            self.assertEqual(schema.parse(data).agent["engine"], engine)
            with self.subTest(engine=engine), self.assertRaisesRegex(schema.ManifestError, "no forwarders"):
                schema.parse(data | {"sandbox": FORWARD})
            with self.subTest(engine=engine), self.assertRaisesRegex(schema.ManifestError, "private_network"):
                schema.parse(backup() | {"agent": agent, "io": {"publishes": True}})
            if engine == "hermes":
                self.assertTrue(schema.parse(data | {"service": SERVICE}).long_running)
            else:
                for option in ({"service": SERVICE}, {"schedule": {"queue_trigger": "@main"}}):
                    with self.subTest(engine=engine, option=option), self.assertRaisesRegex(schema.ManifestError, "one-shot"):
                        schema.parse(data | option)

    def test_manual_and_event_only_jobs_have_no_implicit_timer(self):
        manual = schema.parse(job())
        self.assertEqual(klass.activators(generate.files_for(manual)), [])
        event = schema.parse(job(schedule={"path_changed": ["/srv/pub/notes/today.json"]}))
        self.assertEqual(klass.activators(generate.files_for(event)), [event.path_unit])
        self.assertIn("PathChanged=/srv/pub/notes/today.json\n", generate.path_unit(event))
        data = job(io={"consumes_queue": True}, schedule={"queue_trigger": "take"})
        data["helpers"]["take"] = COMMAND + ["take"]
        m = schema.parse(data)
        self.assertIn("Unit=i17-job-report-writer-take.service\n", generate.queue_path_unit(m))
        self.assertEqual(klass.activators(generate.files_for(m)), [m.queue_path_unit])
        for bad in ({"io": {}}, {"schedule": {"queue_trigger": "test"}}, {"service": SERVICE}):
            with self.subTest(bad=bad), self.assertRaisesRegex(schema.ManifestError, "queue_trigger"):
                schema.parse(data | bad)

    def test_boot_queue_fallback_and_service_helper_timer(self):
        for mode in ("json", "uuid"):
            data = job(io={"consumes_queue": True}, schedule={"queue_start": mode})
            with self.assertRaisesRegex(schema.ManifestError, "fallback timer"):
                schema.parse(data)
            data["schedule"].update(on_boot_sec="2min", on_unit_active_sec="15min")
            m = schema.parse(data)
            self.assertIn("PathExistsGlob=/srv/queue/report-writer/", generate.path_unit(m))
            self.assertIn("OnBootSec=2min\nOnUnitActiveSec=15min\n", generate.timer(m))
        data = job(service=SERVICE, schedule={"helpers": {"check": {"on_calendar": ["daily"]}}})
        data["helpers"]["check"] = COMMAND + ["check"]
        service = schema.parse(data)
        self.assertIn("OnCalendar=daily\n", generate.timer(service, "check"))
        self.assertIsNone(generate.timer(service))
        with self.assertRaisesRegex(schema.ManifestError, "no schedule"):
            schema.parse(job(service=SERVICE, schedule={"on_boot_sec": "2min"}))

    def test_every_mode_requires_test_of_same_entry_point_and_keeps_agent_environment_reserved(self):
        for data in (job(), job(service=SERVICE), job(schedule={"on_calendar": ["daily"]}), backup()):
            with self.subTest(cls=data["class"]), self.assertRaisesRegex(schema.ManifestError, "TEST helper"):
                schema.parse(data | {"helpers": {}})
            for cmd in (["/usr/bin/python3", "-I", "/usr/local/lib/site-code/other.py"],
                        ["/usr/bin/python3", "-I", "-B", COMMAND[-1]]):
                with self.subTest(cmd=cmd), self.assertRaisesRegex(schema.ManifestError, "entry point|root-owned"):
                    schema.parse(data | {"helpers": {"test": cmd}})
            for key in ("I17_AGENT_ENGINE", "I17_PUB_DIR", "STATE_DIRECTORY"):
                with self.subTest(key=key), self.assertRaisesRegex(schema.ManifestError, "agent job unit"):
                    schema.parse(data | {"environment": {key: "value"}})
        with self.assertRaisesRegex(schema.ManifestError, "TEST helper"):
            schema.parse(job(schedule={"helpers": {"test": {"on_calendar": ["daily"]}}}))

    def test_single_json_consumer(self):
        data = job(io={"consumes_queue": True}, schedule={
            "on_calendar": ["hourly"], "queue_start": "json", "queue_trigger": "take"})
        data["helpers"]["take"] = COMMAND + ["take"]
        with self.assertRaisesRegex(schema.ManifestError, "one JSON queue consumer"):
            schema.parse(data)

    def test_backup_requires_literal_entry_point(self):
        for name in ("command", "test", "verify"):
            data = backup()
            argv = COMMAND[:2] + ["/usr/local/lib/site-code/${PROGRAM}"]
            (data if name == "command" else data["helpers"])[name] = argv
            with self.subTest(name=name), self.assertRaisesRegex(schema.ManifestError, "literal"):
                schema.parse(data)

    def test_backup_mounts_only_site_approved_release_input(self):
        store = "/usr/local/lib/i17-jobs"
        path = store + "/current/inputs/filter.txt"
        data = backup() | {"environment": {"FILTER": path}}
        site = SITE + "\n[jobs_store]\nenabled = true\n"
        with config.using(config.loads(site)), self.assertRaisesRegex(schema.ManifestError, "release_data_binds"):
            schema.parse(data)
        with config.using(config.loads(site + f'\n[classes.release_data_binds]\narchive-copy = ["{path}"]\n')):
            m = schema.parse(data)
            for helper, release in ((None, "current"), ("test", "candidate")):
                text = generate.service(m, helper)
                self.assertIn(f"{store}/{release}/inputs/filter.txt:{store}/run/inputs/filter.txt", text)
                self.assertNotIn(f"{store}/{release}:{store}/run", text)

    def test_backup_limits_cover_main_test_and_scheduled_helpers(self):
        data = backup()
        data["helpers"]["verify"] = COMMAND + ["verify"]
        data["schedule"]["helpers"] = {"verify": {"on_calendar": ["weekly"]}}
        m = schema.parse(data)
        for helper in (None, "test", "verify"):
            text = generate.service(m, helper)
            self.assertIn("IPAddressDeny=any\nIPAddressAllow=127.0.0.53 198.51.100.0/24\n", text)
            self.assertNotIn("CAP_DAC_READ_SEARCH", text)
        data["sandbox"]["read_everything"] = True
        with self.assertRaisesRegex(schema.ManifestError, "read_everything"):
            schema.parse(data)
        data["class"] = "archive-reader"
        data["sandbox"]["ip_address_allow"] = ["192.0.2.7/32"]
        self.assertIn("AmbientCapabilities=CAP_DAC_READ_SEARCH", generate.service(schema.parse(data)))

    def test_direct_network_requires_site_class_exact_addresses_and_trusted_code(self):
        data = backup()
        for bad in ({"class": "unknown"}, {"schedule": {}}, {"service": SERVICE},
                    {"sandbox": data["sandbox"] | {"ip_address_allow": ["192.0.2.7/32"]}},
                    {"sandbox": data["sandbox"] | {"ip_address_allow": ["0.0.0.0/0"]}},
                    {"sandbox": data["sandbox"] | {"bind_read_only": ["/srv/jobs/data"]}},
                    {"sandbox": data["sandbox"] | FORWARD}):
            with self.subTest(bad=bad), self.assertRaisesRegex(schema.ManifestError, "backup"):
                schema.parse(data | bad)
        with self.assertRaisesRegex(schema.ManifestError, "reserved"):
            schema.parse(data | {"environment": {"LD_AUDIT": "value"}})
        with self.assertRaisesRegex(schema.ManifestError, "backup network"):
            schema.parse(data | {"helpers": data["helpers"] | {"verify": COMMAND + ["verify"]},
                                 "schedule": {"on_calendar": ["daily"], "helpers": {"verify": {"on_boot_sec": "1min"}}}})
        del data["agent"]
        with self.assertRaisesRegex(schema.ManifestError, "backup"):
            schema.parse(data)
        for key in ("command", "test", "verify"):
            data = backup()
            target = data if key == "command" else data["helpers"]
            target[key] = ["/bin/true"]
            with self.subTest(key=key), self.assertRaisesRegex(schema.ManifestError, "root-owned"):
                schema.parse(data)
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root, "usr/local/lib/site-code")
            folder.mkdir(parents=True)
            folder.chmod(0o777)
            with self.assertRaisesRegex(schema.ManifestError, "privileged_code_dir"):
                schema.check_privileged_code(schema.parse(backup()), root)

    def test_site_cannot_authorize_unspecified_or_broad_backup_destinations(self):
        for bad in ('"192.0.2.7"', '[]', '["localhost"]', '["127.0.0.1"]', '["0.0.0.0/0"]',
                    '["192.0.2.0/23"]', '["192.0.2.7/24"]', '["192.0.2.7", "192.0.2.7"]'):
            with self.subTest(bad=bad), self.assertRaisesRegex(config.SiteError, "backup_network"):
                config.loads(SITE + f'other-copy = {bad}\n')
