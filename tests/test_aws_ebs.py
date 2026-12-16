"""The AWS login adapter aws-ebs (adapt/aws_ebs.py, docs/aws-ebs.md). Offline: a fake EC2 Query API, a fake signing
helper and a fake ssh. Every id here is a placeholder (the AWS documentation account, TEST-NET addresses)."""

import contextlib
import io
import json
import os
import re
import shutil
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
import datetime as dt
from unittest.mock import patch

from adapt import aws_ebs as ae
from common import aws_sigv4, ebs_verbs as ev
from common import config
from common.log import Log
from install import render
from tests.helpers import ROOT
from tools import ebs as ebs_cli

EXAMPLE = os.path.join(ROOT, "examples", "aws-ebs", "config.json")
VOL = "vol-0123456789abcdef0"
NS = "http://ec2.amazonaws.com/doc/2016-11-15/"
SECRET = "SECRETxSECRETxSECRETxSECRETxSECRETx0000"
TOKEN = "TOKENxTOKENxTOKENxTOKEN"
T0 = 1893492000.0   # 2030-01-01T10:00:00Z, two hours before the example's one-off window


def example_text():
    return render.fill(Path(EXAMPLE).read_text(), config.site(), EXAMPLE)


def load_example():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "config.json"
        path.write_text(example_text())
        return ae.load_config(str(path))


def iso(t):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t


class FakeEC2:
    """Answers the five actions the adapter uses, as the EC2 Query API does (XML, version 2016-11-15)."""

    def __init__(self, clock):
        self.clock = clock
        self.vol = {"size": 512, "type": "gp3", "iops": 3000, "throughput": 125, "status": "in-use"}
        self.mods = []          # dicts: state, start, target size/type/iops/throughput, original...
        self.snaps = []         # dicts: id, state, start, tags
        self.calls = []         # (action, params, headers)
        self.fail = {}          # action -> (http status, code, message)
        self.readback_type = None

    def __call__(self, url, headers, body):
        assert url == "https://ec2.us-east-1.amazonaws.com/"
        p = dict(urllib.parse.parse_qsl(body.decode()))
        a = p["Action"]
        self.calls.append((a, p, headers))
        if a in self.fail:
            st, code, msg = self.fail[a]
            return st, (f"<Response><Errors><Error><Code>{code}</Code><Message>{msg}</Message></Error></Errors>"
                        f"<RequestID>r</RequestID></Response>").encode()
        return 200, getattr(self, "a_" + a)(p).encode()

    def _wrap(self, name, inner):
        return f'<?xml version="1.0" encoding="UTF-8"?><{name}Response xmlns="{NS}"><requestId>r</requestId>{inner}</{name}Response>'

    def a_DescribeVolumes(self, p):
        if p.get("VolumeId.1") != VOL:
            return self._wrap("DescribeVolumes", "<volumeSet/>")
        v = self.vol
        return self._wrap("DescribeVolumes", (
            f"<volumeSet><item><volumeId>{VOL}</volumeId><size>{v['size']}</size><snapshotId/>"
            f"<availabilityZone>us-east-1a</availabilityZone><status>{v['status']}</status>"
            f"<createTime>2029-01-01T00:00:00.000Z</createTime><attachmentSet><item><volumeId>{VOL}</volumeId>"
            f"<instanceId>i-0123456789abcdef0</instanceId><device>/dev/sdf</device><status>attached</status>"
            f"</item></attachmentSet><volumeType>{v['type']}</volumeType><iops>{v['iops']}</iops>"
            f"<encrypted>false</encrypted><multiAttachEnabled>false</multiAttachEnabled>"
            f"<throughput>{v['throughput']}</throughput></item></volumeSet>"))

    def _mod_xml(self, m, tag="item"):
        osize = "" if m["osize"] is None else f"<originalSize>{m['osize']}</originalSize>"
        oiops = "" if m.get("oiops", 3000) is None else f"<originalIops>{m.get('oiops', 3000)}</originalIops>"
        return (f"<{tag}><volumeId>{VOL}</volumeId><modificationState>{m['state']}</modificationState>"
                f"<targetSize>{m['tsize']}</targetSize><targetIops>{m['tiops']}</targetIops>"
                f"<targetVolumeType>{m['ttype']}</targetVolumeType><targetThroughput>{m['tthr']}</targetThroughput>"
                f"{osize}{oiops}<originalVolumeType>{m.get('otype', 'gp3')}</originalVolumeType>"
                f"<originalThroughput>{m.get('othr', 125)}</originalThroughput>"
                f"<progress>{m['progress']}</progress><startTime>{iso(m['start'])}</startTime></{tag}>")

    def a_DescribeVolumesModifications(self, p):
        if not self.mods:
            raise_xml = ("<Response><Errors><Error><Code>InvalidVolumeModification.NotFound</Code>"
                         "<Message>none</Message></Error></Errors></Response>")
            raise _Answer(400, raise_xml)
        return self._wrap("DescribeVolumesModifications",
                          "<volumeModificationSet>" + "".join(self._mod_xml(m) for m in self.mods) + "</volumeModificationSet>")

    def a_DescribeSnapshots(self, p):
        assert p["Owner.1"] == "self" and p["Filter.1.Name"] == "volume-id" and p["Filter.1.Value.1"] == VOL, p
        size, first = int(p.get("MaxResults", "1000")), int(p.get("NextToken", "0"))   # a page, the next's token
        assert 5 <= size <= 1000, p
        page = self.snaps[first:first + size]
        nxt = f"<nextToken>{first + size}</nextToken>" if first + size < len(self.snaps) else ""
        items = ""
        for s in page:
            tags = "".join(f"<item><key>{k}</key><value>{v}</value></item>" for k, v in s["tags"].items())
            items += (f"<item><snapshotId>{s['id']}</snapshotId><volumeId>{VOL}</volumeId><status>{s['state']}"
                      f"</status><startTime>{iso(s['start'])}</startTime><progress>10%</progress>"
                      f"<volumeSize>{self.vol['size']}</volumeSize><tagSet>{tags}</tagSet></item>")
        return self._wrap("DescribeSnapshots", f"<snapshotSet>{items}</snapshotSet>{nxt}")

    def a_CreateSnapshot(self, p):
        tags, n = {}, 1
        while f"TagSpecification.1.Tag.{n}.Key" in p:
            tags[p[f"TagSpecification.1.Tag.{n}.Key"]] = p[f"TagSpecification.1.Tag.{n}.Value"]
            n += 1
        sid = f"snap-0{len(self.snaps):016x}"
        self.snaps.insert(0, {"id": sid, "state": "pending", "start": self.clock(), "tags": tags})
        return self._wrap("CreateSnapshot", f"<snapshotId>{sid}</snapshotId><volumeId>{VOL}</volumeId>"
                                            f"<status>pending</status><startTime>{iso(self.clock())}</startTime>")

    def a_ModifyVolume(self, p):
        m = {"state": "modifying", "tsize": int(p["Size"]), "tiops": self.vol["iops"],
             "ttype": self.readback_type or self.vol["type"], "tthr": self.vol["throughput"],
             "osize": self.vol["size"], "progress": 0, "start": self.clock(), "otype": self.vol["type"],
             "oiops": self.vol["iops"], "othr": self.vol["throughput"]}
        self.mods.insert(0, m)
        return self._wrap("ModifyVolume", self._mod_xml(m, "volumeModification"))


class _Answer(Exception):
    def __init__(self, status, body):
        self.status, self.body = status, body


def transport_of(fake):
    def t(url, headers, body, ready=None):
        if ready is not None:   # connected: the write's start deadline is checked before the request is written
            ready()
        try:
            return fake(url, headers, body)
        except _Answer as a:
            return a.status, a.body.encode()
    return t


class FakeHelper:
    def __init__(self):
        self.argv = []
        self.rc = 0

    def __call__(self, argv, **kw):
        self.argv.append(argv)
        out = json.dumps({"Version": 1, "AccessKeyId": "ASIAEXAMPLEEXAMPLE00", "SecretAccessKey": SECRET,
                          "SessionToken": TOKEN, "Expiration": iso(T0 + 3600).replace(".000", "")})
        return subprocess.CompletedProcess(argv, self.rc, out if self.rc == 0 else "", "detail")


GIB = 1024 ** 3


def df_text(fs_bytes, dev_bytes, dev="/dev/nvme1n1"):
    return ("Filesystem 1B-blocks Used Available Use% Mounted on\n"
            f"{dev} {fs_bytes} {fs_bytes // 2} {fs_bytes - fs_bytes // 2} 50% /srv/data\n"
            f"device-bytes {dev_bytes}\n")


def is_resize(cmd):
    return cmd.startswith(f"resize {VOL} ")


def sent_resize(ssh):
    return any(is_resize(a[-1]) for a in ssh.argv)


def cmds(ssh):
    """The commands sent, with a resize's not-after time dropped."""
    return [re.sub(r" [0-9]+$", "", a[-1]) if is_resize(a[-1]) else a[-1] for a in ssh.argv]


class FakeSSH:
    """The host behind the example gate: `df <vol>` and `resize <vol>` for its own volume only. The device follows
    the fake EC2 volume's size unless dev_gib is set (a host that does not see a new size yet); the filesystem keeps
    `overhead` of the device for ext4's own tables and grows to the device on a resize."""

    def __init__(self, ec2=None):
        self.ec2 = ec2
        self.argv = []
        self.dev_gib = None       # None: the EC2 volume's size
        self.fs_gib = 512         # the device size the filesystem was last grown to
        self.overhead = 0.02
        self.resize_rc = 0
        self.noop = False         # resize2fs exits 0, says it grew, changes nothing
        self.gate_refuses = False  # the mount is not ext4 on the volume's device: exit 125
        self.df_text = None       # a df answer to return instead
        self.on_df = None         # called on each df (a test moves the clock)
        self.resized_to = []      # the sizes (GiB) each resize asked for
        self.late = False         # the gate answers 123: the resize arrived after its not-after time

    def device_gib(self):
        return self.dev_gib if self.dev_gib is not None else (self.ec2.vol["size"] if self.ec2 else 1024)

    def fs_bytes(self):
        return int(self.fs_gib * GIB * (1 - self.overhead))

    def __call__(self, argv, **kw):
        self.argv.append(argv)
        cmd = argv[-1]
        m = re.fullmatch(rf"resize {VOL} ([1-9][0-9]*) ([0-9]+)", cmd)
        if (cmd == f"df {VOL}" or m) and self.gate_refuses:
            return subprocess.CompletedProcess(argv, 125, "", "refused: not ext4 on the volume")
        if cmd == f"df {VOL}":
            if self.on_df:
                self.on_df()
            return subprocess.CompletedProcess(argv, 0, self.df_text or df_text(self.fs_bytes(), self.device_gib() * GIB), "")
        if m:
            # as real resize2fs <dev> <N>G: the version and the no-op message on stderr, the result on stdout
            n, ver = int(m[1]), "resize2fs 1.47.0 (5-Feb-2023)\n"
            self.resized_to.append(n)
            if self.late:
                return subprocess.CompletedProcess(argv, 123, "", "refused: past its not-after time\n")
            if self.resize_rc:
                return subprocess.CompletedProcess(argv, self.resize_rc, "", ver + "resize2fs: failed\n")
            if n > self.device_gib():
                return subprocess.CompletedProcess(argv, 1, "", ver + "The containing partition (or device) is only "
                                                   f"{self.device_gib() * 262144} (4k) blocks.\n")
            if n > self.fs_gib and not self.noop:
                self.fs_gib = n
                return subprocess.CompletedProcess(argv, 0, f"The filesystem on /dev/nvme1n1 is now {n * 262144} "
                                                   "(4k) blocks long.\n", ver)
            if self.noop:
                return subprocess.CompletedProcess(argv, 0, f"The filesystem on /dev/nvme1n1 is now "
                                                   f"{self.fs_gib * 262144} (4k) blocks long.\n", ver)
            return subprocess.CompletedProcess(argv, 0, "", ver + f"The filesystem is already {self.fs_gib * 262144} "
                                               "(4k) blocks long.  Nothing to do!\n")
        return subprocess.CompletedProcess(argv, 126, "", "refused")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.creds = os.path.join(self.tmp, "creds")
        os.mkdir(self.creds)
        for n in ("aws-ra-key", "host-ops-key"):
            with open(os.path.join(self.creds, n), "w") as f:
                f.write("placeholder\n")
        self.cfg = load_example()
        for k, name in (("signing_helper", "helper"), ("certificate", "identity.pem")):
            p = os.path.join(self.tmp, name)
            open(p, "w").close()
            self.cfg["identity"][k] = p
        kh = os.path.join(self.tmp, "known_hosts")
        open(kh, "w").close()
        self.cfg["hosts"]["db"]["known_hosts"] = kh
        self.clock = Clock()
        self.sync = None          # what the clock check answers: None = synchronised
        self.fake = FakeEC2(self.clock)
        self.helper = FakeHelper()
        self.ssh = FakeSSH(self.fake)
        self.stream = io.StringIO()
        self.log = Log("test", stream=self.stream)
        self.ident = ae.RolesAnywhere(self.cfg["identity"], "us-east-1", self.creds, run=self.helper, now=self.clock)
        self.ebs = ae.EBS(self.cfg, ae.EC2(self.ident, "us-east-1", transport=transport_of(self.fake), now=self.clock),
                          ae.Hosts(self.cfg["hosts"], self.creds, run=self.ssh),
                          ae.State(os.path.join(self.tmp, "state.json")), self.log, now=self.clock,
                          clock_ok=lambda: self.sync)

    def do(self, verb, **args):
        return self.ebs.dispatch(verb, "uid:1000", json.dumps(args).encode())

    def refused(self, status, verb, **args):
        with self.assertRaises(ae.Fail) as cm:
            self.do(verb, **args)
        self.assertEqual(cm.exception.status, status, cm.exception.msg)
        return cm.exception.msg

    def actions(self):
        return [c[0] for c in self.fake.calls]

    def grown(self, state="optimizing"):
        """The adapter's own grow 512 -> 1024 GiB, then AWS moves on to `state` and the volume reports 1024."""
        self.snap_now()
        self.do("ebs_grow", volume="data", size_gib=1024)
        self.fake.mods[0]["state"] = state
        self.fake.vol["size"] = 1024
        self.clock.t += 600

    def snap_now(self):
        self.fake.snaps.insert(0, {"id": "snap-0aaaaaaaaaaaaaaa1", "state": "pending", "start": self.clock() - 600,
                                   "tags": {"Purpose": "before-resize", "Change": "CHG-1"}})


class TestSigV4(unittest.TestCase):
    def test_get_vanilla_vector(self):
        # AWS SigV4 test suite, get-vanilla
        h = aws_sigv4.sign("GET", "https://example.amazonaws.com/", {"Host": "example.amazonaws.com"}, b"",
                           {"AccessKeyId": "AKIDEXAMPLE", "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"},
                           "us-east-1", "service", dt.datetime(2015, 8, 30, 12, 36, tzinfo=dt.timezone.utc),
                           content_sha256_header=False)
        self.assertEqual(h["authorization"],
                         "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, "
                         "SignedHeaders=host;x-amz-date, "
                         "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31")

    def test_session_token_signed(self):
        h = aws_sigv4.sign("POST", "https://ec2.us-east-1.amazonaws.com/", {}, b"Action=X",
                           {"AccessKeyId": "A", "SecretAccessKey": "S", "SessionToken": "T"}, "us-east-1", "ec2")
        self.assertEqual(h["x-amz-security-token"], "T")
        self.assertIn("x-amz-security-token", h["authorization"])


class TestConfig(unittest.TestCase):
    def setUp(self):
        self.c = json.loads(example_text())

    def bad(self, mut, word):
        c = json.loads(json.dumps(self.c))
        mut(c)
        p = tempfile.mktemp()
        with open(p, "w") as f:
            json.dump(c, f)
        self.addCleanup(os.unlink, p)
        with self.assertRaises(ae.ConfigError) as cm:
            ae.load_config(p)
        self.assertIn(word, str(cm.exception))

    def test_example_loads(self):
        cfg = load_example()
        self.assertEqual(cfg["volumes"]["data"]["max_gib"], 1024)
        self.assertNotIn("commands", cfg["hosts"]["db"])   # the adapter sends `df|resize <volume id>`

    def test_refusals(self):
        self.bad(lambda c: c.update(extra=1), "config")
        self.bad(lambda c: c.update(caller_uids=[0]), "caller_uids")
        self.bad(lambda c: c["identity"].update(role_arn="arn:aws:iam::210987654321:role/x"), "role_arn")
        self.bad(lambda c: c["identity"].update(
            trust_anchor_arn=c["identity"]["trust_anchor_arn"].replace("us-east-1", "eu-west-1")), "trust_anchor_arn")
        self.bad(lambda c: c["identity"].update(session_seconds=7200), "session_seconds")
        self.bad(lambda c: c["volumes"][0].update(min_gap_s=3600), "min_gap_s")
        self.bad(lambda c: c["volumes"][0].update(max_gib=70000), "max_gib")
        self.bad(lambda c: c["volumes"][0].update(host="nope"), "host")
        self.bad(lambda c: c["volumes"].append(dict(c["volumes"][0], name="other")), "twice")
        self.bad(lambda c: c["hosts"][0].update(commands={"df": "df -B1 /", "resize": "resize2fs /dev/x"}), "hosts[0]")
        self.bad(lambda c: c["hosts"][0].update(device="/dev/nvme1n1"), "hosts[0]")
        self.bad(lambda c: c["volumes"][0].update(host=None), "belongs to no volume")
        self.bad(lambda c: c["volumes"][0]["snapshot"].update(tags={"aws:x": "y"}), "tags key")
        self.bad(lambda c: c["volumes"][0]["windows"].append({"daily_utc": "25:00-01:00", "why": "x"}), "daily_utc")
        self.bad(lambda c: c["volumes"][0]["windows"].append(
            {"from": "2030-01-02T00:00:00Z", "to": "2030-01-01T00:00:00Z", "why": "x"}), "before")


class TestVerbs(unittest.TestCase):
    ALLOW = {"verbs": list(ev.VERBS), "volumes": ["data"], "hosts": ["db"]}

    def test_validate(self):
        self.assertEqual(ev.validate("ebs_grow", {"volume": "data", "size_gib": 2048}, self.ALLOW),
                         {"volume": "data", "size_gib": 2048})
        for verb, args, st in (("ebs_delete", {}, 404), ("ebs_grow", {"volume": "other", "size_gib": 2}, 403),
                               ("ebs_grow", {"volume": "data", "size_gib": True}, 400),
                               ("ebs_grow", {"volume": "data", "size_gib": "2048"}, 400),
                               ("ebs_grow", {"volume": "data", "size_gib": 2048, "type": "io2"}, 400),
                               ("ebs_describe", {"volume": "vol-0123456789abcdef0"}, 403), ("ebs_describe", {"volume": "Data;x"}, 400),
                               ("host_resize", {"host": "other"}, 403), ("host_df", [], 400)):
            with self.assertRaises(ev.VerbError) as cm:
                ev.validate(verb, args, self.ALLOW)
            self.assertEqual(cm.exception.status, st, (verb, args))
        with self.assertRaises(ev.VerbError) as cm:
            ev.validate("ebs_grow", {"volume": "data", "size_gib": 2}, {"verbs": ["ebs_describe"], "volumes": ["data"]})
        self.assertEqual(cm.exception.status, 403)


class TestWindows(unittest.TestCase):
    def test_daily_and_once(self):
        ws = ae._windows([{"daily_utc": "23:30-00:30", "why": "copy"},
                          {"from": "2030-01-01T12:00:00Z", "to": "2030-01-01T16:00:00Z", "why": "upgrade"}], "w")
        day = 1893456000   # 2030-01-01T00:00:00Z
        self.assertIsNotNone(ae.window_block(ws, 0, day + 10 * 60))           # 00:10, the wrapped part
        self.assertIsNotNone(ae.window_block(ws, 0, day + 23 * 3600 + 45 * 60))
        self.assertIsNone(ae.window_block(ws, 0, day + 3600))
        self.assertIsNone(ae.window_block(ws, 0, day + 23 * 3600 + 10 * 60))
        self.assertIsNotNone(ae.window_block(ws, 1800, day + 23 * 3600 + 10 * 60))   # lead
        self.assertEqual(ae.window_block(ws, 0, day + 13 * 3600)["why"], "upgrade")
        self.assertIsNone(ae.window_block(ws, 0, day + 16 * 3600))


class TestIdentity(Base):
    def test_argv_and_cache(self):
        self.do("ebs_describe", volume="data")
        self.do("ebs_describe", volume="data")
        self.assertEqual(len(self.helper.argv), 1, "one session reused")
        a = self.helper.argv[0]
        self.assertEqual(a[1], "credential-process")
        self.assertEqual(a[a.index("--session-duration") + 1], "3600")
        self.assertEqual(a[a.index("--private-key") + 1], os.path.join(self.creds, "aws-ra-key"))
        self.assertIn("--no-tpm-key-password", a)
        self.clock.t += 3600 - 200       # inside the five-minute margin: a new session
        self.do("ebs_describe", volume="data")
        self.assertEqual(len(self.helper.argv), 2)
        h = self.fake.calls[0][2]
        self.assertEqual(h["x-amz-security-token"], TOKEN)
        self.assertTrue(h["authorization"].startswith("AWS4-HMAC-SHA256 Credential=ASIAEXAMPLEEXAMPLE00/"))

    def test_not_sealed_and_helper_failure(self):
        os.unlink(os.path.join(self.creds, "aws-ra-key"))
        self.assertIn("not sealed", self.refused(503, "ebs_describe", volume="data"))
        open(os.path.join(self.creds, "aws-ra-key"), "w").close()
        self.helper.rc = 1
        self.refused(502, "ebs_describe", volume="data")


class TestReads(Base):
    def test_describe(self):
        out = self.do("ebs_describe", volume="data")
        self.assertEqual((out["size_gib"], out["type"], out["iops"], out["throughput"]), (512, "gp3", 3000, 125))
        self.assertEqual(out["attachments"][0]["instance_id"], "i-0123456789abcdef0")
        self.assertEqual(self.fake.calls[0][1]["VolumeId.1"], VOL)

    def test_status_blockers(self):
        out = self.do("ebs_status", volume="data")
        self.assertFalse(out["grow_allowed_now"])
        self.assertTrue(any("snapshot" in w for w in out["grow_blocked_by"]))
        self.snap_now()
        self.assertTrue(self.do("ebs_status", volume="data")["grow_allowed_now"])

    def test_unauthorized_hides_message(self):
        self.fake.fail["DescribeVolumes"] = (403, "UnauthorizedOperation", "Encoded authorization failure message: XYZ")
        msg = self.refused(403, "ebs_describe", volume="data")
        self.assertNotIn("XYZ", msg)

    def test_volumes_needs_no_aws(self):
        out = self.do("ebs_volumes")
        self.assertEqual(out["volumes"][0]["name"], "data")
        self.assertEqual(self.fake.calls, [])


class TestGrow(Base):
    def test_above_cap_refused_without_aws(self):
        self.assertIn("above the cap", self.refused(403, "ebs_grow", volume="data", size_gib=1025))
        self.assertEqual(self.fake.calls, [])
        self.assertEqual(self.helper.argv, [], "no session minted for a refused grow")

    def test_not_larger(self):
        self.snap_now()
        self.refused(409, "ebs_grow", volume="data", size_gib=512)
        self.refused(409, "ebs_grow", volume="data", size_gib=256)
        self.assertNotIn("ModifyVolume", self.actions())

    def test_window(self):
        self.snap_now()
        self.clock.t = T0 + 2 * 3600 - 600    # 11:50, ten minutes before the one-off window (lead 15 min)
        self.assertIn("planned software upgrade", self.refused(409, "ebs_grow", volume="data", size_gib=1024))
        self.clock.t = 1893456000 + 2 * 3600 + 60    # 02:01, inside the daily window
        self.refused(409, "ebs_grow", volume="data", size_gib=1024)
        self.assertNotIn("ModifyVolume", self.actions())

    def test_needs_snapshot_and_no_busy_modification(self):
        self.assertIn("ebs_snapshot first", self.refused(409, "ebs_grow", volume="data", size_gib=1024))
        self.snap_now()
        self.fake.mods.append({"state": "optimizing", "tsize": 512, "tiops": 3000, "ttype": "gp3", "tthr": 125,
                               "osize": 256, "progress": 40, "start": self.clock() - 7 * 3600})
        self.assertIn("optimizing", self.refused(409, "ebs_grow", volume="data", size_gib=1024))
        self.fake.mods[0].update(state="completed", start=self.clock() - 3600)
        self.assertIn("next is allowed", self.refused(409, "ebs_grow", volume="data", size_gib=1024))
        self.assertNotIn("ModifyVolume", self.actions())

    def test_grow_size_only_and_read_back(self):
        self.snap_now()
        out = self.do("ebs_grow", volume="data", size_gib=1024)
        self.assertEqual((out["from_gib"], out["to_gib"], out["type"], out["iops"], out["throughput"]),
                         (512, 1024, "gp3", 3000, 125))
        mv = [c for c in self.fake.calls if c[0] == "ModifyVolume"]
        self.assertEqual(len(mv), 1)
        self.assertEqual(set(mv[0][1]), {"Action", "Version", "VolumeId", "Size"})
        self.assertEqual(mv[0][1]["VolumeId"], VOL)
        self.assertEqual(mv[0][1]["Size"], "1024")
        # the second grow is refused: a modification is in progress and the gap is not over
        self.fake.vol["size"] = 1024
        self.refused(409, "ebs_grow", volume="data", size_gib=1024)
        ev_ = [json.loads(x) for x in self.stream.getvalue().splitlines()]
        self.assertTrue(any(e["ev"] == "write" and e["result"] == "done" and e["verb"] == "ebs_grow" for e in ev_))
        self.assertNotIn(SECRET, self.stream.getvalue())
        self.assertNotIn(TOKEN, self.stream.getvalue())

    def test_read_back_mismatch(self):
        self.snap_now()
        self.fake.readback_type = "io2"
        self.assertIn("did not read back", self.refused(502, "ebs_grow", volume="data", size_gib=1024))


class TestSnapshot(Base):
    def test_tags_and_gap(self):
        out = self.do("ebs_snapshot", volume="data")
        self.assertTrue(out["snapshot_id"].startswith("snap-"))
        cs = [c[1] for c in self.fake.calls if c[0] == "CreateSnapshot"][0]
        self.assertEqual(cs["VolumeId"], VOL)
        self.assertEqual(cs["TagSpecification.1.ResourceType"], "snapshot")
        tags = {cs[f"TagSpecification.1.Tag.{n}.Key"]: cs[f"TagSpecification.1.Tag.{n}.Value"] for n in (1, 2)}
        self.assertEqual(tags, {"Purpose": "before-resize", "Change": "CHG-1"})
        self.assertIn("at most one", self.refused(429, "ebs_snapshot", volume="data"))
        self.clock.t += 3601
        self.do("ebs_snapshot", volume="data")

    def test_snapshot_counts_after_upstream_failure(self):
        self.fake.fail["CreateSnapshot"] = (500, "InternalError", "x")
        self.refused(502, "ebs_snapshot", volume="data")
        del self.fake.fail["CreateSnapshot"]
        self.refused(429, "ebs_snapshot", volume="data")


class TestHosts(Base):
    def test_df(self):
        out = self.do("host_df", host="db")
        self.assertEqual(out["size_bytes"], int(512 * GIB * 0.98))
        self.assertEqual((out["device_bytes"], out["free_pct"], out["volume"]), (512 * GIB, 50.0, "data"))
        a = self.ssh.argv[0]
        self.assertEqual(a[-1], f"df {VOL}")
        self.assertEqual(a[-2], "ebs-ops@203.0.113.10")
        for opt in ("StrictHostKeyChecking=yes", "BatchMode=yes", "IdentitiesOnly=yes", "GlobalKnownHostsFile=/dev/null"):
            self.assertIn(opt, a)
        self.assertEqual(a[a.index("-i") + 1], os.path.join(self.creds, "host-ops-key"))

    def test_resize_waits_for_optimizing(self):
        self.grown(state="modifying")
        self.assertIn("modifying", self.refused(409, "host_resize", host="db"))
        self.assertEqual(self.ssh.argv, [])
        self.fake.mods[0]["state"] = "optimizing"
        out = self.do("host_resize", host="db")
        self.assertEqual(out["rc"], 0)
        self.assertEqual(cmds(self.ssh), [f"df {VOL}", f"resize {VOL} 1024", f"df {VOL}"])

    def test_resize_failure_and_unparsable_df(self):
        self.grown()
        self.ssh.resize_rc = 1
        self.refused(502, "host_resize", host="db")
        self.ssh.df_text = "refused\n"
        self.refused(502, "host_df", host="db")

    def test_key_not_sealed(self):
        os.unlink(os.path.join(self.creds, "host-ops-key"))
        self.refused(503, "host_df", host="db")


class TestDoor(Base):
    def serve(self, uids):
        self.cfg["caller_uids"] = uids
        sock = os.path.join(self.tmp, "agent.sock")
        srv = ae.serve_unix(self.ebs, sock)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return sock

    def test_peer_uid(self):
        sock = self.serve([os.getuid()])
        st, out = ebs_cli.call(sock, "ebs_describe", {"volume": "data"})
        self.assertEqual((st, out["size_gib"]), (200, 512))
        st, out = ebs_cli.call(sock, "ebs_delete_volume", {"volume": "data"})
        self.assertEqual(st, 404)
        st, out = ebs_cli.call(sock, "ebs_grow", {"volume": "data", "size_gib": 4096})
        self.assertEqual(st, 403)
        self.assertIn("above the cap", out["error"])

    def test_other_uid_refused(self):
        sock = self.serve([os.getuid() + 1])
        st, out = ebs_cli.call(sock, "ebs_volumes", {})
        self.assertEqual(st, 403)
        self.assertIn("may not use", out["error"])


class TestCli(unittest.TestCase):
    def test_writes_need_yes(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            ebs_cli.build(["--socket", "/nonexistent.sock", "grow", "data", "2048"])
        with patch.dict(os.environ, {f"{config.site().env_prefix}_AWS_EBS_SOCKET": "/nonexistent.sock"}):
            self.assertEqual(ebs_cli.build(["grow", "data", "2048", "--yes"])[:2],
                             ("ebs_grow", {"volume": "data", "size_gib": 2048}))
            self.assertEqual(ebs_cli.build(["df", "db"])[:2], ("host_df", {"host": "db"}))


class TestShipped(unittest.TestCase):
    def test_unit_and_gate(self):
        s = config.loads('schema = 1\n[site]\nname = "box"\nprefix = "lab"')
        u = render.render(s)["aws-ebs/lab-aws-ebs.service"]
        self.assertIn("--socket /run/lab-aws-ebs/agent.sock", u)
        for line in ("User=lab-aws-ebs", "DeviceAllow=/dev/tpmrm0 rw", "DevicePolicy=closed", "ProtectHome=yes",
                     "SupplementaryGroups=tss", "NoNewPrivileges=yes", "CapabilityBoundingSet=\n", "LimitCORE=0\n"):
            self.assertIn(line, u)
        r = subprocess.run(["sh", "-n", os.path.join(ROOT, "examples", "aws-ebs", "host-gate.sh")])
        self.assertEqual(r.returncode, 0)

    def test_host_gate_refuses(self):
        gate = os.path.join(ROOT, "examples", "aws-ebs", "host-gate.sh")
        env = {"PATH": "/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": "resize2fs /dev/nvme1n1; id"}
        r = subprocess.run(["sh", gate], env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 126)
        env["SSH_ORIGINAL_COMMAND"] = "df -B1 /"
        self.assertEqual(subprocess.run(["sh", gate], env=env, capture_output=True).returncode, 126)



# ------------------------------------------------------------------ hardening: evidence, guards, door bounds

DAY = 1893456000   # 2030-01-01T00:00:00Z


def state_of(t):
    with open(os.path.join(t.tmp, "state.json")) as f:
        return json.load(f)["volumes"]["data"]


class TestResizeEvidence(Base):
    """host_resize runs only on evidence and checks the result."""

    def test_no_modification_on_record_refused(self):
        self.assertIn("no modification", self.refused(409, "host_resize", host="db"))
        self.assertEqual(self.ssh.argv, [])

    def test_out_of_band_modification_refused(self):
        self.fake.mods.append({"state": "optimizing", "tsize": 1024, "tiops": 3000, "ttype": "gp3", "tthr": 125,
                               "osize": 512, "progress": 40, "start": self.clock() - 3600})
        self.fake.vol["size"] = 1024
        self.assertIn("not one this adapter started", self.refused(409, "host_resize", host="db"))
        self.assertEqual(self.ssh.argv, [])

    def test_modification_above_cap_refused(self):
        self.grown()
        self.fake.mods[0]["tsize"] = 2048
        self.fake.vol["size"] = 2048
        self.assertIn("above the cap", self.refused(409, "host_resize", host="db"))
        self.assertEqual(self.ssh.argv, [])

    def test_modification_off_policy_refused(self):
        self.grown()
        self.fake.mods[0]["ttype"] = "io2"
        self.assertIn("not a size-only grow", self.refused(409, "host_resize", host="db"))
        self.assertEqual(self.ssh.argv, [])

    def test_gate_refusal_runs_nothing(self):
        self.grown()
        self.ssh.gate_refuses = True   # the mount is not ext4 on the volume's device
        self.assertIn("the gate refused", self.refused(409, "host_resize", host="db"))
        self.assertFalse(sent_resize(self.ssh))

    def test_failed_df_after_resize_says_the_resize_ran(self):
        self.grown()
        orig = self.ssh.__call__

        def after_resize_df_breaks(argv, **kw):
            r = orig(argv, **kw)
            if sent_resize(self.ssh) and argv[-1] == f"df {VOL}":
                return subprocess.CompletedProcess(argv, 0, "refused\n", "")
            return r
        self.ebs.hosts.run = after_resize_df_breaks
        self.assertIn("resize exited 0 but the check after it failed", self.refused(502, "host_resize", host="db"))


class TestWindowAtDispatch(Base):
    """The window is checked again right before the AWS write and the ssh dispatch."""

    def test_grow_rechecks_before_modify(self):
        self.snap_now()
        self.cfg["volumes"]["data"]["windows"] = ae._windows([{"daily_utc": "08:00-09:00", "why": "copy"}], "w")
        self.cfg["volumes"]["data"]["window_lead_s"] = 900
        self.clock.t = DAY + 7 * 3600 + 44 * 60   # 07:44: the lead starts at 07:45
        orig = self.fake.a_DescribeSnapshots

        def slow(p):
            self.clock.t += 120   # the reads take two minutes: now 07:46, inside the lead
            return orig(p)
        self.fake.a_DescribeSnapshots = slow
        self.assertIn("window", self.refused(409, "ebs_grow", volume="data", size_gib=1024))
        self.assertNotIn("ModifyVolume", self.actions())

    def test_resize_rechecks_at_ssh_dispatch(self):
        self.grown()
        self.cfg["volumes"]["data"]["windows"] = ae._windows([{"daily_utc": "08:00-09:00", "why": "copy"}], "w")
        self.cfg["volumes"]["data"]["window_lead_s"] = 0
        self.clock.t = DAY + 7 * 3600 + 59 * 60   # 07:59

        def tick():
            self.clock.t = DAY + 8 * 3600 + 1   # the df before the resize ends at 08:00:01, inside the window
        self.ssh.on_df = tick
        self.assertIn("window", self.refused(409, "host_resize", host="db"))
        self.assertFalse(sent_resize(self.ssh))


class TestSnapshotGuards(Base):
    """A snapshot respects windows and a running modification."""

    def test_window(self):
        self.clock.t = DAY + 2 * 3600 + 60   # 02:01, inside the example's daily window
        self.refused(409, "ebs_snapshot", volume="data")
        self.assertNotIn("CreateSnapshot", self.actions())

    def test_busy_modification(self):
        self.fake.mods.append({"state": "modifying", "tsize": 1024, "tiops": 3000, "ttype": "gp3", "tthr": 125,
                               "osize": 512, "progress": 5, "start": self.clock() - 60})
        self.assertIn("modifying", self.refused(409, "ebs_snapshot", volume="data"))
        self.assertNotIn("CreateSnapshot", self.actions())


class TestPerformanceFollowsSize(Base):
    """A type whose performance follows the size is refused before the call unless the config allows it."""

    def test_gp2_refused_before_the_call(self):
        self.snap_now()
        self.fake.vol.update(type="gp2", iops=1536, throughput="")
        self.assertIn("gp2", self.refused(409, "ebs_grow", volume="data", size_gib=1024))
        self.assertNotIn("ModifyVolume", self.actions())

    def test_gp2_allowed_by_config(self):
        self.snap_now()
        self.fake.vol.update(type="gp2", iops=1536, throughput="")
        self.cfg["volumes"]["data"]["allow_performance_change_with_size"] = True
        self.assertEqual(self.do("ebs_grow", volume="data", size_gib=1024)["to_gib"], 1024)

    def test_config_flag_must_be_bool(self):
        c = json.loads(example_text())
        c["volumes"][0]["allow_performance_change_with_size"] = "yes"
        p = os.path.join(self.tmp, "c.json")
        with open(p, "w") as f:
            json.dump(c, f)
        with self.assertRaises(ae.ConfigError):
            ae.load_config(p)


class TestCooldownFailsClosed(Base):
    """The intent is on disk before the AWS write; an unreadable record refuses; a 4xx refusal by
    EC2 does not spend the cooldown."""

    def test_intent_saved_before_the_call(self):
        seen = {}
        orig_s, orig_m = self.fake.a_CreateSnapshot, self.fake.a_ModifyVolume

        def cs(p):
            seen["snapshot"] = state_of(self).get("snapshot")
            return orig_s(p)

        def mv(p):
            seen["grow"] = (state_of(self).get("grow_attempt"), state_of(self).get("grow"))
            return orig_m(p)
        self.fake.a_CreateSnapshot, self.fake.a_ModifyVolume = cs, mv
        self.do("ebs_snapshot", volume="data")
        self.assertEqual(seen["snapshot"], self.clock())
        self.clock.t += 600
        self.do("ebs_grow", volume="data", size_gib=1024)
        self.assertEqual(seen["grow"], (self.clock(), None), "the attempt is saved first, the grow record only after")
        self.assertEqual(state_of(self)["grow"], {"start_time": iso(self.clock()), "target_gib": 1024,
                                                  "original_gib": 512})

    def test_unreadable_state_refuses(self):
        with open(os.path.join(self.tmp, "state.json"), "w") as f:
            f.write("{not json")
        self.assertIn("state file", self.refused(503, "ebs_snapshot", volume="data"))
        self.assertNotIn("CreateSnapshot", self.actions())

    def test_ec2_refusal_does_not_spend_the_cooldown(self):
        self.fake.fail["CreateSnapshot"] = (400, "InvalidParameterValue", "x")
        self.refused(502, "ebs_snapshot", volume="data")
        del self.fake.fail["CreateSnapshot"]
        self.do("ebs_snapshot", volume="data")
        self.snap_now()
        self.fake.fail["ModifyVolume"] = (400, "InvalidParameterValue", "x")
        self.refused(502, "ebs_grow", volume="data", size_gib=1024)
        del self.fake.fail["ModifyVolume"]
        self.assertEqual(self.do("ebs_grow", volume="data", size_gib=1024)["to_gib"], 1024)


class TestNoUpstreamText(Base):
    """An EC2 error reaches the caller and the journal as its code only."""

    def test_message_text_dropped(self):
        self.fake.fail["DescribeVolumes"] = (400, "InvalidParameterValue", "echo of StringToSign SENSITIVE-ECHO")
        msg = self.refused(502, "ebs_describe", volume="data")
        self.assertIn("InvalidParameterValue", msg)
        self.assertNotIn("SENSITIVE-ECHO", msg)
        self.snap_now()
        self.fake.fail["ModifyVolume"] = (400, "InvalidParameterValue", "SENSITIVE-ECHO")
        del self.fake.fail["DescribeVolumes"]
        self.refused(502, "ebs_grow", volume="data", size_gib=1024)
        self.assertNotIn("SENSITIVE-ECHO", self.stream.getvalue())

    def test_odd_code_becomes_unknown(self):
        self.fake.fail["DescribeVolumes"] = (400, "Bad code with spaces &amp; text", "x")
        self.assertIn("aws: unknown", self.refused(502, "ebs_describe", volume="data"))


class TestDoorBounds(Base):
    """Peer uid first, a cap and timeouts; one journal line per refused write."""

    def serve(self, uids, **kw):
        self.cfg["caller_uids"] = uids
        sock = os.path.join(self.tmp, "agent.sock")
        srv = ae.serve_unix(self.ebs, sock, **kw)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return sock

    @staticmethod
    def silent(sock):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(sock)
        c.settimeout(3)
        return c

    def test_other_uid_answered_before_any_read(self):
        sock = self.serve([os.getuid() + 1])
        before = threading.active_count()
        conns = [self.silent(sock) for _ in range(20)]
        for c in conns:   # nothing was sent: the 403 comes anyway, at once
            self.assertIn(b" 403 ", c.recv(4096))
            c.close()
        self.assertLessEqual(threading.active_count(), before)

    def test_cap_and_timeout(self):
        sock = self.serve([os.getuid()], max_conn=2, conn_timeout=0.5)
        a, b = self.silent(sock), self.silent(sock)
        c = self.silent(sock)
        self.assertIn(b" 503 ", c.recv(4096))
        for x in (a, b, c):
            x.close()
        import time as _t
        _t.sleep(1.0)   # the two silent callers are dropped by the timeout
        st, out = ebs_cli.call(sock, "ebs_volumes", {})
        self.assertEqual(st, 200)

    def test_refused_write_journalled_once(self):
        sock = self.serve([os.getuid()])
        st, _ = ebs_cli.call(sock, "ebs_grow", {"volume": "data", "size_gib": 4096})
        self.assertEqual(st, 403)
        lines = [json.loads(x) for x in self.stream.getvalue().splitlines()]
        self.assertEqual(len([e for e in lines if e.get("verb") == "ebs_grow"]), 1)


class TestNoCoreDumps(unittest.TestCase):
    """The process holding the AWS session writes no core file and is not dumpable."""

    def test_process_not_dumpable(self):
        code = ("import ctypes, resource; from adapt import aws_ebs as ae; ae.no_core_dumps(); "
                "print(ctypes.CDLL(None).prctl(3, 0, 0, 0, 0), resource.getrlimit(resource.RLIMIT_CORE))")
        r = subprocess.run(["python3", "-c", code], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "0 (0, 0)", r.stderr)


class TestCliDefaults(unittest.TestCase):
    """The command finds the shipped unit's door and survives an answer that is not an object."""

    def test_default_socket(self):
        s = config.loads('schema = 1\n[site]\nname = "box"\nprefix = "lab"')
        with config.using(s), patch.dict(os.environ, {"I17_AWS_EBS_SOCKET": "/run/other.sock"}, clear=True):
            self.assertEqual(ebs_cli.build(["volumes"])[2].socket, "/run/lab-aws-ebs/agent.sock")
            os.environ["LAB_AWS_EBS_SOCKET"] = "/run/custom.sock"
            self.assertEqual(ebs_cli.build(["volumes"])[2].socket, "/run/custom.sock")
            self.assertEqual(ebs_cli.build(["--socket", "/run/explicit.sock", "volumes"])[2].socket,
                             "/run/explicit.sock")

    def test_legacy_socket_and_precedence(self):
        s = config.loads('schema = 1\n[site]\nname = "box"\nprefix = "lab"')
        with config.using(s), patch.dict(os.environ, {"AWS_EBS_SOCKET": "/run/legacy.sock"}, clear=True):
            self.assertEqual(ebs_cli.build(["volumes"])[2].socket, "/run/legacy.sock")
            os.environ["LAB_AWS_EBS_SOCKET"] = "/run/custom.sock"
            self.assertEqual(ebs_cli.build(["volumes"])[2].socket, "/run/custom.sock")
            self.assertEqual(ebs_cli.build(["--socket", "/run/explicit.sock", "volumes"])[2].socket,
                             "/run/explicit.sock")
        with patch.dict(os.environ, {"AWS_EBS_SOCKET": "/run/legacy.sock"}, clear=True), \
                patch.object(config, "site", side_effect=config.SiteError("no site config")):
            self.assertEqual(ebs_cli.build(["volumes"])[2].socket, "/run/legacy.sock")

    def test_non_object_answer(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        path = os.path.join(d, "s.sock")
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(1)
        self.addCleanup(srv.close)

        def answer():
            c, _ = srv.accept()
            c.recv(65536)
            c.sendall(b"HTTP/1.0 500 X\r\ncontent-length: 4\r\n\r\nnull")
            c.close()
        threading.Thread(target=answer, daemon=True).start()
        st, out = ebs_cli.call(path, "ebs_volumes", {}, timeout=5)
        self.assertEqual(st, 502)
        self.assertIsInstance(out, dict)


class TestConfigTypes(unittest.TestCase):
    """Malformed values are a ConfigError, never a TypeError."""

    def test_unhashable_values(self):
        base = json.loads(example_text())
        for mut in (lambda c: c.update(caller_uids=[[1000]]), lambda c: c["volumes"][0].update(host=["db"]),
                    lambda c: c["volumes"][0].update(host={"x": 1})):
            c = json.loads(json.dumps(base))
            mut(c)
            fd, p = tempfile.mkstemp()
            with os.fdopen(fd, "w") as f:
                json.dump(c, f)
            self.addCleanup(os.unlink, p)
            with self.assertRaises(ae.ConfigError):
                ae.load_config(p)


class TestSigV4Generic(unittest.TestCase):
    """The generic signer: URI query rules, one value per header name, a time in UTC."""

    CREDS = {"AccessKeyId": "AKIDEXAMPLE", "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}

    def test_query_plus_is_a_plus(self):
        self.assertEqual(aws_sigv4.canonical_query("q=a+b&x=%2F&e="), "e=&q=a%2Bb&x=%2F")

    def test_duplicate_header_names_refused(self):
        with self.assertRaises(ValueError):
            aws_sigv4.sign("GET", "https://example.amazonaws.com/", {"X-Example": "a", "x-example": "b"}, b"",
                           self.CREDS, "us-east-1", "service")
        with self.assertRaises(ValueError):
            aws_sigv4.sign("GET", "https://example.amazonaws.com/", {"X-Amz-Date": "20150830T123600Z"}, b"",
                           self.CREDS, "us-east-1", "service")

    def test_non_utc_time_converted(self):
        plus1 = dt.timezone(dt.timedelta(hours=1))
        h = aws_sigv4.sign("GET", "https://example.amazonaws.com/", {}, b"", self.CREDS, "us-east-1", "service",
                           dt.datetime(2015, 8, 30, 13, 36, tzinfo=plus1))
        self.assertEqual(h["x-amz-date"], "20150830T123600Z")
        with self.assertRaises(ValueError):
            aws_sigv4.sign("GET", "https://example.amazonaws.com/", {}, b"", self.CREDS, "us-east-1", "service",
                           dt.datetime(2015, 8, 30, 12, 36))


class TestClock(Base):
    """Writes refuse on a clock not known to be synchronised; a window holds a margin past its end."""

    def test_unsynchronised_refuses_writes(self):
        self.snap_now()
        self.sync = "timedatectl says NTPSynchronized=no"
        for verb, args in (("ebs_snapshot", {"volume": "data"}), ("ebs_grow", {"volume": "data", "size_gib": 1024}),
                           ("host_resize", {"host": "db"})):
            self.assertIn("NTP", self.refused(503, verb, **args))
        self.assertFalse({"CreateSnapshot", "ModifyVolume"} & set(self.actions()))
        self.assertEqual(self.ssh.argv, [])
        self.assertIn("NTPSynchronized=no", self.do("ebs_volumes")["clock"])

    def test_margin_after_window_end(self):
        self.snap_now()
        self.clock.t = DAY + 3 * 3600 + 60   # 03:01, one minute after the example's 02:00-03:00 window
        self.refused(409, "ebs_grow", volume="data", size_gib=1024)
        self.clock.t = DAY + 3 * 3600 + 180
        self.assertEqual(self.do("ebs_grow", volume="data", size_gib=1024)["to_gib"], 1024)

    def test_clock_synchronised(self):
        def ran(rc, out):
            return lambda argv, **kw: subprocess.CompletedProcess(argv, rc, out, "")

        def broken(argv, **kw):
            raise OSError("no timedatectl")
        self.assertIsNone(ae.clock_synchronised(ran(0, "yes\n")))
        self.assertIn("=no", ae.clock_synchronised(ran(0, "no\n")))
        self.assertIn("did not answer", ae.clock_synchronised(broken))
        self.assertIn("exited 1", ae.clock_synchronised(ran(1, "")))


class TestGateBindsTheVolume(unittest.TestCase):
    """The example gate: two strings for its OWN volume id, the device path derived from that id, the device's NVMe
    serial and the mount checked against it, and resize2fs given the serial path and the asked size. Run on a copy
    whose sudo hop runs the copy itself with sh (the root check made true), whose resize2fs is an echo, whose by-id
    link and sysfs point at this machine's own root filesystem and a fake sysfs tree, so no test can resize
    anything."""

    SERIAL = "vol" + VOL[len("vol-"):]
    SUDO = 'exec /usr/bin/sudo -n "$GATE" "$gib" "$notafter"'
    ROOT_CHECK = '[ "$(/usr/bin/id -u)" = 0 ]'

    def gate(self, byid, mount, serial=None, kname=None, sudo_delay=0, as_root=True):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        p = os.path.join(d, "gate.sh")
        with open(os.path.join(ROOT, "examples", "aws-ebs", "host-gate.sh")) as f:
            g = f.read()
        self.assertEqual(g.count(self.SUDO), 1)
        self.assertEqual(g.count('exec /usr/sbin/resize2fs "$BYID" "${1}G"'), 1)
        self.assertEqual(g.count(self.ROOT_CHECK), 1)
        self.assertEqual(g.count("GATE=/usr/local/sbin/ebs-ops-gate\n"), 1)
        derived = 'SERIAL="vol${VOLUME_ID#vol-}"\nBYID="/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_$SERIAL"\n'
        self.assertIn(derived, g)
        self.assertEqual(g.count("BYID="), 1, "the device path has no setting of its own")
        hop = (f"/bin/sleep {sudo_delay}; " if sudo_delay else "") + 'exec /bin/sh "$GATE" "$gib" "$notafter"'
        g = g.replace(self.SUDO, hop).replace("GATE=/usr/local/sbin/ebs-ops-gate\n", f"GATE={p}\n")
        if as_root:
            g = g.replace(self.ROOT_CHECK, "[ 0 = 0 ]")
        g = g.replace("exec /usr/sbin/resize2fs", "exec /bin/echo WOULD-RESIZE")
        g = g.replace("MOUNT=/srv/data\n", f"MOUNT={mount}\n")
        g = g.replace(derived, f'SERIAL="vol${{VOLUME_ID#vol-}}"\nBYID={byid}\n')
        sysroot = os.path.join(d, "sys")
        if kname:   # a fake sysfs entry for the real device: its dev and size, and the serial the test chooses
            e = os.path.join(sysroot, "class", "block", kname)
            os.makedirs(os.path.join(e, "device"))
            for n in ("dev", "size"):
                shutil.copy(f"/sys/class/block/{kname}/{n}", os.path.join(e, n))
            with open(os.path.join(e, "device", "serial"), "w") as f:
                f.write((serial or self.SERIAL) + "\n")
        self.assertIn("SYS=/sys\n", g)
        g = g.replace("SYS=/sys\n", f"SYS={sysroot}\n")
        with open(p, "w") as f:
            f.write(g)
        return p

    @staticmethod
    def run_gate(p, cmd):
        return subprocess.run(["sh", p], env={"PATH": "/usr/bin:/bin", "SSH_ORIGINAL_COMMAND": cmd},
                              capture_output=True, text=True)

    @staticmethod
    def later(s=60):
        import time as _t
        return int(_t.time()) + s

    def test_refused_without_the_volume_mounted(self):
        p = self.gate("/nonexistent/by-id/x", "/nonexistent-mount")
        for cmd in (f"resize {VOL} 1024 {self.later()}", f"df {VOL}"):
            r = self.run_gate(p, cmd)
            self.assertEqual(r.returncode, 125, r.stdout + r.stderr)
            self.assertNotIn("WOULD-RESIZE", r.stdout)

    def test_only_its_own_volume_and_the_two_strings(self):
        p = self.gate("/nonexistent/by-id/x", "/nonexistent-mount")
        t = self.later()
        for cmd in ("resize vol-0aaaaaaaaaaaaaaaa 1024 1", "df vol-0aaaaaaaaaaaaaaaa", "resize2fs /dev/nvme1n1",
                    "df -B1 /srv/data", f"resize {VOL}; id", f"resize {VOL} ", f"resize {VOL}", "",
                    f"resize {VOL} 1024", f"resize {VOL} 1025 {t}", f"resize {VOL} 0 {t}", f"resize {VOL} 01 {t}",
                    f"resize {VOL} 1e3 {t}", f"resize {VOL} 1024 {t} x", f"resize {VOL} 1024 -1",
                    f"resize {VOL} 1024  {t}", f"resize {VOL} 999999 {t}", f"resize {VOL} 1024 {t}; id"):
            self.assertEqual(self.run_gate(p, cmd).returncode, 126, cmd)

    def _root_link(self):
        """A /dev/disk/by-id link to the block device this machine's root filesystem is mounted from, if it is ext4
        on one."""
        r = subprocess.run(["findmnt", "-n", "-o", "MAJ:MIN,FSTYPE", "--mountpoint", "/"], capture_output=True,
                           text=True)
        f = r.stdout.split()
        if len(f) != 2 or f[1] != "ext4" or not os.path.isdir("/dev/disk/by-id"):
            self.skipTest("the root filesystem is not ext4 on a block device here")
        for n in sorted(os.listdir("/dev/disk/by-id")):
            k = os.path.basename(os.path.realpath(os.path.join("/dev/disk/by-id", n)))
            try:
                with open(f"/sys/class/block/{k}/dev") as fh:
                    if fh.read().strip() == f[0]:
                        return os.path.join("/dev/disk/by-id", n), k
            except OSError:
                continue
        self.skipTest("no by-id link for the root device")

    def test_bound_device_runs_with_the_serial_path_and_the_size(self):
        link, kname = self._root_link()
        p = self.gate(link, "/", kname=kname)
        r = self.run_gate(p, f"resize {VOL} 1024 {self.later()}")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, f"WOULD-RESIZE {link} 1024G"), r.stderr)
        r = self.run_gate(p, f"df {VOL}")
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(f"/sys/class/block/{kname}/size") as fh:
            sectors = int(fh.read())
        df = ae.parse_df(r.stdout)
        self.assertEqual(df["device_bytes"], sectors * 512)

    def test_another_serial_behind_the_link_is_refused(self):
        link, kname = self._root_link()
        p = self.gate(link, "/", serial="vol0aaaaaaaaaaaaaaaa", kname=kname)   # the mount matches; the volume not
        for cmd in (f"resize {VOL} 1024 {self.later()}", f"df {VOL}"):
            r = self.run_gate(p, cmd)
            self.assertEqual(r.returncode, 125, r.stdout + r.stderr)
            self.assertNotIn("WOULD-RESIZE", r.stdout)

    def test_no_serial_behind_the_link_is_refused(self):
        link, kname = self._root_link()
        p = self.gate(link, "/")   # no sysfs serial at all (not an NVMe device)
        self.assertEqual(self.run_gate(p, f"resize {VOL} 1024 {self.later()}").returncode, 125)

    def test_late_resize_runs_nothing(self):
        link, kname = self._root_link()
        p = self.gate(link, "/", kname=kname)
        r = self.run_gate(p, f"resize {VOL} 1024 {self.later(-5)}")
        self.assertEqual(r.returncode, ae.GATE_LATE, r.stdout + r.stderr)
        self.assertNotIn("WOULD-RESIZE", r.stdout)

    def test_another_device_at_the_mount_is_refused(self):
        link, kname = self._root_link()
        byid = "/dev/disk/by-id"
        others = [(os.path.join(byid, n), os.path.basename(os.path.realpath(os.path.join(byid, n))))
                  for n in sorted(os.listdir(byid))]
        others = [(lk, k) for lk, k in others if k != kname and os.path.exists(f"/sys/class/block/{k}/dev")]
        if not others:
            self.skipTest("no second block device")
        p = self.gate(others[0][0], "/", kname=others[0][1])   # a real block device with the serial, not mounted there
        r = self.run_gate(p, f"resize {VOL} 1024 {self.later()}")
        self.assertEqual(r.returncode, 125, r.stdout + r.stderr)
        self.assertNotIn("WOULD-RESIZE", r.stdout)


# ------------------------------------------------------------------ round 2: findings on b33a6e1


class TestVolumeIdCrossesSsh(Base):
    """The adapter sends the volume id it authorised; the gate resizes that id's serial path."""

    def test_commands_carry_the_volume_id(self):
        self.grown()
        self.do("host_resize", host="db")
        self.assertEqual(cmds(self.ssh), [f"df {VOL}", f"resize {VOL} 1024", f"df {VOL}"])

    def test_host_without_a_volume_refused_at_load(self):
        c = json.loads(example_text())
        c["hosts"].append(dict(c["hosts"][0], name="spare"))
        p = os.path.join(self.tmp, "c.json")
        with open(p, "w") as f:
            json.dump(c, f)
        with self.assertRaises(ae.ConfigError) as cm:
            ae.load_config(p)
        self.assertIn("spare belongs to no volume", str(cm.exception))


class TestGrowRecordFromTheAnswer(Base):
    """Only ModifyVolume's own answer makes a grow record, and resize needs that same modification."""

    def test_attempt_without_an_answer_is_not_proof(self):
        self.snap_now()
        orig = self.fake.a_ModifyVolume

        def lost(p):
            raise OSError("the adapter stopped before the request left")
        self.fake.a_ModifyVolume = lost
        self.assertIn("may or may not", self.refused(502, "ebs_grow", volume="data", size_gib=1024))
        self.fake.a_ModifyVolume = orig
        # someone makes the same grow by hand within minutes
        self.fake.mods.insert(0, {"state": "optimizing", "tsize": 1024, "tiops": 3000, "ttype": "gp3", "tthr": 125,
                                  "osize": 512, "progress": 10, "start": self.clock() + 60})
        self.fake.vol["size"] = 1024
        self.clock.t += 600
        self.assertIn("not one this adapter started", self.refused(409, "host_resize", host="db"))
        self.assertFalse(sent_resize(self.ssh))

    def test_record_must_name_the_same_modification(self):
        self.grown()
        self.fake.mods[0]["start"] += 30   # a different modification of the same size, half a minute later
        self.assertIn("not one this adapter started", self.refused(409, "host_resize", host="db"))

    def test_missing_original_size_refused(self):
        self.grown()
        self.fake.mods[0]["osize"] = None
        self.assertIn("not a known grow", self.refused(409, "host_resize", host="db"))
        self.assertEqual(self.ssh.argv, [])

    def test_iops_on_one_side_only_is_not_unchanged(self):
        self.grown()
        self.fake.mods[0]["oiops"] = None   # AWS gives a target IOPS but no original
        self.assertIn("not a size-only grow", self.refused(409, "host_resize", host="db"))
        self.assertEqual(self.ssh.argv, [])


class TestLastCheckAtTheSend(Base):
    """The last window check runs after the state write and the session, with a margin for the request."""

    def setUp(self):
        super().setUp()
        self.snap_now()
        self.cfg["volumes"]["data"]["windows"] = ae._windows([{"daily_utc": "08:00-09:00", "why": "copy"}], "w")
        self.cfg["volumes"]["data"]["window_lead_s"] = 900

    def test_slow_state_write_crosses_the_boundary(self):
        self.clock.t = DAY + 7 * 3600 + 43 * 60   # 07:43: the lead starts at 07:45
        orig = self.ebs.state.update

        def slow(*a, **kw):
            self.clock.t += 150   # a slow disk: now 07:45:30, inside the lead
            return orig(*a, **kw)
        self.ebs.state.update = slow
        self.assertIn("window", self.refused(409, "ebs_grow", volume="data", size_gib=1024))
        self.assertNotIn("ModifyVolume", self.actions())
        self.ebs.state.update = orig
        self.assertIsNone(state_of(self).get("grow_attempt"), "nothing was sent: the attempt is put back")

    def test_margin_covers_the_request(self):
        self.clock.t = DAY + 7 * 3600 + 44 * 60 + 30   # 07:44:30: the lead starts in 30 s, inside the request timeout
        self.assertIn("window", self.refused(409, "ebs_snapshot", volume="data"))
        self.assertNotIn("CreateSnapshot", self.actions())

    def test_ssh_dispatch_has_the_margin(self):
        self.grown()
        self.cfg["volumes"]["data"]["window_lead_s"] = 0
        self.clock.t = DAY + 7 * 3600 + 59 * 60 + 30   # 07:59:30, 30 s before the window
        self.assertIn("window", self.refused(409, "host_resize", host="db"))
        self.assertFalse(sent_resize(self.ssh))


class TestAttemptRecords(Base):
    """A failed attempt never costs the earlier grow's record; a 4xx is a refusal whatever its
    body; nothing sent spends nothing; a failed put-back does not hide EC2's code."""

    def test_4xx_without_xml_is_a_refusal(self):
        self.snap_now()
        orig = self.fake.__call__

        def empty_4xx(url, headers, body):
            if b"Action=ModifyVolume" in body:
                return 400, b""
            return orig(url, headers, body)
        self.ebs.ec2.transport = transport_of(empty_4xx)
        self.assertIn("unknown (HTTP 400)", self.refused(502, "ebs_grow", volume="data", size_gib=1024))
        self.ebs.ec2.transport = transport_of(self.fake)
        self.assertEqual(self.do("ebs_grow", volume="data", size_gib=1024)["to_gib"], 1024)

    def test_session_failure_before_the_send_spends_nothing(self):
        self.snap_now()
        orig, n = self.ident.credentials, [0]

        def creds():
            n[0] += 1
            if n[0] == 4:   # three reads, then the write's session
                raise ae.Fail(502, "aws identity: the signing helper exited 1")
            return orig()
        self.ident.credentials = creds
        self.refused(502, "ebs_grow", volume="data", size_gib=1024)
        self.assertNotIn("ModifyVolume", self.actions())
        self.assertEqual(self.do("ebs_grow", volume="data", size_gib=1024)["to_gib"], 1024)

    def test_failed_new_attempt_keeps_the_earlier_record(self):
        self.snap_now()
        self.do("ebs_grow", volume="data", size_gib=800)
        self.fake.mods[0]["state"] = "completed"
        self.fake.vol["size"] = 800
        self.clock.t += 7 * 3600
        self.snap_now()
        self.fake.fail["ModifyVolume"] = (500, "InternalError", "x")
        self.refused(502, "ebs_grow", volume="data", size_gib=1024)
        self.assertEqual(state_of(self)["grow"]["target_gib"], 800)
        self.assertEqual(self.do("host_resize", host="db")["volume_gib"], 800)

    def test_failed_put_back_keeps_the_ec2_code(self):
        self.snap_now()
        self.fake.fail["ModifyVolume"] = (400, "IncorrectModificationState", "x")
        orig, n = self.ebs.state.update, [0]

        def update(*a, **kw):
            n[0] += 1
            if n[0] == 2:   # the put-back
                raise ae.Fail(503, "the adapter's state file cannot be written: the write is refused")
            return orig(*a, **kw)
        self.ebs.state.update = update
        msg = self.refused(409, "ebs_grow", volume="data", size_gib=1024)
        self.assertIn("IncorrectModificationState", msg)
        self.assertIn("could not put its rate-limit record back", msg)


class TestStateFailsClosed(Base):
    """Every malformed value refuses; the write is durable and leaves no litter."""

    def write_state(self, text):
        with open(os.path.join(self.tmp, "state.json"), "w") as f:
            f.write(text)

    def test_malformed_values_refuse(self):
        for text in ('{"volumes": {"data": {"snapshot": "1893492000"}}}',
                     '{"volumes": {"data": {"grow_attempt": NaN}}}',
                     '{"volumes": {"data": {"snapshot": Infinity}}}',
                     '{"volumes": {"data": {"snapshot": true}}}',
                     '{"volumes": {"data": {"snapshot": -5}}}',
                     '{"volumes": {"data": {"grow_target": 1024}}}',
                     '{"volumes": {"data": {"grow": {"start_time": "x", "target_gib": 1024, "original_gib": 512}}}}',
                     '{"volumes": {"data": {"grow": {"start_time": "2030-01-01T10:00:00.000Z", "target_gib": 512, '
                     '"original_gib": 1024}}}}',
                     '{"volumes": {"data": []}}', '{"volumes": [], "x": 1}', '[]'):
            self.write_state(text)
            self.assertIn("state file", self.refused(503, "ebs_snapshot", volume="data"), text)
        self.assertNotIn("CreateSnapshot", self.actions())

    def test_directory_fsynced(self):
        import stat
        dirs = []
        real = ae.os.fsync

        def fsync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                dirs.append(fd)
            return real(fd)
        ae.os.fsync = fsync
        self.addCleanup(setattr, ae.os, "fsync", real)
        self.ebs.state.update("data", {"snapshot": self.clock()})
        self.assertEqual(len(dirs), 1)

    def test_failed_write_leaves_no_temporary_file(self):
        real = ae.os.replace

        def broken(a, b):
            raise OSError(28, "No space left on device")
        ae.os.replace = broken
        self.addCleanup(setattr, ae.os, "replace", real)
        self.assertIn("cannot be written", self.refused(503, "ebs_snapshot", volume="data"))
        self.assertEqual([n for n in os.listdir(self.tmp) if n.startswith(".state-")], [])

    def test_no_dead_mark(self):
        self.assertFalse(hasattr(ae.State, "mark"))


class TestResizeChecksTheResult(Base):
    """The device must have the new size before, and the filesystem must grow after."""

    def setUp(self):
        super().setUp()
        self.fake.vol["size"] = 1000
        self.ssh.fs_gib = 1000

    def grow_to_1020(self):
        self.snap_now()
        self.do("ebs_grow", volume="data", size_gib=1020)
        self.fake.mods[0]["state"] = "optimizing"
        self.fake.vol["size"] = 1020
        self.clock.t += 600

    def test_host_not_seeing_the_new_size_is_refused_before_the_resize(self):
        self.grow_to_1020()
        self.ssh.dev_gib = 1000   # the guest still sees 1000 GiB; the old 95% check passed this (980 > 969)
        self.assertIn("does not see the new size", self.refused(409, "host_resize", host="db"))
        self.assertFalse(sent_resize(self.ssh))

    def test_no_op_resize_is_a_failure(self):
        self.grow_to_1020()
        self.ssh.noop = True
        self.assertIn("grew by 0 GiB", self.refused(502, "host_resize", host="db"))

    def test_large_metadata_overhead_passes(self):
        self.ssh.overhead = 0.08   # dense inodes: df shows 92% of the device
        self.grow_to_1020()
        out = self.do("host_resize", host="db")
        self.assertEqual(out["df"]["size_bytes"], int(1020 * GIB * 0.92))

    def test_retry_after_a_finished_resize(self):
        self.grow_to_1020()
        self.ssh.fs_gib = 1020   # an earlier resize already ran
        self.assertIn("nothing to do", self.do("host_resize", host="db")["already"])


class TestAdopt(Base):
    """A completed grow to the cap with no record can be resized, only on an explicit, logged adopt."""

    def lost_record(self, state="completed"):
        self.grown(state=state)
        os.unlink(os.path.join(self.tmp, "state.json"))   # the documented remedy for a broken state file
        return iso(self.fake.mods[0]["start"])

    def test_refused_without_adopt(self):
        self.lost_record()
        self.assertIn("adopt_modification", self.refused(409, "host_resize", host="db"))
        self.refused(409, "ebs_grow", volume="data", size_gib=1024)   # and no new grow can make a record at the cap

    def test_adopt_resizes_and_is_logged(self):
        mid = self.lost_record()
        out = self.do("host_resize", host="db", adopt_modification=mid)
        self.assertEqual((out["rc"], out["volume_gib"]), (0, 1024))
        lines = [json.loads(x) for x in self.stream.getvalue().splitlines()]
        self.assertTrue(any(e.get("verb") == "host_resize" and e.get("adopt_modification") == mid
                            and e.get("result") == "done" for e in lines))

    def test_adopt_needs_the_newest_id_completed_and_the_cap(self):
        mid = self.lost_record(state="optimizing")
        self.assertIn("only a completed grow", self.refused(409, "host_resize", host="db", adopt_modification=mid))
        self.fake.mods[0]["state"] = "completed"
        self.assertIn("not 2029", self.refused(409, "host_resize", host="db",
                                               adopt_modification="2029-01-01T00:00:00.000Z"))
        self.fake.mods[0]["tsize"] = 1000
        self.fake.vol["size"] = 1000
        self.assertIn("only a completed grow", self.refused(409, "host_resize", host="db", adopt_modification=mid))
        self.assertEqual(self.ssh.argv, [])

    def test_adopt_argument_shape(self):
        allow = {"verbs": list(ev.VERBS), "volumes": ["data"], "hosts": ["db"]}
        self.assertEqual(ev.validate("host_resize", {"host": "db", "adopt_modification": "2030-01-01T10:00:00.000Z"},
                                     allow)["adopt_modification"], "2030-01-01T10:00:00.000Z")
        for bad in ("x", "2030-01-01 10:00:00", 5, "2030-01-01T10:00:00.000Z; id"):
            with self.assertRaises(ev.VerbError):
                ev.validate("host_resize", {"host": "db", "adopt_modification": bad}, allow)
        with self.assertRaises(ev.VerbError):
            ev.validate("host_df", {"host": "db", "adopt_modification": "2030-01-01T10:00:00.000Z"}, allow)
        self.assertEqual(ebs_cli.build(["--socket", "/x", "resize", "db", "--yes", "--adopt-modification",
                                        "2030-01-01T10:00:00.000Z"])[1],
                         {"host": "db", "adopt_modification": "2030-01-01T10:00:00.000Z"})

    def test_status_shows_ids_and_the_record(self):
        self.grown()
        out = self.do("ebs_status", volume="data")
        self.assertEqual(out["modifications"][0]["id"], iso(self.fake.mods[0]["start"]))
        self.assertEqual(out["adapter_grow"]["target_gib"], 1024)


class TestClockOnlyTimedatectl(unittest.TestCase):
    """No flag-file fallback; no yes from timedatectl is not synchronised."""

    def test_no_fallback(self):
        def broken(argv, **kw):
            raise OSError("no timedatectl")
        self.assertIsNotNone(ae.clock_synchronised(broken))
        self.assertIsNotNone(ae.clock_synchronised(lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "", "")))


class TestDoorDeadlines(Base):
    """A trickling caller is dropped at the whole-request deadline; the accept loop never waits on
    the journal."""

    serve = TestDoorBounds.serve
    silent = staticmethod(TestDoorBounds.silent)

    def test_trickle_dropped_at_the_deadline(self):
        import time as _t
        sock = self.serve([os.getuid()], max_conn=1, conn_timeout=1.0, request_deadline=1.0)
        c = self.silent(sock)
        stop = threading.Event()

        def trickle():
            for ch in b"POST /aws-ebs/ebs_volumes HTTP/1.1\r\nX-Slow: " + b"a" * 200:
                if stop.is_set():
                    return
                try:
                    c.send(bytes([ch]))
                except OSError:
                    return
                _t.sleep(0.2)   # never idle for the per-read timeout
        th = threading.Thread(target=trickle, daemon=True)
        th.start()
        self.addCleanup(stop.set)
        _t.sleep(2.0)
        st, _ = ebs_cli.call(sock, "ebs_volumes", {}, timeout=5)
        self.assertEqual(st, 200, "the trickler's slot was freed at the deadline")
        stop.set()
        c.close()

    def test_blocked_journal_does_not_stop_the_door(self):
        gate = threading.Event()

        class Stuck(io.StringIO):
            def write(self, s):
                gate.wait(10)
                return super().write(s)
        self.ebs.log = Log("test", stream=Stuck())
        sock = self.serve([os.getuid() + 1])
        self.addCleanup(gate.set)   # runs first: lets the journal thread finish before the server stops
        for _ in range(5):
            c = self.silent(sock)
            self.assertIn(b" 403 ", c.recv(4096))
            c.close()



# ------------------------------------------------------------------ round 3: findings on 91ef802


class TestResizeNamesItsSize(Base):
    """resize2fs is given the validated target, so a device that grows again after the check is not followed."""

    def test_size_is_the_target_even_if_the_device_grew_since(self):
        self.grown()
        orig = self.ssh.__call__

        def device_grows_at_the_resize(argv, **kw):
            if is_resize(argv[-1]):
                self.ssh.dev_gib = 2048   # another grow became visible between the df and resize2fs
            return orig(argv, **kw)
        self.ebs.hosts.run = device_grows_at_the_resize
        out = self.do("host_resize", host="db")
        self.assertEqual(self.ssh.resized_to, [1024])
        self.assertEqual(self.ssh.fs_gib, 1024)
        self.assertLessEqual(out["df"]["size_bytes"], 1024 * GIB)

    def test_filesystem_past_the_target_is_a_failure(self):
        self.grown()
        orig = self.ssh.__call__

        def overshoot(argv, **kw):
            r = orig(argv, **kw)
            if is_resize(argv[-1]):
                self.ssh.fs_gib, self.ssh.overhead = 2048, 0   # whatever resized it, it went past the target
            return r
        self.ebs.hosts.run = overshoot
        self.assertIn("more than the 1024 GiB", self.refused(502, "host_resize", host="db"))


class TestWritesStartBeforeTheirDeadline(Base):
    """The last check looks DISPATCH_MARGIN_S ahead; the write must start within it or not at all."""

    def test_slow_connect_sends_nothing_and_spends_nothing(self):
        self.snap_now()
        fake = self.fake

        def slow_connect(url, headers, body, ready=None):
            if ready is not None:
                self.clock.t += ae.HTTPS_START_S + 1   # DNS, TCP and TLS took longer than the start allowance
                ready()
            return transport_of(fake)(url, headers, body)
        self.ebs.ec2.transport = slow_connect
        self.assertIn("did not start", self.refused(503, "ebs_grow", volume="data", size_gib=1024))
        self.assertNotIn("ModifyVolume", self.actions())
        self.assertIsNone(state_of(self).get("grow_attempt"), "nothing was sent: the attempt is put back")
        self.ebs.ec2.transport = transport_of(fake)
        self.assertEqual(self.do("ebs_grow", volume="data", size_gib=1024)["to_gib"], 1024)

    def test_https_transport_checks_after_connect_before_writing(self):
        seen = []

        class Conn:
            def __init__(self, *a, **kw):
                pass

            def connect(self):
                seen.append("connect")

            def request(self, *a, **kw):
                seen.append("request")

            def close(self):
                seen.append("close")

        def late():
            seen.append("ready")
            raise ae.NotSent(503, "late")
        real = ae.http.client.HTTPSConnection
        ae.http.client.HTTPSConnection = Conn
        self.addCleanup(setattr, ae.http.client, "HTTPSConnection", real)
        with self.assertRaises(ae.NotSent):
            ae.https_transport("https://ec2.us-east-1.amazonaws.com/", {}, b"x", ready=late)
        self.assertEqual(seen, ["connect", "ready", "close"])

    def test_resize_carries_a_not_after_time(self):
        self.grown()
        self.do("host_resize", host="db")
        cmd = [a[-1] for a in self.ssh.argv if is_resize(a[-1])][0]
        self.assertEqual(cmd, f"resize {VOL} 1024 {int(self.clock()) + ae.DISPATCH_MARGIN_S}")

    def test_not_after_counts_from_the_time_the_check_used(self):
        self.grown()
        orig = self.ebs._window
        seen = []

        def paused_after_check(v, ahead=0, t=None):
            w = orig(v, ahead) if t is None else orig(v, ahead, t)
            if ahead:
                seen.append(self.clock())
                self.clock.t += 40   # the adapter is paused after the check: the deadline may not move with it
            return w
        self.ebs._window = paused_after_check
        self.do("host_resize", host="db")
        cmd = [a[-1] for a in self.ssh.argv if is_resize(a[-1])][0]
        self.assertEqual(int(cmd.rsplit(" ", 1)[1]), int(seen[-1]) + ae.DISPATCH_MARGIN_S)

    def test_late_at_the_gate_is_a_refusal(self):
        self.grown()
        self.ssh.late = True
        self.assertIn("not-after", self.refused(409, "host_resize", host="db"))


class TestAdoptReadsTheState(Base):
    """An explicit adopt is still refused while the state file is not understood."""

    def test_adopt_with_a_broken_state_file_refuses(self):
        self.grown(state="completed")
        mid = iso(self.fake.mods[0]["start"])
        with open(os.path.join(self.tmp, "state.json"), "w") as f:
            f.write('{"volumes": {"data": {"snapshot": NaN}}}')
        self.ssh.fs_gib = 512
        self.assertIn("state file", self.refused(503, "host_resize", host="db", adopt_modification=mid))
        self.assertEqual(self.ssh.argv, [])


class TestResizeReadsStderr(Base):
    """resize2fs writes its messages to stderr: a failure's reason comes from there."""

    def test_failure_detail_from_stderr(self):
        self.grown()
        self.ssh.resize_rc = 1
        self.assertIn("resize2fs: failed", self.refused(502, "host_resize", host="db"))

    def test_hosts_command_returns_both_streams(self):
        h = ae.Hosts(self.cfg["hosts"], self.creds,
                     run=lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "out\n", "err\n"))
        self.assertEqual(h.command("db", f"df {VOL}", 5), (0, "out\n", "err\n"))


class TestLogLockNotHeldAcrossIO(unittest.TestCase):
    """A write stalled on the journal holds no lock another logger needs."""

    def test_second_logger_not_blocked(self):
        release, entered = threading.Event(), threading.Event()

        class Stream(io.StringIO):
            def write(self, s):
                if '"refuse"' in s:
                    entered.set()
                    release.wait(10)
                return super().write(s)
        log = Log("test", stream=Stream())
        self.addCleanup(release.set)
        th = threading.Thread(target=log.event, args=("refuse",), kwargs={"caller": "uid:9"}, daemon=True)
        th.start()
        self.assertTrue(entered.wait(5))
        done = threading.Event()
        threading.Thread(target=lambda: (log.event("write", result="done"), done.set()), daemon=True).start()
        self.assertTrue(done.wait(2), "the second line waited on the first one's journal write")
        release.set()
        th.join(5)
        self.assertEqual([e["ev"] for e in log.events], ["refuse", "write"])


class TestDoorJournalThreadStops(Base):
    """The door's journal thread ends with the server, and with a failed bind."""

    @staticmethod
    def journal_threads():
        return [t for t in threading.enumerate() if t.name == "aws-ebs-door-journal" and t.is_alive()]

    def test_stops_on_close(self):
        before = len(self.journal_threads())
        srv = ae.serve_unix(self.ebs, os.path.join(self.tmp, "s.sock"))
        self.assertEqual(len(self.journal_threads()), before + 1)
        srv.server_close()
        self.assertEqual(len(self.journal_threads()), before)

    def test_stops_on_failed_bind(self):
        before = len(self.journal_threads())
        with self.assertRaises(OSError):
            ae.serve_unix(self.ebs, os.path.join(self.tmp, "no-such-dir", "s.sock"))
        self.assertEqual(len(self.journal_threads()), before)


class TestSnapshotPages(Base):
    """DescribeSnapshots is read page by page (NextToken), up to a cap."""

    def many(self, n, newest_at):
        tags = {"Purpose": "before-resize", "Change": "CHG-1"}
        self.fake.snaps = [{"id": f"snap-0{i:016x}", "state": "completed", "start": self.clock() - 30 * 86400 - i,
                            "tags": tags} for i in range(n)]
        self.fake.snaps[newest_at]["start"] = self.clock() - 600

    def test_newest_on_a_later_page_counts(self):
        self.many(1200, newest_at=1100)
        self.assertEqual(self.do("ebs_grow", volume="data", size_gib=1024)["to_gib"], 1024)
        pages = [c for c in self.fake.calls if c[0] == "DescribeSnapshots"]
        self.assertEqual(len(pages), 3)
        self.assertEqual([c[1].get("NextToken") for c in pages], [None, "500", "1000"])

    def test_past_the_cap_refuses(self):
        self.many(30, newest_at=0)
        self.addCleanup(setattr, ae, "SNAP_PAGES", ae.SNAP_PAGES)
        self.addCleanup(setattr, ae, "SNAP_PAGE", ae.SNAP_PAGE)
        ae.SNAP_PAGES, ae.SNAP_PAGE = 2, 10
        self.assertIn("more than 20 snapshots", self.refused(502, "ebs_grow", volume="data", size_gib=1024))
        self.assertNotIn("ModifyVolume", self.actions())


class TestSnapshotAgeAtTheSend(Base):
    """The required snapshot must still be recent at the last check before ModifyVolume."""

    def test_snapshot_ages_out_before_the_send(self):
        need = self.cfg["volumes"]["data"]["snapshot"]["required_within_s"]
        self.fake.snaps.insert(0, {"id": "snap-0aaaaaaaaaaaaaaa1", "state": "completed",
                                   "start": self.clock() - need + 5,
                                   "tags": {"Purpose": "before-resize", "Change": "CHG-1"}})
        orig = self.ebs.state.update

        def slow(*a, **kw):
            self.clock.t += 10   # the attempt's fsync is slow: the snapshot is now past required_within_s
            return orig(*a, **kw)
        self.ebs.state.update = slow
        self.assertIn("any more", self.refused(409, "ebs_grow", volume="data", size_gib=1024))
        self.assertNotIn("ModifyVolume", self.actions())
        self.ebs.state.update = orig
        self.assertIsNone(state_of(self).get("grow_attempt"), "nothing was sent: the attempt is put back")



# ------------------------------------------------------------------ round 4: findings on 5f3f38e


class TestDeadlineInsideTheClearedInterval(Base):
    """Codex F1: a write's start deadline counts from the time the window check used, not from a later sample, so a
    pause right after the check cannot carry a write into the interval the check did not clear."""

    def test_https_start_counts_from_the_check(self):
        self.snap_now()
        orig = self.ebs._window

        def paused_after_check(v, ahead=0, t=None):
            w = orig(v, ahead) if t is None else orig(v, ahead, t)
            if ahead:
                self.clock.t += 25   # paused after the check, before anything else
            return w
        self.ebs._window = paused_after_check
        fake = self.fake

        def connect_10s(url, headers, body, ready=None):
            if ready is not None:
                self.clock.t += 10   # 35 s after the check, 10 s after the pause
                ready()
            return transport_of(fake)(url, headers, body)
        self.ebs.ec2.transport = connect_10s
        self.assertIn("did not start", self.refused(503, "ebs_grow", volume="data", size_gib=1024))
        self.assertNotIn("ModifyVolume", self.actions())
        self.assertIsNone(state_of(self).get("grow_attempt"), "nothing was sent: the attempt is put back")


class TestSnapshotAgeOnceConnected(Base):
    """Codex F3: the grow checks its snapshot's age again once the connection is up, before ModifyVolume is
    written."""

    def test_snapshot_ages_out_during_connect(self):
        need = self.cfg["volumes"]["data"]["snapshot"]["required_within_s"]
        self.fake.snaps.insert(0, {"id": "snap-0aaaaaaaaaaaaaaa1", "state": "completed",
                                   "start": self.clock() - need + 1,
                                   "tags": {"Purpose": "before-resize", "Change": "CHG-1"}})
        fake = self.fake

        def connect_2s(url, headers, body, ready=None):
            if ready is not None:
                self.clock.t += 2   # DNS, TCP and TLS: well within the start allowance, but the snapshot ages out
                ready()
            return transport_of(fake)(url, headers, body)
        self.ebs.ec2.transport = connect_2s
        msg = self.refused(409, "ebs_grow", volume="data", size_gib=1024)
        self.assertIn("any more", msg)
        self.assertIn("nothing was sent", msg)
        self.assertNotIn("ModifyVolume", self.actions())
        self.assertIsNone(state_of(self).get("grow_attempt"), "nothing was sent: the attempt is put back")


class TestDeadlineLastBeforeTheWrite(Base):
    """Round 5 (Codex F1): once connected, the snapshot recheck runs first and the start deadline last, so time spent
    in the recheck still counts against the deadline."""

    def test_slow_recheck_after_connect_sends_nothing(self):
        self.snap_now()
        fake = self.fake
        orig = self.ebs._recent_snapshot
        connected = []

        def slow_recheck(v, snaps):
            r = orig(v, snaps)
            if connected:
                self.clock.t += 40   # suspended during the connected recheck: past the start allowance
            return r
        self.ebs._recent_snapshot = slow_recheck

        def connect(url, headers, body, ready=None):
            if ready is not None:
                connected.append(1)
                ready()
            return transport_of(fake)(url, headers, body)
        self.ebs.ec2.transport = connect
        self.assertIn("did not start", self.refused(503, "ebs_grow", volume="data", size_gib=1024))
        self.assertNotIn("ModifyVolume", self.actions())
        self.assertIsNone(state_of(self).get("grow_attempt"), "nothing was sent: the attempt is put back")


class TestSnapshotsReadOnlyWhenRequired(Base):
    """Codex F4: a volume whose config requires no snapshot never reads DescribeSnapshots on a grow, so the page cap
    cannot block it."""

    def test_no_requirement_no_listing(self):
        self.cfg["volumes"]["data"]["snapshot"]["required_within_s"] = 0
        tags = {"Purpose": "before-resize", "Change": "CHG-1"}
        self.fake.snaps = [{"id": f"snap-0{i:016x}", "state": "completed", "start": self.clock() - 30 * 86400 - i,
                            "tags": tags} for i in range(30)]
        self.addCleanup(setattr, ae, "SNAP_PAGES", ae.SNAP_PAGES)
        self.addCleanup(setattr, ae, "SNAP_PAGE", ae.SNAP_PAGE)
        ae.SNAP_PAGES, ae.SNAP_PAGE = 2, 10   # more than the cap: a listing would refuse (502)
        self.assertEqual(self.do("ebs_grow", volume="data", size_gib=1024)["to_gib"], 1024)
        self.assertNotIn("DescribeSnapshots", self.actions())


class TestGateDeadlineAfterSudo(unittest.TestCase):
    """Codex F2: the not-after time is checked in the gate's root step, after sudo, as the last thing before
    resize2fs; the root step runs only as root with exactly two valid values."""

    G = TestGateBindsTheVolume
    SERIAL, SUDO, ROOT_CHECK = G.SERIAL, G.SUDO, G.ROOT_CHECK
    gate, _root_link = G.gate, G._root_link
    run_gate, later = staticmethod(G.run_gate), staticmethod(G.later)

    def test_slow_sudo_runs_nothing_after_the_deadline(self):
        link, kname = self._root_link()
        p = self.gate(link, "/", kname=kname, sudo_delay=3)   # sudo (PAM, the session) stalls past the not-after
        r = self.run_gate(p, f"resize {VOL} 1024 {self.later(1)}")
        self.assertEqual(r.returncode, ae.GATE_LATE, r.stdout + r.stderr)
        self.assertNotIn("WOULD-RESIZE", r.stdout)

    def test_root_step_only_as_root_with_two_valid_values(self):
        t = self.later()
        p = self.gate("/nonexistent/by-id/x", "/nonexistent-mount", as_root=False)
        if os.geteuid() != 0:
            self.assertEqual(subprocess.run(["sh", p, "1024", str(t)], capture_output=True).returncode, 126)
        p = self.gate("/nonexistent/by-id/x", "/nonexistent-mount")
        for args in (["1024"], ["1024", str(t), "x"], ["1025", str(t)], ["0", str(t)], ["01", str(t)],
                     ["1024", "-1"], ["1024", ""], ["1e3", str(t)], ["1024 1", str(t)]):
            self.assertEqual(subprocess.run(["sh", p, *args], capture_output=True).returncode, 126, args)
        self.assertEqual(subprocess.run(["sh", p, "1024", str(t)], capture_output=True).returncode, 125,
                         "valid values still need the bound volume")


if __name__ == "__main__":
    unittest.main()
