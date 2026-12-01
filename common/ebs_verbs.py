"""Fixed verbs of the AWS login adapter `aws-ebs` (adapt/aws_ebs.py). Pure: argument checks only, no service code.

The adapter holds an AWS identity (IAM Roles Anywhere, a TPM-bound key sealed for the adapter) and, per listed host,
an SSH key whose authorized_keys line forces a small gate on the host. The caller never holds either. A caller names
a volume or a host by the NAME the site config gives it; the adapter maps names to ids, so a caller cannot point a
verb at anything the config does not list.

  verb           what the adapter does
  ebs_describe   DescribeVolumes for one listed volume: size, type, IOPS, throughput, state, zone, attachments
  ebs_status     DescribeVolumesModifications + DescribeSnapshots (this volume, the config's tags) + open windows
                 + whether a grow would be allowed now and why not
  ebs_snapshot   CreateSnapshot of one listed volume, tagged with the config's tags in the same call; at most one
                 per volume per snapshot.min_gap_s; refused inside or close to a window or while a modification runs
  ebs_grow       ModifyVolume of one listed volume with Size ONLY (never type, IOPS or throughput): a whole GiB
                 number larger than the current size and at most the volume's max_gib; refused while a
                 modification is in progress, within min_gap_s of the last one, inside or close to a config window,
                 or without a recent tagged snapshot when the config requires one. Read back: the target size is
                 the asked size and type, IOPS and throughput are unchanged.
  ebs_volumes    the listed volume and host names (no AWS call)
  host_df        the host's forced command `df <volume id>`: the filesystem's size, used and available bytes and
                 the device's size (the gate checks that the mount is ext4 on that volume's device first)
  host_resize    the host's forced command `resize <volume id> <GiB> <not-after>` (grow the filesystem to the
                 checked target size, never past it), only on
                 evidence: the volume's newest modification is the one this adapter started (its record from
                 ModifyVolume's answer) or one adopted on purpose (adopt_modification: a completed grow to the cap),
                 it is an in-policy grow that reached optimizing or completed, and the host sees the new device size;
                 afterwards the filesystem must have grown
Every write also refuses while the host clock is not known to be NTP-synchronised.

The site config (one JSON file, root-owned) holds every site value: account, region, the Roles Anywhere ARNs, the
volume ids and caps, the windows, the hosts and the exact command strings their forced commands accept.
"""

from __future__ import annotations

import re

ROUTE = "aws-ebs"
VERBS = ("ebs_volumes", "ebs_describe", "ebs_status", "ebs_snapshot", "ebs_grow", "host_df", "host_resize")
WRITE_VERBS = ("ebs_snapshot", "ebs_grow", "host_resize")
VOLUME_VERBS = ("ebs_describe", "ebs_status", "ebs_snapshot", "ebs_grow")
HOST_VERBS = ("host_df", "host_resize")

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,30}[a-z0-9]$")
# A modification's id: EC2 gives none, so the adapter names one by its start time as EC2 reports it.
MOD_ID_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$")
MAX_GIB = 65536          # the largest EBS volume (gp3, io2); a site cap is always at or below it


class VerbError(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status, self.msg = status, msg


def _only(obj, allowed: set[str], what: str) -> None:
    if not isinstance(obj, dict):
        raise VerbError(400, f"{what}: arguments must be a JSON object")
    if set(obj) != allowed:
        raise VerbError(400, f"{what}: arguments must be exactly {sorted(allowed)}")


def _name(v, what: str) -> str:
    if not isinstance(v, str) or not NAME_RE.fullmatch(v):
        raise VerbError(400, f"{what}: a name ({NAME_RE.pattern})")
    return v


def validate(verb: str, args, allow: dict) -> dict:
    """Normalized arguments, or VerbError. `allow`: {"verbs": [...], "volumes": [names], "hosts": [names]}."""
    if not isinstance(verb, str) or verb not in VERBS:
        raise VerbError(404, f"{ROUTE}: unknown verb {str(verb)[:40]!r}")
    if verb not in (allow or {}).get("verbs", []):
        raise VerbError(403, f"{ROUTE}/{verb}: not allowed for this caller")
    w = f"{ROUTE}/{verb}"
    if verb == "ebs_volumes":
        _only(args, set(), w)
        return {}
    if verb in HOST_VERBS:
        adopt = verb == "host_resize" and isinstance(args, dict) and "adopt_modification" in args
        _only(args, {"host", "adopt_modification"} if adopt else {"host"}, w)
        h = _name(args["host"], f"{w}.host")
        if h not in allow.get("hosts", []):
            raise VerbError(403, f"{w}: host {h} is not listed")
        if not adopt:
            return {"host": h}
        m = args["adopt_modification"]
        if not isinstance(m, str) or not MOD_ID_RE.fullmatch(m):
            raise VerbError(400, f"{w}.adopt_modification: a modification id as ebs_status shows it "
                                 "(its start time, e.g. 2030-01-01T10:00:00.000Z)")
        return {"host": h, "adopt_modification": m}
    if verb == "ebs_grow":
        _only(args, {"volume", "size_gib"}, w)
        size = args["size_gib"]
        if not isinstance(size, int) or isinstance(size, bool) or not 1 <= size <= MAX_GIB:
            raise VerbError(400, f"{w}.size_gib: a whole number of GiB, 1..{MAX_GIB}")
        out = {"size_gib": size}
    else:
        _only(args, {"volume"}, w)
        out = {}
    v = _name(args["volume"], f"{w}.volume")
    if v not in allow.get("volumes", []):
        raise VerbError(403, f"{w}: volume {v} is not listed")
    out["volume"] = v
    return out
