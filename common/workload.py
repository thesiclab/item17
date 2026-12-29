"""Kubernetes workload identity: one agent per pod, proven by its projected service account token.

The site's [kubernetes] section enrolls each workload name with the namespace, service account and service account
UID allowed to use it, and says how to reach the cluster. The mint checks a pod's token online with TokenReview
(mint/server.py) and signs a short pass for the workload's name; the gate admits it on doors whose users include
`workloads`. A pass is never refreshed: the host relay (bridge/workload.py) asks for a new one per request.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import re
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit

import jwt

from common import config

UNIT = "workload"           # req_wl of a workload pass
PREFIX = "workload:"        # sub = <sub_prefix>workload:<name>; job class names cannot contain ':'
PASS_TTL = 60
MINT_REQUESTS = 32          # the relay's open requests at the mint, for all pods together: half of the mint's total
REVIEW_PATH = "/apis/authentication.k8s.io/v1/tokenreviews"
REVIEW_VERSION = "authentication.k8s.io/v1"
MAX_REVIEW = 65536
JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")          # the agent mail name rule
K8S = re.compile(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?")


class Refused(Exception):
    """A fixed, safe-to-report refusal; never carries token bytes."""


@dataclass(frozen=True)
class Workload:
    name: str
    namespace: str
    service_account: str
    uid: str

    @property
    def username(self) -> str:
        return f"system:serviceaccount:{self.namespace}:{self.service_account}"


@dataclass(frozen=True)
class Cluster:
    api: str
    issuer: str
    audience: str
    ca_file: str
    reviewer_file: str
    workloads: dict[str, Workload]

    def subject(self, name: str) -> str:
        return config.site().sub_prefix + PREFIX + name


def cluster(site: config.Site | None = None) -> Cluster | None:
    """The site's cluster trust and enrolled workloads, read from the file each time, or None when [kubernetes] is not
    set up."""
    k = (site or config.read_site()).data["kubernetes"]
    if not k["api"]:
        return None
    origin = urlsplit(k["api"])
    try:
        ipaddress.ip_address(origin.hostname or "")   # the mint's firewall opens exactly this address
    except ValueError:
        raise config.SiteError("kubernetes.api must be https://<ip address>:<port>") from None
    if origin.scheme != "https" or origin.username is not None or any((origin.path.strip("/"), origin.query, origin.fragment)):
        raise config.SiteError("kubernetes.api must be https://<ip address>:<port>")
    for key in ("issuer", "audience", "ca_file", "reviewer_file"):
        if not k[key]:
            raise config.SiteError(f"kubernetes.{key} is required with kubernetes.api")
    workloads, users = {}, set()
    for name, row in k["workloads"].items():
        if not NAME.fullmatch(name) or not isinstance(row, dict) or row.keys() != {"namespace", "service_account", "uid"}:
            raise config.SiteError(f"kubernetes.workloads.{name}: a name with namespace, service_account and uid")
        w = Workload(name, row["namespace"], row["service_account"], row["uid"])
        if not all(isinstance(v, str) and K8S.fullmatch(v) for v in (w.namespace, w.service_account)) \
                or not isinstance(w.uid, str) or not re.fullmatch(r"[0-9a-f-]{36}", w.uid) or w.username in users:
            raise config.SiteError(f"kubernetes.workloads.{name}: invalid or repeated service account")
        workloads[name] = w
        users.add(w.username)
    return Cluster(k["api"], k["issuer"], k["audience"], k["ca_file"], k["reviewer_file"], workloads)


def review(c: Cluster, token: str) -> dict:
    """POST one TokenReview to the pinned API with the host's reviewer credential; the status object."""
    origin = urlsplit(c.api)
    with open(c.reviewer_file) as f:
        reviewer = f.read().strip()
    conn = http.client.HTTPSConnection(origin.hostname, origin.port or 443, timeout=5,
                                       context=ssl.create_default_context(cafile=c.ca_file))
    try:
        conn.request("POST", REVIEW_PATH, json.dumps({
            "apiVersion": REVIEW_VERSION, "kind": "TokenReview", "spec": {"token": token, "audiences": [c.audience]}}),
            {"Content-Type": "application/json", "Authorization": f"Bearer {reviewer}"})
        response = conn.getresponse()
        data = response.read(MAX_REVIEW + 1)
    finally:
        conn.close()
    result = json.loads(data)
    if response.status != 201 or len(data) > MAX_REVIEW or result.get("kind") != "TokenReview" \
            or not isinstance(result.get("status"), dict):
        raise ValueError("unexpected TokenReview reply")
    return result["status"]


def identify(c: Cluster, token: str, now: int) -> tuple[Workload, str, int]:
    """(enrolled workload, pod uid, token expiry) for a projected token, or Refused."""
    if not isinstance(token, str) or len(token) > 16384 or not JWT.fullmatch(token):
        raise Refused("not a projected service account token")
    # These unverified claims only decide whether to ask; TokenReview authenticates the exact bytes.
    try:
        claims = jwt.decode(token, options={"verify_signature": False})
        k8s = claims["kubernetes.io"]
        account, pod, exp = k8s["serviceaccount"], k8s["pod"]["uid"], claims["exp"]
        username = f"system:serviceaccount:{k8s['namespace']}:{account['name']}"
        if claims["iss"] != c.issuer or claims["aud"] != [c.audience] or claims["sub"] != username \
                or not isinstance(pod, str) or not pod or type(exp) is not int:
            raise ValueError
    except (jwt.PyJWTError, KeyError, TypeError, ValueError):
        raise Refused("token is not for this Item 17 (issuer, audience or subject)") from None
    if exp <= now:
        raise Refused("token expired")
    workload = next((w for w in c.workloads.values() if w.username == username), None)
    if workload is None:
        raise Refused("service account not enrolled")
    try:
        status = review(c, token)
    except (OSError, ValueError, http.client.HTTPException):
        raise Refused("Kubernetes TokenReview unavailable") from None
    user = status.get("user") if isinstance(status.get("user"), dict) else {}
    extra = user.get("extra") if isinstance(user.get("extra"), dict) else {}
    if status.get("authenticated") is not True or status.get("error") or status.get("audiences") != [c.audience]:
        raise Refused("Kubernetes refused the token")
    if user.get("username") != username or user.get("uid") != account.get("uid") \
            or extra.get("authentication.kubernetes.io/pod-uid") != [pod]:
        raise Refused("token does not match its review")
    if user["uid"] != workload.uid:
        raise Refused("service account was replaced; enroll its new UID")
    return workload, pod, exp
