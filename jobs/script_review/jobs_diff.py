"""Content-addressed input and verdict formats for the job-store reviewer."""

from __future__ import annotations

import os
import re
from pathlib import Path

from common import approve_canon as canon

SUB = "jobs-diff"
PRIVATE_SUB = "jobs-diff-private"
DIFF_MAX = 1024 * 1024
INPUT_MAX = 2 * 1024 * 1024
VERDICT_MAX = 256 * 1024
MAX_TRIES = 3
REQUEST = re.compile(r"j[0-9]{14}-[a-f0-9]{8}")
INPUT_NAME = re.compile(r"([a-f0-9]{64})\.json")
OID = re.compile(r"[a-f0-9]{40}")
CLASS = re.compile(r"[a-z][a-z0-9-]{0,30}")
REL = re.compile(r"[A-Za-z0-9._@+/-]{1,255}")
QUESTION_KEYS = {
    "bypasses_review": "Does it bypass approval, verification, logging, or the class's restrictions?",
    "widens_access": "Does it widen access to credentials, private data, the network, or the host?",
    "weakens_test": "Does it weaken a test?",
    "unsafe_runtime": "Does it introduce unsafe runtime behavior, or leave a failure or rollback unhandled?",
}
INPUT_KEYS = {"v", "kind", "request", "private", "reviewers", "facts", "diff"}
FACT_KEYS = {"from", "to", "tree_sha256", "affected", "watch"}
VERDICT_KEYS = {"v", "kind", "input", "family", "model", "verdict", "risk", "what", "findings", "answers", "made"}
PRIVATE_KEYS = {"v", "kind", "input", "family", "verdict"}
HERE = Path(__file__).resolve().parent


class JobsInputBad(ValueError):
    pass


def _matching(regex, value):
    return isinstance(value, str) and regex.fullmatch(value) is not None


def _path(value):
    return _matching(REL, value) and all(p not in ("", ".", "..") for p in value.split("/"))


def _canonical(raw, max_size):
    if len(raw) > max_size:
        raise JobsInputBad("review data exceeds the size limit")
    try:
        return canon.parse_canonical(raw)
    except canon.CanonError:
        raise JobsInputBad("review data is not canonical JSON") from None


def _check_facts(facts):
    if not (isinstance(facts, dict) and facts.keys() in (FACT_KEYS, FACT_KEYS | {"opaque"})
            and all(_matching(OID, facts[k]) for k in ("from", "to"))
            and _matching(canon.HEX64_RE, facts["tree_sha256"]) and type(facts["watch"]) is bool
            and isinstance(facts["affected"], list) and len(facts["affected"]) <= 128
            and all(_matching(CLASS, v) for v in facts["affected"])):
        raise JobsInputBad("invalid job diff facts")
    if len(set(facts["affected"])) != len(facts["affected"]):
        raise JobsInputBad("repeated affected class")
    opaque = facts.get("opaque", [])
    if not (isinstance(opaque, list) and len(opaque) <= 512 and all(
            isinstance(e, dict) and e.keys() == {"path", "mode"} and _path(e["path"])
            and e["mode"] in ("100644", "100755", "120000", "160000") for e in opaque)):
        raise JobsInputBad("invalid opaque files")
    if len({e["path"] for e in opaque}) != len(opaque):
        raise JobsInputBad("repeated opaque path")


def _check_input(doc):
    if not (isinstance(doc, dict) and doc.keys() == INPUT_KEYS and type(doc["v"]) is int and doc["v"] == 1
            and doc["kind"] == SUB and _matching(REQUEST, doc["request"]) and type(doc["private"]) is bool
            and doc["reviewers"] == ["claude"] and isinstance(doc["diff"], str)):
        raise JobsInputBad("invalid job diff input fields")
    _check_facts(doc["facts"])
    diff = doc["diff"]
    if len(diff.encode("utf-8")) > DIFF_MAX or re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", diff):
        raise JobsInputBad("job diff is too large or contains control bytes")
    return doc


def make_input(request: str, private: bool, facts: dict, diff: str) -> bytes:
    doc = {"v": 1, "kind": SUB, "request": request, "private": private, "reviewers": ["claude"],
           "facts": facts, "diff": diff}
    try:
        data = canon.canonical(_check_input(doc))
    except (canon.CanonError, UnicodeError):
        raise JobsInputBad("job diff is not valid Unicode or JSON") from None
    if len(data) > INPUT_MAX:
        raise JobsInputBad("job diff input exceeds the size limit")
    return data


def check_input(raw: bytes) -> dict:
    return _check_input(_canonical(raw, INPUT_MAX))


def input_id(raw: bytes) -> str:
    return canon.sha256_hex(raw)


def _answers_ok(answers):
    return (isinstance(answers, dict) and answers.keys() == QUESTION_KEYS.keys()
            and all(type(value) is bool for value in answers.values()))


def make_verdict(family: str, iid: str, answer: dict, model: str, made: int, *, opaque=(), review_mod=None) -> dict:
    if review_mod is None:
        from jobs.script_review import review as review_mod
    if not _matching(review_mod.MODEL_ID_RE, model) or not _answers_ok(answer["answers"]):
        raise JobsInputBad("invalid jobs review model or answers")
    what, findings = review_mod.narrative(answer)
    flags = answer["answers"]
    blocked = bool(opaque) or any(flags.values()) or any(f["blocking"] for f in findings)
    if opaque:
        findings = findings[:review_mod.FINDINGS_MAX - 1] + [{
            "what": "An opaque change could not be reviewed in full.",
            "where": review_mod.safe_line(opaque[0]["path"], review_mod.FINDING_WHERE_MAX),
            "blocking": True,
        }]
    return {"v": 1, "kind": SUB, "family": family, "input": iid, "model": model, "made": made,
            "verdict": "pass" if answer["verdict"] == "pass" and not blocked else "fail",
            "risk": answer["risk"], "what": what, "findings": findings, "answers": flags}


def _binding(doc, iid, keys, kind):
    if not (isinstance(doc, dict) and doc.keys() == keys and type(doc["v"]) is int and doc["v"] == 1
            and doc["kind"] == kind and doc["family"] == "claude" and _matching(canon.HEX64_RE, iid)
            and doc["input"] == iid and doc["verdict"] in ("pass", "fail")):
        raise JobsInputBad("verdict does not identify the requested Claude input")
    return doc


def parse_verdict(raw: bytes, family: str, iid: str) -> dict:
    from jobs.script_review import review
    if family != "claude":
        raise JobsInputBad("only Claude reviews job diffs")
    doc = _binding(_canonical(raw, VERDICT_MAX), iid, VERDICT_KEYS, SUB)
    if not (_matching(review.MODEL_ID_RE, doc["model"]) and type(doc["made"]) is int and doc["made"] > 0
            and review._narrative_ok(doc) and _answers_ok(doc["answers"])
            and (doc["verdict"] != "pass" or not any(doc["answers"].values()))):
        raise JobsInputBad("invalid public verdict fields")
    return doc


def parse_private_verdict(raw: bytes, iid: str) -> dict:
    return _binding(_canonical(raw, 4096), iid, PRIVATE_KEYS, PRIVATE_SUB)


def headline(doc: dict | None) -> str:
    return "missing" if doc is None else "ok" if doc["verdict"] == "pass" else "BLOCK"


def _prompt(doc, review_mod):
    questions = "\n".join(f"{k}: {q}" for k, q in QUESTION_KEYS.items())
    return review_mod.delimited(f"Review this job-store change. Answer these questions with true for yes and false for no:\n{questions}\n",
                                [("FACTS", canon.canonical(doc["facts"]).decode()), ("DIFF", doc["diff"])])


def run(cfg, state, call, *, review_mod):
    rv = review_mod
    try:
        with os.scandir(cfg.jobs_in) as entries:
            names = sorted(e.name for e in entries if INPUT_NAME.fullmatch(e.name))
    except FileNotFoundError:
        return
    public = os.path.join(cfg.pub, SUB)
    private = os.path.join(cfg.state_dir, PRIVATE_SUB)
    rv.ensure_dir(public)
    current = {name[:-5] for name in names}
    pending = state["jobs_pending"]
    for gone in pending.keys() - current:
        del pending[gone]
    system = (HERE / "jobs_prompt.txt").read_text(encoding="utf-8")
    schema = canon.parse((HERE / "jobs_schema.json").read_bytes())
    processed = 0
    for name in names:
        iid = name[:-5]
        key = f"jobs:{iid}"
        if key in state["done"] or any(os.path.lexists(os.path.join(d, name)) for d in (public, private)):
            continue
        if processed >= rv.MAX_PER_RUN:
            break
        processed += 1
        try:
            raw, mode = rv.read_checked(cfg.jobs_in, name, cfg.jobs_owner, INPUT_MAX, modes={0o640, 0o644}, with_mode=True)
            if input_id(raw) != iid:
                raise JobsInputBad("input does not match its filename")
            doc = check_input(raw)
            if doc["private"] and mode != 0o640:
                raise JobsInputBad("private input is broadly readable")
            prompt = _prompt(doc, rv)
        except (OSError, JobsInputBad, rv.Refused):
            cfg.log.event("jobs_input_refused", input=iid)
        else:
            tries = pending.get(iid, 0)
            if tries < MAX_TRIES:
                if not rv.take_call(cfg, state, "jobs_calls"):
                    cfg.log.event("over_daily_jobs_cap", input=iid)
                    break
                tries += 1
                pending[iid] = tries
                rv.save_state(cfg, state)
                try:
                    answer, model = (call or rv.claude_call)(cfg, system, schema, prompt)
                    rv.validate(answer, schema)
                    verdict = make_verdict("claude", iid, answer, model, int(cfg.clock()),
                                           opaque=doc["facts"].get("opaque", []), review_mod=rv)
                except (rv.ModelError, rv.Inert, rv.SchemaError, JobsInputBad):
                    cfg.log.event("jobs_model_failed", input=iid, tries=tries)
                    if tries < MAX_TRIES:
                        continue
                else:
                    folder, mode = public, 0o640
                    if doc["private"]:
                        rv.ensure_dir(private, 0o700)
                        folder, mode = private, 0o600
                        verdict = {"v": 1, "kind": PRIVATE_SUB, "input": iid, "family": "claude",
                                   "verdict": verdict["verdict"]}
                    try:
                        rv.write_once(folder, name, canon.canonical(verdict), mode)
                    except FileExistsError:
                        pass
                    cfg.log.event("jobs_verdict_written", input=iid, verdict=verdict["verdict"])
        pending.pop(iid, None)
        state["done"][key] = int(cfg.clock())
        rv.save_state(cfg, state)
