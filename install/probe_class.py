"""Install the chain probe's job class (gw-probe) for install-core.

The 05:30 probe (alert/probe.py) needs a run token for its own unit, so it is a job class like any
other: the mint only answers units that have a manifest, and the gate binds the token's uid to the
caller's kernel uid. This renders install/jobs/gw-probe.toml.in with the probe's Telegram chat and
topic, validates it with manifest/schema.py and writes it plus everything manifest/generate.py
derives from it (sysusers, tmpfiles, unit, timer, gate caps): the same files `newjob gw-probe` would
build and `newjob --check` compares against. Re-running rewrites the same content (idempotent).

  python3 -I probe_class.py --template T --chat-id -100... --topic <id> --root / [--dry-run]

--dry-run validates and prints the paths without writing (the installer's check step).
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import tomllib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from manifest import generate  # noqa: E402
from manifest.schema import ManifestError, parse  # noqa: E402

CLASS = "gw-probe"


def manifest_path() -> str:
    from common import config
    return f"{config.site().etc}/jobs/{CLASS}.toml"


def __getattr__(name: str):
    if name == "MANIFEST_PATH":
        return manifest_path()
    raise AttributeError(name)


def render(template: str, chat_id: str | None, topic: str | None, *, require: bool = True) -> str:
    """Fill @CHAT_ID@ and @TOPIC@. require=False (a site's class-template filler) also accepts a template with neither (a class
    without a Telegram route, e.g. scores); then chat_id and topic must not be given."""
    n_chat, n_topic = template.count("@CHAT_ID@"), template.count("@TOPIC@")
    if not require and n_chat == 0 and n_topic == 0:
        if chat_id is not None or topic is not None:
            raise ManifestError("this template has no Telegram route: give no chat id or topic")
        return template
    if n_chat != 1 or n_topic != 1:
        raise ManifestError("template must hold @CHAT_ID@ and @TOPIC@ exactly once")
    if chat_id is None or not re.fullmatch(r"-?[0-9]{1,20}", chat_id):
        raise ManifestError(f"chat id {chat_id!r} is not numeric")
    if topic is None or not re.fullmatch(r"[0-9]{1,10}", topic):
        raise ManifestError(f"topic {topic!r} is not a non-negative integer")
    text = template.replace("@CHAT_ID@", chat_id).replace("@TOPIC@", topic)
    # the site's values (prefix, interpreter, framework path, probe time and zone, uid; install/render.py). Only the
    # names render knows are filled: a class template keeps its own placeholders for the site's template filler
    from common import config
    from install import render as site_render
    vals = site_render.values(config.site())
    return site_render.PLACEHOLDER_RE.sub(lambda mm: vals.get(mm.group(1), mm.group(0)), text)


def files(text: str) -> dict[str, str]:
    m = parse(tomllib.loads(text), source=manifest_path())
    if m.job_class != CLASS:
        raise ManifestError(f"template declares class {m.job_class}, not {CLASS}")
    out = generate.files_for(m)
    out[manifest_path()] = text
    return out


def write(root: str, path: str, content: str) -> str:
    full = os.path.join(root, path.lstrip("/")) if root not in ("", "/") else path
    os.makedirs(os.path.dirname(full), mode=0o755, exist_ok=True)
    tmp = full + ".new"
    with open(tmp, "w") as f:
        f.write(content)
    os.chmod(tmp, 0o644)
    os.replace(tmp, full)
    return full


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="probe_class")
    ap.add_argument("--template", required=True)
    ap.add_argument("--chat-id", required=True)
    ap.add_argument("--topic", required=True)
    ap.add_argument("--root", default="/")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    try:
        with open(a.template) as f:
            out = files(render(f.read(), a.chat_id, a.topic))
    except (OSError, ManifestError, tomllib.TOMLDecodeError) as e:
        print(f"probe_class: {e}", file=sys.stderr)
        return 1
    for path, content in sorted(out.items()):
        if a.dry_run:
            print(f"would write {path}")
        else:
            print(f"wrote {write(a.root, path, content)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
