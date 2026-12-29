"""Create job-class manifests and hand enrollment to the native installer."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import pwd
import shlex
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import config, doors, paths
from manifest import schema


class System:
    def __init__(self, root: str = "/"):
        self.root = root

    def p(self, path: str) -> str:
        return os.path.join(self.root, path.lstrip("/"))

    def uid_taken(self, uid: int) -> bool:
        if self.root != "/":
            path = Path(self.p("/etc/passwd"))
            return path.exists() and any(line.split(":")[2:3] == [str(uid)] for line in path.read_text().splitlines())
        try:
            pwd.getpwuid(uid)
        except KeyError:
            return False
        return True


def next_free_uid(sysv: System, manifests: dict) -> int:
    from cli.klass import retired_path
    site = config.site()
    used = {m.uid for m in manifests.values()}
    # Retired IDs remain unavailable even when their job's state happens to be empty today.
    retired = Path(sysv.p(retired_path(site)))
    try:
        used.update(int(line.split()[0]) for line in retired.read_text().splitlines())
    except (FileNotFoundError, PermissionError):
        pass  # the root installer checks the tombstones again
    for uid in range(site.uid_min, site.uid_max + 1):
        if uid not in used and not sysv.uid_taken(uid):
            return uid
    raise schema.ManifestError("job UID range is full")


def skeleton(name, uid, agent):
    text = f'''schema = 1
class = "{name}"
uid = {uid}
enabled = false
# Replace with the installed absolute path of the reviewed job program.
command = ["/usr/bin/true"]

[helpers]
test = ["/usr/bin/true"]

[schedule]
on_calendar = ["daily"]

# Add a [routes.<door>] grant for each installed door the class may call.
# [token.test_rows] may select free read rows for TEST.
'''
    if agent:
        text += '\n[agent]\nengine = "deterministic"\n'
    return text


def check(sysv):
    from cli.klass import SYSTEM_UNIT_DIR, check_grants, class_files
    site = config.site()
    catalog = doors.load_dir(sysv.p(paths.DOORS_DIR), trusted=sysv.root == "/")
    errors = []
    for manifest in schema.load_dir(sysv.p(paths.MANIFEST_DIR)).values():
        try:
            check_grants(manifest, catalog)
            schema.check_privileged_code(manifest, sysv.root)
            if manifest.site_managed:
                # The site owns the unit definitions. Check the known unit names without comparing
                # them to an unrelated native rendering.
                for unit in (*manifest.units, *manifest.timers, *manifest.relay_units, manifest.path_unit,
                             manifest.queue_path_unit):
                    if unit and not Path(sysv.p(SYSTEM_UNIT_DIR + unit)).is_file():
                        errors.append(f"{SYSTEM_UNIT_DIR}{unit}: missing site-managed unit")
                continue
            for path, text in class_files(manifest, site).items():
                file = Path(sysv.p(path))
                if not file.is_file() or file.read_text() != text:
                    errors.append(f"{path}: missing or changed")
        except schema.ManifestError as exc:
            errors.append(str(exc))
    return errors


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="newjob")
    parser.add_argument("name", nargs="?")
    parser.add_argument("--jobs-dir", type=Path, default=Path.cwd() / "jobs")
    parser.add_argument("--root", default="/")
    parser.add_argument("--skeleton", action="store_true")
    parser.add_argument("--kind", choices=("plain", "agent", "agent-deterministic", "agent-job"))
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    try:
        system = System(args.root)
        if args.check:
            errors = check(system)
            if errors:
                print("\n".join(errors), file=sys.stderr)
                return 1
            print("Installed job manifests and grants pass; native units match (site-managed units: presence only).")
            return 0
        if not args.name or not schema.CLASS_RE.fullmatch(args.name):
            parser.error("a valid job class name is required")
        site = config.site()
        file = args.jobs_dir / args.name / "job.toml"
        if args.skeleton:
            if file.exists():
                raise ValueError(f"{file} exists; not overwriting")
            manifests = schema.load_dir(system.p(paths.MANIFEST_DIR))
            manifests.update(schema.load_dir(str(args.jobs_dir)))
            uid = next_free_uid(system, manifests)
            file.parent.mkdir(parents=True, exist_ok=True)
            with file.open("x") as f:
                f.write(skeleton(args.name, uid, args.kind not in (None, "plain")))
            print(f"Created {file}; fill in its command, TEST and door grants, then run newjob {args.name}.")
            return 0
        if args.kind:
            parser.error("--kind requires --skeleton")
        manifest = schema.load(str(file))
        if manifest.job_class != args.name:
            raise ValueError("manifest class does not match the requested class")
        manifest.require_core_generation()
        from cli.klass import check_grants
        check_grants(manifest, doors.load_dir(system.p(paths.DOORS_DIR), trusted=system.root == "/"), install=True)
        schema.check_privileged_code(manifest, system.root)
        invocation = ["sudo", f"{site.fw_lib}/tools/item17-native", "klass", "add", str(file.resolve()),
                      "--operator", site.operator, "--prefix", site.prefix]
        print(f"cd {shlex.quote(site.fw_lib)} && {shlex.join(invocation)}")
        return 0
    except (OSError, ValueError, config.SiteError, schema.ManifestError) as exc:
        print(f"newjob: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
