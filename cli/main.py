#!/usr/bin/env python3
"""item17: the Item 17 Framework's command line.

Read-only (no root):
  item17 preflight                       is this host fit? PASS / WARN / FAIL per requirement (untested OS: WARN)
  item17 init-site PATH                  write a commented site.toml from examples/site.toml and validate it
  item17 check                           installed state against the manifests (the nightly check runs the same)
  item17 doctor                          preflight, then the chain hop by hop (mint, JWKS, gate, agentgateway)
  item17 undo list                       the undo scripts root subcommands wrote
  item17 run|shell <class>               start a class's unit once (as root; else print the commands) / the shell command
  item17 vault get|list|put|status|keep-check|log|relogin ...
                                         the vault door and the Sas broker (docs/vault.md); values: Sas Mode only
  item17 inventory [--user U] [--out F] [--drafts DIR] [--secret-log F] [--egress-log F] [--json]
                                         an existing setup's jobs, vault reads and login files; names only, never a
                                         secret (run as the operator or root: another user's units need it)

As the operator (no root):
  item17 script submit|check|list|status|undo|keep [BUNDLE_OR_ID]  reviewed root script requests

The secret sweep (root, on a terminal; install-core --run ends with it):
  item17 sweep [--config F]              keys the operator's user can read, group by group, with one question each:
                                         move into a door, delete, redact, allowlist or skip (docs/key-sweep.md)

Root subcommands build a script (checks, printed plan, "Go ahead? [y/N]", undo first, apply, verify) and print how to
run it; --run runs it now (as root), --simulate --root DIR runs it against a temp root (SIMULATE=1, nothing on the
running system changes, even as root):
  item17 install-core [--agw-bin B] [--claude-bin B]
  item17 install-credential-status --provider FILE --client-gid GID
  item17 install-vault                   the vault door (docs/vault.md); seal its provider credentials after
  item17 install-ops
  item17 upgrade [--from TREE]
  item17 uninstall [--purge]
  item17 install-class MANIFEST          (an installed class: prints a diff, keeps the old copies for the undo)
  item17 remove-class CLASS
  item17 migrate CLASS --manifest M --record R
  item17 seal NAME --for gateway|alert|class:C|adapter:S [--tpm2-pcrs PCRS]   (the value from stdin at run time)
  item17 pin FILE --to PATH [--mode 0644]
  item17 pin-claude BINARY
  item17 close
  item17 egress-lock
  item17 docker-install --static SHA256 --extras SHA256
  item17 undo run ID
  item17 sas enroll [--re-enroll]       (runs directly at the operator's root terminal; hidden prompts)

Common: --site FILE (default: $ITEM17_SITE, else <framework>/SITE), --out DIR (default ./build/item17).
"""

from __future__ import annotations

import argparse
import os
import pwd
import shutil
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

from common import config  # noqa: E402

ROOT_CMDS = ("install-core", "upgrade", "uninstall", "install-class", "remove-class", "migrate", "seal", "pin",
             "pin-claude", "close", "egress-lock", "docker-install", "install-credential-status", "install-vault",
             "install-ops")


def _site(a) -> "config.Site":
    if a.site:
        os.environ["ITEM17_SITE"] = os.path.abspath(a.site)
        s = config.load(a.site)
        config.use(s)
        return s
    return config.site()


def _site_path(a) -> str:
    if a.site:
        return os.path.abspath(a.site)
    return config.locate()


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="item17", description="Item 17 Framework command line",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("\n\n", 1)[1])
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--site", help="site.toml (default: $ITEM17_SITE, else <framework>/SITE)")
    rootc = argparse.ArgumentParser(add_help=False)
    rootc.add_argument("--out", default=os.path.join(os.getcwd(), "build", "item17"), help="where the script is built")
    rootc.add_argument("--simulate", action="store_true", help="run the script against --root (SIMULATE=1)")
    rootc.add_argument("--root", help="the temp root for --simulate")
    rootc.add_argument("--run", action="store_true", help="run the script now (root; asks y/N)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("preflight", parents=[common])
    p.add_argument("--root", default="/")
    p.add_argument("--agw-bin")
    p = sub.add_parser("init-site", parents=[common])
    p.add_argument("path")
    p = sub.add_parser("check", parents=[common])
    p.add_argument("--root", default="/")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("doctor", parents=[common])
    p.add_argument("--token-file")
    p = sub.add_parser("sweep", parents=[common])
    p.add_argument("--config", help="key-sweep.toml (default: /etc/<prefix>/key-sweep.toml)")
    p = sub.add_parser("undo", parents=[common])
    p.add_argument("action", choices=("list", "run"))
    p.add_argument("id", nargs="?")
    p.add_argument("--root", default="/")
    p.add_argument("--simulate", action="store_true")
    p = sub.add_parser("run", parents=[common])
    p.add_argument("cls")
    p = sub.add_parser("shell", parents=[common])
    p.add_argument("cls")
    p = sub.add_parser("script", parents=[common])
    p.add_argument("action", choices=("submit", "check", "list", "status", "undo", "keep"))
    p.add_argument("id", nargs="?")
    p = sub.add_parser("inventory", parents=[common])
    p.add_argument("--user", help="the operator (default: [operator] user)")
    p.add_argument("--root", default="/", help="read a copied tree instead of this host (no commands run)")
    p.add_argument("--out", help="write the report here (default: stdout); never over an existing file")
    p.add_argument("--drafts", help="write one draft manifest per job candidate into this new folder")
    p.add_argument("--secret-log", help="the vault-call log (inventory/vault_log.py; names only)")
    p.add_argument("--egress-log", help="hosts per unit from an egress proxy: `unit host` lines or JSON lines")
    p.add_argument("--json", action="store_true", help="the report as JSON")

    p = sub.add_parser("install-core", parents=[common, rootc])
    p.add_argument("--agw-bin")
    p.add_argument("--claude-bin")
    p = sub.add_parser("install-credential-status", parents=[common, rootc])
    p.add_argument("--provider", help="reviewed site Python module exporting read_observation(); omit for status unavailable")
    p.add_argument("--client-gid", type=int, required=True, help="non-root primary group ID of the site operator")
    sub.add_parser("install-vault", parents=[common, rootc])
    sub.add_parser("install-ops", parents=[common, rootc])
    p = sub.add_parser("upgrade", parents=[common, rootc])
    p.add_argument("--from", dest="src", default=REPO)
    p = sub.add_parser("uninstall", parents=[common, rootc])
    p.add_argument("--purge", action="store_true")
    p = sub.add_parser("install-class", parents=[common, rootc])
    p.add_argument("manifest")
    p.add_argument("--manifests", help="the other classes' manifests (default: <root>/etc/<prefix>/jobs)")
    p = sub.add_parser("remove-class", parents=[common, rootc])
    p.add_argument("cls")
    p.add_argument("--manifests")
    p = sub.add_parser("migrate", parents=[common, rootc])
    p.add_argument("cls")
    p.add_argument("--manifest", required=True)
    p.add_argument("--record", required=True)
    p.add_argument("--manifests")
    p = sub.add_parser("seal", parents=[common, rootc])
    p.add_argument("name")
    p.add_argument("--for", dest="target", required=True)
    p.add_argument("--tpm2-pcrs", dest="pcrs", default=None, help="passed to systemd-creds (\"\" = no PCR binding)")
    p = sub.add_parser("pin", parents=[common, rootc])
    p.add_argument("file")
    p.add_argument("--to", dest="dest", required=True)
    p.add_argument("--mode", default="0644")
    p = sub.add_parser("pin-claude", parents=[common, rootc])
    p.add_argument("binary")
    sub.add_parser("close", parents=[common, rootc])
    sub.add_parser("egress-lock", parents=[common, rootc])
    sas = sub.add_parser("sas", parents=[common]).add_subparsers(dest="sas_action", required=True)
    p = sas.add_parser("enroll")
    p.add_argument("--site", default=argparse.SUPPRESS, help="site.toml (same as on item17 sas)")
    p.add_argument("--re-enroll", action="store_true", help="replace the entire Sas enrollment")
    p = sas.add_parser("recover", help="replace lost Sas devices using the recovery passphrase")
    p.add_argument("--site", default=argparse.SUPPRESS, help="site.toml (same as on item17 sas)")
    p = sas.add_parser("devices", parents=[common], help="list commissioned vault authenticators")
    p = sas.add_parser("begin", parents=[common], help="request Sas On from this foreground terminal")
    p.add_argument("credential_id")
    vault = sub.add_parser("vault").add_subparsers(dest="vault_action", required=True)
    p = vault.add_parser("get", parents=[common], help="run a command with one vault field on stdin")
    p.add_argument("--reason", required=True)
    p.add_argument("--field", default="password")
    p.add_argument("--vault")
    p.add_argument("item")
    p.add_argument("--exec", dest="command", nargs=argparse.REMAINDER, required=True)
    p = sub.add_parser("docker-install", parents=[common, rootc])
    p.add_argument("--static", required=True, metavar="SHA256", help="independently verified Docker static digest")
    p.add_argument("--extras", required=True, metavar="SHA256", help="independently verified rootless extras digest")
    return ap


def _sysv(a):
    from manifest import newjob
    root = a.root if getattr(a, "simulate", False) else (getattr(a, "root", None) or "/")
    return newjob.System(os.path.abspath(root) if root not in ("/", "") else "/")


def _operator_uid(s, sysv) -> int:
    u = sysv.user(s.operator)
    if u:
        return u["uid"]
    try:
        return pwd.getpwnam(s.operator).pw_uid
    except KeyError:
        raise SystemExit(f"item17: operator user {s.operator} does not exist") from None


def build(a, s) -> "object":
    from cli import core, klass, migrate_cmd, ops
    if a.cmd == "install-vault":
        from cli import vault_install
        return vault_install.build(s, REPO)
    if a.cmd == "install-credential-status":
        from cli import credential_status
        return credential_status.build(s, REPO, a.provider, a.client_gid)
    if a.cmd == "install-ops":
        from cli import ops_door
        return ops_door.build(s, REPO)
    if a.cmd == "install-core":
        return core.build_install_core(s, REPO, _site_path(a), a.agw_bin, a.claude_bin)
    if a.cmd == "upgrade":
        return core.build_upgrade(s, a.src)
    if a.cmd == "uninstall":
        return core.build_uninstall(s, a.purge)
    if a.cmd == "install-class":
        return klass.build_install_class(s, a.manifest, _sysv(a), a.manifests, diff_out=sys.stdout)
    if a.cmd == "remove-class":
        return klass.build_remove_class(s, a.cls, _sysv(a), a.manifests)
    if a.cmd == "migrate":
        return migrate_cmd.build_migrate(s, a.manifest, a.record, _sysv(a), a.out, a.manifests)
    if a.cmd == "seal":
        return ops.build_seal(s, a.name, a.target, a.pcrs)
    if a.cmd == "pin":
        return ops.build_pin(s, a.file, a.dest, int(a.mode, 8))
    if a.cmd == "pin-claude":
        return ops.build_pin_claude(s, a.binary)
    if a.cmd == "close":
        from install import stage8
        sysv = _sysv(a)
        res = stage8.scan(sysv.root)
        user_units = s.operator_home.rstrip("/") + "/.config/systemd/user"
        return ops.build_close(s, res, user_units)
    if a.cmd == "egress-lock":
        return ops.build_egress_lock(s, _operator_uid(s, _sysv(a)))
    if a.cmd == "docker-install":
        return ops.build_docker_install(s, _operator_uid(s, _sysv(a)), a.static, a.extras)
    raise SystemExit(f"unknown command {a.cmd}")


def _inventory(a, s) -> int:
    """item17 inventory: read-only; writes only --out and --drafts, never over a file."""
    from inventory import inventory as inv
    for path in (a.out, a.drafts):
        if path and os.path.lexists(path):
            print(f"item17: {path} exists; not overwriting", file=sys.stderr)
            return 2
    logs = {}
    for key in ("secret_log", "egress_log"):
        path = getattr(a, key)
        if path:
            with open(path, encoding="utf-8", errors="replace") as f:
                logs[key] = f.read()
    rep = inv.scan(s, a.user, inv.Host(a.root), **logs)
    text = inv.to_json(rep) if a.json else inv.render(rep, s)
    if a.out:
        fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"wrote {a.out}: {len(rep.by_category('job'))} job candidate(s)", file=sys.stderr)
    else:
        sys.stdout.write(text)
    if a.drafts:
        os.makedirs(a.drafts, mode=0o700)
        d = inv.drafts(rep, s)
        for name, body in d.items():
            fd = os.open(os.path.join(a.drafts, f"{name}.toml"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(body)
        print(f"wrote {len(d)} draft manifest(s) in {a.drafts}", file=sys.stderr)
    return 0


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    broker_exec = False
    if argv[:2] == ["vault", "get"]:
        # The broker's --reason form is distinct from the vault front's --exec NAME form.
        for word in argv[2:]:
            if word in ("--exec", "--"):
                break
            if word == "--reason" or word.startswith("--reason="):
                broker_exec = True
                break
    if argv[:1] == ["vault"] and not broker_exec:
        # the operator's vault client (docs/vault.md); its own words, no --site (it reads the installed site)
        from adapt import vault_front
        return vault_front.main(argv[1:])
    a = parser().parse_args(argv)
    try:
        if a.cmd == "init-site":
            if os.path.exists(a.path):
                print(f"item17: {a.path} exists; not overwriting", file=sys.stderr)
                return 2
            shutil.copyfile(os.path.join(REPO, "examples", "site.toml"), a.path)
            os.chmod(a.path, 0o644)
            config.load(a.path)
            print(f"wrote {a.path} (valid). Edit it, then: tools/item17 preflight --site {a.path}, then "
                  f"sudo tools/item17 install-core --site {a.path} --run (it installs the file as /etc/<prefix>/site.toml)")
            return 0
        s = _site(a)
        if a.cmd == "sas":
            if a.sas_action in ("devices", "begin"):
                import json
                from adapt.approve_touch import Client
                from common import paths
                approval = Client(paths.APPROVE_SOCKET)
                reply = (approval.call("sas/devices") if a.sas_action == "devices" else
                         approval.call("sas/begin", credential_id=a.credential_id))
                print(json.dumps(reply))
                return 0 if reply.get("ok") is True else 1
            from sasmode import enroll
            return enroll.run(True, recover=True) if a.sas_action == "recover" else enroll.run(a.re_enroll)
        if a.cmd == "vault":
            from sasmode import exec_client
            return exec_client.run(a.reason, a.item, a.field, a.command, vault=a.vault)
        if a.cmd == "script":
            from adapt import scripts
            from subprocess import SubprocessError
            try:
                print(scripts.operator_command(s, a.action, a.id))
            except (ValueError, SubprocessError) as e:
                print(f"item17 script: {e}", file=sys.stderr)
                return 1
            return 0
        if a.cmd == "preflight":
            from cli import preflight
            res = preflight.checks(preflight.Host(root=a.root), s, a.agw_bin)
            print(preflight.report(res))
            return 1 if any(r[0] == "FAIL" for r in res) else 0
        if a.cmd == "doctor":
            from cli import preflight
            from tools import gw
            res = preflight.checks(preflight.Host(), s)
            print(preflight.report(res))
            from keysweep import sweep
            if os.path.exists(os.path.join(s.etc, "site.toml")) and sweep.pending(s):
                print(f"WARN  secret sweep: {sweep.REMINDER}. Run: sudo tools/item17 sweep")
            argv2 = ["doctor"] + (["--token-file", a.token_file] if a.token_file else [])
            rc = gw.main(argv2)
            return 1 if rc or any(r[0] == "FAIL" for r in res) else 0
        if a.cmd == "check":
            import json
            from manifest import newjob
            sysv = newjob.System(a.root)
            res = newjob.check(sysv.p(f"{s.etc}/jobs"), sysv)
            if a.json:
                print(json.dumps(res, indent=2))
            else:
                for k, label in (("mismatch", "MISMATCH"), ("not_visible", "NOT VISIBLE"), ("ok", "ok")):
                    for x in res[k]:
                        print(f"{label:12} {x}")
                print(f"summary: {len(res['ok'])} ok, {len(res['mismatch'])} mismatch, "
                      f"{len(res['not_visible'])} not visible")
            return 1 if res["mismatch"] else 0
        if a.cmd == "undo":
            from cli import ops
            root = a.root
            if a.action == "list":
                rows = ops.undo_list(s, root)
                for ident, what in rows:
                    print(f"{ident}  {what}")
                if not rows:
                    print("no undo scripts")
                return 0
            if not a.id or "/" in a.id or not a.id.startswith("undo-"):
                print("item17: undo run <id> (an id from item17 undo list)", file=sys.stderr)
                return 2
            from cli.script import state_dir
            path = os.path.join(root, state_dir(s).lstrip("/"), a.id + ".sh")
            if not os.path.isfile(path):
                print(f"item17: no undo script {path}", file=sys.stderr)
                return 2
            import subprocess
            if a.simulate:
                env = dict(os.environ, SIMULATE="1", ROOT=os.path.abspath(root))
                return subprocess.run(["bash", path, "--yes"], env=env).returncode
            if os.geteuid() != 0:
                print(f"run: sudo bash {path}")
                return 0
            rc = subprocess.run(["bash", path]).returncode
            if rc == 0:
                # undo list marks it applied (the script itself stays: the install records are history)
                import time
                with open(path[:-3] + ".applied", "w", encoding="utf-8") as f:
                    f.write(time.strftime("%Y%m%dT%H%M%S") + "\n")
            return rc
        if a.cmd in ("run", "shell"):
            from tools import jobctl
            # as root, `run` starts the unit once and follows it; otherwise it prints the sudo commands
            return jobctl.main([a.cmd, a.cls] + (["--exec"] if a.cmd == "run" and os.geteuid() == 0 else []))
        if a.cmd == "inventory":
            return _inventory(a, s)
        if a.cmd == "sweep":
            from keysweep import sweep
            return sweep.main(["--config", a.config] if a.config else [], s=s)
        if a.cmd in ROOT_CMDS:
            from cli import script
            if a.simulate and not a.root:
                print("item17: --simulate needs --root DIR", file=sys.stderr)
                return 2
            if a.root and not a.simulate:
                print("item17: --root is only for --simulate", file=sys.stderr)
                return 2
            b = build(a, s)
            dest = b.write(a.out)
            rc = script.deliver(dest, simulate_root=a.root if a.simulate else None, run=a.run)
            if a.cmd == "install-core" and a.run and rc == 0 and os.path.exists(os.path.join(s.etc, "site.toml")):
                # The install ends with the secret sweep, now or later (until it has run once, doctor reminds).
                from keysweep import sweep
                return sweep.offer(s, s.fw_lib)
            return rc
    except (config.SiteError, OSError) as e:
        print(f"item17: {e}", file=sys.stderr)
        return 1
    except Exception as e:  # noqa: BLE001 - every refusal is printed as one line
        from manifest.schema import ManifestError
        from cli.ops import OpError
        from migrate.record import RecordError
        if isinstance(e, (ManifestError, OpError, RecordError)):
            print(f"item17: {e}", file=sys.stderr)
            return 1
        raise
    return 2


if __name__ == "__main__":
    sys.exit(main())
