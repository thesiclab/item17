"""Archive preparation and host checks for the rootless Docker Bundle."""
from __future__ import annotations

import argparse
import hashlib
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common import config, paths
from install import operator_docker as docker

ARCHIVES = ((f"docker-{docker.VERSION}.tgz", "docker"),
            (f"docker-rootless-extras-{docker.VERSION}.tgz", "docker-rootless-extras"))
_REQUIRED = ("docker", "dockerd", "containerd", "containerd-shim-runc-v2", "runc", "docker-init",
             "docker-proxy", "dockerd-rootless.sh", "rootlesskit")


def host_checks(root: Path, site_file: str, user: str, uid: int, prefix: str, proxy: str, dns: bool,
                dns_address: str, archive_url: str, simulated: bool) -> None:
    s = config.load(site_file)
    if (s.prefix, s.operator, s.v("egress", "proxy"), s.v("egress", "allow_dns"), s.v("egress", "dns_address"),
            s.v("egress", "docker_archive_url"), s.v("egress", "docker")) != (
            prefix, user, proxy, dns, dns_address, archive_url, True):
        raise ValueError("installed site settings differ from this Docker bundle")
    n = paths.table(s)
    dirs = ("/usr", "/usr/local", "/usr/local/lib", "/etc", "/etc/systemd", "/etc/systemd/system",
            "/var", "/var/lib")
    for path in dirs:
        p = root / path.lstrip("/")
        st = p.lstat()
        if not stat.S_ISDIR(st.st_mode) or (not simulated and ((st.st_uid, st.st_gid) != (0, 0)
                                                              or st.st_mode & 0o022)):
            raise ValueError(f"unsafe installation parent: {path}")
    for key in ("DOCKER_LIB", "DOCKER_ETC", "DOCKER_UNIT_FILE", "DOCKER_SLICE_FILE"):
        if os.path.lexists(root / n[key].lstrip("/")):
            raise ValueError(f"refusing to replace {n[key]}")
    data = root / n["DOCKER_DATA"].lstrip("/")
    if os.path.lexists(data):
        st = data.lstat()
        if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700 or (not simulated and st.st_uid != uid):
            raise ValueError(f"unsafe Docker data directory: {n['DOCKER_DATA']}")
    findings = docker.docker_files_findings(str(root), s=s)
    if findings:
        raise ValueError("; ".join(findings))
    ranges, problems = docker.operator_subuid_ranges(str(root), user, uid=uid)
    if problems:
        raise ValueError("; ".join(problems))
    if not any(hi - lo + 1 >= 65536 for lo, hi in ranges):
        raise ValueError("/etc/subuid: the operator needs at least 65536 contiguous subordinate UIDs")
    with (root / "etc/subgid").open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            match = re.fullmatch(r"([^:]+):([0-9]{1,10}):([0-9]{1,10})", line.strip())
            if match and match[1] in (user, str(uid)):
                start, count = int(match[2]), int(match[3])
                if start > 0 and count >= 65536 and start + count - 1 <= docker.UID_MAX:
                    break
        else:
            raise ValueError("/etc/subgid: the operator needs at least 65536 contiguous subordinate GIDs")
    if not simulated:
        import grp
        import pwd

        if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
            raise ValueError("the pinned Docker builds require Linux x86_64")
        if uid <= 0 or pwd.getpwnam(user).pw_uid != uid:
            raise ValueError("the operator must be the same non-root account that built the bundle")
        gid = grp.getgrnam(user).gr_gid
        if os.path.lexists(data) and data.stat().st_gid != gid:
            raise ValueError(f"unsafe Docker data directory: {n['DOCKER_DATA']}")
        for helper in ("newuidmap", "newgidmap", "slirp4netns", "curl"):
            if shutil.which(helper) is None:
                raise ValueError(f"missing executable: {helper}")


def prepare(destination: Path, pins: list[str], archive_url: str, archives_dir: Path | None) -> None:
    """Verify both complete archives before extracting any member, without trusting archive paths or metadata."""
    for (name, _), expected in zip(ARCHIVES, pins, strict=True):
        archive = destination / name
        if archives_dir is not None:
            shutil.copyfile(archives_dir / name, archive)
        else:
            subprocess.run(["curl", "--disable", "--globoff", "--fail", "--silent", "--show-error", "--proto", "=https",
                            "--output", str(archive), f"{archive_url}/{name}"], check=True, timeout=300)
        sha = hashlib.sha256()
        with archive.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                sha.update(block)
        if sha.hexdigest() != expected:
            raise ValueError(f"SHA-256 mismatch: {name}")
    bin_dir = destination / "staged-dist" / "bin"
    bin_dir.mkdir(parents=True)
    for name, top in ARCHIVES:
        file = destination / name
        with tarfile.open(file, "r|gz") as archive:
            for item in archive:
                if item.isdir() and item.name == top:
                    continue
                member = re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", item.name.removeprefix(top + "/"))
                if not member or not item.name.startswith(top + "/") or item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE):
                    raise ValueError(f"unexpected archive member in {name}")
                target = bin_dir / member[0]
                with archive.extractfile(item) as src, target.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
                target.chmod(0o755 if item.mode & 0o111 else 0o644)
        file.unlink()
    check_binaries(bin_dir, run=False)


def check_binaries(bin_dir: Path, *, run: bool) -> None:
    for program in _REQUIRED:
        file = bin_dir / program
        if not file.is_file() or not os.access(file, os.X_OK):
            raise ValueError(f"missing executable in verified archives: {program}")
    if run:
        subprocess.run(["/bin/sh", "-n", "--", str(bin_dir / "dockerd-rootless.sh")], check=True, timeout=10)
        for program in ("docker", "dockerd", "rootlesskit"):
            version = subprocess.check_output([str(bin_dir / program), "--version"], text=True, timeout=10)
            if not (version.strip() if program == "rootlesskit" else version.startswith(f"Docker version {docker.VERSION},")):
                raise ValueError(f"unexpected {program} version")


def distribution_manifest(directory: Path) -> dict[str, str]:
    """Identify exactly the flat distribution installed by this transaction."""
    bin_dir = directory / "bin"
    for folder in (directory, bin_dir):
        if not stat.S_ISDIR(folder.lstat().st_mode):
            raise ValueError(f"unexpected Docker distribution directory: {folder}")
    if {p.name for p in directory.iterdir()} != {"bin"}:
        raise ValueError(f"unexpected files in {directory}")
    result = {}
    for path in sorted(bin_dir.iterdir()):
        st = path.lstat()
        mode = stat.S_IMODE(st.st_mode)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or mode not in (0o644, 0o755):
            raise ValueError(f"unexpected Docker distribution file: {path}")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        result[path.name] = f"{mode:o}:{digest.hexdigest()}"
    return result


def main() -> int:
    p = argparse.ArgumentParser()
    commands = p.add_subparsers(dest="cmd", required=True)
    checks = commands.add_parser("checks")
    checks.add_argument("root", type=Path)
    checks.add_argument("site")
    checks.add_argument("user")
    checks.add_argument("uid", type=int)
    checks.add_argument("prefix")
    checks.add_argument("proxy")
    checks.add_argument("dns", type=int, choices=(0, 1))
    checks.add_argument("dns_address")
    checks.add_argument("archive_url")
    checks.add_argument("simulated", type=int, choices=(0, 1))
    prep = commands.add_parser("prepare")
    prep.add_argument("destination", type=Path)
    prep.add_argument("static")
    prep.add_argument("extras")
    prep.add_argument("archive_url")
    prep.add_argument("--archives-dir", type=Path)
    test = commands.add_parser("test")
    test.add_argument("directory", type=Path)
    test.add_argument("--no-exec", action="store_true")
    manifest = commands.add_parser("manifest")
    manifest.add_argument("directory", type=Path)
    a = p.parse_args()
    try:
        if a.cmd == "checks":
            host_checks(a.root, a.site, a.user, a.uid, a.prefix, a.proxy, bool(a.dns), a.dns_address,
                        a.archive_url, bool(a.simulated))
        elif a.cmd == "prepare":
            prepare(a.destination, [a.static, a.extras], a.archive_url, a.archives_dir)
        elif a.cmd == "manifest":
            for name, entry in distribution_manifest(a.directory).items():
                print(f"{entry} {name}")
        else:
            check_binaries(a.directory, run=not a.no_exec)
    except (ValueError, OSError, KeyError, config.SiteError, tarfile.TarError, subprocess.SubprocessError) as exc:
        print(f"docker-install: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
