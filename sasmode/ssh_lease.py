# SPDX-License-Identifier: Apache-2.0
"""Optional SSH certificates inside the existing Sas elevation service."""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from common import paths
from sasmode import ssh_signer as signer, status

# A shortening not yet visible in status can end no earlier than the old
# verified heartbeat plus five minutes (the minimum of the renewal policy).
SSH_ISSUANCE_HORIZON = 5 * 60 * status.NS
_RETRY = 30 * status.NS
_MARGIN = 60 * status.NS
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
_DIR = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY


class Refused(Exception):
    """Fixed SSH-only diagnostic, never populated from config or subprocess output."""


@contextmanager
def _stage(reason):
    try:
        yield
    except (OSError, ValueError, KeyError, RecursionError, subprocess.SubprocessError):
        raise Refused(reason) from None


def _diagnose(reason):
    print(f"Sas Mode SSH unavailable ({reason})", file=sys.stderr, flush=True)


def _safe_path(path):
    text = os.fspath(path)
    if not re.fullmatch(r"/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+", text) or {".", ".."} & set(text.split("/")):
        raise ValueError("unsafe SSH path")
    return text


def _open_trusted(path, *, private=False):
    path = Path(path)
    parent = status.root_directory(path.parent)
    try:
        fd = os.open(path.name, _READ, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o7022 or private and stat.S_IMODE(info.st_mode) != 0o600):
            raise PermissionError("untrusted SSH input")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _small(file, limit):
    raw = file.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("SSH input too large")
    return raw


def _read_trusted(path, limit):
    with os.fdopen(_open_trusted(path), "rb") as file:
        return _small(file, limit)


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate SSH config field")
    return obj


def _settings(directory, seal):
    # Check only metadata here. Only the confined unit opens the decrypted CA.
    seal_parent = status.root_directory(Path(seal).parent)
    try:
        info = os.stat(Path(seal).name, dir_fd=seal_parent, follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600):
            raise PermissionError("untrusted CA seal")
    finally:
        os.close(seal_parent)
    pin = signer.fingerprint(signer.public_key(_read_trusted(directory / "user_ca.pub", signer.PUBLIC_LIMIT))[1])
    doc = json.loads(_read_trusted(directory / "hosts.json", 16384), object_pairs_hook=_unique)
    if not isinstance(doc, dict) or doc.keys() != {"principal", "sources", "hosts"}:
        raise ValueError("SSH config fields")
    principal, hosts = doc["principal"], doc["hosts"]
    if not isinstance(principal, str) or not signer.PRINCIPAL.fullmatch(principal) or not isinstance(hosts, dict) or not hosts:
        raise ValueError("SSH principal or hosts")
    allowed = signer.sources(doc["sources"])
    entries = []
    targets = set()
    for alias, host in sorted(hosts.items()):
        if (not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", alias) or not isinstance(host, dict)
                or host.keys() != {"address", "port", "user", "host_key"}):
            raise ValueError("SSH host fields")
        address, port, user, key = (host[name] for name in ("address", "port", "user", "host_key"))
        if (not isinstance(address, str) or str(IPv4Address(address)) != address
                or type(port) is not int or not 1 <= port <= 65535
                or not isinstance(user, str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user)
                or not isinstance(key, str)):
            raise ValueError("SSH host address, port, user or key")
        target = address if port == 22 else f"[{address}]:{port}"
        if target in targets:
            raise ValueError("duplicate SSH host target")
        targets.add(target)
        pin_line = signer.public_key(key.encode("ascii"))[0].decode("ascii")
        entries.append((alias, address, port, user, f"{target} {pin_line}"))
    return principal, allowed, pin, entries


def _standing(uid, blob):
    """Compare only public Ed25519 identities; never open private key files."""
    operator_home = pwd.getpwuid(uid).pw_dir
    homes = {entry.pw_dir for entry in pwd.getpwall()} | {operator_home}
    for home in homes:
        if not os.path.isabs(home):
            continue
        # Passwd homes can themselves be symlinks (also on merged /usr).
        try:
            parent = os.open(home, os.O_RDONLY | os.O_DIRECTORY)
        except (FileNotFoundError, NotADirectoryError):
            continue
        try:
            directory = os.open(".ssh", _DIR, dir_fd=parent)
        except FileNotFoundError:
            continue
        finally:
            os.close(parent)
        try:
            names = {"authorized_keys", "authorized_keys2"}
            if home == operator_home:
                names.update(name for name in os.listdir(directory) if name.endswith(".pub"))
            for name in names:
                try:
                    fd = os.open(name, _READ, dir_fd=directory)
                except FileNotFoundError:
                    continue
                with os.fdopen(fd, "rb") as file:
                    info = os.fstat(file.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                        raise ValueError("nonregular standing public key")
                    lines = _small(file, 1 << 20).splitlines()
                for line in lines:
                    fields = shlex.shlex(line.decode("ascii", "surrogateescape"), posix=True)
                    fields.whitespace_split = True
                    try:
                        kind = fields.get_token()
                        if kind and kind != "ssh-ed25519":
                            kind = fields.get_token()
                        if kind == "ssh-ed25519":
                            _, candidate = signer.public_key(f"{kind} {fields.get_token()}".encode("ascii"))
                            if candidate == blob:
                                return True
                    except ValueError:
                        continue  # Ignore malformed entries, not file errors.
        finally:
            os.close(directory)
    return False


@contextmanager
def _ledger(state, *, create=False):
    directory = status.root_directory(state)
    try:
        flags = os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open("issued.jsonl", flags | (os.O_CREAT if create else 0), 0o600, dir_fd=directory)
        with os.fdopen(fd, "a+b") as file:
            info = os.fstat(file.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise PermissionError("untrusted SSH ledger")
            fcntl.flock(file, fcntl.LOCK_EX)
            file.seek(0)
            yield directory, file
    finally:
        os.close(directory)


def _rows(file):
    last = 0
    while raw := file.readline(4097):
        if len(raw) > 4096:
            raise ValueError("oversized SSH reservation")
        if not raw.endswith(b"\n"):
            # A torn final reservation could not have reached the signer.
            file.truncate(file.tell() - len(raw))
            break
        row = json.loads(raw, object_pairs_hook=_unique)
        if not isinstance(row, dict) or type(row.get("serial")) is not int or not last < row["serial"] <= signer.SERIAL_MAX:
            raise ValueError("nonmonotonic SSH ledger")
        last = row["serial"]
        yield row


def _replace(directory, name, data, *, durable=True, before_replace=None):
    tmp = ".ssh-" + secrets.token_hex(12)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            if durable:
                file.flush()
                os.fsync(file.fileno())
        if before_replace is not None:
            before_replace()
        os.replace(tmp, name, src_dir_fd=directory, dst_dir_fd=directory)
        if durable:
            os.fsync(directory)
    finally:
        try:
            os.unlink(tmp, dir_fd=directory)
        except FileNotFoundError:
            pass


def _reserve(state, record):
    with _ledger(state, create=True) as (directory, ledger):
        last = 0
        for row in _rows(ledger):
            last = row["serial"]
            if row["pub_sha256"] == record["pub_sha256"] or row["id"] == record["id"]:
                raise Refused("reused key or issuance id")
        try:
            with os.fdopen(_open_trusted(state / "serial", private=True), "rb") as counter:
                raw = _small(counter, 21)
            if not re.fullmatch(rb"[1-9][0-9]{0,19}\n", raw):
                raise ValueError("invalid SSH serial counter")
            high = int(raw)
        except FileNotFoundError:
            high = 0
        if not last <= high < signer.SERIAL_MAX:
            raise ValueError("SSH serial counter rollback or exhaustion")
        serial = high + 1
        _replace(directory, "serial", f"{serial}\n".encode("ascii"))
        record["serial"] = serial
        ledger.write(json.dumps(record, separators=(",", ":")).encode("ascii") + b"\n")
        ledger.flush()
        os.fsync(ledger.fileno())
        os.fsync(directory)


def _render_revocations(state):
    try:
        with _ledger(state) as (directory, ledger):
            spec = "".join(f"serial: {row['serial']}\n" for row in _rows(ledger))
            _replace(directory, "revocations.txt", spec.encode("ascii"))
    except FileNotFoundError:
        if (state / "serial").exists():
            raise ValueError("SSH ledger missing") from None


def _dispatch(unit, properties, argv, public):
    flags = [f"--property={value}" for value in properties]
    try:
        return subprocess.run(["/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect",
                               f"--unit={unit}", *flags, "--", *argv], input=public,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=50, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        # The manager may still have a job after the local client timed out.
        try:
            subprocess.run(["/usr/bin/systemctl", "--no-block", "stop", unit], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        except (OSError, subprocess.SubprocessError):
            pass
        raise


def _signer_script(fw_lib):
    fw = Path(_safe_path(fw_lib))
    parent = status.root_directory(fw.parent)
    try:
        entry = os.stat(fw.name, dir_fd=parent, follow_symlinks=False)
        if stat.S_ISLNK(entry.st_mode):
            # install-core swaps this root-owned link to one sibling release.
            target = Path(os.readlink(fw.name, dir_fd=parent))
            if (entry.st_uid != 0 or target.parent != Path(f"{fw.name}.d")
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", target.name)):
                raise PermissionError("untrusted framework release link")
            fw = fw.parent / target
    finally:
        os.close(parent)
    script = _safe_path(fw / "sasmode/ssh_signer.py")
    os.close(_open_trusted(script))
    return script


def _sign(names, record, allowed, public, dispatch):
    lease_unit = names["SAS_ELEVATE_UNIT"]
    seal = _safe_path(names["SAS_SSH_SEAL"])
    script = _signer_script(names["FW_LIB"])
    properties = ("User=root", "Type=oneshot", "TimeoutStartSec=45s", "TimeoutStartFailureMode=kill",
                  f"After={lease_unit}", f"BindsTo={lease_unit}", f"PartOf={lease_unit}",
                  f"LoadCredentialEncrypted={signer.CREDENTIAL}:{seal}", "PrivateNetwork=yes",
                  "PrivateTmp=yes", "PrivateDevices=yes", "ProtectSystem=strict", "ProtectHome=yes",
                  "NoNewPrivileges=yes", "CapabilityBoundingSet=", "SystemCallArchitectures=native",
                  "SystemCallFilter=~@network-io",
                  "MemoryDenyWriteExecute=yes", "LimitCORE=0", "UMask=0077")
    argv = [_safe_path(names["PY"]), "-IB", script, record["principal"], record["key_id"], str(record["serial"]),
            str(record["valid_after"]), str(record["valid_before"]), allowed, record["ca_sha256"]]
    return dispatch(f"{names['PREFIX']}-sas-ssh-sign-{record['id']}.service", properties, argv, public)


def _client_config(slot, hosts):
    path = _safe_path(slot)
    config = []
    for alias, address, port, user, _ in hosts:
        config.append(f"Host {alias}\n    HostName {address}\n    Port {port}\n    User {user}\n"
                      f"    IdentityFile {path}/id\n    CertificateFile {path}/id-cert.pub\n"
                      f"    UserKnownHostsFile {path}/known_hosts\n")
    config.append("Host *\n    IdentitiesOnly yes\n    IdentityAgent none\n    BatchMode yes\n"
                  "    PreferredAuthentications publickey\n"
                  f"    PubkeyAcceptedAlgorithms {signer.CERT_TYPE.decode('ascii')}\n"
                  "    StrictHostKeyChecking yes\n    GlobalKnownHostsFile none\n    HostKeyAlgorithms ssh-ed25519\n"
                  "    UpdateHostKeys no\n    VerifyHostKeyDNS no\n    ControlMaster no\n    ControlPath none\n"
                  "    ClearAllForwardings yes\n    ForwardAgent no\n    ForwardX11 no\n")
    # No default identity or host-key file for an unconfigured alias.
    config.append("    IdentityFile none\n    CertificateFile none\n    UserKnownHostsFile none\n")
    return "".join(config).encode("ascii")


def _binding(lease):
    return lease.boot_id, lease.generation, lease.deadline


def _live(read):
    lease = read()
    return lease if lease is not None and lease.mode == "sas" else None


def _mint(names, uid, lease, read, *, clock, wall, dispatch):
    runtime = Path(names["SAS_SSH_CONFIG"]).parent
    state = Path(names["SAS_SSH_STATE"])
    with _stage("missing or invalid SSH setup"):
        principal, allowed, pin, hosts = _settings(Path(names["SAS_SSH_ETC"]), names["SAS_SSH_SEAL"])
    with _stage("runtime"):
        parent = status.root_directory(runtime.parent)
        try:
            try:
                os.mkdir(runtime.name, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
        finally:
            os.close(parent)
        directory = status.root_directory(runtime)
    try:
        with _stage("runtime"):
            if stat.S_IMODE(os.fstat(directory).st_mode) != 0o700:
                raise PermissionError("SSH runtime is not private")
            slot = Path(tempfile.mkdtemp(prefix="issue-", dir=runtime))
        keep = False
        try:
            key = slot / "id"
            with _stage("client key generation"):
                subprocess.run([signer.KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(key)],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=10, check=True)
                public, blob = signer.public_key(_read_trusted(key.with_suffix(".pub"), signer.PUBLIC_LIMIT))
            fpr = signer.fingerprint(blob)
            with _stage("standing public key check"):
                if fpr == pin or _standing(uid, blob):
                    raise Refused("standing or CA key")
            live = _live(read)
            if live is None or _binding(live) != _binding(lease):
                raise Refused("lease changed")
            # Sample wall first so syscall delay cannot extend the projection.
            now = wall()
            limit = min(live.deadline, live.heartbeat + SSH_ISSUANCE_HORIZON)
            remaining = limit - clock()
            start = now // status.NS - signer.BACKDATE
            end = min((now + remaining) // status.NS, start + signer.MAX_VALIDITY)
            if end <= now // status.NS:
                raise Refused("lease changed")
            lease_id = f"{live.boot_id}:{live.generation}"
            issue = secrets.token_hex(8)
            record = dict(id=issue, key_id=f"sas:{issue}:{hashlib.sha256(lease_id.encode('ascii')).hexdigest()}",
                          sas_lease=lease_id, principal=principal, valid_after=start, valid_before=end,
                          pub_sha256=fpr, ca_sha256=pin, ts=now // status.NS)
            with _stage("durable SSH reservation"):
                _reserve(state, record)
            with _stage("isolated signer or certificate verification"):
                raw = _sign(names, record, allowed, public, dispatch)
                cert = signer.certificate(raw, blob, pin)
            with _stage("publishing SSH config"):
                (slot / "id-cert.pub").write_bytes(cert)
                (slot / "known_hosts").write_text("".join(host[-1] for host in hosts), encoding="ascii")
                config = _client_config(slot, hosts)

                def still_live():
                    current = _live(read)
                    current_wall = wall()
                    current_boot = clock()
                    if (current is None or _binding(current) != _binding(lease) or current_boot >= limit
                            or not current_wall // status.NS < end <= (current_wall + limit - current_boot) // status.NS):
                        raise Refused("lease changed")

                _replace(directory, "ssh_config", config, durable=False, before_replace=still_live)
            keep = True
            return end
        finally:
            if not keep:
                shutil.rmtree(slot)
    finally:
        os.close(directory)


def run(site, uid, *, read=status.read_status, clock=status.boottime_ns, wall=time.time_ns,
        wait=time.sleep, dispatch=_dispatch):
    """One worker for one elevate service; no independent lease or activation."""
    if not site.v("sas", "ssh_certificates") or (original := _live(read)) is None:
        return
    names = paths.table(site)
    state = Path(names["SAS_SSH_STATE"])
    config_path = Path(names["SAS_SSH_CONFIG"])
    try:
        with _stage("prior SSH revocations"):
            # This is the existing elevate StateDirectory, not a new service.
            _render_revocations(state)
    except Refused as exc:
        _diagnose(exc)
        return

    def same(lease):
        return lease is not None and _binding(lease)[:2] == _binding(original)[:2]

    try:
        while same(lease := _live(read)):
            try:
                end = _mint(names, uid, lease, read, clock=clock, wall=wall, dispatch=dispatch)
                if end >= (wall() + lease.deadline - clock()) // status.NS - 1:
                    retry = lease.deadline  # already covers this deadline
                else:
                    retry = clock() + max(_RETRY, end * status.NS - wall() - _MARGIN)
            except Refused as exc:
                _diagnose(exc)
                retry = clock() + _RETRY
            while (same(live := _live(read)) and live.deadline == lease.deadline and (left := retry - clock()) > 0):
                wait(min(1, left / status.NS))
    finally:
        try:
            config_path.unlink(missing_ok=True)
        except OSError:
            _diagnose("runtime cleanup")
        # systemd stops clients in this cgroup and removes the entire runtime.


def stop(site):
    if not site.v("sas", "ssh_certificates"):
        return
    names = paths.table(site)
    runtime = Path(names["SAS_SSH_CONFIG"]).parent
    try:
        parent = status.root_directory(runtime.parent)
        try:
            shutil.rmtree(runtime.name, dir_fd=parent)
        finally:
            os.close(parent)
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        _diagnose("runtime cleanup")
    try:
        _render_revocations(Path(names["SAS_SSH_STATE"]))
    except (OSError, ValueError, RecursionError):
        _diagnose("SSH revocation rendering")
