# SPDX-License-Identifier: Apache-2.0
"""Commission Sas vault access from the operator's root terminal."""
from __future__ import annotations

import base64
import ctypes
import fcntl
import hashlib
import os
import resource
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import termios
import threading
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from cli.script import Bundle, state_dir
from common import approve_canon as canon, approve_desk as desk, approve_enroll as registration
from common import approve_verify as av, config, paths
from sasmode import ceremony, providers, service
from sasmode.challenge import TTL
from sasmode.envelope import Envelope, FactorType, Metadata, seal_new_tpm_share
from sasmode.factors import MAX_PASSPHRASE_SIZE, PRF_CHALLENGE_SIZE, PassphraseFactor, SystemdTPM, prf_input
from sasmode.status import NS, boottime_ns, root_directory

HOST_KEY = Path("/var/lib/systemd/credential.secret")
_OK = {"v": 1, "ok": True}
_REFUSED = {"v": 1, "error": "enrollment_refused"}


class Refused(Exception):
    """A fixed, operator-facing diagnostic that cannot contain secret input."""


def wipe(buffer):
    buffer[:] = bytes(len(buffer))


@contextmanager
def read_secret(tty, prompt, limit):
    # Never fall back to stdin or an echoed prompt. Own the mutable terminal buffer.
    buffer = bytearray(limit + 2)
    old = termios.tcgetattr(tty)
    quiet = old.copy()
    quiet[3] = (old[3] | termios.ICANON) & ~(termios.ECHO | termios.ECHONL)
    try:
        termios.tcsetattr(tty, termios.TCSAFLUSH, quiet)
        try:
            print(prompt, end="", flush=True)
            size = tty.readinto(buffer)
        finally:
            termios.tcsetattr(tty, termios.TCSAFLUSH, old)
            print(flush=True)
        if not 2 <= size <= limit + 1 or buffer[size - 1] != 10:
            raise Refused("Secret entry was empty, incomplete, or too long.")
        yield memoryview(buffer)[:size - 1]
    finally:
        wipe(buffer)


def lock_memory():
    # Python and cryptography also make immutable copies. Keep them off swap
    # and out of core dumps, and exit the process when commissioning ends.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = ctypes.CDLL(None)
    if libc.prctl(4, 0, 0, 0, 0) or libc.mlockall(1 | 2):  # PR_SET_DUMPABLE, MCL_CURRENT | MCL_FUTURE
        raise Refused("Cannot disable dumps and lock memory; check CAP_IPC_LOCK before enrolling.")


class BrowserCeremony:
    """Transport-independent enrollment; a relay must pass the authenticated local peer UID."""

    def __init__(self, policy, web_uid, verify, *, clock=boottime_ns):
        if type(web_uid) is not int or web_uid <= 0:
            raise Refused("Browser enrollment needs a dedicated non-root relay UID.")
        self.policy, self.web_uid, self.verify, self.clock = policy, web_uid, verify, clock
        self.token = secrets.token_urlsafe(16)
        self.prf_input = prf_input()
        self.deadline = clock() + TTL * NS
        self._challenges = None
        self._lock = threading.Lock()

    def handle(self, uid, packet):
        if (uid != self.web_uid or not isinstance(packet, dict) or set(packet) != {"v", "op", "body"}
                or type(packet["v"]) is not int or packet["v"] != 1 or not isinstance(packet["body"], dict)):
            return _REFUSED.copy(), None
        op, body = packet["op"], packet["body"]
        token = body.get("token")
        with self._lock:
            now = self.clock()
            if (now >= self.deadline or self.token is None or not isinstance(token, str) or not token.isascii()
                    or not secrets.compare_digest(token, self.token)):
                return _REFUSED.copy(), None
            if op == "enroll-begin" and set(body) == {"token"} and self._challenges is None:
                reg = secrets.token_bytes(PRF_CHALLENGE_SIZE)
                proof = secrets.token_bytes(PRF_CHALLENGE_SIZE)
                self._challenges = reg, proof
                self.deadline = now + TTL * NS
                return dict(_OK, registration=canon.b64u_encode(reg), challenge=canon.b64u_encode(proof),
                            policy=self.policy, prf_input=canon.b64u_encode(self.prf_input)), None
            if op != "enroll-finish" or self._challenges is None:
                return _REFUSED.copy(), None
            self.token = None  # Burn the attempt before verification, even for a bad answer.
        if set(body) != {"token", "credential_id", "attestation_object", "client_data_json", "assertion", "prf"}:
            raise Refused("Browser PRF proof is incomplete.")
        result = self.verify(*self._challenges, body)
        if self.clock() >= self.deadline:
            raise Refused("Browser enrollment expired.")
        return _OK.copy(), result


def _dedicated(registered, label, policy, rp, excluded):
    match registered:
        case registration.NewCredential(be=False, bs=False) if registered.id not in excluded:
            pass
        case _:
            raise Refused("Sas Mode needs a new, non-backup-eligible credential for each device.")
    kind = ceremony.POLICIES[policy]
    via = "desk" if kind == "desk" else "page"
    entry = dict(id=registered.id, label=label, kind=kind, alg=registered.alg,
                 spki_pem=av._der_to_pem(registered.spki_der).decode("ascii"), spki_sha256=registered.spki_sha256,
                 aaguid=registered.aaguid, be=False, bs_at_enroll=False, enrolled=int(time.time()),
                 enrolled_by=via, proven=dict(av.PROVENANCE)[via])
    checked = av.load_approvers(canon.canonical(dict(v=1, rp_id=rp, credentials=[entry])), rp, sas_labels=True)
    return entry | {"policy": policy}, ceremony.Choice(checked[registered.id], policy, rp, "https://" + rp)


def _desk_device(rp, label, excluded, ask):
    devices = desk.list_devices()
    if not devices:
        raise Refused("No desk FIDO2 authenticator found.")
    device = devices[0]
    if len(devices) > 1:
        print("Desk FIDO2 devices:", ", ".join(devices))
        device = ask("Device path: ").strip()
        if device not in devices:
            raise Refused("Select a listed desk device.")
    nonce = base64.b64encode(secrets.token_bytes(PRF_CHALLENGE_SIZE))
    rp_bytes = rp.encode("ascii")
    user_id = base64.b64encode(secrets.token_bytes(16))
    data = b"\n".join((nonce, rp_bytes, b"item17-sas", user_id, b""))
    print("Touch the key to create a dedicated Sas hmac-secret credential.", flush=True)
    lines = desk._tool(["/usr/bin/fido2-cred", "-M", "-h", device, "es256"], data, 30, subprocess.run).splitlines()
    if len(lines) < 5 or lines[:2] != [nonce, rp_bytes]:
        raise Refused("Desk credential creation failed.")
    new = registration.parse_desk_credential(lines[3].decode("ascii"), lines[4].decode("ascii"),
                                             rp_id=rp, allow_hmac_secret=True)
    entry, choice = _dedicated(new, label, "desk-touch", rp, excluded)
    challenge = secrets.token_bytes(PRF_CHALLENGE_SIZE)
    client_data = desk.client_data(challenge, choice.origin)
    print("Touch the same key again to prove the dedicated credential.", flush=True)
    ad, signature, factor = desk.get_prf_assertion(device, rp, hashlib.sha256(client_data).digest(),
                                                   canon.b64u_decode(new.id))
    assertion = dict(credential_id=new.id, authenticator_data=canon.b64u_encode(ad),
                     client_data_json=canon.b64u_encode(client_data), signature=canon.b64u_encode(signature),
                     user_handle=None)
    return entry, ceremony.verify_prf(choice, challenge, dict(assertion=assertion, prf=canon.b64u_encode(factor)),
                                      local_enrollment=True)


def _web_device(rp, label, policy, excluded, ask, browser, web_uid):
    if policy == "web-fingerprint-only" and ask(
            "Verified fingerprint-only, with no PIN or passcode fallback? [y/N] ").strip().lower() != "y":
        raise Refused("Fingerprint-only policy was not commissioned.")

    def verify(reg, challenge, body):
        new = registration.parse_new_credential(body["credential_id"], body["attestation_object"],
                                                body["client_data_json"], challenge=reg, rp_id=rp,
                                                origin="https://" + rp, allow_hmac_secret=True)
        entry, choice = _dedicated(new, label, policy, rp, excluded)
        return entry, ceremony.verify_prf(choice, challenge, {k: body[k] for k in ("assertion", "prf")})

    entry, proof = browser(BrowserCeremony(policy, web_uid, verify))
    fingerprint = ask("Type the 8-hex public-key fingerprint shown on the device: ").strip().lower()
    if not fingerprint.isascii() or not secrets.compare_digest(fingerprint, entry["spki_sha256"][:8]):
        raise Refused("Browser key fingerprint did not match.")
    return entry, proof


def _ordinary_ids(rp):
    ordinary = Path(paths.APPROVE_ETC) / "approvers.json"
    try:
        registered = av.load_approvers(av.read_checked(str(ordinary), 0, av.APPROVERS_MAX), rp)
    except av.FileCheck as e:
        if not e.missing:
            raise
        registered = {}
    return registered.keys() | av.revoked_ids(av.State(f"{paths.APPROVE_STATE}/exec"))


@contextmanager
def _publication_lock():
    fd = root_directory(paths.APPROVE_ETC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def _private_write(path, data, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(fd)


def _sync_directory(path):
    fd = root_directory(path)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _private_read(path, directory=False):
    info = path.lstat()
    mode = 0o700 if directory else 0o600
    if (info.st_uid != 0 or stat.S_IMODE(info.st_mode) != mode
            or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1)):
        raise Refused("Commissioning file owner, type or mode is not root-private.")
    return {p.name: _private_read(p) for p in path.iterdir()} if directory else path.read_bytes()


def _make_undo(outputs, old, missing_dirs):
    state = Path(state_dir())
    parent = root_directory(state.parent)
    try:
        state.mkdir(mode=0o700, exist_ok=True)
    finally:
        os.close(parent)
    fd = root_directory(state)
    try:
        os.fchmod(fd, 0o700)
    finally:
        os.close(fd)
    suffix = time.strftime("%Y%m%dT%H%M%S") + "-" + secrets.token_hex(4)
    ident = "undo-sas-enroll-" + suffix
    backup = state / (ident + ".files")
    backup.mkdir(mode=0o700)
    script = state / (ident + ".sh")
    try:
        for index, data in enumerate(old):
            if data is not None:
                _stage(backup / str(index), data)
        _sync_directory(backup)
        b = Bundle("sas-enroll", "Sas vault enrollment")
        b.undo_what = "restore the previous Sas vault enrollment and leave Sas Mode Off"
        b.var("APPROVE_ETC", paths.APPROVE_ETC)
        b.var("SAS_UNIT", paths.SAS_UNIT)
        b.var("BACKUP", backup)
        b.array("DESTINATIONS", (path for path, _ in outputs))
        b.array("NEW_DIRS", reversed(missing_dirs))
        b.undo = r'''[[ "$SIMULATE" == 0 && "$(id -u)" == 0 ]] || die "Sas enrollment undo needs the root terminal"
[[ -d "$BACKUP" ]] || die "Missing Sas enrollment undo data"
say "Plan: turn Sas Mode Off and restore the saved enrollment, or remove the new enrollment."
confirm
exec {lock}<"$APPROVE_ETC"
/usr/bin/flock -xn "$lock" || die "Sas enrollment or approval is busy"
/usr/bin/systemctl stop "$SAS_UNIT"
for i in "${!DESTINATIONS[@]}"; do
    dest="${DESTINATIONS[i]}"
    if [[ -e "$BACKUP/$i" ]]; then
        stage="$(mktemp -d -- "$(dirname -- "$dest")/.sas-undo-XXXXXXXX")"
        trap 'rm -rf -- "$stage"' EXIT
        cp -a -- "$BACKUP/$i" "$stage/previous"
        rm -rf -- "$dest"
        mv -T -- "$stage/previous" "$dest"
        rmdir -- "$stage"
        trap - EXIT
    else
        rm -rf -- "$dest"
    fi
done
for dir in "${NEW_DIRS[@]}"; do
    if [[ -d "$dir" && -z "$(ls -A -- "$dir")" ]]; then rmdir -- "$dir"; fi
done
say "Undone. Sas Mode is Off."
'''
        _private_write(script, b.undo_script().replace("@TS@", suffix).encode(), mode=0o700)
        _sync_directory(state)
    except BaseException:
        script.unlink(missing_ok=True)
        shutil.rmtree(backup)
        raise
    return script


def _stage(path, data):
    if isinstance(data, dict):
        path.mkdir(mode=0o700)
        for name, blob in data.items():
            _private_write(path / name, blob)
        _sync_directory(path)
    else:
        _private_write(path, data)


def _publish(outputs, *, replace, test, expected_registry=None):
    with _publication_lock():
        seal = outputs[0][0]
        missing = [p for p in (seal.parent.parent, seal.parent) if not os.path.lexists(p)]
        for folder in (seal.parent.parent, seal.parent, *(p.parent for p, _ in outputs[1:])):
            if folder not in missing:
                os.close(root_directory(folder))
        old = [_private_read(p, isinstance(data, dict)) if os.path.lexists(p) else None for p, data in outputs]
        if expected_registry is not None and old[-1] != expected_registry:
            raise Refused("Enrollment changed during recovery; nothing was replaced.")
        if not replace and any(data is not None for data in old):
            raise Refused("Enrollment already exists; use --re-enroll to replace it.")
        undo = _make_undo(outputs, old, missing)
        print(f"Undo saved before publication: {undo}", flush=True)
        service.stop()
        with ExitStack() as folders, ExitStack() as staging_dirs, ExitStack() as rollback:
            for folder in missing:
                os.close(root_directory(folder.parent))
                folders.callback(_remove_empty, folder)
                folder.mkdir(mode=0o700)
            for path, data in outputs:
                staging = Path(staging_dirs.enter_context(tempfile.TemporaryDirectory(prefix=".sas-enroll-", dir=path.parent)))
                new, previous = staging / "new", staging / "previous"
                _stage(new, data)
                # Register both directions before moving a live destination.
                rollback.callback(_restore, path, new, previous)
                if os.path.lexists(path):
                    os.replace(path, previous)
                os.replace(new, path)
                _sync_directory(path.parent)
            test()
            rollback.pop_all()
            folders.pop_all()
    print(f"Undo: sudo item17 undo run {undo.stem}")
    print("Keep the undo root-private; it preserves any previous encrypted enrollment.")


def _remove_empty(path):
    if path.exists():
        path.rmdir()


def _restore(path, new, previous):
    if not new.exists():
        os.replace(path, new)
    if previous.exists():
        os.replace(previous, path)
    _sync_directory(path.parent)


def _recover_credential(tty):
    registry = ceremony.Registry()
    with registry.locked():
        snapshot = _private_read(Path(paths.SAS_DEVICES))
        tpm = registry.tpm(recovery=True)
        data = av.read_checked(str(Path(paths.SAS_ENVELOPES) / "recovery.bin"), 0, 66 * 1024, private=True)
        envelope = Envelope.decode(data)
        if (envelope.metadata.installation_id != paths.PREFIX or envelope.metadata.factor_id != "recovery"
                or envelope.metadata.factor_type is not FactorType.PASSPHRASE):
            raise Refused("Invalid Sas Mode recovery envelope.")
        with read_secret(tty, "Existing recovery passphrase: ", MAX_PASSPHRASE_SIZE) as phrase:
            return PassphraseFactor(bytes(phrase)).open(envelope, tpm), snapshot


def commission(re_enroll, tty, ask, *, browser=None, web_uid=None, recover=False):
    replace = re_enroll or recover
    provider = providers.configured()
    if provider is None:
        raise Refused("Set [sas] vault_provider before enrollment.")
    site = config.site()
    rp = site.v("approve", "rp_id")
    av.Config(site.v("operator", "host_label") or site.name, rp, "https://" + rp,
              site.v("approve", "window_s")).check()
    tpm = SystemdTPM.from_site()
    seal_path, envelope_dir, registry = map(Path, (paths.SAS_TPM_SHARE, paths.SAS_ENVELOPES, paths.SAS_DEVICES))
    if not replace and any(os.path.lexists(path) for path in (seal_path, envelope_dir, registry)):
        raise Refused("Enrollment already exists; use --re-enroll to replace it.")
    provider.check_executable()
    # systemd-creds may otherwise create a host-wide key while sealing, before
    # enrollment has an undo. Preparing that key is a separate root operation.
    if not HOST_KEY.is_file() or HOST_KEY.stat().st_size == 0:
        raise Refused("Prepare the systemd host credential key first (sudo systemd-creds setup).")
    print(f"Plan: enroll dedicated Sas keys and a recovery factor for the {site.v('sas', 'vault_provider')} provider.")
    print("      Seal a fresh share using " + ("host+TPM (PCRs " + "+".join(map(str, tpm.pcrs)) + ")"
                                             if tpm.pcrs else "the host key only (no TPM binding)") + ".")
    print("      Save undo first; turn Sas Mode Off, publish the encrypted set, and run a local TEST.")
    if recover:
        print("      Open the previous recovery envelope without displaying the provider credential.")
    if replace:
        print("      Replace the entire previous enrollment, including recovery.")
    if ask("Go ahead? [y/N] ").strip().lower() != "y":
        print("Stopped. Nothing was changed.")
        return

    excluded = _ordinary_ids(rp)
    allowed = ("desk", "web-touch-uv", "web-fingerprint-only") if browser is not None else ("desk",)
    generation = time.time_ns()
    entries, envelopes, factors = {}, {}, {}
    with ExitStack() as input_scope:
        if recover:
            credential, expected = _recover_credential(tty)
        else:
            credential = bytes(input_scope.enter_context(read_secret(tty, "Provider credential: ", 4094)))
            expected = None
        if any(not 33 <= ch <= 126 for ch in credential):
            raise Refused("Enter a single printable provider credential without spaces.")
        share, sealed = seal_new_tpm_share(tpm)
        pin = hashlib.sha256(sealed).hexdigest()
        pinned = SystemdTPM.from_site(pin, enrolled_pcrs=tpm.pcrs)
        if not secrets.compare_digest(share, pinned.unseal_blob(sealed)):
            raise Refused("The sealed share did not round-trip.")
        while len(entries) < ceremony.MAX_DEVICES:
            device = ask(f"Enroll device [{'/'.join(allowed)}, Enter to finish]: ").strip().lower()
            if not device:
                break
            if device not in allowed:
                raise Refused("Select one of the available device types.")
            label = ask("Unique device label (1–80 printable characters): ").strip()
            if not 1 <= len(label) <= 80 or not label.isprintable() or label in entries:
                raise Refused("Invalid or duplicate device label.")
            if device == "desk":
                entry, proof = _desk_device(rp, label, excluded, ask)
            else:
                entry, proof = _web_device(rp, label, device, excluded, ask, browser, web_uid)
            envelope = proof.seal(paths.PREFIX, generation, credential, share)
            name = envelope.metadata.factor_id + ".bin"
            entries[label], factors[name] = entry, proof.output
            envelopes[name] = envelope.encode()
            excluded.add(entry["id"])
            print(f"Verified device: {label}", flush=True)
        if not entries:
            raise Refused("Enroll at least one device.")
        with (read_secret(tty, "Recovery passphrase: ", MAX_PASSPHRASE_SIZE) as phrase,
              read_secret(tty, "Repeat recovery passphrase: ", MAX_PASSPHRASE_SIZE) as repeat):
            if not secrets.compare_digest(phrase, repeat):
                raise Refused("Recovery passphrases did not match.")
            passphrase = bytes(phrase)
            if len(passphrase.decode("utf-8", errors="replace")) < 16:
                raise Refused("Use a recovery passphrase of at least 16 characters.")
            recovery = PassphraseFactor(passphrase)
            meta = Metadata(paths.PREFIX, generation, "recovery", FactorType.PASSPHRASE)
            envelopes["recovery.bin"] = recovery.seal(meta, credential, share).encode()
            registry_data = canon.canonical(dict(v=2, rp_id=rp, tpm_sealed_sha256=pin,
                                                 tpm_pcrs=list(tpm.pcrs), credentials=list(entries.values())))

            enrolled_ids = {entry["id"] for entry in entries.values()}

            def test():
                if enrolled_ids & _ordinary_ids(rp):
                    raise Refused("TEST failed: a device is now used for ordinary approval or revoked.")
                stored = _private_read(envelope_dir, directory=True)
                if (_private_read(registry) != registry_data or stored != envelopes
                        or not secrets.compare_digest(pinned.unseal(), share)):
                    raise Refused("TEST failed: the saved commissioning set does not match.")

                class LocalShare:
                    def unseal(self):
                        return share

                checked_share = LocalShare()
                for name, factor in factors.items():
                    if not secrets.compare_digest(Envelope.decode(stored[name]).unwrap(checked_share, factor), credential):
                        raise Refused("TEST failed: device envelope did not open.")
                if not secrets.compare_digest(recovery.open(Envelope.decode(stored["recovery.bin"]), checked_share),
                                              credential):
                    raise Refused("TEST failed: recovery envelope did not open.")
                print("TEST passed: the saved seal and all envelopes open locally. No live vault read was made.")

            _publish(((seal_path, sealed), (envelope_dir, envelopes), (registry, registry_data)),
                     replace=replace, test=test, expected_registry=expected)
    print(f"Enrolled {len(entries)} device(s) and a recovery factor. Sas Mode is Off.")


def run(re_enroll: bool, *, recover=False) -> int:
    action = "recover" if recover else "enroll"
    try:
        if os.geteuid() != 0 or not sys.stdin.isatty() or not sys.stdout.isatty():
            raise Refused(f"Run sudo item17 sas {action} from the operator's terminal.")
        previous_umask = os.umask(0o077)
        handlers = {}
        try:
            with open("/dev/tty", "r+b", buffering=0) as tty:
                for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGQUIT):
                    handlers[sig] = signal.signal(sig, signal.default_int_handler)
                lock_memory()
                commission(re_enroll, tty, input, recover=recover)
        finally:
            for sig, handler in handlers.items():
                signal.signal(sig, handler)
            os.umask(previous_umask)
    except Refused as exc:
        print(f"item17 sas {action}: {exc}", file=sys.stderr)
        return 1
    except (Exception, KeyboardInterrupt):
        # Device tools, subprocesses and crypto exceptions may carry input in their payloads.
        print(f"item17 sas {action}: operation stopped; check the device, TPM and site settings.", file=sys.stderr)
        return 1
    return 0
