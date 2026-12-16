"""Persistent worker for the Hermes engine of an Item 17 agent job."""
import asyncio
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, replace
from http import HTTPStatus
import json
import os
from pathlib import Path
import pwd
import re
import signal
import stat
import sys
import tempfile
from types import SimpleNamespace
from urllib.parse import urlencode, urlsplit

from websockets.asyncio.client import connect
from websockets.asyncio.server import unix_serve
from websockets.exceptions import WebSocketException

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "client"))
from common.peer import peer_uid  # noqa: E402
from item17_client import env_name  # noqa: E402
from tools.hermes_dispatch import MAX_RPC, dispatch  # noqa: E402

MAX_CLIENTS = 16
MAX_EVENT = 2 * 1024 * 1024
RPC_FIELDS = {
    "ping": (),
    "runtime.describe": (),
    "session.create": ("request_id",),
    "session.resume": ("session_id",),
    "prompt.submit": ("session_id", "submission_id", "text"),
    "prompt.receipt": ("session_id", "admission_id"),
}
IDENTIFIER = re.compile(r"[a-zA-Z0-9._:-]{1,256}")
GATEWAY_PROTOCOL = "hermes-gateway-v1"
TICKET_PROTOCOL = re.compile(r"hermes-gateway-ticket\.[a-zA-Z0-9_-]{32,128}")


class Refused(ValueError):
    pass


def _unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise Refused("duplicate JSON field")
    return result


def scoped_request(raw, toolsets):
    if not isinstance(raw, str):
        raise Refused("JSON text required")
    rpc = json.loads(raw, object_pairs_hook=_unique_fields)
    if not isinstance(rpc, dict) or set(rpc) != {"jsonrpc", "id", "method", "params"} or rpc["jsonrpc"] != "2.0":
        raise Refused("JSON-RPC 2.0 request required")
    method, params, request_id = rpc["method"], rpc["params"], rpc["id"]
    if type(request_id) is not int and (not isinstance(request_id, str) or not IDENTIFIER.fullmatch(request_id)):
        raise Refused("invalid request ID")
    keys = RPC_FIELDS.get(method) if isinstance(method, str) else None
    if keys is None or not isinstance(params, dict) or set(params) != set(keys):
        raise Refused("method or fields not granted")
    for key in keys:
        value = params[key]
        if not isinstance(value, str) or (not value.strip() if key == "text" else not IDENTIFIER.fullmatch(value)):
            raise Refused("invalid request field")
    if method == "session.create":
        params.update(source="tool", toolsets=toolsets)
    if method == "prompt.receipt":
        params["include_result"] = True
    return json.dumps(rpc, separators=(",", ":"))


@dataclass(frozen=True)
class Settings:
    state: Path
    policy: Path
    profile: str
    upstream_base: str
    socket: Path | None
    uids: frozenset[int]
    heartbeat: Path
    interval: int
    toolsets: list[str]

    @classmethod
    def load(cls, env, test):
        def setting(key):
            return env[env_name(f"AGENT_{key}")]

        state = Path(env["STATE_DIRECTORY"])
        policy = Path(setting("HERMES_POLICY"))
        gateway = urlsplit(env[env_name("GW")])
        if (gateway.scheme != "http" or gateway.hostname != "127.0.0.1" or not gateway.port or gateway.username
                or gateway.path or gateway.query or gateway.fragment or gateway.netloc != f"127.0.0.1:{gateway.port}"):
            raise Refused("invalid Item 17 bridge origin")
        profile = setting("HERMES_PROFILE")
        uids = frozenset(pwd.getpwnam(user).pw_uid for user in setting("HERMES_USERS").split(","))
        if not uids or 0 in uids:
            raise Refused("dispatch readers must be unprivileged users")
        if not state.is_absolute() or not policy.is_absolute():
            raise Refused("invalid job paths")
        pinned = json.loads((policy / "config.yaml").read_text())
        upstream_base = f"http://{gateway.netloc}/ollama/v1"
        if pinned["model"]["base_url"] != upstream_base:
            raise Refused("Hermes model endpoint does not match this job's Item 17 bridge")
        toolsets = pinned["platform_toolsets"]["cli"]
        return cls(state, policy, profile, upstream_base,
                   None if test else Path(setting("HERMES_SOCKET")),
                   uids,
                   Path(env[env_name("HEARTBEAT")]), int(setting("HEARTBEAT_SEC")), toolsets)


def staged_home(state, profile):
    home = state / "home"
    launch = home / ".hermes"
    profiles = launch / "profiles"
    role = profiles / profile
    for directory in (state, home, launch, profiles, role):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Refused("Hermes staging directories must be private to the job")
    if sorted(p.name for p in profiles.iterdir()) != [profile]:
        raise Refused("stage exactly the manifest's named profile")
    for directory in (launch, role):
        if any((directory / name).exists() for name in (".env", "cron/jobs.json")):
            raise Refused("stage a credential-free, unscheduled Hermes profile")
        plugins = directory / "plugins"
        if plugins.is_symlink() or (plugins.exists() and (not plugins.is_dir() or any(plugins.iterdir()))):
            raise Refused("Hermes jobs do not load staged plugins")
    from ruamel.yaml import YAML
    from ruamel.yaml.error import YAMLError
    yaml = YAML(typ="safe")
    for directory in (launch, role):
        config = directory / "config.yaml"
        if config.is_symlink() or not config.is_file():
            raise Refused("stage a regular Hermes config.yaml for the root and named profile")
        try:
            user_config = yaml.load(config)
        except YAMLError:
            raise Refused("invalid staged Hermes config") from None
        if not isinstance(user_config, dict):
            raise Refused("staged Hermes config must be a mapping")
        if any(user_config.get(k) for k in ("mcp_servers", "platforms", "webhook", "webhooks", "external_secrets")):
            raise Refused("Hermes job config must not enable external subprocesses, platforms or secret sources")
    return home


def gateway_env(settings, home):
    root = home / ".hermes"
    return {
        "HOME": str(home), "HERMES_HOME": str(root), "HERMES_MANAGED_DIR": str(settings.policy),
        "HERMES_GATEWAY_LOCK_DIR": str(root / "item17-locks"), "HERMES_HOME_MODE": "0700",
        "LANG": "C.UTF-8", "PATH": "/usr/local/bin:/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1",
    }


async def _attach_target(settings, home):
    # Discovery/attach cannot launch, replace or install a gateway: no --start or --recover.
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-I", "-m", "hermes_cli.main", "-p", settings.profile, "gateway", "attach", "--json",
        "--timeout", "2", env=gateway_env(settings, home), cwd=home, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        stdout, _ = await asyncio.wait_for(process.communicate(), 5)
    finally:
        if process.returncode is None:
            with suppress(ProcessLookupError):
                process.kill()
            await process.wait()
    if process.returncode != 0:
        raise Refused("Hermes denied native attachment")
    receipt = json.loads(stdout)
    address, protocols = receipt["url"], receipt["protocols"]
    url = urlsplit(address)
    if (url.scheme != "ws" or url.hostname != "127.0.0.1" or not url.port or url.path != "/api/ws"
            or url.query or url.fragment or url.netloc != f"127.0.0.1:{url.port}"
            or not isinstance(protocols, list) or len(protocols) != 2 or protocols[0] != GATEWAY_PROTOCOL
            or not isinstance(protocols[1], str) or not TICKET_PROTOCOL.fullmatch(protocols[1])):
        raise Refused("invalid private Hermes attachment")
    return address, protocols


@asynccontextmanager
async def upstream(settings, home):
    address, protocols = await _attach_target(settings, home)
    async with connect(address, proxy=None, open_timeout=3, close_timeout=1, max_size=MAX_EVENT,
                       subprotocols=protocols, logger=_quiet_logger()) as ws:
        if ws.subprotocol != GATEWAY_PROTOCOL:
            raise Refused("Hermes did not negotiate the canonical gateway protocol")
        await ws.send(json.dumps({"jsonrpc": "2.0", "id": "item17.scope", "method": "runtime.describe", "params": {}}))
        expected = str(home / ".hermes/profiles" / settings.profile)
        async with asyncio.timeout(3):
            while True:
                frame = json.loads(await ws.recv())
                if frame.get("id") != "item17.scope":
                    continue
                if (frame.get("result") or {}).get("profile_id") != expected:
                    raise Refused("Hermes returned a different profile authority")
                break
        yield ws


class Dispatch:
    def __init__(self, settings, home):
        self.settings, self.home = settings, home
        self.clients = 0
        self.path = "/api/ws?" + urlencode({"profile": settings.profile})

    def authorize(self, client, request):
        sock = client.transport.get_extra_info("socket")
        if peer_uid(sock) not in self.settings.uids or "Origin" in request.headers:
            return client.respond(HTTPStatus.FORBIDDEN, "Forbidden\n")
        if request.path != self.path:
            return client.respond(HTTPStatus.NOT_FOUND, "Unknown route\n")
        if self.clients >= MAX_CLIENTS:
            return client.respond(HTTPStatus.SERVICE_UNAVAILABLE, "Too many sessions\n")

    async def _submit(self, client, ws):
        async for raw in client:
            try:
                message = scoped_request(raw, self.settings.toolsets)
            except (ValueError, RecursionError):
                await client.close(1008, "Request outside dispatch scope")
                return
            await ws.send(message)

    async def _receive(self, client, ws):
        async for frame in ws:
            await client.send(frame)

    async def handle(self, client):
        if self.clients >= MAX_CLIENTS:
            await client.close(1013, "Too many sessions")
            return
        self.clients += 1
        try:
            async with upstream(self.settings, self.home) as ws:
                tasks = [asyncio.create_task(f(client, ws)) for f in (self._submit, self._receive)]
                try:
                    done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    for task in done:
                        task.result()
                finally:
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
        except (KeyError, OSError, ValueError, WebSocketException):
            await client.close(1011, "Hermes gateway unavailable")
        finally:
            self.clients -= 1

    @asynccontextmanager
    async def serve(self):
        sock = self.settings.socket
        # Reader ACLs are inherited from the class's tmpfiles directory.
        sock.unlink(missing_ok=True)
        async with unix_serve(self.handle, sock, process_request=self.authorize, logger=_quiet_logger(),
                              compression=None, max_size=MAX_RPC, open_timeout=3, close_timeout=1):
            sock.chmod(0o660)
            try:
                yield
            finally:
                sock.unlink(missing_ok=True)


def _quiet_logger():
    # Don't log HTTP headers, tickets or JSON-RPC prompt/transcript bodies.
    import logging
    logger = logging.getLogger("item17.hermes.dispatch")
    logger.propagate = False
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    return logger


async def _ready(settings, home, process, stop):
    async with asyncio.timeout(45):
        while not stop.is_set() and process.returncode is None:
            try:
                async with upstream(settings, home):
                    return
            except (KeyError, OSError, ValueError, WebSocketException):
                await asyncio.sleep(0.25)
    raise Refused("Hermes exited before the named WebSocket was ready")


async def _heartbeat(settings, home):
    while True:
        settings.heartbeat.touch()
        await asyncio.sleep(settings.interval / 2)
        async with upstream(settings, home):
            pass


async def smoke(settings, home):
    """Exercise the normal dispatch protocol in TEST's private throwaway home."""
    probe = replace(settings, socket=home / "dispatch.sock", uids=frozenset({os.getuid()}), toolsets=[])
    events = []
    send = SimpleNamespace(create="test-create", session=None, admission=None, submission="test-turn",
                           text="Reply with the single word OK.", wait=False, timeout=15)
    async with Dispatch(probe, home).serve():
        await dispatch(probe.socket, probe.profile, send, events.append)
        admission = events[-1]
        follow = SimpleNamespace(create=None, session=admission["session_id"], admission=admission["admission_id"],
                                 submission=None, timeout=120)
        rc = await dispatch(probe.socket, probe.profile, follow, events.append)
    result = events[-1].get("result") or {}
    if rc or not result.get("final_response", "").strip():
        raise Refused("Hermes TEST did not settle an inference turn")


async def run_gateway(settings, home, test):
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        loop.add_signal_handler(sig, stop.set)
    root = home / ".hermes"
    with os.fdopen(os.open(root / "item17-gateway.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600),
                   "wb") as log:
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-I", "-m", "hermes_cli.main", "gateway", "run", "--quiet", "--external-supervisor",
            cwd=home, env=gateway_env(settings, home),
            stdin=asyncio.subprocess.DEVNULL, stdout=log, stderr=log,
        )
    try:
        await _ready(settings, home, process, stop)
        if test:
            await smoke(settings, home)
            return 0
        async with Dispatch(settings, home).serve():
            tasks = [asyncio.create_task(coro) for coro in (process.wait(), stop.wait(), _heartbeat(settings, home))]
            try:
                done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    task.result()
                return 0 if stop.is_set() else 1
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
    finally:
        if process.returncode is None:
            with suppress(ProcessLookupError):
                process.terminate()
            try:
                await asyncio.wait_for(process.wait(), 15)
            except TimeoutError:
                with suppress(ProcessLookupError):
                    process.kill()
                await process.wait()
        if not test:
            settings.heartbeat.unlink(missing_ok=True)


def main():
    test = sys.argv[1:] == ["--test"]
    try:
        settings = Settings.load(os.environ, test)
        home = staged_home(settings.state, settings.profile)
        if test:
            # Probe the actual runtime and policy without opening or updating the live role's databases.
            with tempfile.TemporaryDirectory(prefix="hermes-test-", dir=settings.state) as scratch:
                test_home = Path(scratch)
                launch = test_home / ".hermes"
                role = launch / "profiles" / settings.profile
                role.mkdir(parents=True)
                for directory in (launch, role):
                    (directory / "config.yaml").write_text("{}\n")
                rc = asyncio.run(run_gateway(settings, test_home, True))
            if rc == 0:
                print("agent-job test: Hermes named dispatch and inference ready")
            return rc
        return asyncio.run(run_gateway(settings, home, False))
    except (KeyError, OSError, TimeoutError, ValueError, WebSocketException):
        print("agent-job: Hermes configuration invalid or named WebSocket unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
