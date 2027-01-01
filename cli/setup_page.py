"""Item 17 setup in a local browser page: the same install steps as the terminal, answered with buttons.

The page listens on 127.0.0.1 at a random port and a random one-time path while setup runs. It answers only the
operating account's own browser: a request must name this exact host and port, carry the path token, come from a
socket owned by this account and, to change anything, come from the page's own origin. Admin rights come from the
system password window (pkexec), so the password never passes through the page.

With --no-browser the program that started setup, such as Trailcam, shows the steps instead of a browser. It reads
`state` and posts `answer` like the page does; docs/install-contract.md lists the steps.
"""

import html
import http.server
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import tomllib

from cli import install_host, installer, layout, notice
from common.peer import accepting_uid

REPO = Path(__file__).resolve().parents[1]
PAGE = REPO / "cli/page"
IDLE = 600  # seconds without the page asking for news before setup counts as abandoned
CLIENT_NAMES = {"trailcam": "Trailcam", "hermes": "Hermes"}
STATIC = {
    "": (PAGE / "index.html", "text/html; charset=utf-8"),
    "page.css": (PAGE / "page.css", "text/css; charset=utf-8"),
    "page.js": (PAGE / "page.js", "text/javascript; charset=utf-8"),
    "fonts/archivo.woff2": (REPO / "site/fonts/archivo.woff2", "font/woff2"),
    "fonts/martian-mono.woff2": (REPO / "site/fonts/martian-mono.woff2", "font/woff2"),
}
HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
           "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'"}


class Closed(ValueError):
    pass


class Declined(Exception):
    """The user stopped at the password step; root was not started."""


def wanted(args):
    """The page by default on a desktop session; the terminal with --terminal, for --remote, or without a desktop."""
    if args.page or args.no_browser:
        return True
    if args.terminal or args.remote:
        return False
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")) and bool(shutil.which("xdg-open"))


def password_window(browser):
    """The command that asks in the system password window, or () to ask with sudo in the terminal."""
    if not os.path.exists(install_host.PKEXEC):
        return ()
    if browser:
        return (install_host.PKEXEC,)
    # Without a window pkexec would ask in the terminal, over the screen of the program that shows the steps.
    desktop = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    return (install_host.PKEXEC, "--disable-internal-agent") if desktop and "SSH_CONNECTION" not in os.environ else ()


def gateway_port():
    site = tomllib.loads(layout.site_text(REPO, "operator", layout.DEFAULT_PROFILE))
    return site["ports"]["agw"]


def port_user(port):
    """None when 127.0.0.1:port is free, else the program holding it (or "" when the system does not say)."""
    with socket.socket() as probe:
        try:
            probe.bind(("127.0.0.1", port))
            return None
        except OSError:
            pass
    try:
        out = subprocess.run(["ss", "-Hltnp", f"sport = :{port}"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    start = out.find('(("')
    return out[start + 3:out.find('"', start + 3)] if start >= 0 else ""


def computer_checks(window):
    port = gateway_port()
    holder = port_user(port)
    python = subprocess.run(["/usr/bin/python3", "-I", "-c", "import tomllib, cryptography, jwt"],
                            capture_output=True).returncode == 0
    items = [
        {"ok": True, "label": "64-bit Intel or AMD Linux with system services", "sub": platform.release()},
        {"ok": python, "label": "Python and its parts are installed",
         "sub": "" if python else "Ask the person who looks after this computer to install python3-cryptography "
                                  "and python3-jwt."},
        {"ok": holder is None, "label": "Item 17's private connection point is " + ("free" if holder is None else "taken"),
         "sub": "" if holder is None else
         (f"A program called {holder} is using it." if holder else "Another program is using it.")},
        {"ok": True, "label": "A password window is available" if window else
         "Your computer will ask for the password in the terminal window", "sub": ""},
    ]
    detail = [f"kernel {platform.release()} {platform.machine()}",
              f"127.0.0.1:{port} " + ("free (gateway)" if holder is None else f"in use by {holder or 'unknown'}"),
              "password window (pkexec)" if window else "sudo in the terminal"]
    return items, detail


def notice_html():
    """The terminal's beta notice, with its two addresses on their own lines as links."""
    return re.sub(r"\n([\w ]+: )(https://\S+)", r'<br>\1<a href="\2" target="_blank">\2</a>',
                  html.escape(notice.TEXT.strip()))


def tilde(path, home):
    try:
        return "~/" + str(Path(path).relative_to(home))
    except ValueError:
        return str(path)


class Page:
    """The io object installer.install() talks to, answered by the browser instead of the terminal."""

    def __init__(self, home, client, browser=True):
        self.home = home
        self.browser = browser
        self.window = password_window(browser)
        self.client = client
        self.name = CLIENT_NAMES.get(client, "")
        self.lock = threading.Condition()
        self.seq = 0
        self.screen = "loading"
        self.data = {}
        self.lines = []
        self.answer = None
        self.final = False
        self.seen = time.monotonic()
        self.token = secrets.token_urlsafe(32)
        self.host = self.origin = ""
        self.note = ""

    # ---- browser side
    def state(self):
        with self.lock:
            self.seen = time.monotonic()
            self.lock.notify_all()
            return {"seq": self.seq, "screen": self.screen, "data": self.data, "log": self.lines[-400:],
                    "client": self.name, "final": self.final, "notice": notice.TEXT.strip()}

    def reply(self, seq, choice, fields):
        with self.lock:
            if seq != self.seq or self.answer is not None or self.final:
                return False
            self.answer = (choice, fields)
            self.lock.notify_all()
            return True

    # ---- installer side
    def show(self, screen, **data):
        with self.lock:
            self.seq += 1
            self.screen, self.data, self.answer = screen, data, None
            self.lock.notify_all()

    def ask(self, screen, **data):
        self.show(screen, **data)
        with self.lock:
            while self.answer is None:
                if time.monotonic() - self.seen > IDLE:
                    raise Closed("The setup page was closed. Run the same command again to continue.")
                self.lock.wait(1)
            return self.answer

    def output(self, line):
        with self.lock:
            self.lines.append(line)
        print(line, flush=True)

    def say(self, text):
        self.note = self.note or text

    def connect(self, client, message):
        return self.ask("connect", text=message)[0] == "yes"

    def refresh(self, version, prefix):
        if self.ask("refresh", version=version)[0] != "yes":
            return 3
        rc = self.elevate(install_host.refresh, prefix, "refresh")
        if rc == 0:
            self.note = f"Updated from {version}, test passed"
        return rc

    def resume(self):
        return self.ask("resume")[0] == "yes"

    def check(self):
        try:
            installer.supported()
        except ValueError:
            self.show("unsupported", machine=f"{platform.system()} on {platform.machine()}")
            raise
        if self.ask("welcome")[0] != "yes":
            return False
        while True:
            items, detail = computer_checks(self.window)
            choice = self.ask("check", items=items, ready=all(i["ok"] for i in items), detail=detail)[0]
            if choice == "again":
                continue
            if choice != "yes":
                return False
            release = json.loads((REPO.parent / "release.json").read_text()) if (REPO.parent / "release.json").is_file() else {}
            return self.ask("plan", version=release.get("version", ""), prefix=layout.DEFAULT_PROFILE)[0] == "yes"

    def repair(self, prefix):
        while True:
            present = installer.host_status(Path("/"))[2]
            if self.ask("half-done", present=present, prefix=prefix)[0] != "yes":
                return 3
            rc = self.elevate(lambda p, **kw: install_host.stage("rollback", [], profile=p, **kw), prefix, "rollback")
            if rc == 0:
                return 0 if self.ask("undone")[0] == "yes" else 3
            if rc == 3:
                return 3

    def admin(self, what):
        """How root is asked for, right before it starts: downloads are done by then."""
        # sudo asks on the terminal, so the program that shows the steps there has to hand it over first.
        if not self.browser and not self.window:
            if self.ask("password", what=what)[0] != "yes":
                raise Declined
            self.show("working", what=what, pkexec=False)
        return self.window

    def elevate(self, step, prefix, what="install"):
        while True:
            with self.lock:
                self.lines = []
            self.show("working", what=what, pkexec=bool(self.window))
            try:
                rc = step(prefix, output=self.output, admin=lambda: self.admin(what))
            except Declined:
                return 3
            if rc == 0:
                if what in ("install", "refresh"):
                    self.ask("tested")
                return 0
            if rc in (126, 127):  # pkexec: the password window was closed or the password was not accepted
                screen = "no-admin"
                # 127 is also a refused password; only without a password window does the next try use the terminal.
                if not self.browser and any("No authentication agent found" in line for line in self.lines):
                    self.window = ()
            elif what == "install" and installer.partial_profile(Path("/")):
                rc = self.repair(prefix)  # stopped partway: offer its saved undo, then start again
                if rc:
                    return rc
                continue
            else:
                screen = "failed"
            if self.ask(screen, what=what)[0] != "again":
                return 3 if screen == "no-admin" else rc

    def keys(self, found):
        if not found:
            return False
        rows = [{"path": tilde(f.path, self.home), "line": f.line, "type": f.type} for f in found]
        while self.ask("keys", findings=rows)[0] == "terminal":
            if self.ask("keys-terminal")[0] == "back":
                continue
            break
        return False  # moving keys asks for a door file per key, so it stays a terminal step (item17 secure)

    def phone(self):
        while True:
            choice, fields = self.ask("phone", **phone_guess())
            if choice != "yes":
                return None
            hostname, listen = (str(fields.get(k, "")).strip() for k in ("hostname", "listen"))
            if hostname and listen:
                return hostname, listen

    def finish(self, rc):
        if rc == 0:
            prefix = installer.host_status(Path("/"))[3] or layout.DEFAULT_PROFILE
            self.show("done", phone=Path(f"/etc/systemd/system/{prefix}-approve-web.socket").is_file(),
                      keys=installer.read_warning(self.home).get("count"), note=self.note,
                      undo=f"/usr/local/lib/{prefix}-native-install/")
        elif rc == 3:
            self.show("stopped")
        self.close()
        return rc

    def fail(self, message):
        if self.screen != "unsupported":
            self.show("error", text=message)
        self.close()

    def close(self):
        with self.lock:
            self.final = True
            self.seq += 1
            start = self.seen
            deadline = time.monotonic() + 5
            while self.seen == start and time.monotonic() < deadline:  # let the page fetch its last screen
                self.lock.wait(0.5)


def phone_guess():
    """The address and name a phone could reach this computer at, when Tailscale already knows them."""
    if not shutil.which("tailscale"):
        return {"hostname": "", "listen": "", "tailscale": False}
    try:
        status = json.loads(subprocess.run(["tailscale", "status", "--json"], capture_output=True, text=True,
                                           timeout=5).stdout or "{}")
        me = status.get("Self") or {}
        ips = [ip for ip in me.get("TailscaleIPs") or () if "." in ip]
        return {"hostname": (me.get("DNSName") or "").rstrip("."), "listen": ips[0] if ips else "", "tailscale": True}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"hostname": "", "listen": "", "tailscale": True}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "item17-setup"
    sys_version = ""

    def log_message(self, *args):
        pass

    def reply(self, code, body=b"", kind="text/plain; charset=utf-8"):
        self.send_response(code)
        for name, value in HEADERS.items():
            self.send_header(name, value)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def target(self):
        """The resource name under this run's token, or None when the request is not from this account's page."""
        page = self.server.page
        if self.headers.get_all("Host") != [page.host] or accepting_uid(self.connection, wait=0) != os.getuid():
            return None
        parts = self.path.split("?", 1)[0].split("/", 3)  # "", "s", token, name
        if len(parts) != 4 or parts[1] != "s" or not secrets.compare_digest(parts[2], page.token):
            return None
        return parts[3]

    def do_GET(self):
        name = self.target()
        if name is None:
            return self.reply(403, b"Forbidden")
        if name == "state":
            return self.reply(200, json.dumps(self.server.page.state()).encode(), "application/json")
        if name not in STATIC:
            return self.reply(404, b"Not found")
        path, kind = STATIC[name]
        body = path.read_bytes()
        if name == "":
            body = body.replace(b"<!--LOCKUP-->", (REPO / "site/siclab-lockup-currentcolor.svg").read_bytes())
            body = body.replace(b"<!--NOTICE-->", notice_html().encode())
        self.reply(200, body, kind)

    def do_POST(self):
        name = self.target()
        page = self.server.page
        if name != "answer" or self.headers.get("Origin") != page.origin or \
                self.headers.get("Content-Type") != "application/json":
            return self.reply(403, b"Forbidden")
        try:
            doc = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", "0")), 8192)))
            ok = page.reply(int(doc["seq"]), str(doc["choice"]), dict(doc.get("fields") or {}))
        except (KeyError, TypeError, ValueError):
            return self.reply(400, b"Bad request")
        self.reply(200 if ok else 409, b"{}", "application/json")


def serve(page):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.page = page
    page.host = f"127.0.0.1:{server.server_address[1]}"
    page.origin = f"http://{page.host}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def run(root, home, client, browser=True):
    page = Page(home, client, browser)
    server = serve(page)
    url = f"{page.origin}/s/{page.token}/"
    try:
        if browser:
            print("Item 17 setup is open in your browser. Keep this window open until setup finishes.", flush=True)
            print(f"If the page did not open, open this address in your browser: {url}", flush=True)
            subprocess.Popen(["xdg-open", url], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, start_new_session=True)
        else:
            print(f"Item 17 setup steps: {url}", flush=True)
        try:
            return installer.install(root, home, client, io=page)
        except KeyboardInterrupt:
            page.finish(3)
            print("Setup stopped.", file=sys.stderr)
            return 3
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            if not isinstance(error, Closed):
                page.fail(error.args[0] if type(error) is ValueError and len(error.args) == 1 else type(error).__name__)
            raise
    finally:
        server.shutdown()
        server.server_close()
