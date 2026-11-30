"""The heartbeat of a long-running job class. Standard library only.

The generated unit of a [service] class sets $<PREFIX>_HEARTBEAT (/var/lib/<class>/state/heartbeat). The job calls
beat() after each healthy turn of its loop (a poll answered, a request served); the install's health probe and
`item17 doctor` read the file's mtime against the manifest's heartbeat_sec. Outside a class ($<PREFIX>_HEARTBEAT
unset) beat() does nothing, so the same code runs unchanged in the operator's own unit. Never raises.
"""
import os
import time

from item17_client import env_name

ENV = env_name("HEARTBEAT")


def path():
    p = os.environ.get(ENV) or ""
    return p if p.startswith("/") and ".." not in p.split("/") else ""


def beat(now=None):
    p = path()
    if not p:
        return False
    try:
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.write(fd, b"%d\n" % int(now or time.time()))
        finally:
            os.close(fd)
        return True
    except OSError:
        return False
