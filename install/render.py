"""Fill mechanism service and approval templates from a profile."""
from __future__ import annotations

from pathlib import Path
import re

from common import config, paths

TEMPLATES = Path(__file__).resolve().parents[1] / "templates"
PLACEHOLDER_RE = re.compile(r"@([A-Z][A-Z0-9_]*)@")


class RenderError(ValueError):
    pass


def fill(text: str, site: config.Site, where: str = "") -> str:
    names = paths.table(site)
    sas_public = Path(names["SAS_STATUS"]).parent
    text = text.replace("@CORE:sas_service@\n", (
        f"RuntimeDirectory={site.prefix}-sas-approval {site.prefix}-mode\n"
        f"ReadWritePaths={sas_public}\n"
        "TimeoutStartSec=30s\nTimeoutStopSec=5s\nRestrictAddressFamilies=AF_UNIX\n"
        "PrivateDevices=yes\nProtectControlGroups=yes\n"
    ))
    timezone = site.v("site", "timezone")
    names.update(PREFIX_TITLE=site.prefix.capitalize(), OPERATOR=site.operator, PORT_AGW=str(site.port("agw")),
                 APPROVE_LISTEN=site.v("approve", "listen"), TZ_SUFFIX=f" {timezone}" if timezone else "")

    def substitute(match):
        key = match[1]
        if not isinstance(value := names.get(key), str) or (not value and key != "TZ_SUFFIX"):
            raise RenderError(f"{where}: missing template value @{key}@")
        return value

    return PLACEHOLDER_RE.sub(substitute, text)


def render(site: config.Site | None = None) -> dict[str, str]:
    site = site or config.site()
    result = {}
    for subdir in ("install/units", "approve", "sas"):
        for file in sorted((TEMPLATES / subdir).glob("*")):
            if not file.is_file() or file.suffix not in {".service", ".timer", ".socket", ".rules", ".conf"}:
                continue
            text = file.read_text()
            if "@APPROVE_LISTEN@" in text and not site.v("approve", "listen"):
                continue
            if file.name in {"@PREFIX@-sas-sweep.service", "@PREFIX@-sas.conf"}:
                continue
            rel = file.relative_to(TEMPLATES).as_posix()
            result[fill(rel, site, rel)] = fill(text, site, rel)
    return result
