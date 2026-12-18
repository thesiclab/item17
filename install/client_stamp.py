"""Stamp a native install's profile prefix into its job-side client."""
from common import config


def render(site: config.Site) -> str:
    return f"PREFIX = {site.prefix!r}\n"
