"""Standard-library job client for the Item 17 bridge and installed doors."""
from item17_client import _stamp

__version__ = "0.1.0"


def prefix() -> str:
    return _stamp.PREFIX


def env_name(suffix: str) -> str:
    return f"{_stamp.PREFIX.upper()}_{suffix}"


def header_name(suffix: str) -> str:
    return f"X-{_stamp.PREFIX.capitalize()}-{suffix}"
