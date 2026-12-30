"""The names an install can have, and the paths and settings that follow from them."""
import re

from common import config

DEFAULT_PROFILE = "trailcam"
NATIVE_PROFILES = (DEFAULT_PROFILE, "item17")
# A site's own name becomes part of paths, units, accounts and headers. PREFIX_RE leaves room for the longest account
# suffix (-workload-relay) in Linux's 32 characters. Job accounts and groups already start with job-, pub- and q-.
NAME = rf"(?!(?:job|pub|q)$){config.PREFIX_RE.pattern}"
LIB_ROOT = "/usr/local/lib"
SITE_TEMPLATE = "templates/install/trailcam-native.toml"
# What a site may set: whole sections, or one key of a section. The installer owns every other setting.
SITE_SETTINGS = frozenset({"approve", "sas", "credentials", "network", "classes", "jobs_store", "kubernetes",
                           "models.default", "operator.job_code_dirs", "operator.max_connections",
                           "operator.requests_per_minute"})


def check_name(name):
    if not re.fullmatch(NAME, name):
        raise ValueError("the name must be 1-15 lowercase letters and digits, start with a letter, and not be job, pub or q")


def installs(root):
    """The built-in names, then any other name with the Item 17 framework (a private build included) or a started install."""
    lib = root / LIB_ROOT.lstrip("/")
    found = {p.parents[1].name.removesuffix("-fw") for p in lib.glob("*-fw/mint/server.py")}
    # An uninstall keeps the undo folder and removes the settings.
    started = (p.name.removesuffix("-native-install") for p in lib.glob("*-native-install"))
    found.update(name for name in started if (root / "etc" / name).exists())
    return NATIVE_PROFILES + tuple(sorted(n for n in found if n not in NATIVE_PROFILES and re.fullmatch(NAME, n)))


def native(root, name):
    """True when this installer manages the install. Under an own name, only it writes native-owner."""
    return name in NATIVE_PROFILES or (root / "etc" / name / "native-owner").is_file()


def site_text(repo, operator, prefix):
    return (repo / SITE_TEMPLATE).read_text(encoding="utf-8").replace("@OPERATOR@", operator).replace("@PREFIX@", prefix)


def installer_changes(site, expected):
    """Names of the settings the installer owns that differ from the expected site."""
    return [f"{section}.{key}" for section, values in expected.data.items() if section not in SITE_SETTINGS
            for key, value in values.items()
            if f"{section}.{key}" not in SITE_SETTINGS and site.data[section][key] != value]
