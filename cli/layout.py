"""Public native profiles and their installed paths."""

DEFAULT_PROFILE = "trailcam"
NATIVE_PROFILES = (DEFAULT_PROFILE, "item17")
PROFILES = (*NATIVE_PROFILES, "mabus")
LIB_ROOT = "/usr/local/lib"
SITE_TEMPLATE = "templates/install/trailcam-native.toml"
# What a site may set: whole sections, or one key of a section. The installer owns every other setting.
SITE_SETTINGS = frozenset({"approve", "sas", "credentials", "network", "classes", "jobs_store", "operator.job_code_dirs"})


def site_text(repo, operator, prefix):
    return (repo / SITE_TEMPLATE).read_text(encoding="utf-8").replace("@OPERATOR@", operator).replace("@PREFIX@", prefix)


def installer_changes(site, expected):
    """Names of the settings the installer owns that differ from the expected site."""
    return [f"{section}.{key}" for section, values in expected.data.items() if section not in SITE_SETTINGS
            for key, value in values.items()
            if f"{section}.{key}" not in SITE_SETTINGS and site.data[section][key] != value]
