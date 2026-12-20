"""Public native profiles and their installed paths."""

DEFAULT_PROFILE = "trailcam"
NATIVE_PROFILES = (DEFAULT_PROFILE, "item17")
PROFILES = (*NATIVE_PROFILES, "mabus")
LIB_ROOT = "/usr/local/lib"
SITE_TEMPLATE = "templates/install/trailcam-native.toml"


def site_text(repo, operator, prefix):
    return (repo / SITE_TEMPLATE).read_text(encoding="utf-8").replace("@OPERATOR@", operator).replace("@PREFIX@", prefix)
