"""Test package. Every test process reads its site config from tests/site/ (ITEM17_SITE, inherited by the scripts the
tests start), never from a live box's <FW_LIB>/SITE or /etc."""

import os

SITE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "site")
TESTBOX_SITE = os.path.join(SITE_DIR, "testbox.toml")
GENERIC_SITE = os.path.join(SITE_DIR, "generic.toml")

os.environ["ITEM17_SITE"] = TESTBOX_SITE   # forced: a developer's own ITEM17_SITE never decides a test
