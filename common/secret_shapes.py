"""Recognize text that looks like a key or token, so a rule can refuse it."""
from __future__ import annotations

import re

# Each pattern reads long hostile text in linear time: no open-ended run can start again inside itself.
SHAPES = tuple((re.compile(pattern), what) for pattern, what in (
    (r"sk-ant-[A-Za-z0-9_-]{16}", "an Anthropic key"),
    (r"\b(?:gh[pousr]_[A-Za-z0-9]{30}|github_pat_[A-Za-z0-9_]{40})", "a GitHub token"),
    (r"\b[0-9]{6,12}:[A-Za-z0-9_-]{30}", "a Telegram bot token"),
    (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "an AWS access key"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "a private key"),
    (r"\b(?:xox[abposr]|xapp)-[A-Za-z0-9-]{10}", "a Slack token"),
    (r"\blin_api_[A-Za-z0-9_-]{16}", "a Linear key"),
    (r"\bops_ey[A-Za-z0-9_-]{20}", "a 1Password service account token"),
    (r"\bpscale_(?:tkn|pw|oauth)_[A-Za-z0-9_-]{20}", "a PlanetScale token"),
    (r"(?<=[A-Za-z0-9_-]{8})\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8}", "a JWT"),
))
LONG_OPAQUE = re.compile(r"[A-Za-z0-9+/_=-]{40,}")


def secret_shaped(text: str) -> str | None:
    """What kind of secret the text seems to hold, or None."""
    for shape, what in SHAPES:
        if shape.search(text):
            return what
    for word in text.split():
        word = word.strip("()[]{}<>\"'`.,;:")
        if (not word.startswith(("https://", "http://")) and LONG_OPAQUE.fullmatch(word)
                and any(c.isdigit() for c in word) and any(c.isalpha() for c in word)):
            return "a long string of letters and digits"
    return None
