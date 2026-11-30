"""scrub: remove anything shaped like a secret from text before it is saved or printed.

For captured output (a command's stderr, an upstream error) that a job keeps or shows. Removes: connection URLs and
any other scheme://... string, key=value pairs whose key names a secret (password, token, secret, api key,
PGPASSWORD, ...), Bearer tokens, known token shapes (GitHub, AWS access key ids, JWTs, and the site's own shapes,
stamped from its site package as _stamp.SECRET_SHAPES), any long run of token characters (32 or more), and the exact
secret strings the caller passes in (also in URL-quoted form). Best effort by design: the real rule is that secrets
never reach the text in the first place.
"""
import re
from urllib.parse import quote

from item17_client import _stamp

MARK = "<removed>"

_URL = re.compile(r"\b[A-Za-z][A-Za-z0-9+.\-]*://[^\s'\"<>]+")
_KV = re.compile(r"(?i)\b([A-Za-z0-9_\-]*(?:password|passwd|pwd|token|secret|api[_\-]?key|authorization|"
                 r"access[_\-]?key(?:[_\-]?id)?|credential)[A-Za-z0-9_\-]*)(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]+")
_SHAPES = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}"
                     r"|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*)")
_SITE_SHAPES = tuple(re.compile(rx) for rx in getattr(_stamp, "SECRET_SHAPES", ()))
_LONG = re.compile(r"[A-Za-z0-9_+/=\-]{32,}")


def scrub(text, secrets=()):
    """Return text with secret-shaped parts replaced by <removed>. Never raises on str input."""
    if not text:
        return text or ""
    text = _URL.sub("<url removed>", text)
    for s in secrets:
        if s and len(s) >= 4:
            for form in {s, quote(s, safe=""), quote(s)}:
                text = text.replace(form, MARK)
    text = _KV.sub(lambda m: m.group(1) + m.group(2) + MARK, text)
    text = _BEARER.sub(lambda m: m.group(1) + " " + MARK, text)
    text = _SHAPES.sub(MARK, text)
    for rx in _SITE_SHAPES:
        text = rx.sub(MARK, text)
    text = _LONG.sub(MARK, text)
    return text
