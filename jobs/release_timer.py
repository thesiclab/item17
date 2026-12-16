"""Fetch a published jobs release via the job's gate, and hand it off for offline review."""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import tempfile
from pathlib import Path

# The generated job runs this entry point with Python's isolated mode.
if __name__ == "__main__":
    framework = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(framework), str(framework / "client")]

from common import config, paths
from common.jobs_archive import (
    ARCHIVE_LIMIT, CHECKSUM_LIMIT, COMMIT, READY, ReleaseError, asset_name, check_commit, check_tag,
    copy_bounded, json_object, repository_name, sync_dir, verify_archive,
)

_METADATA_LIMIT = 2 << 20
_BRANCH = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]*)*")


def _target(value, kind):
    if not isinstance(value, dict) or value.get("type") != kind:
        raise ReleaseError("unexpected release Git object type")
    sha = value.get("sha")
    if not isinstance(sha, str) or not COMMIT.fullmatch(sha):
        raise ReleaseError("invalid release Git object ID")
    return sha


def _ref(get, name):
    obj = get(f"/git/ref/{name}")
    if obj.get("ref") != f"refs/{name}":
        raise ReleaseError("unexpected release Git ref")
    return obj.get("object")


def _commit(get, tag):
    target = _ref(get, f"tags/{tag}")
    if isinstance(target, dict) and target.get("type") == "tag":
        sha = _target(target, "tag")
        obj = get(f"/git/tags/{sha}")
        if obj.get("sha") != sha or obj.get("tag") != tag:
            raise ReleaseError("annotated release tag disagrees with ref")
        target = obj.get("object")
    commit = _target(target, "commit")
    check_commit(tag, commit)
    return commit


def _default_branch(get, repository, commit):
    repo = get("")
    if repo.get("full_name") != repository:
        raise ReleaseError("unexpected release repository")
    branch = repo.get("default_branch")
    if not (isinstance(branch, str) and len(branch) <= 255 and _BRANCH.fullmatch(branch)
            and ".." not in branch and all(not part.endswith((".", ".lock")) for part in branch.split("/"))):
        raise ReleaseError("invalid release default branch")
    tip = _target(_ref(get, f"heads/{branch}"), "commit")
    if tip != commit:
        compare = get(f"/compare/{commit}...{tip}?per_page=1")
        ancestor = compare.get("merge_base_commit")
        if (compare.get("status") != "ahead" or not isinstance(ancestor, dict) or ancestor.get("sha") != commit):
            raise ReleaseError("release commit is not on the default branch")


def _assets(latest, repository, tag, commit):
    archive = asset_name(repository, commit)
    names = {archive: ARCHIVE_LIMIT, archive + ".sha256": CHECKSUM_LIMIT}
    base = f"https://github.com/{repository}/releases/download/{tag}/"
    assets = latest.get("assets")
    if not isinstance(assets, list):
        raise ReleaseError("invalid release asset list")
    selected = {}
    ids = set()
    for asset in assets:
        if not isinstance(asset, dict) or not isinstance(asset.get("name"), str):
            raise ReleaseError("invalid release asset metadata")
        name = asset["name"]
        if name not in names:
            continue
        aid, size, url = asset.get("id"), asset.get("size"), base + name
        if (name in selected or type(aid) is not int or aid <= 0 or aid in ids or type(size) is not int
                or not 0 < size <= names[name] or asset.get("state") != "uploaded"
                or asset.get("browser_download_url") != url):
            raise ReleaseError("unsafe or ambiguous release asset")
        ids.add(aid)
        selected[name] = (url, size)
    if len(selected) != len(names):
        raise ReleaseError("missing release assets")
    return selected[archive + ".sha256"], selected[archive]


def _download(gateway, asset, path):
    url, size = asset
    # Only the gate follows asset redirects, and only to the class's listed HTTPS hosts.
    with gateway.open_url(url) as source, path.open("xb") as target:
        if copy_bounded(source, target, size) != size:
            raise ReleaseError("release asset is shorter than advertised")
        target.flush()
        os.fsync(target.fileno())


def _cached(archive, size, sums, repository, tag, commit):
    try:
        if archive.lstat().st_size != size:
            return False
        verify_archive(archive, sums, repository, tag, commit)
    except (OSError, ReleaseError):
        return False
    return True


def fetch(spool, repository, tag_pattern, *, gateway):
    """Verify the latest stable release and publish readiness last."""
    spool = Path(spool)
    ready = spool / READY
    ready.unlink(missing_ok=True)
    repository_name(repository)
    api = f"https://api.github.com/repos/{repository}"

    def get(path):
        url = api + path
        status, _, final_url, raw = gateway.fetch_page(url, max_bytes=_METADATA_LIMIT)
        if status != 200 or final_url != url:
            raise ReleaseError("release metadata fetch refused or redirected")
        return json_object(raw)

    try:
        latest = get("/releases/latest")
        tag = latest.get("tag_name")
        check_tag(tag, tag_pattern)
        if latest.get("draft") is not False or latest.get("prerelease") is not False:
            raise ReleaseError("release is not published and stable")
        commit = _commit(get, tag)
        _default_branch(get, repository, commit)
        checksum_asset, archive_asset = _assets(latest, repository, tag, commit)
        with tempfile.TemporaryDirectory(prefix=".fetch-", dir=spool) as scratch:
            work = Path(scratch)
            _download(gateway, checksum_asset, work / "checksum")
            sums = (work / "checksum").read_bytes()
            # A fresh upstream checksum pins any cached archive; a stale or
            # damaged cache is replaced, never handed to the installer as ready.
            if not _cached(spool / "archive", archive_asset[1], sums, repository, tag, commit):
                archive = work / "archive"
                _download(gateway, archive_asset, archive)
                verify_archive(archive, sums, repository, tag, commit)
                archive.replace(spool / "archive")
            with (work / READY).open("x", encoding="ascii") as handle:
                json.dump({"tag": tag, "commit": commit}, handle)
                handle.flush()
                os.fsync(handle.fileno())
            (work / "checksum").replace(spool / "checksum")
            (work / READY).replace(ready)
            sync_dir(spool)
    except ReleaseError:
        raise
    except (OSError, ValueError, http.client.HTTPException, gateway.Refused, gateway.HTTPStatus):
        raise ReleaseError("release fetch unavailable") from None
    return commit


def main(argv=None):
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    from item17_client import gw

    try:
        if os.geteuid() == 0:
            raise ReleaseError("release fetch must not run as root")
        site = config.site()
        repository = site.v("jobs_store", "repository")
        if site.v("jobs_store", "enabled") and repository:
            commit = fetch(paths.JOBS_RELEASE_SPOOL, repository, site.v("jobs_store", "release_tag_re"),
                           gateway=gw)
            if commit:
                print(f"jobs-release: verified {commit}")
    except (ReleaseError, config.SiteError, OSError) as exc:
        reason = str(exc) if isinstance(exc, ReleaseError) else type(exc).__name__
        print(f"jobs-release: {reason}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
