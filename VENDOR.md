# Vendored binaries (not committed; `vendor/` is gitignored)

| Name | Version | Source | sha256 (verified against the release's published .sha256 and the GitHub asset digest) |
|------|---------|--------|------|
| agentgateway-linux-amd64 | v1.7.0 (git 26f5aebe99a36a037fe54f8080a608aca5547e15, released, latest stable on | https://github.com/agentgateway/agentgateway/releases/download/v1.7.0/agentgateway-linux-amd64 | 1b2fc01a2de29ca113bbb6258b5cae7b1eb3c724071c09d687a449132f2f42f8 |

| gitleaks | v8.30.1 (latest release, 2026-03-21) | https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz | tarball 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb, binary 88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509 |

gitleaks is the key sweep's scanner (`docs/key-sweep.md`), installed by the site as `/usr/local/bin/gitleaks`. When
it is missing, the sweep at install offers to fetch this release and installs it only when both digests match
(`keysweep/sweep.py`). Chosen over trufflehog because it scans files and git history offline with no
verification calls out, and it is the scanner this repository's own CI runs.

Fetch again with `tools/fetch-agentgateway.sh` (checks the same digest; refuses on mismatch).
Schema used for the generator: `schema/config.json` and `schema/config.md` at tag v1.7.0.
