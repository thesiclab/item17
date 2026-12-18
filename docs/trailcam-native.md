# Install and uninstall

On a supported Linux x64 host with Trailcam installed, run these commands as the operator who will use Item 17:

```sh
trailcam item17 prepare
trailcam item17 install
```

`prepare` downloads and verifies the pinned assets without elevation; it is optional because `install` also prepares them. `install` uses `sudo` to stage the verified native installer. Review the plan before confirming. The installer shows the verification and undo steps. A fresh installation has no doors, jobs, or service credentials.

The host needs systemd 255 or newer running as PID 1, Linux 6.5 or newer, cgroup v2, nftables, and system Python 3.11 or newer with cryptography and PyJWT.

To remove Item 17, use the undo instructions for any installed classes, doors, and seals first. Keep reviewed policy and manifest files and a protected copy of any encrypted seals you need to retain; do not export plaintext credentials. Then run:

```sh
trailcam item17 uninstall
```

Uninstall uses the installed native tool, without downloading anything. Review its plan before confirming.
