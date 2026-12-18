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

## Release

Trailcam downloads `item17-native.tar` from the release `native-<full commit ID>` and checks it against the revision and SHA-256 in its `item17-release.json`. To publish one, push a tag of that name on the reviewed `main` commit: `git tag native-$(git rev-parse HEAD) && git push origin native-$(git rev-parse HEAD)`. The `Release native` workflow makes the archive with `git archive --format=tar --prefix=framework/`, publishes it, downloads it from the public release URL and checks its SHA-256. The release notes carry the revision and SHA-256 to pin in Trailcam. The workflow also signs a build provenance attestation for the archive; check a downloaded copy with:

```sh
gh attestation verify item17-native.tar -R thesiclab/item17 \
  --signer-workflow thesiclab/item17/.github/workflows/release-native.yml
```

## Offline tests

```sh
python3 -m unittest -v tests.test_native tests.test_gate tests.test_mint tests.test_bridge tests.test_client tests.test_agentgateway_gen tests.test_negtest
```

The native tests use a temporary root. With the binary from [VENDOR.md](../VENDOR.md) already staged under `vendor/agentgateway-v1.7.0`, the Telegram test checks a pass issued by mint, authorization by gate, injection by the actual pinned gateway, and delivery to a loopback stub. No download or live Telegram credential is needed.
