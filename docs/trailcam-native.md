# Install and uninstall

## Standalone or from an agent

On an x86-64 Linux host with systemd, pick a numbered [Item 17 release](https://github.com/thesiclab/item17/releases) that includes `install-item17.sh`. Download and run that asset as the account that will operate Item 17. It fetches the pinned archive, runs the install and keeps the CLI only if setup succeeds:

```sh
bash install-item17.sh
```

The host setup shows the plan, asks for confirmation, saves its undo, runs one live pipe TEST, then offers to move credentials found in your home. If you defer, run `item17 secure` later. The scan reports locations and types, never values. See the [installer contract](install-contract.md) for client setup, warning state and supported migrations.

### Phone approvals

The existing approval page is an installable web app, not a separate phone-store app. During fresh setup, enter the HTTPS hostname and private IPv4 address of the host if the phone can reach it. The default certificate tool requires a connected Tailscale host with HTTPS certificates enabled. To configure the page later, run `item17 approve-phone --hostname HOSTNAME --listen PRIVATE_IPV4`; `--device NAME=IPV4` can mark a known private-address device for operator-only actions. The command previews the listener and checks that the page answers over HTTPS. Use your site's trusted certificate configuration if it does not use Tailscale.

From the operator's terminal, run `item17 approvals enroll phone` and follow the enrollment instructions. Open the approval page on the phone and add it to the home screen. The phone can approve with its passkey while the page is open. For an alert when something waits, set up [phone alerts](approve.md#phone-alerts) as well. For the Tailscale certificate, start the installed profile's `*-approve-cert.service` before expiry.

### YubiKey approvals

The install includes the desk touch service and the YubiKey connector, both off. With them, one touch on a YubiKey approves what waits, and the key can stay plugged into your own computer. See [Desk touch](approve.md#desk-touch) for the setup. Stop and disable the approval services before you uninstall; the uninstall then removes the enrolled connectors, the touch service's status folder and the service accounts, and its undo restores the enrolments.

For Hermes on another machine, use [`item17 install --client hermes --remote`](install-contract.md#remote-pairing-and-transport) to pair that client's browser passkey and use the remote host's approvals and Sas Mode.

### Release assets

For a reviewed numbered tag, `tools/build-item17-installer vX.Y.Z OUTPUT_DIRECTORY` builds `install-item17.sh` and its pinned `item17.tar` from that tag, bundles the public door catalog at the commit in `install/catalog-revision`, and prints the bootstrap script's SHA-256. Attach both assets to the same numbered release and put that script hash in the release notes. The builder does not tag or publish anything.

## Existing Trailcam native installer

On a supported Linux x64 host with Trailcam installed, run this command as the operator who will use Item 17:

```sh
trailcam item17 install
```

It downloads the pinned Item 17 installer, checks its SHA-256 and runs it as your user. Setup asks for admin rights through the system password window, or with `sudo` in the terminal. Review the plan before confirming. The installer shows the verification and undo steps. A fresh installation has no doors, jobs, or service credentials.

The host needs systemd 255 or newer running as PID 1, Linux 6.5 or newer, cgroup v2, nftables, and system Python 3.11 or newer with cryptography and PyJWT.

To remove Item 17, use the undo instructions for any installed classes, doors, and seals first. Keep reviewed policy and manifest files and a protected copy of any encrypted seals you need to retain; do not export plaintext credentials. Then run:

```sh
trailcam item17 uninstall
```

Uninstall uses the installed native tool, without downloading anything. Review its plan before confirming.

## Site settings

`item17-native install --site FILE` installs with your own site file. Start from `templates/install/trailcam-native.toml` with its two placeholders filled in. The file and its folders must belong to root, and no one else may be able to write to them. You can change `[network]`, `[classes]`, `[jobs_store]`, `[credentials]`, `[approve]`, `[sas]`, `[kubernetes]`, the optional [job model default](../README.md#optional-job-model-default) in `[models]`, and `job_code_dirs`, `max_connections` and `requests_per_minute` in `[operator]`:

```toml
[operator]
user = "operator"
job_code_dirs = ["/srv/jobs", "/home/operator/jobs"]

[network]
lan_cidrs = ["192.0.2.0/24"]

[jobs_store]
enabled = true

[classes]
read_everything = ["backup"]
```

The installer sets everything else, such as the ports; the name and prefix come from [`--prefix`](#your-own-name). It refuses a file that changes one of those, or that has a wrong value, names the setting and changes nothing.

The same settings can be changed later in `/etc/<prefix>/site.toml`; the next `klass add` uses them. An update keeps the file as it is, and so does the undo of an update. Both stop before any change when their version cannot read the file or an installed job or door. They name each such job and door with the reason, so you can remove it with the version that is still installed.

`max_connections` and `requests_per_minute` limit the calls of the operator's session to doors, for all its programs together. They are 4 and 60 unless you set them, and at most 32 and 600. The gate reads them when it starts: after a change, run `sudo systemctl restart <prefix>-gate`.

A `job_code_dirs` entry cannot be or hold the operator's home, `/`, or a path no job may bind, such as those in `forbidden_bind_paths`. List a folder inside the home instead.

## Your own name

An install is called `trailcam` unless you choose another name with `item17-native install --prefix example`. The name becomes part of every folder, unit and account: `/etc/example`, `/usr/local/lib/example-fw`, `example-mint.service`. It is 1 to 15 lowercase letters and digits and starts with a letter; `job`, `pub` and `q` are taken. The installer changes nothing when an account or group has that name, or when one of the folders, units or accounts it would make already exists.

With `--site FILE`, set both `name` and `prefix` under `[site]` to the same name. Give the same `--prefix` to every later `item17-native` command. The `item17` commands find the install by themselves:

```sh
cd /usr/local/lib/example-fw
sudo ./tools/item17-native uninstall --operator "$(id -un)" --prefix example
```

`item17 install` and `trailcam item17 install` always make a new install under the name `trailcam`. Where other pages show `/usr/local/lib/trailcam-fw`, use the folder with your name. One host holds one install, whatever its name: the gateway port and the credential status service are the same for all.

## Release

Trailcam downloads `item17-native.tar` from the release `native-<full commit ID>` and checks it against the revision and SHA-256 in its `item17-release.json`. To publish one, push a tag of that name on the reviewed `main` commit: `git tag native-$(git rev-parse HEAD) && git push origin native-$(git rev-parse HEAD)`. The `Release native` workflow packages the framework and the pinned public door catalog, publishes the archive, downloads it from the public release URL and checks its SHA-256. The release notes carry the revision and SHA-256 to pin in Trailcam. The workflow also signs a build provenance attestation for the archive; check a downloaded copy with:

```sh
gh attestation verify item17-native.tar -R thesiclab/item17 \
  --signer-workflow thesiclab/item17/.github/workflows/release-native.yml
```

## Offline tests

```sh
python3 -m unittest -v tests.test_native tests.test_gate tests.test_mint tests.test_bridge tests.test_client tests.test_agentgateway_gen tests.test_negtest
```

The native tests use a temporary root. With the binary from [VENDOR.md](../VENDOR.md) already staged under `vendor/agentgateway-v1.7.0`, the Telegram test checks a pass issued by mint, authorization by gate, injection by the actual pinned gateway, and delivery to a loopback stub. No download or live Telegram credential is needed.
