# Rootless Docker

`item17 docker-install` installs a pinned Docker daemon for the operator on Linux x86-64. It does not install a
rootful daemon, change the host's `PATH`, or give jobs the Docker socket.

## Turn it on

Edit the installed `/etc/<prefix>/site.toml` as root:

```toml
[egress]
proxy = "127.0.0.1:8080"
allow_dns = false
# dns_address = "127.0.0.54"
docker = true
docker_archive_url = "https://example.com/docker/static/linux/x86_64"
```

- `proxy` is the IPv4 loopback address and port of an existing HTTP proxy. It defaults to empty. Docker will not
  install without it. The proxy must allow the registry traffic you want. Item 17 does not run the proxy.
- `allow_dns` defaults to `false`. Set it to `true` to allow the slice to query `dns_address` on port 53.
- `dns_address` is an IPv4 loopback stub address. It defaults to `127.0.0.53` and is only used with `allow_dns`.
- `docker` defaults to `false`. With Docker off, these settings do not change the ordinary egress table.
- `docker_archive_url` is the HTTPS directory containing both release archives. Replace the example with the
  vendor's Linux x86-64 static archive directory or your mirror. It defaults to empty; a real install requires it.

Install `newuidmap`, `newgidmap` and `slirp4netns` first. The operator needs a same-named group and at least 65,536
contiguous subordinate UIDs and GIDs in `/etc/subuid` and `/etc/subgid`. The installer refuses unsafe UID allocations.
Install and start `item17 egress-lock` before installing Docker. If the lock was installed before enabling Docker in
site.toml, rebuild it with the new setting so it can start the operator's manager at boot.

Supply independently verified SHA-256 digests for `docker-28.5.2.tgz` and
`docker-rootless-extras-28.5.2.tgz`, in that order. The installer fetches both
archives and checks both digests before unpacking. It refuses to replace a distribution, unit or daemon config
already present. Without `--run` the command writes a Bundle for review. With `--run` it asks before applying:

```sh
sudo item17 docker-install --static "$STATIC_SHA256" --extras "$EXTRAS_SHA256" --run
```

Use the installed client at `/usr/local/lib/<prefix>-rootless-docker/bin/docker`. In the operator's shell, set
`DOCKER_HOST=unix:///run/<prefix>-rootless-docker/docker.sock` to select this daemon. The socket is inside a private
runtime directory. The daemon uses the rootless network's host gateway and the configured port for pulls.
Containers do not automatically inherit this proxy. The host-side egress table checks the actual proxy address.
If the proxy listens on another loopback address, the lock routes the gateway's proxy connection to that address
only for the Docker slice and only on the configured TCP port.

## What it refuses

Docker starts only with its audited root-owned system unit and slice and a matching live egress table. The slice
allows loopback replies and TCP to the configured proxy. With `allow_dns`, it also allows TCP and UDP to the local
stub. It rejects other outbound traffic. The egress check treats the operator's subordinate UIDs as the operator.
Unrelated services in the Docker slice do not get an exemption from the operator-units check.

This is not a new boundary for the interactive session. The operator can control the daemon through its socket.
Do not hand the socket to jobs or configure a proxy that permits destinations you intend to block.

Use the printed undo command before removing the egress lock or turning Docker off. Undo stops and removes this
installation and returns the lock to its base table. Undo refuses to delete a changed Docker distribution. It keeps
nonempty Docker data under `/var/lib/<prefix>-rootless-docker`.
