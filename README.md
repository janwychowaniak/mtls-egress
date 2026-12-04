# mtls-egress

[![ci](https://github.com/janwychowaniak/mtls-egress/actions/workflows/ci.yml/badge.svg)](https://github.com/janwychowaniak/mtls-egress/actions/workflows/ci.yml)
[![gitleaks](https://github.com/janwychowaniak/mtls-egress/actions/workflows/gitleaks.yml/badge.svg)](https://github.com/janwychowaniak/mtls-egress/actions/workflows/gitleaks.yml)

A shared mutual-TLS egress tunnel for containers: stunnel in client mode, on a
container network of its own. Containers that join the network use it as a
plain HTTP proxy, `http://mtls-egress:8443`. The tunnel carries every
connection over TLS, with the machine's client certificate, to one egress
proxy that requires mutual TLS, and passes the bytes through unchanged.

## What it is and is not

- **A byte pass-through.** A client's `CONNECT` request and the TLS inside it
  reach the egress proxy unchanged. The tunnel does not parse HTTP, filter,
  authenticate clients or cache.
- **One upstream.** It connects to one egress proxy, verifies it against the
  CA file you mount and nothing else, and always checks its name. There is no
  failover between upstreams.
- **No port on the host.** Clients reach it on its network only, and the
  recipes publish nothing.
- **No deployment's values.** Host names, CAs, certificates and keys come
  from your own files and never into this repository. The examples use
  `example.net`, `example.org` and certificates generated for the purpose.

## The network model

The tunnel lives on a network of its own, created once, outside any Compose
project, so that no project's `down` takes it away:

```bash
docker network create mtls-egress
```

A container that needs egress joins that network as an additional one, and
the tunnel joins no other. Membership of the network is the list of who may
use the tunnel, and `docker network inspect mtls-egress` shows it.

## Quick start (Docker Compose)

The example uses synthetic values: the egress proxy `proxy.example.net:8443`.

1. Create the tunnel's network, once, as above.

2. Put the files into `certs/` next to `docker-compose.yml`: `client.crt`, the
   client certificate with any intermediates after it; `client.key`, its
   unencrypted key; and `ca.crt`, the CA that issued the egress proxy's
   certificate, which is the only CA the tunnel trusts. The process runs as
   UID and GID 65532, so the key gets group 65532 and mode 0440. A one-off
   container sets the group, which works the same under rootful and
   [rootless Docker](#rootless-docker):

   ```bash
   docker run --rm --user 0 -v "$PWD/certs:/c" --entrypoint chgrp \
     ghcr.io/janwychowaniak/mtls-egress:0.1.0 65532 /c/client.key
   chmod 0440 certs/client.key
   chmod 0644 certs/client.crt certs/ca.crt
   chmod 0755 certs
   ```

   On the host, `getent passwd 65532` and `getent group 65532` must print
   nothing, or that account could read the key.

3. Give the deployment its values in `.env`, which never comes into this
   repository:

   ```bash
   cp .env.example .env    # set MTLS_UPSTREAM_HOST and MTLS_UPSTREAM_PORT
   ```

4. Start the tunnel and check it:

   ```bash
   docker compose up -d
   docker compose ps                    # healthy after about half a minute
   docker logs mtls-egress 2>/dev/null  # the image's own lines: "started version=0.1.0 …"
   docker exec mtls-egress mtls-egress-diag https://example.org/
   ```

   `docker logs` without `2>/dev/null` also shows stunnel's lines, which go to
   standard error.

5. A client joins the network as an additional one and names the tunnel as
   its proxy, in both cases (see [For the clients](#for-the-clients)):

   ```yaml
   services:
     app:
       image: example/app
       networks: [default, mtls-egress]
       environment:
         HTTPS_PROXY: http://mtls-egress:8443
         https_proxy: http://mtls-egress:8443
         HTTP_PROXY: http://mtls-egress:8443
         http_proxy: http://mtls-egress:8443
   networks:
     mtls-egress:
       external: true
   ```

The file publishes no port, and the tunnel joins no network but its own.

### Parameters

The image's environment, which `.env` passes through:

| Variable | Default | Meaning |
|---|---|---|
| `MTLS_UPSTREAM_HOST` | required | The egress proxy's DNS name: where the tunnel connects, its SNI, and the name its certificate must carry |
| `MTLS_UPSTREAM_PORT` | required | The egress proxy's port |
| `MTLS_LISTEN_PORT` | `8443` | The port clients use |
| `MTLS_SERVICE_NAME` | `egress` | stunnel's service name, in every connection line: letters, digits, `.`, `_` and `-`, at most 32 |
| `MTLS_CLIENT_CERT` | `client.crt` | The client certificate's file name in the mounted directory |
| `MTLS_CLIENT_KEY` | `client.key` | The client key's file name |
| `MTLS_CA_FILE` | `ca.crt` | The file name of the CA file that verifies the egress proxy |
| `MTLS_CERT_WARN_DAYS` | `30` | The warning window before a certificate expires, in days |
| `MTLS_CERT_WARN_INTERVAL` | `86400` | Seconds between two warnings inside the window |

File names are plain names, without `/`. The recipes add their own:
`MTLS_CERT_DIR` (required), the directory mounted at `/etc/mtls-egress/certs`;
`MTLS_NETWORK` (`mtls-egress`); `MTLS_CONTAINER_NAME` (`mtls-egress`); and
`MTLS_IMAGE_TAG` (`0.1.0`).

### The certificates and the key

- **A directory, not single files.** It is mounted read-only. A single-file
  bind mount pins the file's inode, so a file replaced on the host would stay
  invisible in the container until it is recreated; with a directory, a
  replaced file reaches the container, and a [rotation](#rotation) puts it into
  new connections.
- **PEM files.** The client certificate file holds the leaf first, and any
  intermediates after it, which the tunnel sends to the egress proxy. The key
  is unencrypted (PKCS#8, PKCS#1 or SEC1): an encrypted key fails the start,
  since nobody is there to type its passphrase. The CA file holds one or more
  certificates, at least one of them as a plain `CERTIFICATE` block.
- **The process identity.** The process runs as UID and GID 65532, user and
  group `mtls-egress` in the image, on every runtime. The number lies outside
  the ranges real accounts use.
- **The key's modes.** The key need not be readable to all: mode 0400 owned by
  UID 65532, or mode 0440 or 0640 with group 65532, as in the quick start.
  Rootless engines map the numbers: see [rootless Docker](#rootless-docker)
  and [rootless Podman](#rootless-podman).

### The image

- **The base.** Alpine 3.24, pinned by digest, supported until 2028-06-01. Its
  x86_64 packages target the x86-64 baseline (v1), and CI runs the image's
  binaries on a v1 CPU model.
- **The packages.** `stunnel`, `openssl` and `curl` on top of the base, and
  with what they need: `alpine-baselayout`, `alpine-baselayout-data`,
  `alpine-keys`, `alpine-release`, `apk-tools`, `brotli-libs`, `busybox`,
  `busybox-binsh`, `c-ares`, `ca-certificates-bundle`, `curl`, `libapk`,
  `libcrypto3`, `libcurl`, `libidn2`, `libpsl`, `libssl3`, `libunistring`,
  `musl`, `musl-utils`, `nghttp2-libs`, `openssl`, `scanelf`, `ssl_client`,
  `stunnel`, `zlib` and `zstd-libs`. [`CHANGELOG.md`](CHANGELOG.md) records the
  stunnel and OpenSSL of each release.
- **The commands.** `mtls-egress-entrypoint`, `mtls-egress-health`,
  `mtls-egress-reload`, `mtls-egress-diag` and `mtls-egress-clients`, in POSIX
  sh. Given arguments, the entrypoint runs them instead of the tunnel.

### What it needs

- Docker Engine 26 or later, rootful or rootless, with docker-compose 1.25.0
  or later or the `docker compose` plugin (see
  [Compose versions](#compose-versions));
- or rootless Podman 4.3 or later, with systemd, and with netavark and
  aardvark-dns or CNI and the dnsname plugin;
- linux/amd64, on an x86-64 baseline (v1) CPU or later.

## For the clients

- **`HTTPS_PROXY` and `HTTP_PROXY`, in both cases.** Some clients read only
  the lowercase names, some only the uppercase ones, and curl ignores the
  uppercase `HTTP_PROXY`. `HTTP_PROXY` serves plain `http://` targets.
- **`NO_PROXY` and `no_proxy`** name what a client calls directly on its other
  networks. Otherwise those calls leave through the tunnel too.
- **The inspection CA.** The tunnel does not touch the TLS inside a `CONNECT`.
  When the egress proxy inspects it and presents certificates of its own CA,
  trusting that CA is the client's business.
- **Python 3.13 and later** verify with `VERIFY_X509_STRICT` by default and
  reject certificates that bend RFC 5280, such as a CA whose
  `basicConstraints` is not marked critical, or a certificate without an
  Authority Key Identifier, as some inspection CAs issue. The remedy is on the
  client's side.

## Operations

### Rotation

Replace the files in the mounted directory, then:

```bash
docker exec mtls-egress mtls-egress-reload
```

It checks the files as they are now, as the start does, and only then tells
stunnel to reload: new connections use the new certificate, open ones stay up,
and a `reload sent` line names the new certificate and its expiry. When a check
fails, it prints that check's message, exits with its code (13 to 19, below)
and leaves stunnel as it was. After a refused reload the files on disk are the
new ones: the healthcheck and the next start judge those, while stunnel still
uses the old ones.

### Health, and a start that fails

`mtls-egress-health` is the healthcheck of the image and of the recipes. It
opens no connection through the tunnel, which would cost a full mutual-TLS
session to the egress proxy and a line in the record of clients. It checks
that a socket listens on the listen port, that the client certificate is valid
now, and that the three files are readable by the process. It exits 0 when
healthy, and 1 with one line naming the failed check, which the runtime keeps
in its health log. It runs every 30 seconds, after a start period of 10. It
says nothing about the egress proxy, the path to it or saturation: that is
what [diagnostics](#diagnostics) are for.

Before stunnel starts, the entrypoint checks its inputs, in this order. At the
first failure it prints one line, `mtls-egress error: …`, to standard error and
exits with the check's code:

| Code | What failed |
|---|---|
| 10 | A required parameter is missing or empty |
| 11 | A parameter has an invalid value |
| 12 | `MTLS_UPSTREAM_HOST` is not a DNS name |
| 13 | The CA file is missing, or the process cannot read it |
| 14 | The CA file does not parse, or holds no plain `CERTIFICATE` block |
| 15 | The client certificate is missing, unreadable, or does not parse |
| 16 | The client certificate has expired, or is not valid yet |
| 17 | The process cannot read the key |
| 18 | The key is not an unencrypted private key |
| 19 | The key does not match the client certificate |
| 20 | `/run/mtls-egress` cannot be written: a read-only root without its tmpfs |

The message names the file, the process's UID and GID, and what stands in the
way, such as `(owner 0:0, mode 0600)`. Under a restart policy every attempt
prints the same line: `docker compose ps` shows the container restarting, and
`docker logs mtls-egress` the line, once per attempt.

While the client certificate or a certificate of the CA file expires within
`MTLS_CERT_WARN_DAYS`, a warning line appears at start and then every
`MTLS_CERT_WARN_INTERVAL` seconds:

```
2026.12.02 21:10:28 mtls-egress warning certificate=client subject="CN=client1.example.org" not_after=2026-12-14T12:00:00Z days_left=12 window_days=30
```

### Diagnostics

```bash
docker exec mtls-egress mtls-egress-diag https://example.org/
```

It runs once, on demand, and prints one line per stage:

| Stage | What it checks | Exit code when it fails |
|---|---|---|
| 1 | The tunnel accepts a TCP connection | 21 |
| 2 | The tunnel's own leg, probed directly: mutual TLS to the egress proxy with the mounted files, its name and CA verified, the client certificate accepted | 22 |
| 3 | `CONNECT` for the target through the tunnel, with the proxy's status line | 23 when the proxy refuses, 24 when it does not answer |
| 4 | The certificate the target presents, not verified, so that an inspection shows | 25 |
| 5 | The target's HTTP status | 26 when no HTTP answer comes |

It exits 0 when every stage ran, whatever the HTTP status, and 2 on a usage
error. Stage 2 runs even when stage 1 has failed, and stages 3 to 5 only when
both passed. A failed stage prints its reason, as in
`[2/5] upstream proxy.example.net:8443: failed: hostname mismatch`.

When the tunnel's container is down, a one-off container on the network probes
the egress proxy with the same files and values:

```bash
docker run --rm --network mtls-egress --env-file .env \
  -v "$PWD/certs:/etc/mtls-egress/certs:ro" ghcr.io/janwychowaniak/mtls-egress:0.1.0 \
  mtls-egress-diag --tunnel mtls-egress:8443 https://example.org/
```

The command's own connections through the tunnel appear in the record of
clients: from `127.0.0.1` when it runs with `docker exec`, and from the
one-off container's address with `--tunnel`.

### The log and the record of clients

stunnel writes one line, at notice level, for each connection it accepts:

```
2026.12.02 21:10:28 LOG5[3]: Service [egress] accepted connection from 172.18.0.5:41234
```

That line is the record of which clients use the tunnel:

```bash
docker logs mtls-egress 2>&1 | grep 'accepted connection'
docker logs mtls-egress 2>&1 | docker exec -i mtls-egress mtls-egress-clients
```

The second command prints one line per client address: the count, the first
and the last time seen, and the name the network's DNS gives the address now,
which is the address's holder today, not necessarily the container that was
logged. An address without a name shows `-`, and `127.0.0.1`, the diagnostics,
shows `(diagnostics)`. Docker's DNS passes a lookup it cannot answer on to the
host's resolver, so on a host whose resolver names private addresses, as cloud
resolvers do (`ip-172-18-0-6.ec2.internal`), an address that no container holds
shows that name instead of `-`.

The log uses Docker's `json-file` driver, kept in five files of 10 MiB, which
hold 40 to 50 MiB. Each connection leaves four lines there, about 630 bytes
with the default service name, so the record reaches back about 66 000 to
83 000 connections. The log goes away with the container, and Compose
recreates the container whenever `.env` or the file changes.

### The ceiling

stunnel serves each connection in a thread of its own, and takes 125/256 of
the open-files limit as its number of clients. The recipes set the open files,
the processes and threads, the memory and the CPU together:

| Limit | Value | What it gives |
|---|---|---|
| Open files | 2048 | stunnel's limit: 1000 clients |
| Processes and threads | 1200 | 1000 connection threads, stunnel's own, and the checks run inside |
| Memory | 256 MiB | 1000 open connections take about 137 MiB |
| CPU | 1.0 | |

The ceiling is therefore 1000 concurrent connections. The next one is refused
at once, with a `Connection rejected: too many clients` line, and nothing is
killed.

### The OCSP policy

The tunnel fetches no OCSP response and no CRL of its own, and it sends no
traffic of its own to the egress proxy. stunnel asks the egress proxy for a
stapled OCSP response; when none comes, the connection proceeds, and the
missing response is logged below the level the tunnel logs at. What stunnel
does with a stapled response that does come is its own default behaviour.

### Upgrading

The log goes away with the old container, so the upgrade starts by keeping
its record of clients:

```bash
docker logs mtls-egress 2>&1 | grep 'accepted connection' >"clients-$(date -u +%Y%m%d).log"
```

Then set `MTLS_IMAGE_TAG` in `.env` to the new version, and run
`docker compose up -d`, which pulls the image and recreates the container. On a
host without the registry, first load the new version's
[release file](#release-files), or tag the image a mirror served as
`ghcr.io/janwychowaniak/mtls-egress:<version>`.

## Compose versions

`docker-compose.yml` is in format 2.4 and runs with docker-compose 1.25.0 and
1.29.2 and with the `docker compose` plugin. All three find it, and an
override file `docker-compose.override.yml` next to it, without `-f`.

| Engine | docker-compose 1.25.0 | docker-compose 1.29.2 | `docker compose` plugin |
|---|---|---|---|
| 26 | nothing needed | not measured | nothing needed |
| 29 | `COMPOSE_API_VERSION=1.44` | `COMPOSE_API_VERSION=1.44` | nothing needed |

docker-compose 1.25.0 speaks API 1.35 with a 2.4 file, so it needs the setting
only where the engine refuses 1.35, as Engine 29 does; on Engine 26 the setting
does no harm. docker-compose 1.29.2 speaks the engine's highest API, so it needs
the setting wherever that is above 1.44, as on Engine 28 and 29. With
docker-compose 1.x, `COMPOSE_API_VERSION=1.44` is therefore the setting that
holds on every engine measured. It goes into `.env` or into the environment.
Without it, on Engine 29:

- docker-compose 1.25.0 asks for API 1.35 with a 2.4 file, and the engine
  refuses it: `client version 1.35 is too old`.
- docker-compose 1.29.2 starts the service, but recreating it after a change
  fails with `KeyError: 'ContainerConfig'`. This happens with docker-compose
  1.x whenever the API it uses is above 1.44. The way out is
  `docker-compose down`, then `docker-compose up -d`.

Two more things to know:

- docker-compose 1.25.0 reads `.env` literally: everything after the first `=`
  is the value, quotes and comments included. 1.29.2 and the plugin strip
  both. `.env.example` has neither, and your `.env` should not either.
- The plugin warns that the attribute `version` is obsolete. The warning is
  expected: docker-compose 1.25.0 needs the attribute.

## Release files

Each release on GitHub carries the published image as a file,
`mtls-egress-<version>.tar.gz`, saved by its full tag, with its `.sha256`
beside it. On a host without the registry:

```bash
sha256sum -c mtls-egress-0.1.0.tar.gz.sha256
docker load -i mtls-egress-0.1.0.tar.gz
docker image inspect --format '{{.Id}}' ghcr.io/janwychowaniak/mtls-egress:0.1.0
```

Compare the last line with [`CHANGELOG.md`](CHANGELOG.md), which records
for each version what each image store shows:

- On Docker's `overlay2` image store, the Id is the configuration digest,
  after a pull and after the load alike.
- On the containerd image store, the default of fresh installs of Engine 29,
  the Id after the load is the digest of the manifest the file carries, which
  `docker save` wrote. It need not be the registry's: the 0.1.0 file was saved
  on an `overlay2` store, which wrote a manifest of its own over uncompressed
  layers. After a pull, the Id there is the registry digest.

`docker info` tells the two stores apart: on the containerd store its
`DriverStatus` lists `driver-type io.containerd.snapshotter.v1`. Under Podman,
`podman load -i` loads the same file.

Both digests can be checked without Docker as well. The archive's
`manifest.json` names the configuration blob, whose SHA-256 is the
configuration digest, and its `index.json` names the manifest it carries:

```bash
config=$(tar -xzOf mtls-egress-0.1.0.tar.gz manifest.json | grep -o '"Config":"[^"]*"' | cut -d'"' -f4)
tar -xzOf mtls-egress-0.1.0.tar.gz "$config" | sha256sum   # the configuration digest, without "sha256:"
tar -xzOf mtls-egress-0.1.0.tar.gz index.json | grep -o '"digest":"[^"]*"' | head -n 1   # the file's manifest
```

## Rootless Docker

The same `docker-compose.yml` runs under rootless Docker, with the
`docker compose` plugin. What differs:

- **The key.** Container UID 65532 is one of the user's subordinate UIDs on the
  host, and Docker has no `keep-id`. The key therefore stays the user's own
  file and gets the group that container GID 65532 maps to, with mode 0440.
  The one-off container of the [quick start](#quick-start-docker-compose) sets
  that group: under rootless Docker its root is the host user, so it can give
  the file a group of the user's own namespace. The user can still read the
  key, and no other account can.
- **The limits.** The memory, process and CPU limits need those cgroup
  controllers delegated to the user's Docker service, through a `Delegate=`
  drop-in for `user@.service`, which takes an administrator. A user sees
  without one which controllers are delegated:

  ```bash
  cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers
  ```

  With `cpu memory pids` there, the limits apply as under rootful Docker.
  Where only `memory pids` are delegated, Docker refuses the file's `cpus`, and
  the tunnel does not start: `NanoCPUs can not be set, as your kernel does not
  support CPU CFS scheduler or the cgroup is not mounted`. Until an
  administrator delegates `cpu` as well, a `docker-compose.override.yml` next to
  the file takes the CPU limit away, and the other limits stay:

  ```yaml
  version: "2.4"
  services:
    mtls-egress:
      cpus: 0
  ```

- **Reboots.** The daemon is a systemd user service, so it comes back after a
  reboot only with lingering enabled for the user: `loginctl enable-linger`.
- **The network and the image store.** Traffic leaves through a user-mode
  network stack. On fresh installs of Engine 29 the image store is
  containerd's, which changes the digest a host shows after `docker load`
  (see [Release files](#release-files)).

## Rootless Podman

`podman/mtls-egress-podman.sh` sets the tunnel up under rootless Podman 4.3
or later, as a systemd user unit. It reads the same variables as
`docker-compose.yml`, from `.env` in the current directory or from the file
given as its argument, and a variable set in the environment wins. It reads
the file as docker-compose 1.25.0 does, so a name with whitespace in it, such
as `export MTLS_LISTEN_PORT=9443`, stops it:

```bash
cp .env.example .env    # set MTLS_UPSTREAM_HOST and MTLS_UPSTREAM_PORT
chmod 0400 certs/client.key
podman/mtls-egress-podman.sh
```

The files go into `certs/` as in the [quick start](#quick-start-docker-compose),
but the key needs no group here: it stays the user's own file with mode 0400
(see the key below). Run the script as the user who owns the tunnel. In this
order, it:

1. turns lingering on for the user if it is off, so that the unit comes back
   after a reboot, and stops if the user may not turn it on;
2. makes sure the image is present, and pulls it if it is not. On a host
   without the registry, load the release's archive first;
3. creates the network if it is missing;
4. stops the unit if it runs, so that its container goes with it;
5. creates the container and writes a systemd user unit from it with
   `podman generate systemd --new`, then enables and starts the unit.

A failure in the first three steps stops the script before it touches a
running tunnel. Running it again is safe, and it is the way to upgrade: with a
new `MTLS_IMAGE_TAG` it recreates the container and the unit. The new unit
counts as started once it is active and its container still runs 10 seconds
later. When a step after the stop fails, the script puts the old unit back and
starts it on the image it had.

The unit restarts the container after a crash. After `podman stop` or
`podman rm -f`, the container stops cleanly and the unit stays stopped:
`systemctl --user start container-mtls-egress` starts it again.

What differs from Docker:

- **The key.** `--userns=keep-id:uid=65532,gid=65532` makes the user UID 65532
  in the container, so the key stays the user's own file with mode 0400.
- **One user, one engine.** The network belongs to that user's Podman. The
  clients run in the same user's Podman and join it, and a Docker container
  cannot join a Podman network: on a machine whose clients run in Docker, the
  tunnel runs in that Docker. Clients find the tunnel by name through
  aardvark-dns (netavark) or the dnsname plugin (CNI); the script stops when
  the network resolves no names.
- **No ports here either.** Rootless port forwarding replaces the client's
  address with an internal one, which would leave the record of clients with
  one address for all of them.
- **The limits.** The memory and CPU limits need the cgroup controllers
  delegated to the user, as under rootless Docker. The process limit is set
  explicitly: Podman's default of 4096 would count stunnel's threads.
- **Health.** An OCI image carries no `HEALTHCHECK`, so the script declares
  it. Podman runs it through the user's systemd: `podman healthcheck run
  mtls-egress` runs it once.
- **The log.** It goes to journald, which bounds it by its own limits
  (`SystemMaxUse=` and `RuntimeMaxUse=` in `journald.conf`); only the
  `k8s-file` driver takes a size of its own. The record of clients is
  `podman logs mtls-egress 2>&1 | grep 'accepted connection'`, and after an
  upgrade the old container's lines stay in the journal until journald's
  limits rotate them out. With netavark, aardvark-dns answers the clients
  command's lookups with the container's name alone, without the network's.
- **podman-compose.** podman-compose 1.0.3 does not run `docker-compose.yml`:
  Podman refuses the file's tmpfs options `uid=` and `gid=`, podman-compose
  passes `${VAR:-}` on without filling it in and drops `pids_limit`, and it
  still ends with exit code 0, with no container created. The script is the
  way to run the tunnel under Podman.

## License

[MIT](LICENSE)
