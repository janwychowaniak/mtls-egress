# mtls-egress

A shared mutual-TLS egress tunnel for containers: stunnel in client mode, on a
container network of its own. Containers that join the network use it as a
plain HTTP proxy, `http://mtls-egress:8443`. The tunnel carries every
connection over TLS, with the machine's client certificate, to one egress
proxy that requires mutual TLS, and passes the bytes through unchanged.

## Quick start (Docker Compose)

The example uses synthetic values: the egress proxy `proxy.example.net:8443`.

1. Create the tunnel's network, once, outside any Compose project. Every
   container that joins it may use the tunnel, and only those:

   ```bash
   docker network create mtls-egress
   ```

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
   its proxy, in both cases, since some clients read only one of them:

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
`docker network inspect mtls-egress` lists who may use it.

## Compose versions

`docker-compose.yml` is in format 2.4 and runs with docker-compose 1.25.0 and
1.29.2 and with the `docker compose` plugin. All three find it, and an
override file `docker-compose.override.yml` next to it, without `-f`.

| Engine | docker-compose 1.25.0 and 1.29.2 | `docker compose` plugin |
|---|---|---|
| 29 | `COMPOSE_API_VERSION=1.44` | nothing needed |

The setting goes into `.env` or into the environment. Without it, on
Engine 29:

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

## The log and the record of clients

stunnel writes one line, at notice level, for each connection it accepts:

```
2026.12.02 21:10:28 LOG5[3]: Service [egress] accepted connection from 172.18.0.5:41234
```

That line is the record of which clients use the tunnel:

```bash
docker logs mtls-egress 2>&1 | grep 'accepted connection'
docker logs mtls-egress 2>&1 | docker exec -i mtls-egress mtls-egress-clients
```

The second command prints one line per client address, with the name the
network's DNS gives the address now.

The log uses Docker's `json-file` driver, kept in five files of 10 MiB, which
hold 40 to 50 MiB. Each connection leaves four lines there, about 630 bytes
with the default service name, so the record reaches back about 66 000 to
83 000 connections. The log goes away with the container, and Compose
recreates the container whenever `.env` or the file changes.

## Upgrading

The log goes away with the old container, so the upgrade starts by keeping
its record of clients:

```bash
docker logs mtls-egress 2>&1 | grep 'accepted connection' >"clients-$(date -u +%Y%m%d).log"
```

Then set `MTLS_IMAGE_TAG` in `.env` to the new version, and run
`docker compose up -d`, which pulls the image and recreates the container.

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
- **The limits.** The memory and CPU limits need those cgroup controllers
  delegated to the user's Docker service, through a `Delegate=` drop-in for
  `user@.service`, which takes an administrator. A user sees without one which
  controllers are delegated:

  ```bash
  cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers
  ```

- **Reboots.** The daemon is a systemd user service, so it comes back after a
  reboot only with lingering enabled for the user: `loginctl enable-linger`.
- **The network and the image store.** Traffic leaves through a user-mode
  network stack. On fresh installs of Engine 29 the image store is
  containerd's, which changes the digest a host shows after `docker load`.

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
  limits rotate them out.
