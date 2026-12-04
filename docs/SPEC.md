# mtls-egress — specification

**Round 04** (2026-12-03), refined in implementation steps 1 to 4. Round 01
opened this file from the consumer's order; rounds 02 to 04 answered its
questions and took in the consumer's comments; step 1 set the exact messages
of §7.1 and the way the checks read certificates; step 2 measured the ceiling
(§9); step 3 named the Compose file after what docker-compose 1.25.0 finds,
measured the reach of its log (§10.1) and set the Podman script's input
(§10.3), which the first runs on Podman then corrected; step 4 set the CI
jobs and what they measured (§11.1), the release (§11.2), the changelog and the
README (§11.3, §11.4), and gave the entrypoint its trap (§7.4).
This file is the implementation specification of `v0.1.0`. Rounds between
the maintainer, the consumer and the owner extend it until the owner gives
the go for implementation. Every decision carries its status and its round in
[§14](#14-decision-record): `[O#]` are the owner's decisions, `[D#]` the
maintainer's, and `[P#]` and `[W#]` are questions to the consumer and to the
owner. The file is temporary. After the release, what lasts lives in the
README and in `CHANGELOG.md`, and this file is removed.

## 1. What it is

mtls-egress is a container image, `ghcr.io/janwychowaniak/mtls-egress`, that
runs stunnel in client mode as the one egress tunnel of a machine, shared by
all its containers [O1, O2]. On a container network of its own it offers other
containers a plain HTTP-proxy endpoint. It carries every connection it accepts
over TLS to one upstream HTTPS proxy that requires mutual TLS (the egress
proxy), authenticated with the machine's client certificate. It passes bytes
through: a client's `CONNECT` request and the TLS inside it reach the egress
proxy unchanged.

The tunnel does none of the following:
- parse HTTP, filter, authenticate clients or cache;
- open a port on the host [O4];
- serve more than one upstream or fail over between upstreams;
- carry any real deployment's values. Host names, CAs, certificates and keys
  never come into this repository, and examples use `example.net`,
  `example.org` and certificates generated for the purpose.

## 2. The network model and what clients see

- The operator creates the tunnel's network once, outside any Compose project:
  `docker network create mtls-egress` [O3]. A container that needs egress
  joins it as an additional network. Membership of the network is the list of
  who may use the tunnel, and `docker network inspect mtls-egress` shows it.
  The tunnel joins no other network and knows nothing about its clients.
- Clients reach the tunnel by its container name on one TCP port, by default
  `http://mtls-egress:8443` [D4]. They use it as an ordinary HTTP proxy:
  `HTTPS_PROXY`/`https_proxy`, `HTTP_PROXY`/`http_proxy` for plain `http://`
  targets, and `NO_PROXY`/`no_proxy` for whatever they call directly on their
  other networks.
- The listener is IPv4, on every address of the container (`0.0.0.0`) [D6].
- No recipe publishes a port [O4].

## 3. The upstream connection

The entrypoint generates stunnel's configuration at start, from the
parameters of §4, into `/run/mtls-egress/stunnel.conf`. stunnel does not
expand variables in its configuration file. A configuration it reads from a
file descriptor cannot be reloaded: SIGHUP then fails and the old
configuration stays.

The generated file, shown here with the defaults and example values [D7]:

```ini
; generated at start by mtls-egress-entrypoint from the environment
foreground = yes
syslog = no
; no pid file: a container needs none
pid =
; notice (5) is the lowest level that logs "accepted connection from",
; the operator's only record of clients; fixed, not a parameter
debug = 5

[egress]
client = yes
accept = 0.0.0.0:8443
connect = proxy.example.net:8443
; resolve the upstream's name for every new connection, not once at start
delay = yes
sni = proxy.example.net
checkHost = proxy.example.net
verifyChain = yes
CAfile = /etc/mtls-egress/certs/ca.crt
cert = /etc/mtls-egress/certs/client.crt
key = /etc/mtls-egress/certs/client.key
sslVersionMin = TLSv1.2
```

- **Trust.** The upstream's chain is verified against `CAfile` alone. No
  `CApath` is set, so no system trust store is used [O5]. Test T05 plants the
  foreign CA in the image's system bundles to prove it.
- **The upstream's name.** It is sent as SNI and verified in the upstream's
  certificate (`checkHost`). Both take it from `MTLS_UPSTREAM_HOST`, the same
  value as the connect address [O5]. It must be a DNS name (§7.1): with an IP
  literal no SNI goes out and the name check fails.
- **Resolution.** The name is resolved for every new connection (`delay`).
  Resolved once at start, a changed address would keep every client failing
  until a restart, and a start while DNS is unreachable would delay the
  listener by tens of seconds.
- **TLS version and ciphers.** TLS 1.2 or later. Ciphers are stunnel's and
  OpenSSL's defaults.
- **`TIMEOUTclose`.** It keeps its default. A value of `0` logs `TIMEOUTclose
  exceeded: closing` at error level for every connection, and it gives a
  client that half-closes after its request an empty response.
- **OCSP policy [D8].** The tunnel fetches no OCSP response and no CRL of its
  own [O8]. stunnel asks the upstream for a stapled OCSP response. When none
  comes, which is the case this design assumes, the connection proceeds, and
  stunnel 5.82 logs the missing response at information level, below error
  level (stunnel 5.72 to 5.75 log it at error level). What stunnel does with a
  stapled response that does come is its default behaviour and is not tested
  here. The README states this policy.
- **Logging.** Each connection writes about four lines at notice level. Only
  the line of O7 is pinned, in this form:

  ```
  2026.12.02 21:10:28 LOG5[3]: Service [egress] accepted connection from 172.18.0.5:41234
  ```

## 4. Parameters

The image's environment variables [D4]:

| Variable | Default | Meaning |
|---|---|---|
| `MTLS_UPSTREAM_HOST` | required | The egress proxy's DNS name: where the tunnel connects, its SNI, and the name its certificate must carry |
| `MTLS_UPSTREAM_PORT` | required | The egress proxy's port |
| `MTLS_LISTEN_PORT` | `8443` | The port clients use |
| `MTLS_SERVICE_NAME` | `egress` | stunnel's service name, shown in every connection line; letters, digits, `.`, `_`, `-`, at most 32 |
| `MTLS_CLIENT_CERT` | `client.crt` | File name of the client certificate in the mounted directory |
| `MTLS_CLIENT_KEY` | `client.key` | File name of the client key |
| `MTLS_CA_FILE` | `ca.crt` | File name of the CA file that verifies the egress proxy |
| `MTLS_CERT_WARN_DAYS` | `30` | The warning window before a certificate expires, in days |
| `MTLS_CERT_WARN_INTERVAL` | `86400` | Seconds between two warnings inside the window |

File names are plain names, without `/`. stunnel's debug level is not a
parameter (§3).

## 5. Certificates, key and the process identity

- **The mounted directory.** The operator mounts one directory read-only at
  `/etc/mtls-egress/certs` [D5]. It is a directory, not single files: a
  single-file bind mount pins the file's inode, so a file replaced on the host
  stays invisible in the container until the container is recreated. With a
  directory, replacing the files and reloading (§6) puts the new certificate
  into new connections.
- **Formats.**
  - All files are PEM.
  - The client certificate file holds the leaf first and may carry
    intermediates after it, which stunnel sends to the upstream.
  - The key is unencrypted (PKCS#8, PKCS#1 or SEC1). An encrypted key fails
    the start (§7.1), since nobody is there to type its passphrase.
  - The CA file holds one or more certificates.
- **The process identity.** The process runs as UID 65532 and GID 65532, user
  and group `mtls-egress` in the image, on every runtime [D3]. The number lies
  outside the ranges that real accounts use: local users from 1000, classic
  LDAP from 10000, SSSD from 200000. Debian reserves 65000 to 65533.
- **Key modes.** The key need not be readable to all. It can have mode 0400
  and be owned by UID 65532, or have mode 0440 or 0640 with group 65532. On
  the host, `getent passwd 65532` and `getent group 65532` must return
  nothing, or that account could read the key.
- **Rootless runtimes.** They map UIDs differently: §10.2 for Docker, §10.3
  for Podman.

## 6. Rotation

`mtls-egress-reload` [D14] is run as `docker exec <name> mtls-egress-reload`
once the files in the mounted directory have been replaced:

1. It runs the file checks of §7.1 (codes 13–19) on the files as they are now.
2. If a check fails, it prints that check's message, exits with its code and
   sends no signal. stunnel keeps the configuration it has, and open
   connections stay up.
3. If all checks pass, it sends SIGHUP to stunnel (process 1) and prints a
   `reload sent` line with the new certificate's subject and expiry, in the
   format of §7.2.

stunnel then reloads. New connections use the new certificate, open ones stay
up, and stunnel's own lines in the container log report the reload. After a
refused reload the files on disk are the new ones: the healthcheck and the
next start judge those, while the running stunnel still uses the old ones.

## 7. Startup, health and diagnostics

### 7.1 Startup checks

Before stunnel starts, the entrypoint checks its inputs in this order. At the
first failure it prints one line to standard error and exits with that check's
code [D9]:

| Code | Failure | Message, after `mtls-egress error: ` |
|---|---|---|
| 10 | a required parameter is missing or empty | `<VAR> is not set`, for `MTLS_UPSTREAM_HOST` and `MTLS_UPSTREAM_PORT` |
| 11 | a parameter has an invalid value | `<VAR> is not a port number (1-65535): <value>`, for either port, a leading zero included; `MTLS_SERVICE_NAME may hold only letters, digits, ".", "_" and "-", at most 32: <value>`; `<VAR> must be a plain file name: <value>`, for the three file names; `MTLS_CERT_WARN_DAYS is not a whole number of days: <value>`; `MTLS_CERT_WARN_INTERVAL is not a whole number of seconds above 0: <value>` |
| 12 | the upstream host is not a DNS name | `MTLS_UPSTREAM_HOST is not a DNS name: <value>` |
| 13 | the CA file is missing or unreadable | `CA file <path> cannot be read by uid <uid> gid <gid> <why>` |
| 14 | OpenSSL reads no certificate in the CA file, or cannot read one of them; or the file holds no plain CERTIFICATE block | `CA file <path> does not parse as a PEM certificate`; `CA file <path> holds no plain CERTIFICATE block (stunnel does not load a TRUSTED CERTIFICATE alone)` |
| 15 | the client certificate is missing, unreadable or does not parse | `client certificate <path> cannot be read by uid <uid> gid <gid> <why>`; `client certificate <path> does not parse as a PEM certificate` |
| 16 | the client certificate has expired or is not valid yet | `client certificate "<subject>" expired on <not after>`; `client certificate "<subject>" is not valid before <not before>` |
| 17 | the process cannot read the key | `client key <path> cannot be read by uid <uid> gid <gid> <why>` |
| 18 | the key is not an unencrypted private key | `client key <path> does not parse as an unencrypted private key` |
| 19 | the key does not match the certificate | `client key <path> does not match the client certificate "<subject>"` |
| 20 | `/run/mtls-egress` cannot be written | `cannot write /run/mtls-egress: with a read-only root, mount a tmpfs there` |

In these messages:
- `<path>` is the file's path in the container, such as
  `/etc/mtls-egress/certs/ca.crt`;
- `<uid>` and `<gid>` are the process's own, 65532 and 65532;
- `<why>` is `(no such file)`, `(owner 0:0, mode 0600)` with the file's owner
  and mode, or `(directory /etc/mtls-egress/certs cannot be searched)`;
- dates have the form `2026-11-30T12:00:00Z`, and subjects are in RFC 2253
  form, with `"` and `\` escaped by `\`.

A DNS name is made of labels of letters, digits and `-`, 1 to 63 long, not
starting or ending with `-`, at most 253 in all, with a last label that is
not all digits. IP literals, `_` and a trailing dot fail.

The checks read certificates as OpenSSL reads them, not with a parser of
their own, so they accept what stunnel accepts: CRLF line endings, text around
the blocks, several certificates in one file. The CA file must also hold at
least one plain `CERTIFICATE` block. stunnel reads it a second time as the
list of CA names, which takes no `TRUSTED CERTIFICATE`, so with such a block
alone it does not start.

Where the check and stunnel could differ, the check is the one that refuses.
A CA file with a broken block among good ones is the measured case: stunnel
starts with it and then fails every connection, while the check refuses it
with code 14. T19 pins this agreement for every form of a CA file.

Under a restart policy every attempt prints the same line. Codes 10–12 concern
parameters, codes 13–19 files and code 20 the writable place. The reload
command uses the codes of the files.

These checks exist because stunnel alone fails unclearly:
- it reports `Configuration successful` with an expired client certificate and
  then fails every connection;
- a key it cannot read gives a restart loop with nothing clearer than
  OpenSSL's message;
- `update-ca-certificates` skips a file that is not a certificate with only a
  warning, so a check of the trust store at build time would let a broken CA
  file through.

### 7.2 The image's own log lines

The image's scripts write their lines in stunnel's timestamp format and in UTC;
the image carries no time zone data [D10]. Error lines (§7.1) go to standard
error, all others to standard output.

The start line is printed once, when the checks pass, right before stunnel
starts:

```
2026.12.02 21:10:28 mtls-egress started version=0.1.0 stunnel=5.82 openssl=3.5.10 upstream=proxy.example.net:8443 listen=8443 service=egress cert_subject="CN=client1.example.org" cert_not_after=2027-03-01T12:00:00Z cert_days_left=89 ca_subject="CN=Example Egress CA" ca_not_after=2031-01-01T00:00:00Z ca_sha256=3F:A1:…:9C ca_count=1
```

- Subjects are in RFC 2253 form, quoted, with `"` and `\` escaped by `\`.
- `ca_*` describe the first certificate of the CA file, and `ca_count` says
  how many certificates it holds.
- Days left are rounded down.
- `openssl` is the version of the library stunnel runs with.

### 7.3 Health

`mtls-egress-health` [D12] is the healthcheck of the image and of the
recipes. The recipes declare it again, because Podman builds OCI images by
default and those drop `HEALTHCHECK`. They call the script rather than a
command line with variables, because Compose interpolates a `$VAR` in the
healthcheck when it reads the file, from the host's environment and `.env`,
not from the container's. A variable set there replaces the container's value
without a word. An unset one becomes empty: docker-compose 1.x warns about it
on `up`, but not on `config` or on commands such as `ps`, `start` and
`restart`.

It checks three things without opening any connection through the tunnel:
- A TCP socket listens on the listen port, read from `/proc/net/tcp`. Any
  connection to the listener would make stunnel open a full mutual-TLS session
  to the upstream and log a line of the clients' record.
- The client certificate is valid now.
- The three files are readable by the process.

It exits 0 when healthy, and 1 with one line naming the failed check, which
the runtime keeps in its health log. Timing: interval 30 s, timeout 5 s,
retries 3, start period 10 s.

It says nothing about the upstream, the path to it or saturation, and the
README says so. The upstream is the diagnostics command's job (§7.5). (A
healthcheck of `pgrep stunnel` passes as long as the container lives, since
stunnel is its first process. It stays healthy with the upstream refusing
connections, with DNS down and with the client certificate expired.)

### 7.4 Expiry warning

The warning covers the client certificate and every certificate of the CA
file [D11]. While one of them expires within `MTLS_CERT_WARN_DAYS` days, a
warning line appears at start, right after the start line, and then once every
`MTLS_CERT_WARN_INTERVAL` seconds:

```
2026.12.02 21:10:28 mtls-egress warning certificate=client subject="CN=client1.example.org" not_after=2026-12-14T12:00:00Z days_left=12 window_days=30
```

- For a certificate of the CA file the line says `certificate=ca`. A CA
  certificate that has already expired shows a negative `days_left`; it never
  stops the start, since a CA file may keep an old CA on purpose.
- The loop reads the files from disk each time, as the checks read them
  (§7.1), so it follows a rotation.
- The entrypoint starts the loop in the background and then execs stunnel
  [D13]. stunnel is therefore process 1: it receives SIGHUP directly, and it
  reaps the loop and any orphan. The image has no init process. Test T10
  proves that no zombie accumulates.
- Until it execs stunnel, the entrypoint's shell is process 1, which ignores a
  signal it has no handler for, so a stop during the checks would wait for the
  runtime's timeout and end with SIGKILL. The entrypoint therefore traps
  SIGTERM and SIGINT and exits 0, as stunnel does on them; exec gives stunnel
  the default handlers back. Test T21 pins it [D13].

### 7.5 Diagnostics

`mtls-egress-diag [--tunnel HOST:PORT] https://TARGET[:PORT][/PATH]` [D15] runs
on demand:
- with `docker exec` or `podman exec` in the tunnel's container;
- or as a one-off container on the tunnel's network, with the same mounted
  directory and parameters and `--tunnel mtls-egress:8443`, when the tunnel's
  container itself is down. Given arguments, the image's entrypoint runs them
  instead of the tunnel, so the command is the one-off container's arguments.

The tunnel defaults to `127.0.0.1:$MTLS_LISTEN_PORT`. The command sends
nothing periodically: each run opens a few connections, once [O8].

It prints one line per stage that runs:

| Stage | What it checks | Line on success | Exit on failure |
|---|---|---|---|
| 1 | the tunnel accepts a TCP connection | `[1/5] tunnel 127.0.0.1:8443 accepts connections` | 21 |
| 2 | the tunnel's own leg, probed directly: mutual TLS to the upstream with the mounted files, name and CA verified, client certificate accepted | `[2/5] upstream proxy.example.net:8443: TLSv1.3, certificate "CN=proxy.example.net" issued by "CN=Example Egress CA", client certificate accepted` | 22 |
| 3 | `CONNECT` for the target through the tunnel, with the proxy's status line verbatim | `[3/5] CONNECT example.org:443: HTTP/1.1 200 Connection established` | 23 when the proxy refuses (its status line is shown), 24 when it does not answer |
| 4 | the certificate the target presents, without requiring trust in it | `[4/5] example.org presents "CN=example.org" issued by "CN=Example Inspection CA" (not verified)` | 25 |
| 5 | the target's HTTP status | `[5/5] GET https://example.org/: HTTP 200` | 26 when no HTTP answer comes |

- **Order.** Stages 1 and 2 are independent: stage 2 runs even when stage 1
  has failed, since it needs no tunnel. Stages 3–5 run only when 1 and 2 have
  passed, each after the one before it. With the tunnel down, a run therefore
  still says whether the upstream leg works with the mounted files.
- **Exit codes.** The code of the first stage that failed; 0 when every stage
  ran (any HTTP status at stage 5 counts); 2 on a usage error. The README
  documents all of them, and its recipe for a tunnel that is down is the
  one-off container.
- **The files first.** Stage 2 starts with the file checks of §7.1. A failing
  one ends the stage with its message and code 22.
- **Why stage 2 is probed directly.** From a client's side, a name mismatch or
  a foreign CA shows only as a reset right after the connection is accepted.
- **TLS 1.3.** Stage 2 detects a refused client certificate under TLS 1.3 as
  well, where the refusal arrives after the handshake. The probe therefore
  listens three seconds after the handshake for the upstream's alert, and
  only then takes the certificate as accepted.
- **Stage 3.** It tells a refusal by the proxy's access list (23) apart from a
  failure (24).
- **In the record of clients.** The command's own connections through the
  tunnel (stages 1 and 3–5) appear in the record: from `127.0.0.1` when it
  runs with `exec`, and from the one-off container's address with `--tunnel`.
  The README says so, and the clients command marks the first (§7.6).
- **Tools.** busybox's `nc` for stage 1 and openssl for stage 2. Stages 3–5
  are one request with curl (D2).
- **Failures.** A stage that fails prints `[N/5] <what>: failed: <reason>`,
  with the reason as nc, openssl or curl give it. For instance:
  - `[1/5] tunnel mtls-egress:8443: failed: bad address 'mtls-egress'`;
  - `[2/5] upstream proxy.example.net:8443: failed: hostname mismatch`;
  - `[2/5] upstream proxy.example.net:8443: failed: tlsv1 alert unknown ca`.

  A refusal at stage 3 prints `refused:` and the status line instead.
- **Usage errors.** They print
  `usage: mtls-egress-diag [--tunnel HOST:PORT] https://TARGET[:PORT][/PATH]`
  on standard error.

### 7.6 The record of clients

stunnel logs to standard error, so the record is
`docker logs <name> 2>&1 | grep 'accepted connection'`.

`mtls-egress-clients` [D16] reads such lines on standard input and prints one
line per client address: the count, the first and last time seen, and the name
the network's DNS gives for the address now:

```
$ docker logs mtls-egress 2>&1 | docker exec -i mtls-egress mtls-egress-clients
127.0.0.1 3 2026.12.02 09:14:02 2026.12.02 09:14:03 (diagnostics)
172.18.0.5 1234 2026.12.01 08:00:12 2026.12.02 21:10:28 app1.mtls-egress
```

The name is the address's holder today, not necessarily the container that was
logged. `127.0.0.1` is always the tunnel's own container, that is, the
diagnostics command run with `exec` (§7.5), and the command marks it
`(diagnostics)` instead of a name. Docker's embedded DNS answers reverse
lookups for container addresses with `<container>.<network>`. Under Podman 4.9.3
with netavark, aardvark-dns answers them too, with the container's name alone:
measured here and pinned by the rootless-podman job. The README states both.

The lines come sorted by address, and an address the DNS gives no name for
shows `-`. Docker's embedded DNS passes a lookup it cannot answer on to the
host's resolver, so on a host whose resolver names private addresses, as AWS's
does (`ip-172-18-0-6.ec2.internal`, measured on a hosted runner), an address
that no container holds shows that name; the README says so. Run on a terminal, with no record on standard input, the command
prints its usage and exits 2.

## 8. Hardening and the image's contents

- **Identity.** The process runs as 65532:65532, never as root, on every
  runtime (§5).
- **Filesystem.** The root filesystem is read-only. The only writable place is
  a tmpfs at `/run/mtls-egress`, 1 MiB, writable by 65532, which holds
  `stunnel.conf`. There is no pid file, and logs go only to standard output
  and standard error [O6], so nothing else is written.
- **Privileges.** All capabilities are dropped, and `no-new-privileges` is
  set.
- **Base.** Alpine 3.24, pinned by digest, supported until 2028-06-01 [D2]. Its
  x86_64 packages target the x86-64 baseline (v1), which the CI baseline job
  proves (§11.1). It ships stunnel 5.82 with OpenSSL 3.5.
- **Packages.** On top of the base: `stunnel`; `openssl`, the command and its
  libraries, for the checks, the reload and diagnostics stage 2; `curl`, for
  diagnostics stages 3–5. Package versions are not pinned within the branch:
  the build log and `CHANGELOG.md` record them for each release. The README
  lists the installed packages.
- **Scripts.** `/usr/local/bin/mtls-egress-entrypoint`, `-health`, `-reload`,
  `-diag` and `-clients`, in POSIX sh.
- **Build.** The Dockerfile builds with BuildKit and with the classic builder
  (`DOCKER_BUILDKIT=0`), and CI uses the classic one. A `.dockerignore` keeps
  keys and local `.env` files out of the build context. `VERSION` is copied
  into the image, and the start line reads it from there. The build takes
  `--build-arg VERSION="$(cat VERSION)"` and fails without it or with another
  value, so the label and the start line carry the same version. `REVISION`,
  the commit, is optional:

  ```
  DOCKER_BUILDKIT=0 docker build --build-arg VERSION="$(cat VERSION)" \
    --build-arg REVISION="$(git rev-parse HEAD)" -t mtls-egress:dev .
  ```

## 9. The concurrency ceiling

stunnel serves each connection in a thread of its own. It derives the number
of clients it accepts from the limit on open files: 125/256 of it, which is
500 at the common default of 1024 and 1000 at 2048. It refuses the next
connection at once and logs `Connection rejected: too many clients (>=1000)`
at warning level. The real ceiling is the lowest of three limits:
- open files;
- processes and threads;
- memory: about 137 KiB per open connection, measured on this image.

A memory limit below what the ceiling needs lets the out-of-memory killer take
everyone's egress down at once. The recipes therefore set all three limits
together [D17], to the values step 2 measured:

| Limit | Value | What it gives |
|---|---|---|
| open files (`nofile`, soft = hard) | 2048 | stunnel's own limit: 1000 clients |
| processes and threads (`pids`) | 1200 | 1000 connection threads and stunnel's own, 1007 at full load, with room for the checks run inside the container |
| memory | 256 MiB | 1000 open connections take 137 MiB, and 139 MiB at the peak with a 64 KiB response on each; the limit leaves almost half of itself free |
| CPU | 1.0 | |

The ceiling is therefore 1000 concurrent connections, and nothing is killed
beyond it. T14 holds 1000 connections, each carrying a request, and checks
three things: the next connection is refused, nothing is killed, and memory
peaks below three quarters of the limit. The README states the ceiling.

## 10. Run recipes

### 10.1 Docker with Compose

`docker-compose.yml`, in format 2.4, is the way the README starts the service
on Docker [D19]. The name is one that docker-compose 1.25.0 finds without
`-f`: it looks for `docker-compose.yml` and `docker-compose.yaml` only, not
for `compose.yaml`. All three tools also find the override file
`docker-compose.override.yml` next to it. A deployment's values come from
`.env`, or from that override file, and never come into this repository:
`.gitignore` lists both, and a `certs/` directory next to the file.
`.env.example` shows synthetic values without quotes or inline comments,
because docker-compose 1.25.0 reads `.env` literally: everything after the
first `=` is the value.

The file declares:
- the external network [O3], named by `MTLS_NETWORK` (default `mtls-egress`);
- `container_name` from `MTLS_CONTAINER_NAME` (default `mtls-egress`);
- no `ports:`;
- the image `ghcr.io/janwychowaniak/mtls-egress`, with its tag from
  `MTLS_IMAGE_TAG` (default the release's version);
- the directory from `MTLS_CERT_DIR`, mounted read-only at
  `/etc/mtls-egress/certs`. It is required: `${MTLS_CERT_DIR:?…}` stops each
  tool with a message when it is not set;
- the parameters of §4, passed through as `${VAR:-}`. An empty value takes the
  image's default, and the image's own checks judge the values (§7.1);
- `read_only`, the tmpfs of §8, `cap_drop: [ALL]` and
  `security_opt: [no-new-privileges:true]`;
- the limits of §9: `ulimits.nofile`, `pids_limit`, `mem_limit` and `cpus`;
- the healthcheck of §7.3, as `["CMD", "/usr/local/bin/mtls-egress-health"]`;
- `restart: unless-stopped`;
- the `json-file` log driver with `max-size: 10m` and `max-file: 5` [D18].
  Measured on this image, each connection leaves four lines there, 633 bytes
  with the default service name. The five files hold 40 to 50 MiB, so the
  record of clients reaches back about 66 000 to 83 000 connections, which
  the README states.

It runs with docker-compose 1.25.0 and 1.29.2 and with the `docker compose`
plugin, on Engine 26 to 29, with the settings the README gives per Engine
range:

| Engine | docker-compose 1.25.0 | docker-compose 1.29.2 | `docker compose` plugin |
|---|---|---|---|
| 26 | nothing needed | not measured | nothing needed |
| 29 | `COMPOSE_API_VERSION=1.44` | `COMPOSE_API_VERSION=1.44` | nothing needed |

The consumer measured the Engine 26 row in P1 (`query-13`), with a probe that
runs `up`, a change and a second `up` that recreates the container, with and
without `COMPOSE_API_VERSION=1.44` in `.env`: on Engine 26.1.3 (API 1.45),
docker-compose 1.25.0 recreates the container both ways; on Engine 28.2.2 (API
1.50), docker-compose 1.29.2 fails with `KeyError: 'ContainerConfig'` without
the setting and recreates the container with it. No Engine 26 machine at hand
has docker-compose 1.29.2, so that cell stays "not measured". The Engine 29 row
is measured here (T18), with a control: without the setting, Engine 29 refuses
docker-compose 1.25.0, and docker-compose 1.29.2 fails to recreate the
container. So 1.25.0 needs the setting only where the engine refuses API 1.35,
and 1.29.2 wherever the engine's API is above 1.44; the setting holds for both
on every engine measured. It goes into `.env` or the environment, and
docker-compose 1.x reads it from both.

The two traps behind this table:
- docker-compose 1.25.0 asks for API 1.35 with a 2.4 file, which Engine 26
  accepts and Engine 29 refuses.
- With docker-compose 1.x on Engine 25 or later, recreating an existing
  container fails with `KeyError: 'ContainerConfig'` when the negotiated API is
  above 1.44. When that happens, the fallback is `down`, then `up`.

The plugin's warning that `version` is obsolete is expected. Relative paths in
`docker run -v ./x:…` need Docker CLI 23 or later. The README states the
minimum versions that hold.

### 10.2 Rootless Docker

The same file runs under rootless Docker (Engine 29, `docker compose` plugin).
What differs [D20]:
- **UIDs.** Container UID 65532 is a subordinate UID on the host, and there is
  no `keep-id`. The key keeps the host user as its owner and gets the group
  that container GID 65532 maps to, with mode 0440. The group is set from
  inside the engine's user namespace, with a one-off container in which root
  is the host user:

  ```
  docker run --rm --user 0 -v "$PWD/certs:/c" --entrypoint chgrp \
    ghcr.io/janwychowaniak/mtls-egress:0.1.0 65532 /c/client.key
  chmod 0440 certs/client.key
  ```

  The host user can still read the key, and no other account can.
- **Limits.** Memory and CPU limits need the cgroup controllers delegated to
  the user's Docker service, through a `Delegate=` drop-in for
  `user@.service`, which takes an administrator. A user checks without one
  which controllers are delegated:
  `cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers`.
  Measured in the CI rootless-docker job, with rootless Docker 28.0.4: with
  `cpu memory pids` delegated, the limits of §9 apply as under rootful Docker;
  with only `memory pids`, Docker refuses the file's `cpus` (`NanoCPUs can not
  be set, as your kernel does not support CPU CFS scheduler or the cgroup is not
  mounted`), and the tunnel does not start. An override file with `cpus: 0`
  takes the CPU limit away, and the tunnel then starts with the other limits.
  The README states both, and the job pins them.
- **Reboots.** The daemon is a systemd user service, so surviving a reboot
  needs lingering enabled for the user (`loginctl enable-linger`).
- **Network and image store.** Traffic leaves through a user-mode network
  stack. On fresh installs of Engine 29 the image store is containerd's, which
  changes the digest a host sees after `docker load` (§11.2).

### 10.3 Rootless Podman

`podman/mtls-egress-podman.sh` [D21] does all of the setup. It reads the
variables of §10.1 from `.env` in the current directory, or from the file
given as its one argument, the way docker-compose 1.25.0 reads `.env`: a
name with whitespace in it, `export NAME=` among them, stops it, as it stops
1.25.0. It takes only the `MTLS_*` names. A variable set in the environment
wins, as under Compose, and a relative `MTLS_CERT_DIR` starts at the file's
directory. It runs as the user who owns the tunnel and refuses root.

Before it touches the running tunnel:
- it checks that `MTLS_CERT_DIR`, `MTLS_UPSTREAM_HOST` and
  `MTLS_UPSTREAM_PORT` are set and that the directory exists. The image's own
  checks judge the values;
- it checks lingering (`loginctl show-user "$USER" --property=Linger`) and
  enables it only when it is off. When the user has no right to enable it,
  the script says so and stops, rather than leave a unit that would not come
  back after a reboot;
- it reaches the user's systemd, with `XDG_RUNTIME_DIR` set to
  `/run/user/<uid>` when the environment has none, as under `sudo -u` or `su`;
- it makes sure the image is present: `podman image exists`, and otherwise
  `podman pull`. When the image cannot be had, because the tag is mistyped or
  the archive has not been loaded on a host without a registry, the script
  says so and stops;
- it creates the network if it is missing, and stops when the network
  resolves no container names (netavark needs aardvark-dns, CNI the dnsname
  plugin), since clients resolve the tunnel by name.

Then:
- it stops the unit if it runs, so that the unit's container goes with it;
- it creates the container with `podman create --replace` and the flags below;
- it writes a systemd user unit from it with
  `podman generate systemd --new --name` (quadlets start at Podman 4.4),
  reloads systemd, and enables and starts the unit.

Running it again is safe, and it is the upgrade path: with a new image tag it
recreates the container, regenerates the unit and starts it. The order
matters. The generated unit restarts its container only after a failure
(`Restart=on-failure`): a container that crashes, or that a stop has to kill,
comes back from the unit's file, and one that stops cleanly leaves the unit
stopped. Replacing the container under a running unit would therefore either
bring the old image back or leave the tunnel down; stopping the unit first
rules both out. The script keeps the old unit file aside until the new unit
has started, that is, until it is active and the same container still runs
10 seconds later. When a step after the stop fails, it puts the old file
back, reloads systemd, clears the unit's failed state, since the new unit's
restarts may have used up systemd's start limit, starts the old unit on the
old image, which is still in local storage, and says so; an old unit that was
stopped stays stopped. A first run that fails removes its new unit,
so that nothing is left to start at boot. Under journald the old container's
record of clients stays in the journal after the container is gone, until
journald's limits rotate it out.

The flags:
- `--network mtls-egress --name mtls-egress`, and no `-p`;
- `--userns=keep-id:uid=65532,gid=65532`: the host user becomes 65532 in the
  container, so the key stays the user's own file at mode 0400;
- `--read-only --read-only-tmpfs=false`, plus the tmpfs of §8 as
  `--tmpfs /run/mtls-egress:size=1m,mode=0700,U`. Without
  `--read-only-tmpfs=false`, Podman adds writable tmpfs mounts on `/run`,
  `/tmp` and `/var/tmp`. Podman refuses the tmpfs options `uid=` and `gid=`
  that Docker takes, and without them the tmpfs belongs to the container's
  root, so that 65532 cannot write it. `U` gives it to the container's user:
  measured on Podman 4.9.3; 4.3.1 accepts the option, and K6 shows its effect
  there;
- `--cap-drop=all --security-opt=no-new-privileges`;
- the limits of §9: `--ulimit nofile=2048:2048 --pids-limit 1200 --memory
  256m --cpus 1.0`, with the cgroup controllers delegated to the user.
  Podman's default of 4096 processes would otherwise count stunnel's
  per-connection threads;
- the healthcheck of §7.3 through `--health-cmd /usr/local/bin/mtls-egress-health`
  and the timing flags. Podman runs healthchecks through systemd timers, which
  need the user's systemd session;
- the log driver: journald where systemd runs, bounded by journald's own
  limits (`SystemMaxUse=`, `RuntimeMaxUse=`). Only `k8s-file` takes a size for
  rotation. The README says how the log is bounded.

Constraints the README states:
- A network belongs to one user and one engine. Clients run in the same
  user's Podman and join the network, and a Docker container cannot join a
  Podman network. On a machine whose clients run in Docker, the tunnel runs in
  that Docker (§10.1).
- Rootless port forwarding replaces the client's address with an internal
  one. This is another reason for O4.
- podman-compose 1.0.3 does not run `docker-compose.yml`. Podman refuses the
  file's tmpfs options `uid=` and `gid=`; podman-compose passes `${VAR:-}` on
  without filling it in and drops `pids_limit`; and it ends with exit code 0
  although no container was created. Measured here on Podman 4.9.3, and pinned
  by the rootless-podman job.

## 11. CI, release, changelog and README

### 11.1 CI: `.github/workflows/ci.yml`, on every push and pull request

Every job runs on `ubuntu-24.04`. Every action is pinned to a commit SHA with
its version in a comment, and checkout runs with `persist-credentials: false`
wherever no later step needs the token [D22]. The jobs:
- **lint:** shellcheck 0.9 on the scripts, as POSIX sh and given together so
  that it follows what they source; actionlint on the workflows, with
  shellcheck on their `run` blocks; and hadolint on every Dockerfile, with
  `.hadolint.yaml` leaving package versions unpinned (§8). actionlint and
  hadolint run as images pinned by digest;
- **test:** the classic build (`DOCKER_BUILDKIT=0`), then the tests of §12
  against it;
- **baseline:** the image's binaries under QEMU user mode, with an x86-64 v1
  CPU model and the image's own root as the library prefix, in three layers:
  - every ELF executable in the image starts. The list is computed from the
    image's root, so a new package's programs join it without an edit. Only a
    death by a signal, such as SIGILL, fails; an ordinary exit code passes;
  - each busybox applet that the scripts use runs once, directly, on test
    input;
  - the image does what a tunnel does:
    - stunnel itself carries a request to the fake upstream, which runs
      natively;
    - `openssl s_client` completes handshakes with the client certificate
      against the fake upstream, in TLS 1.2 and TLS 1.3;
    - curl reaches the target through the emulated stunnel;
    - the openssl commands of the startup checks run on the test files.

  A start alone would reach little of libssl and libcrypto, hence the third
  layer. A control binary that uses POPCNT must stop with SIGILL. Each binary
  runs directly because a child of an emulated shell runs natively, so
  emulating a script proves nothing about the programs it starts. The image's
  own root keeps the host's libraries from mixing in. A hosted runner's own
  CPU can show none of this.

  The checks live in `tests/test_baseline.py`, skipped unless
  `MTLS_EGRESS_BASELINE=1`, with a helper image (`tests/baseline/`, built as
  `mtls-egress-test-baseline:<run>`) that holds Ubuntu 24.04's QEMU 8.2 and the
  controls. QEMU 8.2 has no x86-64-v1 model, so the model is `qemu64` without
  what it has beyond v1: `qemu64,-sse3,-cx16,-lahf-lm,-svm`. Measured here
  and by the consumer (`query-14`), QEMU refuses on it with SIGILL every
  instruction x86-64-v2 adds but SSE3's x87 FISTTP: SSE3's SIMD instructions,
  SSSE3, SSE4.1, SSE4.2, POPCNT, CMPXCHG16B, and LAHF in 64-bit mode. FISTTP
  is the one gap. Besides POPCNT, controls for CMPXCHG16B, LAHF and SSE3's
  HADDPD prove what the model takes away. Each executes its instruction through
  inline assembly, since a compiler can turn an intrinsic into other
  instructions (a horizontal add of which one lane is read becomes a scalar
  addition), and the helper's build stops when a control's `main` lacks its
  instruction. Each control prints its result on QEMU's `max` model. QEMU ends with 128 plus the signal's number when the program
  dies by a signal, so the codes 129 to 159 are the deaths;
- **rootless-docker** and **rootless-podman:** the recipes of §10.2 and §10.3
  on the runner, as far as a hosted runner allows. The rootless-podman job
  runs the Podman script twice, the second time with another image, and
  checks three things: the running container has the new image, the unit is
  active, and when the container's process is killed under the running unit
  (`podman kill`), the unit brings back the new image, not the old one. A
  removal that stops the container cleanly leaves the unit stopped (§10.3), so
  it proves nothing here. Two failed upgrades follow, and after each the unit
  is active with the image it had:
  - one to a tag that does not exist, which must end with the script's
    message before the unit is touched;
  - one to an image whose container exits at once, which must end with the
    old unit started again.

  The runner's Podman is newer than 4.3 and hides gaps specific to 4.3, which
  the consumer's acceptance covers (K6, K12).

  The rootless-podman checks live in `tests/test_rootless_podman.py`, skipped
  unless `MTLS_EGRESS_PODMAN=1`. The job turns lingering on and sets
  `XDG_RUNTIME_DIR` before Podman first runs, since Podman keeps the runtime
  directory of its first run and refuses another one later; on this machine the
  same checks also ran from lingering off, which the script turned on. The
  module also pins the reverse lookups of §7.6 and podman-compose (§10.3). The
  rootless-docker checks live in `tests/test_rootless_docker.py`, skipped unless
  `MTLS_EGRESS_ROOTLESS_DOCKER=1`; the job installs rootless Docker for the
  runner's user, builds the image in that daemon, and runs the recipe twice:
  with the controllers the runner delegates, `cpu memory pids`, and with only
  memory and pids delegated, where `up` must fail on `cpus` and the override
  file of §10.2 must bring the tunnel up. A `Delegate=` list in a drop-in adds
  to the unit's own, so the drop-in resets it first, and the second pass stops
  when cpu is still delegated;
- **archive:** the release's archive round trip (§11.2) on the image built in
  CI, with no digest on record;
- **gitleaks:** the secret scan already in the repository stays.

### 11.2 Release: `.github/workflows/release.yml`, on every `v*` tag

The workflow is adapted from the sibling `vt-proxy` at `v0.4.0`: its
`release.yml`, `.github/scripts/archive-image.sh` and the header of
`CHANGELOG.md` [D23]. Its steps:
1. **Gate.** Before anything is built or pushed, the tag must be annotated and
   equal to `v` plus the content of `VERSION`, so that a failed gate burns no
   version.
2. **Tests.** The tests of §12 run on the tagged commit.
3. **Build and push.** A classic build from that commit, pushed as
   `ghcr.io/janwychowaniak/mtls-egress:<version>`. No `latest` is pushed.
4. **Step summary.** It records the manifest digest, the configuration digest
   read from the manifest the registry holds, the base digest, and the stunnel
   and OpenSSL versions read from the image.
5. **Archive job.** A separate job, the only one allowed to write to the
   repository:
   - pulls the image by digest and saves it by its full tag into
     `mtls-egress-<version>.tar.gz`, with its `.sha256`;
   - proves that the archive loads into a store without the image as the same
     image;
   - records the digest of the manifest the archive carries, which a
     containerd image store shows after `docker load`;
   - creates the GitHub Release from the annotated tag's message, with both
     files attached, or updates it on a re-run;
   - checks that the release notes equal the tag message.

   A re-run reaches the same end state, and a second tag is never the fix.

The image carries these OCI labels:
- `org.opencontainers.image.version`;
- `.source`, `https://github.com/janwychowaniak/mtls-egress`;
- `.revision`;
- `.licenses`, `MIT`;
- `.base.name`, `docker.io/library/alpine:3.24`;
- `.base.digest`;
- `.title` and `.description`.

The start line prints the same version as the label.

After `docker load`, a host on the overlay2 image store shows the
configuration digest as `.Id`. The containerd image store, the default for
fresh installs of Engine 29, shows the digest of the manifest the archive
carries. The archive job saves the image on the runner's store, which is
overlay2, and there `docker save` writes a manifest of its own over the
uncompressed layers, so that digest is not the registry's (`query-17`).
Measured on Engine 29.10.1's containerd store: after `docker load` of the 0.1.0
file, `.Id` is `sha256:8a670dd5…e336`, the manifest its `index.json` names;
after a pull, the registry digest. The archive job records the file's
manifest digest, `CHANGELOG.md` carries it for each version, and the README
gives the check without Docker and says how to tell which store a host uses:
`docker info` lists `driver-type io.containerd.snapshotter.v1` under
`DriverStatus` on the containerd store.

### 11.3 `CHANGELOG.md`

The header carries the sibling's rules:
- the release notes are the annotated tag messages;
- a tag is never pushed again, not even to fix its message;
- a host compares the digest its store shows after `docker load` (§11.2).

Each version records the registry digest, the configuration digest, the base
digest, the stunnel and OpenSSL versions, and the notes. The owner commits the
values read from the published image by hand after the release. Before the
tag, the entry holds placeholders.

### 11.4 README

- **What the service is and is not:** a byte pass-through, one upstream, no
  port on the host.
- **The network model (§2):** create the network once, let clients join it,
  see who is in it.
- **Quick start, with synthetic values.** It covers:
  - the parameters (§4);
  - the mounted directory and the modes of its files (§5);
  - the packages in the image;
  - the base and its end of support;
  - the minimum versions that hold.
- **For the clients:**
  - `HTTPS_PROXY` and `HTTP_PROXY` in both cases. Some clients read only one
    case, and curl ignores the uppercase `HTTP_PROXY`.
  - `NO_PROXY` for what a client calls directly on its other networks.
    Otherwise those calls leave through the tunnel too.
  - Trusting the egress proxy's inspection CA is the client's business.
  - Python 3.13 and later verify with `VERIFY_X509_STRICT` and reject
    certificates that bend RFC 5280, such as some inspection CAs issue. The
    remedy is on the client's side.
- **Operations:**
  - rotation (§6);
  - the record of clients and how far back it reaches (§7.6, §10.1);
  - what the health states mean and do not cover (§7.3), and what a failed
    startup check looks like under a restart policy (§7.1);
  - diagnostics, stage by stage, with the exit codes (§7.5);
  - the ceiling (§9) and the OCSP policy (§3);
  - upgrading, which starts by reading the old container's record of clients,
    since the log goes away with the container;
  - the Compose traps that concern operators: `.env`, the API setting and the
    `version` warning (§10.1).
- **The rootless sections:** Docker (§10.2) and Podman (§10.3).

## 12. Tests

The tests are written with pytest and drive Docker. They run from the
repository's root, locally and in CI, against an image built as in §8 [D22]:

```
MTLS_EGRESS_TEST_IMAGE=mtls-egress:dev uv run --with pytest --with cryptography pytest -q tests
```

- **The fake upstream.** An image the tests build, `mtls-egress-test-upstream:<run>`,
  on the image's own pinned base. Its parts:
  - stunnel in server mode, the TLS server that requires a client certificate
    from a generated CA;
  - a `CONNECT` proxy in Python behind it, which can also refuse a target
    with 403 or close without an answer;
  - a target that speaks HTTP, HTTPS with a certificate from a separate
    inspection CA, and TLS that closes without an HTTP answer;
  - the clients, among them one that holds many connections at once (T14).

  The target and the clients run in containers of their own. These
  containers get plenty of open files, so that the fake upstream's own
  stunnel is never the limit that T14 meets.

  Switches select the cases below. Certificates are generated per run with
  Python's `cryptography` and never committed. `MTLS_EGRESS_TEST_KEEP=1`
  builds the image as `mtls-egress-test-upstream:keep` and keeps it between
  runs.
- **Pinning.** Among stunnel's messages, only the line of O7 is pinned.
- **Cleanup.** Every container, network and image the tests create carries the
  prefix `mtls-egress-test-` and the run's identifier, and the tests remove
  exactly those, so runs side by side on one daemon leave each other alone.
- **docker-compose 1.x.** docker-compose 1.25.0 and 1.29.2 run from throwaway
  containers built from the `docker-compose` packages of Ubuntu 20.04 and
  22.04, which carry exactly those versions: `tests/compose_v1/`, built as
  `mtls-egress-test-compose:<version>-<run>` on the Ubuntu images pinned by
  digest. The Docker socket and the project directory are mounted at the same
  path as on the host, so that relative paths resolve alike. Nothing is
  installed on the host [D24]. For the file's `image:`, the image under test
  is tagged `ghcr.io/janwychowaniak/mtls-egress:mtls-egress-test-<run>`, and
  the tests remove that tag.

| # | Test |
|---|---|
| T01 | A request through the tunnel succeeds, and the line of O7 carries the client's address. |
| T02 | A connection that opens and closes normally, with a full handshake (a resumed session hides the stapling line), leaves no line at error level or above. |
| T03 | A client that half-closes after its request receives the whole response. |
| T04 | An upstream certificate for another name is refused. |
| T05 | An upstream certificate from a CA outside the CA file is refused, also with that CA planted in the image's system bundles. The same certificate passes when its CA is the CA file. |
| T06 | An upstream that offers only TLS below 1.2 is refused. |
| T07 | Each startup check exits with its code and message (§7.1). |
| T08 | The start line carries every field of §7.2. |
| T09 | An expired client certificate turns the healthcheck red, and the healthcheck leaves no line of O7. |
| T10 | The warning appears inside the window at the configured interval, set to seconds, and no zombie accumulates. |
| T11 | The reload switches new connections to the new certificate while an open connection survives. A bad file is refused, and the running configuration stays. |
| T12 | A changed address behind the upstream's name is followed without a restart. The new address is forced to differ, since a recreated container often gets its old address back. |
| T13 | The key modes of §5 work, and the process runs as 65532:65532. |
| T14 | The ceiling of §9 holds with the recipe's limits. |
| T15 | Each stage and exit code of the diagnostics command, including a run with the tunnel down, where stage 2 still reports the upstream leg. |
| T16 | The hardening of §8: a read-only root, no capabilities, `no_new_privs`, and writes only to the tmpfs. |
| T17 | The clients command counts addresses, resolves them, and marks `127.0.0.1` as the diagnostics. A gone client's address no longer names it, and an address from a documentation range, which no DNS names, shows `-`. |
| T18 | `docker-compose.yml` renders, starts, and is recreated after a change with the `docker compose` plugin and with docker-compose 1.29.2 and 1.25.0, the setting of §10.1 applied, each in an operator's directory with `.env` and `./certs`. The container carries what the file declares, a client on the network reaches it by name, and `down` leaves the network. A control without the setting fails where the engine calls for the setting. The recipes name the version of `VERSION`, and `.env.example` shows every variable the file reads. |
| T19 | The checks agree with stunnel on every form of a CA file: LF, CRLF, several certificates in CRLF, text around the blocks, a plain and a `TRUSTED CERTIFICATE` block, a `TRUSTED CERTIFICATE` alone, no certificate, and a broken block among good ones. The check never accepts a file that stunnel refuses or cannot use. |
| T20 | Files with CRLF line endings: a start with all three files in CRLF, a reload to a CA file in CRLF, the warning for a client certificate in CRLF, and several CA certificates in CRLF, counted and each warned about. |
| T21 | A stop while the entrypoint is still process 1, held there by a CA file of sixty more certificates, ends at once with exit code 0, and stunnel never ran. |

The baseline, rootless Docker, rootless Podman and archive checks are CI jobs
(§11.1). The first three are modules of `tests/`, skipped unless their job sets
its variable, so that the same checks run on any machine that has what they
need.

## 13. Implementation steps

Implementation starts on the owner's go, in these steps [D25]:

1. **The image:** the Dockerfile, the entrypoint with its checks, the start
   line, health, the warning and the reload, plus the fake upstream and tests
   T01–T13, T16, T19 and T20.
2. **Diagnostics and the clients command** (T15, T17), and the ceiling,
   measured and set (T14).
3. **The recipes:** Compose with its README sections (T18), and the rootless
   Docker and rootless Podman recipes, whose tests run in CI.
4. **CI and the rest of the release machinery:** the CI and release
   workflows, the archive script, `CHANGELOG.md` and the complete README. On
   the owner's word comes the push, and CI must be green. The rootless jobs
   report what this machine cannot show: the limits without delegation
   (§10.2), aardvark-dns and reverse lookups (§7.6), and podman-compose
   (§10.3).
5. **The release:**
   - the full tag text is shown to the owner, and the tag follows on the
     owner's word;
   - the release runs, and the owner commits the values read from the
     published image;
   - an anonymous pull of the published image is checked (W1);
   - the consumer accepts the published image and the archive (K1, K8–K10);
   - this file is removed.

Each step ends with a `reply-NN.md`, and the consumer verifies the state handed
over: the tests, the classic build and its own checks.

Local verification [D24]: this machine runs rootful Docker 29.1 with the
`docker compose` plugin 2.40. docker-compose 1.25.0 and 1.29.2 run against it
from throwaway containers (§12), and nothing is installed for them. Rootless
Podman 4.9.3, from the Ubuntu archive as on the hosted runner, is installed
here, and the Podman script runs here through the scenarios of the
rootless-podman job (§11.1). Rootless Docker is shown by CI, as far as a
hosted runner allows. Engine 26 and Podman 4.3 are shown by the consumer's
acceptance (P1, K5, K6).

## 14. Decision record

### The owner's decisions, from the order — agreed, round 01

- **[O1]** Repository `mtls-egress`, public, MIT; image `ghcr.io/janwychowaniak/mtls-egress`.
- **[O2]** stunnel in client mode is the engine.
- **[O3]** The tunnel lives on an external network of its own. Clients join it,
  the tunnel joins no other network, and membership is the access list.
- **[O4]** No recipe publishes a port on the host.
- **[O5]** The upstream is verified against the operator's CA file only. Its
  host name is always verified, from the same parameter as the connect address.
- **[O6]** Logs go to standard output and standard error only. Rotation is the
  runtime's log driver, configured in the recipes.
- **[O7]** The line stunnel logs when it accepts a connection, with the
  client's address, is always logged.
- **[O8]** Diagnostics run on demand. The tunnel sends no periodic traffic of
  its own to the upstream, the healthcheck included.
- **[O9]** The runtimes are Docker Engine 26 and later, rootful and rootless,
  with docker-compose 1.25.0 up to the `docker compose` plugin, and rootless
  Podman from 4.3. The platform is linux/amd64, on x86-64 baseline (v1) CPUs.
- **[O10]** Versions are `vX.Y.Z` git tags and `X.Y.Z` image tags, the first
  is `v0.1.0`, and `1.0.0` follows a verified real deployment. The release
  shape is the sibling's.
- **[O11]** Nothing public happens without the owner's word, and
  implementation starts after the owner's go on this specification.

### The maintainer's decisions — proposed in round 01, agreed in round 02 (no veto)

- **[D1]** This specification lives at `docs/SPEC.md`. It is committed on
  `main` at the end of each round, pushed only on the owner's word, and
  removed after the release.
- **[D2]** The base is Alpine 3.24, pinned by digest, with stunnel, openssl
  and curl on top, their versions recorded per release (§8).
- **[D3]** The process runs as UID and GID 65532 (§5).
- **[D4]** The parameter names and defaults are those of §4.
- **[D5]** One read-only directory at `/etc/mtls-egress/certs` holds PEM
  files. The certificate file may carry intermediates, and the key is
  unencrypted (§5).
- **[D6]** The listener is IPv4 only (§2). A tunnel network with IPv6 enabled
  is out of scope for 0.1.0.
- **[D7]** The generated stunnel configuration is that of §3.
- **[D8]** The OCSP policy is stated in §3.
- **[D9]** The startup checks, their order, codes 10–20 and messages are those
  of §7.1. Invalid values (11), a certificate not yet valid (16), an
  encrypted key (18) and an unwritable `/run/mtls-egress` (20) are additions
  to the order. The checks read certificates as OpenSSL reads them, and the
  CA file needs a plain CERTIFICATE block (code 20 and the exact messages
  added in step 1; the reading amended after comments C12–C14).
- **[D10]** The image's own log lines use stunnel's timestamp format in UTC,
  as key=value lines (§7.2).
- **[D11]** Certificates of the CA file are shown and warned about like the
  client certificate, and never stop the start (§7.2, §7.4).
- **[D12]** The healthcheck's checks, output and timing are those of §7.3.
- **[D13]** stunnel is process 1, and the warning loop is its child. The image
  has no init process. Until it execs stunnel, the entrypoint traps SIGTERM and
  SIGINT and exits 0 (§7.4; the trap added in step 4 on the owner's decision,
  its exit code as stunnel's).
- **[D14]** The reload command is `mtls-egress-reload` (§6).
- **[D15]** The diagnostics command is `mtls-egress-diag`, with its stages,
  lines and codes 21–26, and `--tunnel` for a one-off container. The README
  says that its own connections appear in the record of clients. Stage 2 runs
  even when stage 1 fails, and it starts with the file checks. The image's
  entrypoint runs its arguments instead of the tunnel, which is how the
  one-off container starts the command (§7.5; amended in round 02 after
  comment C2, in round 03 after C5, and in step 1).
- **[D16]** The clients command `mtls-egress-clients` is included, and it marks
  `127.0.0.1` as the diagnostics (§7.6; amended in round 02 after C2).
- **[D17]** The ceiling is 1000 connections: nofile 2048, pids 1200, 256 MiB,
  1 CPU, as step 2 measured them. The measurement raised the memory from
  160 MiB, which left too little room (§9).
- **[D18]** Docker logs through `json-file`, 10 MiB × 5, which reaches back
  about 66 000 to 83 000 connections. Under Podman, journald's own limits
  bound the log (§10; the reach measured in step 3).
- **[D19]** The Compose file `docker-compose.yml`, its variables,
  `.env.example` and the API settings table are those of §10.1 (the name,
  first `compose.yaml`, and the passing of the parameters amended in step 3).
- **[D20]** Under rootless Docker, the key gets its group through a one-off
  container. The README shows a check of delegation that needs no
  administrator (§10.2; amended in round 02 after C3).
- **[D21]** Podman runs through `podman/mtls-egress-podman.sh` and a generated
  user unit. The script is safe to run again and is the upgrade path: it
  makes sure the new image is present, then stops the unit before it replaces
  the container, and it starts the old unit again when a later step fails. It
  stops when it cannot enable lingering. It reads the variables of §10.1, and
  checks them, lingering, the user's systemd, the image and the network before
  it touches the running tunnel. podman-compose is reported after CI (§10.3;
  amended in round 02 after C1, in round 03 after C7, in round 04 after C10,
  in step 3, and after `query-10`: names with whitespace, the tmpfs's `U`, the
  restore's failed state).
- **[D22]** CI runs on `ubuntu-24.04` with SHA-pinned actions and the jobs of
  §11.1. The baseline job starts every binary of the image, runs the busybox
  applets the scripts use and does a tunnel's work under the v1 model; the
  rootless-podman job tests the upgrade path and two failed upgrades. The
  tests use pytest through uv, under the `mtls-egress-test-` prefix. The lint
  job also runs actionlint, and the baseline and rootless jobs run modules of
  `tests/` that their variable switches on (§11.1, §12; amended in round 03
  after C6 and C7, in round 04 after C10 and C11, after `query-10`: the
  container killed rather than removed, in step 4, and after `query-14`: the
  controls in inline assembly, and one for SSE3).
- **[D23]** The release has the `VERSION` file, the workflow adapted from the
  sibling, the labels and the archive of §11.2. The build requires the
  `VERSION` build argument (§8; added in step 1).
- **[D24]** What is verified locally, in CI and only by the consumer is set out
  in §13. docker-compose 1.x runs here from throwaway containers, and rootless
  Podman 4.9.3 runs the Podman script here (§12, §13; amended in round 02 after
  C4, and after `query-10`).
- **[D25]** Implementation follows the steps of §13.

### Questions — answered in round 02

- **[P1]** (the consumer) The consumer measures the API setting for
  docker-compose 1.x on Engine 26 in K5, before the tag. A combination that no
  Engine 26 machine can run stays "not measured", and no CI job installs
  Engine 26 (§10.1). Measured in `query-13`: on Engine 26, docker-compose
  1.25.0 needs nothing, and the setting does no harm; 1.29.2 stays "not
  measured" there, and needs the setting on Engine 28.
- **[W1]** (the owner) The package is public. The owner changes nothing in
  GitHub's settings beforehand: the packages of the earlier projects ended
  public that way. Step 5 checks an anonymous pull right after the release,
  since the consumer pulls without credentials, through a registry proxy. A
  package that turns out private goes back to the owner before the consumer's
  acceptance (§13).
