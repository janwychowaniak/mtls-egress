# Changelog

The release notes are the annotated tag messages. This file carries the same
notes where they can be read without git, together with what each version was
published as: the registry digest, the configuration digest, the digest of its
base, and the stunnel and OpenSSL it runs. Corrections to them go here as
errata.

**A tag is never pushed again, not even to fix its message.** Pushing it runs
the release again and can publish the same version under a different digest,
which breaks the one property a pinned deployment stands on. A wrong line in a
tag message is corrected here instead, as an erratum that says what the tag
claims and what is true.

A host compares the digest its image store shows after `docker load` of a
release file. On Docker's `overlay2` image store, `docker image inspect` shows
the configuration digest as the image's Id, which the archive carries byte for
byte. On the containerd image store, the default of fresh installs of Engine 29,
it shows the digest of the manifest the archive carries, which need not be the
registry's, so each version records it as well. The README says how to tell the
two stores apart.

## 0.1.0 — 2026-12-04

`ghcr.io/janwychowaniak/mtls-egress@sha256:8e8cb147535ceaea92cefd698ba6a6263afe1651eba647afec35200a1ecb1461`

Configuration digest
`sha256:491a0ea083d7a62147c0b1306826829ebab484799478fb44eb61c6bf937cfc09`, which
is the image's Id on Docker's `overlay2` image store, after a pull and after
`docker load` of the release file alike. On the containerd image store the Id is
the registry digest after a pull, and after `docker load` of the release file
`sha256:8a670dd5083680feaed412d58c66c2da6d9531bee49b2f323a1970041565e336`, the
file's own manifest. Base
`docker.io/library/alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf`.
stunnel 5.82, OpenSSL 3.5.10.

The first release: a shared mutual-TLS egress tunnel for containers, stunnel in
client mode on a network of its own.

- The image runs as UID and GID 65532, and the recipes give it a read-only
  root, no capabilities and `no-new-privileges`. It verifies the egress proxy
  against the mounted CA file only, and its name always.
- It is built on Alpine 3.24, whose packages target x86-64 baseline (v1) CPUs.
  CI runs its binaries under QEMU on a v1 model, which refuses the
  instructions x86-64-v2 adds, all but SSE3's x87 FISTTP.
- Startup checks with their own codes and messages, a healthcheck that opens
  no connection through the tunnel, an expiry warning, rotation through
  `mtls-egress-reload`, diagnostics stage by stage through `mtls-egress-diag`,
  and the record of clients through `mtls-egress-clients`.
- Recipes: `docker-compose.yml` for docker-compose 1.25.0 and 1.29.2 and the
  `docker compose` plugin, and for the plugin under rootless Docker as well;
  and `podman/mtls-egress-podman.sh` for rootless Podman 4.3 and later. Under
  rootless Docker, the file's CPU limit needs the cpu controller delegated to
  the user; the README gives an override where it is not.
- The ceiling is 1000 concurrent connections, with the recipes' limits.
