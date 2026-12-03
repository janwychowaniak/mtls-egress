# mtls-egress: stunnel in client mode as a shared mutual-TLS egress tunnel.
#
# Builds with BuildKit and with the classic builder; CI uses the classic one:
#   DOCKER_BUILDKIT=0 docker build --build-arg VERSION="$(cat VERSION)" \
#     --build-arg REVISION="$(git rev-parse HEAD)" -t mtls-egress:dev .

# The base, pinned by digest: its x86_64 packages target the x86-64 baseline
# (v1), and its stunnel (5.82) logs a missing stapled OCSP response below
# error level. Supported until 2028-06-01.
ARG BASE_NAME=docker.io/library/alpine:3.24
ARG BASE_DIGEST=sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
FROM ${BASE_NAME}@${BASE_DIGEST}

# stunnel; openssl for the checks, the reload and the diagnostics; curl for the
# diagnostics. The process runs as 65532:65532, outside the ranges that real
# accounts use. /run/mtls-egress takes the generated configuration; with a
# read-only root, a tmpfs is mounted there.
RUN apk add --no-cache stunnel openssl curl \
    && addgroup -S -g 65532 mtls-egress \
    && adduser -S -D -H -u 65532 -G mtls-egress -h /nonexistent -s /sbin/nologin mtls-egress \
    && install -d -o 65532 -g 65532 -m 0700 /run/mtls-egress \
    && install -d -m 0755 /etc/mtls-egress/certs

COPY rootfs/ /
COPY VERSION /usr/local/share/mtls-egress/VERSION

# Declared here, after the package layer: a build argument declared before a
# RUN is part of its cache key, and a new REVISION would fetch the packages again.
ARG BASE_NAME
ARG BASE_DIGEST
ARG VERSION
ARG REVISION=unknown

# The label and the start line must carry the same version.
RUN test -n "$VERSION" && test "$VERSION" = "$(cat /usr/local/share/mtls-egress/VERSION)" \
    || { echo "build with --build-arg VERSION=\"\$(cat VERSION)\"" >&2; exit 1; }

LABEL org.opencontainers.image.title="mtls-egress" \
      org.opencontainers.image.description="A shared mutual-TLS egress tunnel for containers: stunnel in client mode" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="https://github.com/janwychowaniak/mtls-egress" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.base.name="${BASE_NAME}" \
      org.opencontainers.image.base.digest="${BASE_DIGEST}"

USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/mtls-egress-health"]
ENTRYPOINT ["/usr/local/bin/mtls-egress-entrypoint"]
